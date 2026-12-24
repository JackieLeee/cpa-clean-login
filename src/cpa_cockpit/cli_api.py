"""Thin JSON CLI over the local HTTP API (no duplicated business logic)."""

from __future__ import annotations

import argparse
import json
import os
import sys

import httpx


def _base_url() -> str:
    return (os.environ.get("CPA_COCKPIT_URL") or "http://127.0.0.1:8320").rstrip("/")


def _token() -> str:
    tok = os.environ.get("CPA_COCKPIT_ADMIN_TOKEN") or os.environ.get("CPA_COCKPIT_TOKEN") or ""
    if not tok:
        raise SystemExit("需要环境变量 CPA_COCKPIT_ADMIN_TOKEN")
    return tok


def _headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {_token()}"}


def _request(method: str, path: str, *, json_body: dict | None = None) -> dict:
    url = f"{_base_url()}{path}"
    with httpx.Client(timeout=120.0) as client:
        resp = client.request(method, url, headers=_headers(), json=json_body)
    if resp.status_code >= 400:
        try:
            detail = resp.json()
        except Exception:
            detail = resp.text
        print(json.dumps({"ok": False, "status": resp.status_code, "error": detail}, ensure_ascii=False), file=sys.stderr)
        raise SystemExit(1)
    if not resp.content:
        return {"ok": True}
    data = resp.json()
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return data if isinstance(data, dict) else {"data": data}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="CPA Cockpit JSON CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("accounts-list", help="GET /api/accounts")
    sub.add_parser("protection-snapshot", help="GET /api/protection")
    sub.add_parser("eval-state", help="GET /api/eval/state")
    sub.add_parser("trash-list", help="GET /api/accounts/trash")
    sub.add_parser("tags-list", help="GET /api/accounts/tags")

    p_adopt = sub.add_parser("adopt-observation", help="POST /api/protection/adopt-observation")
    p_adopt.add_argument("--cpa-name", required=True)
    p_adopt.add_argument("--kind", required=True, choices=["audio", "candy"])
    p_adopt.add_argument("--record-id", required=True)

    p_tags = sub.add_parser("tags-set", help="PUT /api/accounts/{cpa}/tags")
    p_tags.add_argument("cpa_name")
    p_tags.add_argument("tags", nargs="*", default=[])

    p_cmp = sub.add_parser("eval-compare", help="POST /api/eval/compare")
    p_cmp.add_argument("--question-id", default="candy_classic")
    p_cmp.add_argument("--model", default="gpt-6.3-astra")
    p_cmp.add_argument("cpa_names", nargs="+")

    p_run = sub.add_parser("eval-run", help="POST /api/eval/run")
    p_run.add_argument("--kind", default="candy")
    p_run.add_argument("--model", default="gpt-6.3-astra")
    p_run.add_argument("cpa_names", nargs="+")

    p_restore = sub.add_parser("trash-restore", help="POST restore")
    p_restore.add_argument("account_key")

    args = parser.parse_args(argv)

    if args.cmd == "accounts-list":
        _request("GET", "/api/accounts")
    elif args.cmd == "protection-snapshot":
        _request("GET", "/api/protection")
    elif args.cmd == "eval-state":
        _request("GET", "/api/eval/state")
    elif args.cmd == "trash-list":
        _request("GET", "/api/accounts/trash")
    elif args.cmd == "tags-list":
        _request("GET", "/api/accounts/tags")
    elif args.cmd == "adopt-observation":
        _request(
            "POST",
            "/api/protection/adopt-observation",
            json_body={
                "cpa_name": args.cpa_name,
                "kind": args.kind,
                "record_id": args.record_id,
            },
        )
    elif args.cmd == "tags-set":
        _request(
            "PUT",
            f"/api/accounts/{args.cpa_name}/tags",
            json_body={"tags": list(args.tags)},
        )
    elif args.cmd == "eval-compare":
        _request(
            "POST",
            "/api/eval/compare",
            json_body={
                "question_id": args.question_id,
                "model": args.model,
                "effort": "low",
                "cpa_names": args.cpa_names,
            },
        )
    elif args.cmd == "eval-run":
        _request(
            "POST",
            "/api/eval/run",
            json_body={
                "kind": args.kind,
                "model": args.model,
                "cpa_names": args.cpa_names,
            },
        )
    elif args.cmd == "trash-restore":
        _request("POST", f"/api/accounts/trash/{args.account_key}/restore")