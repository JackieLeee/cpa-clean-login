"""Tests for vault parsing/email-code extraction, overwrite_labels, batch scoring, pruning, rotate, and prewarm."""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.credentials_vault import (
    extract_verification_code_from_response,
    fetch_email_verification_code,
    parse_credential_batch,
    parse_credential_line,
)
from cpa_cockpit.models import (
    AccountRecord,
    AppConfig,
    ClashYamlImportRequest,
    ProxyRangeImportRequest,
    SettingsUpdateRequest,
)
from cpa_cockpit.proxies import import_clash_yaml, import_port_range
from cpa_cockpit.session_manager import SessionManager
from cpa_cockpit.storage import StateStore, make_account_key
from test_app_and_vnc import FakeCPAServer, _headers


def test_default_os_is_macos(tmp_store: StateStore) -> None:
    assert AppConfig().default_os == "macos"
    app = create_app(store=tmp_store)
    with TestClient(app) as client:
        s = client.get("/api/settings", headers=_headers()).json()
        assert s["default_os"] == "macos"
        assert s["auto_identity_check_on_new"] is True
        assert s["enable_websockets_on_new"] is True
        assert s["auto_probe_on_add"] is True
        assert s["prewarm_browser_worker"] is True


def test_parse_credential_line_and_single_hyphens() -> None:
    line = "my-user@icloud.com----pa-ss-word-1----JBSWY3DPEHPK3PXP----https://mail-api.example.com/get-code?u=my-user"
    rec = parse_credential_line(line)
    assert rec.email == "my-user@icloud.com"
    assert rec.password == "pa-ss-word-1"
    assert rec.totp_secret == "JBSWY3DPEHPK3PXP"
    assert rec.email_code_url == "https://mail-api.example.com/get-code?u=my-user"

    batch = parse_credential_batch(f"\n# header comment\n{line}\nbad-line-only\nnot-an-email----pw----totp\n")
    assert len(batch["entries"]) == 1
    assert batch["skipped_count"] == 2
    assert len(batch["errors"]) == 2


def test_pending_vault_accounts_pinned_to_top(
    tmp_store: StateStore,
    identity_generator: Any,
) -> None:
    fake_cpa = FakeCPAServer()
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=fake_cpa.transport()),
        identity_generator=identity_generator,
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)
    with TestClient(app) as client:
        # Import 1 already-in-CPA email + 1 brand-new email + 2 invalid lines
        raw = "\n".join(
            [
                "# comment ignored",
                "existing@example.com----p1----JBSWY3DPEHPK3PXP",
                "brandnew@icloud.com----p2----JBSWY3DPEHPK3PXP",
                "garbage-without-delims",
                "no-email-here----pw----totp",
            ]
        )
        imp = client.post("/api/vault/import", headers=_headers(), json={"text": raw})
        assert imp.status_code == 200
        assert imp.json()["imported_count"] == 2
        assert imp.json()["skipped_count"] == 2

        accts_resp = client.get("/api/accounts", headers=_headers()).json()
        assert accts_resp["stats"]["pending_vault"] == 1
        assert accts_resp["stats"]["total"] == 1
        # Unlogged vault account MUST appear at index 0 (pinned to top)
        first = accts_resp["accounts"][0]
        assert first["vault_only"] is True
        assert first["email"] == "brandnew@icloud.com"
        assert first["cpa_status"] == "pending_login"
        # Existing CPA account appears below with has_vault=True
        second = accts_resp["accounts"][1]
        assert second.get("vault_only") is not True
        assert second["email"] == "existing@example.com"
        assert second["has_vault"] is True


def test_abnormal_accounts_sorted_right_below_pending_vault(
    tmp_store: StateStore,
    identity_generator: Any,
) -> None:
    fake_cpa = FakeCPAServer()
    fake_cpa.credentials.append(
        {
            "name": "codex-relogin@example.com.json",
            "provider": "codex",
            "auth_index": "idx-relogin",
            "email": "relogin@example.com",
            "status": "active",
            "requires_sign_in": True,
            "priority": 0,
            "weight": 1,
        }
    )
    fake_cpa.credentials.append(
        {
            "name": "codex-unavail@example.com.json",
            "provider": "codex",
            "auth_index": "idx-unavail",
            "email": "unavail@example.com",
            "status": "active",
            "unavailable": True,
            "priority": 0,
            "weight": 1,
        }
    )
    fake_cpa.credentials.append(
        {
            "name": "codex-disabled@example.com.json",
            "provider": "codex",
            "auth_index": "idx-disabled",
            "email": "disabled@example.com",
            "status": "disabled",
            "disabled": True,
            "priority": 0,
            "weight": 0,
        }
    )
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=fake_cpa.transport()),
        identity_generator=identity_generator,
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)
    with TestClient(app) as client:
        client.post(
            "/api/vault/import",
            headers=_headers(),
            json={"text": "pending@icloud.com----p1----JBSWY3DPEHPK3PXP"},
        )
        rows = client.get("/api/accounts", headers=_headers()).json()["accounts"]
        emails = [r["email"] for r in rows]
        assert emails == [
            "pending@icloud.com",
            "relogin@example.com",
            "unavail@example.com",
            "existing@example.com",
            "disabled@example.com",
        ]


@pytest.mark.asyncio
async def test_extract_and_fetch_email_verification_code() -> None:
    code, field = extract_verification_code_from_response(json_data={"ok": True, "data": {"code": "482910"}})
    assert code == "482910"
    assert field == "data.code"

    code2, field2 = extract_verification_code_from_response(
        json_data={"subject": "Your OpenAI verification code is 739104"}
    )
    assert code2 == "739104"
    assert field2 == "subject"

    transport = httpx.MockTransport(
        lambda _req: httpx.Response(200, json={"code": "551234", "msg": "ok"})
    )
    res = await fetch_email_verification_code(
        "https://mail.example.com/code",
        transport=transport,
        allow_private_for_tests=True,
    )
    assert res["ok"] is True
    assert res["code"] == "551234"
    assert res["matched_field"] == "code"


def test_vault_endpoints_and_permissions(tmp_store: StateStore) -> None:
    app = create_app(store=tmp_store)
    with TestClient(app) as client:
        line = "alice-1@icloud.com----sec-ret----JBSWY3DPEHPK3PXP----https://mail.example.com/api"
        imp = client.post("/api/vault/import", headers=_headers(), json={"text": line})
        assert imp.status_code == 200
        assert imp.json()["imported_count"] == 1

        # Vault file must be 0600
        mode = stat.S_IMODE(os.stat(tmp_store.vault_path).st_mode)
        assert mode == 0o600

        # List endpoint masks raw password/totp_secret
        lst = client.get("/api/vault", headers=_headers()).json()["entries"]
        assert len(lst) == 1
        assert "sec-ret" not in json.dumps(lst)
        assert lst[0]["has_password"] is True
        assert lst[0]["has_totp"] is True

        # Single fetch returns full record for active login filling
        full = client.get("/api/vault/alice-1@icloud.com", headers=_headers()).json()["entry"]
        assert full["password"] == "sec-ret"
        assert full["totp_secret"] == "JBSWY3DPEHPK3PXP"

        assert client.delete("/api/vault/alice-1@icloud.com", headers=_headers()).status_code == 200
        assert client.get("/api/vault", headers=_headers()).json()["entries"] == []


def test_vault_patch_preserves_clears_and_upserts(tmp_store: StateStore) -> None:
    app = create_app(store=tmp_store)
    with TestClient(app) as client:
        # 1. PATCH on absent email creates entry
        email = "bob+tag@icloud.com"
        created = client.patch(
            f"/api/vault/{email}",
            headers=_headers(),
            json={
                "password": "initial-pass",
                "totp_secret": "JBSWY3DPEHPK3PXP",
                "email_code_url": "https://mail.example.com/bob",
                "note": "first note",
            },
        )
        assert created.status_code == 200
        entry = created.json()["entry"]
        assert entry["password"] == "initial-pass"
        assert entry["totp_secret"] == "JBSWY3DPEHPK3PXP"
        assert entry["email_code_url"] == "https://mail.example.com/bob"
        assert entry["note"] == "first note"

        # 2. PATCH with blank/omitted secrets preserves existing password & 2FA
        updated = client.patch(
            f"/api/vault/{email}",
            headers=_headers(),
            json={
                "password": "",
                "totp_secret": None,
                "email_code_url": "https://mail.example.com/bob-v2",
                "note": "updated note",
            },
        )
        assert updated.status_code == 200
        entry2 = updated.json()["entry"]
        assert entry2["password"] == "initial-pass"
        assert entry2["totp_secret"] == "JBSWY3DPEHPK3PXP"
        assert entry2["email_code_url"] == "https://mail.example.com/bob-v2"
        assert entry2["note"] == "updated note"

        # 3. Explicit clear_* flags wipe targeted fields only
        cleared = client.patch(
            f"/api/vault/{email}",
            headers=_headers(),
            json={"clear_password": True, "clear_totp": True, "clear_email_code_url": True},
        )
        assert cleared.status_code == 200
        entry3 = cleared.json()["entry"]
        assert entry3["password"] == ""
        assert entry3["totp_secret"] == ""
        assert entry3["email_code_url"] == ""
        assert entry3["note"] == "updated note"


def test_clear_affinity_and_siwc_status_endpoints_encode_plus(
    tmp_store: StateStore,
    identity_generator: Any,
) -> None:
    fake_cpa = FakeCPAServer()
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=fake_cpa.transport()),
        identity_generator=identity_generator,
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)
    plus_name = "codex-000f8eec-13upland.torch+46pivw@icloud.com-plus.json"

    with TestClient(app) as client:
        ca = client.post(f"/api/accounts/{plus_name}/clear-affinity", headers=_headers())
        assert ca.status_code == 200
        assert ca.json()["removed"] == 2
        assert fake_cpa.cleared_affinity[-1][0] == plus_name
        assert "%2B" in fake_cpa.cleared_affinity[-1][1]

        siwc = client.get(f"/api/accounts/{plus_name}/siwc-status", headers=_headers())
        assert siwc.status_code == 200
        assert siwc.json()["status"] == "off"
        assert fake_cpa.siwc_queries[-1][0] == plus_name
        assert "%2B" in fake_cpa.siwc_queries[-1][1]


@pytest.mark.asyncio
async def test_proxy_import_overwrite_labels(tmp_store: StateStore) -> None:
    r1 = await import_port_range(
        tmp_store,
        ProxyRangeImportRequest(host="127.0.0.1", start_port=10001, count=1, label_prefix="old"),
    )
    assert r1["added_count"] == 1
    assert tmp_store.list_proxies()[0].label == "old-10001"

    # Without overwrite_labels -> skipped
    r2 = await import_clash_yaml(
        tmp_store,
        ClashYamlImportRequest(
            yaml_text="listeners:\n  - name: us-node\n    type: mixed\n    port: 10001\n    proxy: US-01\n",
            overwrite_labels=False,
        ),
    )
    assert r2["skipped_count"] == 1
    assert tmp_store.list_proxies()[0].label == "old-10001"

    # With overwrite_labels=True -> label updated!
    r3 = await import_clash_yaml(
        tmp_store,
        ClashYamlImportRequest(
            yaml_text="listeners:\n  - name: us-node\n    type: mixed\n    port: 10001\n    proxy: US-01\n",
            overwrite_labels=True,
        ),
    )
    assert r3["updated_count"] == 1
    assert tmp_store.list_proxies()[0].label == "us-node (US-01)"


def test_workspace_rotate_batch_score_and_prune_missing(
    tmp_store: StateStore,
    fake_worker_script: Path,
    python_exe: str,
    identity_generator: Any,
) -> None:
    fake_cpa = FakeCPAServer()
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=fake_cpa.transport()),
        identity_generator=identity_generator,
        worker_command=[python_exe, str(fake_worker_script)],
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)

    with TestClient(app) as client:
        # Add 2 proxies
        p1 = client.post(
            "/api/proxies",
            headers=_headers(),
            json={"label": "p1", "protocol": "http", "host": "127.0.0.1", "port": 10011},
        ).json()["proxy"]
        p2 = client.post(
            "/api/proxies",
            headers=_headers(),
            json={"label": "p2", "protocol": "http", "host": "127.0.0.1", "port": 10012},
        ).json()["proxy"]

        # 1. Batch score all 2 proxies
        bj = client.post("/api/proxies/score-batch", headers=_headers(), json={"only_unscored": False}).json()["job"]
        assert bj["kind"] == "score_batch"
        for _ in range(60):
            st = client.get(f"/api/jobs/{bj['job_id']}", headers=_headers()).json()["job"]
            if st["status"] != "running":
                break
            time.sleep(0.05)
        assert st["status"] == "done"
        assert st["result"]["succeeded"] == 2

        # only_unscored now returns 400 (no unscored left)
        empty_batch = client.post("/api/proxies/score-batch", headers=_headers(), json={"only_unscored": True})
        assert empty_batch.status_code == 400

        # 2. Start login, rotate fingerprint directly in workspace -> new token, new OS
        sess = client.post(
            "/api/login/start",
            headers=_headers(),
            json={"mode": "new", "proxy_id": p1["id"], "os_family": "macos"},
        ).json()["session"]
        old_tok = sess["vnc_ws_token"]
        old_state = sess["oauth_state"]

        rot = client.post(
            f"/api/login/{sess['session_id']}/rotate-fingerprint",
            headers=_headers(),
            json={"os_family": "windows"},
        )
        assert rot.status_code == 200
        rot_sess = rot.json()["session"]
        assert rot_sess["status"] == "awaiting_login"
        assert rot_sess["os_family"] == "windows"
        assert rot_sess["vnc_ws_token"] != old_tok
        assert rot_sess["oauth_state"] != old_state

        client.post(f"/api/login/{sess['session_id']}/cancel", headers=_headers())

        # 3. Prune missing accounts (manual & auto)
        stale_key = make_account_key("codex", "gone@example.com")
        stale_rec = AccountRecord(
            account_key=stale_key,
            cpa_name="codex-gone@example.com.json",
            email="gone@example.com",
        )
        import asyncio

        asyncio.run(tmp_store.save_account(stale_rec))
        accts_before = client.get("/api/accounts", headers=_headers()).json()
        assert accts_before["stats"]["missing_in_cpa"] == 1

        pruned = client.post("/api/accounts/prune-missing", headers=_headers()).json()
        assert pruned["deleted_count"] == 1
        assert tmp_store.get_account(stale_key) is None

        # Auto-prune removes missing accounts on GET /api/accounts when enabled
        asyncio.run(tmp_store.save_account(stale_rec))
        client.put("/api/settings", headers=_headers(), json={"auto_prune_missing_accounts": True})
        accts_after = client.get("/api/accounts", headers=_headers()).json()
        assert accts_after["stats"]["auto_pruned"] == 1
        assert accts_after["stats"]["missing_in_cpa"] == 0
        assert tmp_store.get_account(stale_key) is None


def test_standby_worker_prewarm_and_handoff(tmp_store: StateStore, tmp_path: Path, python_exe: str, identity_generator: Any) -> None:
    """Verify SessionManager reuses a pre-warmed standby worker via launch_login."""
    standby_script = tmp_path / "standby_worker.py"
    standby_script.write_text(
        """import json, socket, sys
first = json.loads(sys.stdin.readline())
if first.get("mode") == "standby":
    sys.stdout.write(json.dumps({"event": "standby_ready", "display": ":199"}) + "\\n")
    sys.stdout.flush()
    cmd = json.loads(sys.stdin.readline())
    assert cmd["cmd"] == "launch_login"
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    sys.stdout.write(json.dumps({"event": "ready", "vnc_port": s.getsockname()[1]}) + "\\n")
    sys.stdout.flush()
    for line in sys.stdin:
        if json.loads(line).get("cmd") == "close":
            break
    s.close()
""",
        encoding="utf-8",
    )
    fake_cpa = FakeCPAServer()
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=fake_cpa.transport()),
        identity_generator=identity_generator,
        worker_command=[python_exe, str(standby_script)],
        enable_prewarm=True,
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)
    with TestClient(app) as client:
        for _ in range(40):
            if manager.get_prewarm_status()["ready"]:
                break
            time.sleep(0.05)
        assert manager.get_prewarm_status()["ready"] is True

        px = client.post(
            "/api/proxies",
            headers=_headers(),
            json={"label": "pw-1", "protocol": "http", "host": "127.0.0.1", "port": 10020},
        ).json()["proxy"]
        sess = client.post(
            "/api/login/start",
            headers=_headers(),
            json={"mode": "new", "proxy_id": px["id"]},
        ).json()["session"]
        assert sess["status"] == "awaiting_login"
        client.post(f"/api/login/{sess['session_id']}/cancel", headers=_headers())


def test_login_start_reports_ready_timeout_detail(
    tmp_store: StateStore,
    tmp_path: Path,
    python_exe: str,
    identity_generator: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import cpa_cockpit.session_manager as sm

    monkeypatch.setattr(sm, "_WORKER_READY_TIMEOUT_SEC", 0.25)
    slow_script = tmp_path / "slow_ready_worker.py"
    slow_script.write_text(
        """import json, sys, time
json.loads(sys.stdin.readline())
time.sleep(2)
""",
        encoding="utf-8",
    )
    fake_cpa = FakeCPAServer()
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=fake_cpa.transport()),
        identity_generator=identity_generator,
        worker_command=[python_exe, str(slow_script)],
        enable_prewarm=False,
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)
    with TestClient(app) as client:
        px = client.post(
            "/api/proxies",
            headers=_headers(),
            json={"label": "slow", "protocol": "http", "host": "127.0.0.1", "port": 10022},
        ).json()["proxy"]
        res = client.post(
            "/api/login/start",
            headers=_headers(),
            json={"mode": "new", "proxy_id": px["id"]},
        )
        assert res.status_code == 502
        body = res.json()
        assert body.get("code") == "worker_ready_timeout"
        assert "45 秒" in body.get("error", "")


def test_prewarm_deferred_while_login_active(tmp_store: StateStore, tmp_path: Path, python_exe: str, identity_generator: Any) -> None:
    """Standby prewarm must not respawn while an interactive login session is active."""
    standby_script = tmp_path / "defer_prewarm_worker.py"
    standby_script.write_text(
        """import json, socket, sys
first = json.loads(sys.stdin.readline())
if first.get("mode") == "standby":
    sys.stdout.write(json.dumps({"event": "standby_ready", "display": ":199"}) + "\\n")
    sys.stdout.flush()
    cmd = json.loads(sys.stdin.readline())
    assert cmd["cmd"] == "launch_login"
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    sys.stdout.write(json.dumps({"event": "ready", "vnc_port": s.getsockname()[1]}) + "\\n")
    sys.stdout.flush()
    for line in sys.stdin:
        if json.loads(line).get("cmd") == "close":
            break
    s.close()
""",
        encoding="utf-8",
    )
    fake_cpa = FakeCPAServer()
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=fake_cpa.transport()),
        identity_generator=identity_generator,
        worker_command=[python_exe, str(standby_script)],
        enable_prewarm=True,
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)
    with TestClient(app) as client:
        for _ in range(40):
            if manager.get_prewarm_status()["ready"]:
                break
            time.sleep(0.05)
        assert manager.get_prewarm_status()["ready"] is True

        px = client.post(
            "/api/proxies",
            headers=_headers(),
            json={"label": "pw-defer", "protocol": "http", "host": "127.0.0.1", "port": 10021},
        ).json()["proxy"]
        sess = client.post(
            "/api/login/start",
            headers=_headers(),
            json={"mode": "new", "proxy_id": px["id"]},
        ).json()["session"]
        assert sess["status"] == "awaiting_login"
        pw = manager.get_prewarm_status()
        assert pw["ready"] is False
        assert pw["warming"] is False

        client.post(f"/api/login/{sess['session_id']}/cancel", headers=_headers())
        for _ in range(40):
            if manager.get_prewarm_status()["ready"]:
                break
            time.sleep(0.05)
        assert manager.get_prewarm_status()["ready"] is True
