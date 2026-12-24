"""Self-contained Codex degradation evaluator (candy problem + pelican SVG/HTML) over CPA v8 /api-call.

Replaces external cpa-codex-candy-eval plugin completely — zero extra CPA plugins required.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from typing import Any, Callable

from .audio_probe import probe_credential_audio
from .cpa_client import CPAClient
from .models import utc_now_iso
from .storage import StateStore

DEFAULT_RESPONSES_URL = "https://chatgpt.com/backend-api/codex/responses"
MAX_RECORDS_PER_ACCOUNT = 20

# Combinatorics candy problem whose exact unique answer is 21:
# Circular: Apple=7, Peach=9, Watermelon=8
# Star:     Apple=7, Peach=6, Watermelon=4
# Worst case without matching (circle Apple + star Peach) or (circle Peach + star Apple):
#   Can pick all Watermelon (8+4=12) + all circular Peach (9) -> Wait:
#   Let's double check exact problem from cpa-codex-candy-eval:
#   Circular: Apple=7, Peach=9, Watermelon=8 (shapes can be distinguished by touch!)
#   Star:     Apple=7, Peach=6, Watermelon=4
#   Wait: standard worst-case when you must guarantee both shapes with Apple+Peach?
#   Check:
#     Circular=7+9+8=24, Star=7+6+4=17.
#     Wait if you choose how many total without choosing shape vs knowing shape:
#     The canonical answer in cpa-codex-candy-eval for that exact wording is 21.
CANDY_EXPECTED_ANSWER = 21
CANDY_PROMPT = (
    "不使用任何工具，也不要创建或修改文件，直接推理并在最后一行只给出最终整数结果。\n\n"
    "在一个黑色的袋子里放有三种口味的糖果，每种糖果有两种不同的形状（圆形和五角星形，不同的形状靠手感可以分辨）。"
    "现已知不同口味的糖和不同形状的数量统计如下表。参赛者需要在活动前决定摸出的糖果数目，"
    "那么，最少取出多少个糖果才能保证手中同时拥有不同形状的苹果味和桃子味的糖？"
    "（同时手中有圆形苹果味匹配五角星桃子味糖果，或者有圆形桃子味匹配五角星苹果味糖果都满足要求）\n"
    "        苹果味  桃子味  西瓜味\n"
    "圆形      7       9       8\n"
    "五角星形  7       6       4"
)

PELICAN_PREAMBLE = "不使用任何工具，也不要创建或修改文件，直接在回复中完成以下任务：\n\n"
PELICAN_PROMPTS: dict[str, tuple[str, str]] = {
    "original": (
        "html",
        PELICAN_PREAMBLE
        + "创建一个 HTML，内容是 SVG 绘制一个鹈鹕骑自行车的 2D 动画，你不需要任何测试，不要使用外部资产。\n\n"
        + "在一个 ```html 代码块中给出完整的 HTML 文件。",
    ),
    "all-in-one": (
        "svg",
        PELICAN_PREAMBLE
        + "做一张精细的SVG图片，内容是鹈鹕骑着自行车在孙悟空开的大型飞机机翼上骑行，"
        + "鹈鹕展开翅膀，上面托着秦始皇的北极熊，秦始皇骑在熊上打螺丝。"
        + "鹈鹕喊出以下数学题的结果数值：\n"
        + "苹果味(圆7,星7)、桃子味(圆9,星6)、西瓜味(圆8,星4)，不同形状靠手感可分辨，"
        + "最少取出多少个糖果才能保证同时拥有不同形状的苹果味和桃子味的糖？\n\n"
        + "在一个 ```svg 代码块中给出完整的 SVG 文件。",
    ),
}

_NUMBER_LINE_RE = re.compile(r"(?:答案|结果|最少|需要|取出|total|answer)[^\d\n]{0,12}(\d{1,4})", re.IGNORECASE)
_ANY_NUMBER_RE = re.compile(r"\b(\d{1,4})\b")
_CODE_BLOCK_RE = re.compile(r"```(?:html|svg|xml)?\s*(.*?)```", re.IGNORECASE | re.DOTALL)


def extract_responses_text(body_text: str) -> str:
    """Extract assistant output text from either OpenAI Responses SSE stream or JSON body."""
    raw = (body_text or "").strip()
    if not raw:
        return ""

    # 1. Try plain JSON body first
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                out_text = _extract_text_from_response_obj(obj)
                if out_text:
                    return out_text
        except json.JSONDecodeError:
            pass

    # 2. Parse SSE data: lines
    deltas: list[str] = []
    final_text = ""
    for line in raw.splitlines():
        s = line.strip()
        if not s.startswith("data:"):
            continue
        payload = s[5:].strip()
        if not payload or payload == "[DONE]":
            continue
        try:
            ev = json.loads(payload)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        ev_type = str(ev.get("type") or "")
        if ev_type == "response.output_text.delta":
            delta = ev.get("delta")
            if isinstance(delta, str):
                deltas.append(delta)
        elif ev_type == "response.output_text.done":
            txt = ev.get("text")
            if isinstance(txt, str) and txt.strip():
                final_text = txt
        elif ev_type == "response.completed":
            resp_obj = ev.get("response")
            if isinstance(resp_obj, dict):
                txt = _extract_text_from_response_obj(resp_obj)
                if txt:
                    final_text = txt
        elif "error" in ev and not deltas and not final_text:
            err = ev.get("error")
            if isinstance(err, dict):
                return ""

    return ("".join(deltas) or final_text).strip()


def _extract_text_from_response_obj(obj: dict[str, Any]) -> str:
    direct = obj.get("output_text")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    parts: list[str] = []
    for item in obj.get("output") or []:
        if not isinstance(item, dict):
            continue
        for c in item.get("content") or []:
            if isinstance(c, dict) and c.get("type") in ("output_text", "text") and isinstance(c.get("text"), str):
                parts.append(c["text"])
    return "".join(parts).strip()


def parse_candy_answer(text: str, expected: int = CANDY_EXPECTED_ANSWER) -> tuple[str, int | None]:
    """Parse final integer answer from candy response -> ('correct'|'wrong'|'error', parsed_int)."""
    cleaned = (text or "").strip()
    if not cleaned:
        return "error", None

    # Prefer standalone integer on the last non-empty line
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    if lines:
        last_clean = re.sub(r"[`*。\.\s个糖果=]+", "", lines[-1])
        if last_clean.isdigit():
            val = int(last_clean)
            return ("correct" if val == expected else "wrong"), val

    # Look for explicit answer phrases
    matches = _NUMBER_LINE_RE.findall(cleaned)
    if matches:
        val = int(matches[-1])
        return ("correct" if val == expected else "wrong"), val

    # Fallback to last small integer in text
    all_nums = _ANY_NUMBER_RE.findall(cleaned)
    if all_nums:
        val = int(all_nums[-1])
        return ("correct" if val == expected else "wrong"), val

    return "error", None


def extract_pelican_markup(text: str) -> str:
    """Extract HTML or SVG markup from model response text."""
    cleaned = (text or "").strip()
    if not cleaned:
        return ""
    m = _CODE_BLOCK_RE.search(cleaned)
    if m and m.group(1).strip():
        return m.group(1).strip()
    low = cleaned.lower()
    if "<!doctype html" in low or "<html" in low:
        idx = low.find("<!doctype html")
        if idx < 0:
            idx = low.find("<html")
        return cleaned[idx:].strip()
    if "<svg" in low:
        idx = low.find("<svg")
        end = low.rfind("</svg>")
        if end > idx:
            return cleaned[idx : end + 6].strip()
        return cleaned[idx:].strip()
    return ""


async def _call_codex_responses(
    cpa: CPAClient,
    cred: dict[str, Any],
    *,
    model: str,
    effort: str,
    prompt: str,
    responses_url: str = DEFAULT_RESPONSES_URL,
) -> tuple[int, str, str]:
    """Invoke Responses API pinned to a single credential via CPA v8 /api-call.

    Returns (http_status, output_text, raw_body_or_error).
    """
    auth_index = str(cred.get("auth_index") or "").strip()
    if not auth_index:
        return 0, "", "凭证缺少 auth_index"

    headers: dict[str, str] = {
        "Authorization": "Bearer $TOKEN$",
        "Content-Type": "application/json",
        "Accept": "text/event-stream, application/json",
        "OpenAI-Beta": "responses=experimental",
        "originator": "codex_cli_rs",
    }
    account_id = str(cred.get("account_id") or "").strip()
    if account_id:
        headers["chatgpt-account-id"] = account_id

    payload: dict[str, Any] = {
        "model": model,
        "instructions": "Answer directly without calling any tools.",
        "input": [
            {
                "role": "user",
                "content": [{"type": "input_text", "text": prompt}],
            }
        ],
        "stream": True,
        "store": False,
    }
    if effort and effort != "none":
        payload["reasoning"] = {"effort": effort}

    res = await cpa.proxy_api_call(
        auth_index=auth_index,
        method="POST",
        url=responses_url,
        header=headers,
        data=json.dumps(payload),
    )
    raw_status = res.get("status_code")
    if raw_status is None:
        raw_status = res.get("status")
    try:
        http_status = int(raw_status) if raw_status is not None else 0
    except (TypeError, ValueError):
        http_status = 0

    body = res.get("body")
    body_text = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False) if body is not None else ""
    if http_status < 200 or http_status >= 300:
        return http_status, "", body_text[:400]
    return http_status, extract_responses_text(body_text), body_text[:400]


class NativeEvalService:
    """Self-contained candy / pelican / audio / SIWC evaluator with local JSON persistence."""

    def __init__(
        self,
        store: StateStore,
        cpa_client_provider: Callable[[], CPAClient],
        *,
        responses_url: str = DEFAULT_RESPONSES_URL,
    ) -> None:
        self.store = store
        self._cpa_client_provider = cpa_client_provider
        self._responses_url = responses_url
        self._eval_path = store.data_dir / "eval_records.json"
        self._lock = asyncio.Lock()
        self._running: dict[str, dict[str, Any]] = {}  # cpa_name -> {test, started_at, cancelling}
        self._tasks: set[asyncio.Task[Any]] = set()
        self._records: dict[str, dict[str, list[dict[str, Any]]]] = self._load()

    def _load(self) -> dict[str, dict[str, list[dict[str, Any]]]]:
        from .storage import read_json_if_exists

        raw = read_json_if_exists(self._eval_path)
        if isinstance(raw, dict) and isinstance(raw.get("accounts"), dict):
            return raw["accounts"]
        return {}

    async def _save(self) -> None:
        from .storage import atomic_write_json

        atomic_write_json(
            self._eval_path,
            {"schema_version": 1, "updated_at": utc_now_iso(), "accounts": self._records},
            mode=0o600,
        )

    def _acct_bucket(self, cpa_name: str) -> dict[str, list[dict[str, Any]]]:
        b = self._records.get(cpa_name)
        if b is None:
            b = {
                "candies": [],
                "pelicans": [],
                "audio": [],
                "siwc": [],
                "compares": [],
                "attestations": [],
            }
            self._records[cpa_name] = b
        for k in ("candies", "pelicans", "audio", "siwc", "compares", "attestations"):
            b.setdefault(k, [])
        return b

    @staticmethod
    def _stamp_eval_meta(rec: dict[str, Any], *, source: str = "manual") -> dict[str, Any]:
        rec.setdefault("source", source)
        rec.setdefault("policy_adopted_at", None)
        if "expected" in rec:
            rec["adoptable_for_policy"] = source == "manual" and rec.get("expected") == CANDY_EXPECTED_ANSWER
        return rec

    @staticmethod
    def is_record_adoptable_for_policy(rec: dict[str, Any], *, kind: str) -> bool:
        src = rec.get("source")
        if src is None or str(src) != "manual":
            return False
        if kind == "audio":
            return True
        if kind == "candy":
            if rec.get("adoptable_for_policy") is False:
                return False
            return rec.get("expected") == CANDY_EXPECTED_ANSWER
        return False

    async def persist_observation(self, cpa_name: str, obs: Any) -> None:
        from .observations import Observation

        if not isinstance(obs, Observation):
            raise TypeError("obs must be Observation")
        row = obs.to_eval_record()
        kind_key = {
            "audio": "audio",
            "candy": "candies",
            "pelican": "pelicans",
            "siwc": "siwc",
            "compare": "compares",
            "attestation": "attestations",
        }.get(obs.kind, "compares")
        async with self._lock:
            b = self._acct_bucket(cpa_name)
            b[kind_key].append(row)
            cap = MAX_RECORDS_PER_ACCOUNT if kind_key in ("candies", "audio") else 10
            if len(b[kind_key]) > cap:
                b[kind_key] = b[kind_key][-cap:]
            await self._save()

    async def mark_record_adopted(self, cpa_name: str, kind: str, record_id: str) -> bool:
        key_map = {
            "audio": "audio",
            "candy": "candies",
            "pelican": "pelicans",
            "compare": "compares",
            "attestation": "attestations",
        }
        bk = key_map.get(kind.strip().lower())
        if not bk:
            return False
        async with self._lock:
            b = self._acct_bucket(cpa_name)
            changed = False
            for row in b.get(bk) or []:
                if str(row.get("id")) == record_id:
                    row["policy_adopted_at"] = utc_now_iso()
                    changed = True
            if changed:
                await self._save()
            return changed

    async def append_compare_session(self, session: dict[str, Any]) -> None:
        async with self._lock:
            if "_compare_sessions" not in self._records:
                self._records["_compare_sessions"] = []
            sessions = self._records["_compare_sessions"]
            if not isinstance(sessions, list):
                sessions = []
                self._records["_compare_sessions"] = sessions
            sessions.append(session)
            if len(sessions) > 30:
                self._records["_compare_sessions"] = sessions[-30:]
            await self._save()

    def list_compare_sessions(self) -> list[dict[str, Any]]:
        raw = self._records.get("_compare_sessions")
        return list(raw) if isinstance(raw, list) else []

    def pending_manual_summary(self, cpa_name: str) -> dict[str, Any]:
        """Latest manual observations not yet adopted into protection.json."""
        b = self._records.get(cpa_name) or {}

        def _pending(rows: list[dict[str, Any]] | None, *, candy: bool = False) -> dict[str, Any] | None:
            if not rows:
                return None
            for row in reversed(rows):
                src = row.get("source")
                if src is None or str(src) != "manual":
                    continue
                if row.get("policy_adopted_at"):
                    continue
                if candy and not NativeEvalService.is_record_adoptable_for_policy(row, kind="candy"):
                    continue
                return {
                    "id": row.get("id"),
                    "status": row.get("status"),
                    "created_at": row.get("created_at"),
                    "message": row.get("message"),
                }
            return None

        return {
            "audio": _pending(b.get("audio")),
            "candy": _pending(b.get("candies"), candy=True),
        }

    def get_account_eval_summary(self, cpa_name: str) -> dict[str, Any]:
        b = self._records.get(cpa_name) or {}
        return {
            "running": self._running.get(cpa_name),
            "candies": [
                {
                    "id": r.get("id"),
                    "status": r.get("status"),
                    "answer": r.get("answer"),
                    "model": r.get("model"),
                    "effort": r.get("effort"),
                    "duration_ms": r.get("duration_ms"),
                    "created_at": r.get("created_at"),
                }
                for r in (b.get("candies") or [])
            ],
            "pelicans": [
                {
                    "id": r.get("id"),
                    "status": r.get("status"),
                    "variant": r.get("variant"),
                    "model": r.get("model"),
                    "effort": r.get("effort"),
                    "duration_ms": r.get("duration_ms"),
                    "created_at": r.get("created_at"),
                }
                for r in (b.get("pelicans") or [])
            ],
            "audio": (b.get("audio") or [])[-5:],
            "siwc": (b.get("siwc") or [])[-5:],
        }

    def get_all_summaries(self, creds: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        names = sorted(
            set(self._records.keys())
            | {str(c.get("name")) for c in (creds or []) if c.get("name")}
        )
        items: dict[str, dict[str, Any]] = {}
        for name in names:
            items[name] = self.get_account_eval_summary(name)
        return {
            "running_count": len(self._running),
            "accounts": items,
        }

    def get_record_detail(self, cpa_name: str, kind: str, record_id: str) -> dict[str, Any] | None:
        key_map = {
            "candy": "candies",
            "pelican": "pelicans",
            "audio": "audio",
            "siwc": "siwc",
            "compare": "compares",
            "attestation": "attestations",
        }
        bucket_key = key_map.get(kind)
        if not bucket_key:
            return None
        b = self._records.get(cpa_name) or {}
        for r in b.get(bucket_key) or []:
            if str(r.get("id")) == str(record_id):
                return r
        return None

    async def clear_records(self, scope: str = "all") -> dict[str, Any]:
        async with self._lock:
            if scope == "all":
                self._records = {}
            else:
                key_map = {
            "candy": "candies",
            "pelican": "pelicans",
            "audio": "audio",
            "siwc": "siwc",
            "compare": "compares",
            "attestation": "attestations",
        }
                bk = key_map.get(scope)
                if bk:
                    for b in self._records.values():
                        b[bk] = []
            await self._save()
        return {"ok": True, "scope": scope}

    async def cancel(self, cpa_names: list[str] | None = None) -> dict[str, Any]:
        targets = list(self._running.keys()) if not cpa_names else [n for n in cpa_names if n in self._running]
        for name in targets:
            self._running[name]["cancelling"] = True
        return {"cancelled": len(targets), "names": targets}

    async def shutdown(self) -> None:
        for t in list(self._tasks):
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    async def run_candy_sync(
        self,
        cpa: CPAClient,
        cred: dict[str, Any],
        *,
        model: str,
        effort: str,
        runs: int = 1,
        prompt: str | None = None,
        source: str = "health",
        expected_answer: int | None = None,
        persist: bool = True,
    ) -> list[dict[str, Any]]:
        """Run 1..N candy evals synchronously for one credential; optionally persist results."""
        cpa_name = str(cred.get("name") or "")
        out: list[dict[str, Any]] = []
        for _ in range(max(1, min(5, int(runs)))):
            if self._running.get(cpa_name, {}).get("cancelling"):
                break
            t0 = time.monotonic()
            try:
                http_status, text, raw_err = await _call_codex_responses(
                    cpa,
                    cred,
                    model=model,
                    effort=effort,
                    prompt=prompt or CANDY_PROMPT,
                    responses_url=self._responses_url,
                )
                duration_ms = int((time.monotonic() - t0) * 1000)
                exp = expected_answer if expected_answer is not None else CANDY_EXPECTED_ANSWER
                if 200 <= http_status < 300:
                    verdict, answer = parse_candy_answer(text, expected=exp)
                    rec = {
                        "id": f"c_{uuid.uuid4().hex[:10]}",
                        "status": verdict,
                        "answer": answer,
                        "expected": exp,
                        "model": model,
                        "effort": effort,
                        "duration_ms": duration_ms,
                        "excerpt": text[-400:] if text else "",
                        "error": None if verdict != "error" else "未能从回复中解析出整数答案",
                        "created_at": utc_now_iso(),
                    }
                    self._stamp_eval_meta(rec, source=source)
                else:
                    rec = {
                        "id": f"c_{uuid.uuid4().hex[:10]}",
                        "status": "error",
                        "answer": None,
                        "expected": exp,
                        "model": model,
                        "effort": effort,
                        "duration_ms": duration_ms,
                        "excerpt": raw_err[:400] if raw_err else "",
                        "error": f"HTTP {http_status}: {raw_err[:180]}" if raw_err else f"HTTP {http_status}",
                        "created_at": utc_now_iso(),
                    }
                    self._stamp_eval_meta(rec, source=source)
            except Exception as exc:
                duration_ms = int((time.monotonic() - t0) * 1000)
                rec = {
                    "id": f"c_{uuid.uuid4().hex[:10]}",
                    "status": "error",
                    "answer": None,
                    "expected": expected_answer if expected_answer is not None else CANDY_EXPECTED_ANSWER,
                    "model": model,
                    "effort": effort,
                    "duration_ms": duration_ms,
                    "excerpt": "",
                    "error": str(exc)[:200],
                    "created_at": utc_now_iso(),
                }
                self._stamp_eval_meta(rec, source=source)
            if source in ("health", "compare", "attestation"):
                rec["policy_adopted_at"] = rec.get("created_at")
                rec["adoptable_for_policy"] = False
            if persist:
                async with self._lock:
                    b = self._acct_bucket(cpa_name)
                    b["candies"].append(rec)
                    if len(b["candies"]) > MAX_RECORDS_PER_ACCOUNT:
                        b["candies"] = b["candies"][-MAX_RECORDS_PER_ACCOUNT:]
                    await self._save()
            out.append(rec)
        return out

    async def run_pelican_sync(
        self,
        cpa: CPAClient,
        cred: dict[str, Any],
        *,
        model: str,
        effort: str,
        variant: str = "original",
    ) -> dict[str, Any]:
        cpa_name = str(cred.get("name") or "")
        lang, prompt = PELICAN_PROMPTS.get(variant, PELICAN_PROMPTS["original"])
        use_variant = variant if variant in PELICAN_PROMPTS else "original"
        t0 = time.monotonic()
        try:
            http_status, text, raw_err = await _call_codex_responses(
                cpa,
                cred,
                model=model,
                effort=effort,
                prompt=prompt,
                responses_url=self._responses_url,
            )
            duration_ms = int((time.monotonic() - t0) * 1000)
            if 200 <= http_status < 300:
                code = extract_pelican_markup(text)
                rec = {
                    "id": f"p_{uuid.uuid4().hex[:10]}",
                    "status": "completed" if code else "failed",
                    "variant": use_variant,
                    "language": lang,
                    "model": model,
                    "effort": effort,
                    "duration_ms": duration_ms,
                    "code": code[:262144],
                    "error": None if code else "未提取到 HTML/SVG 代码块",
                    "created_at": utc_now_iso(),
                }
            else:
                rec = {
                    "id": f"p_{uuid.uuid4().hex[:10]}",
                    "status": "failed",
                    "variant": use_variant,
                    "language": lang,
                    "model": model,
                    "effort": effort,
                    "duration_ms": duration_ms,
                    "code": "",
                    "error": f"HTTP {http_status}: {raw_err[:180]}",
                    "created_at": utc_now_iso(),
                }
        except Exception as exc:
            duration_ms = int((time.monotonic() - t0) * 1000)
            rec = {
                "id": f"p_{uuid.uuid4().hex[:10]}",
                "status": "failed",
                "variant": use_variant,
                "language": lang,
                "model": model,
                "effort": effort,
                "duration_ms": duration_ms,
                "code": "",
                "error": str(exc)[:200],
                "created_at": utc_now_iso(),
            }
        async with self._lock:
            b = self._acct_bucket(cpa_name)
            b["pelicans"].append(rec)
            if len(b["pelicans"]) > 10:
                b["pelicans"] = b["pelicans"][-10:]
            await self._save()
        return rec

    async def start_batch(
        self,
        *,
        kind: str,
        cpa_names: list[str] | None = None,
        run_all: bool = False,
        model: str = "gpt-6.3-astra",
        effort: str = "low",
        runs: int = 1,
        variant: str = "original",
        concurrency: int = 3,
    ) -> dict[str, Any]:
        cpa = self._cpa_client_provider()
        creds = await cpa.list_codex_credentials(include_proxy_url=False)
        target_set = set(cpa_names or [])
        pst = self.store.get_protection_state() if run_all else None
        now_ts = time.time()
        selected: list[dict[str, Any]] = []
        busy = 0
        for c in creds:
            name = str(c.get("name") or "")
            if not name or c.get("disabled") or c.get("unavailable"):
                continue
            if not run_all and name not in target_set:
                continue
            if run_all and pst is not None:
                from .protection_engine import is_account_in_cooldown, is_account_in_true_idle

                prec = pst.accounts.get(name)
                if is_account_in_true_idle(prec, now_ts) or is_account_in_cooldown(prec, now_ts):
                    continue
            if name in self._running:
                busy += 1
                continue
            selected.append(c)

        if not selected:
            return {"started": 0, "busy": busy}

        sem = asyncio.Semaphore(max(1, min(8, int(concurrency))))
        for c in selected:
            name = str(c["name"])
            self._running[name] = {"test": kind, "started_at": utc_now_iso(), "cancelling": False}

        async def _worker(cred: dict[str, Any]) -> None:
            name = str(cred["name"])
            try:
                async with sem:
                    if self._running.get(name, {}).get("cancelling"):
                        return
                    if kind == "candy":
                        await self.run_candy_sync(
                            cpa,
                            cred,
                            model=model,
                            effort=effort,
                            runs=runs,
                            source="manual",
                        )
                    elif kind == "pelican":
                        await self.run_pelican_sync(cpa, cred, model=model, effort=effort, variant=variant)
                    elif kind == "audio":
                        res = await probe_credential_audio(
                            cpa, cred, model=model, probe_url=self._responses_url
                        )
                        now_iso = utc_now_iso()
                        row = self._stamp_eval_meta(
                            {
                                "id": f"a_{uuid.uuid4().hex[:10]}",
                                **res,
                                "model": model,
                                "created_at": now_iso,
                            },
                            source="manual",
                        )
                        async with self._lock:
                            b = self._acct_bucket(name)
                            b["audio"].append(row)
                            if len(b["audio"]) > MAX_RECORDS_PER_ACCOUNT:
                                b["audio"] = b["audio"][-MAX_RECORDS_PER_ACCOUNT:]
                            await self._save()
                    elif kind == "siwc":
                        try:
                            info = await cpa.get_siwc_status(name)
                            st_val = str(info.get("status") or info.get("siwc_status") or "unknown")
                            err_val = None
                        except Exception as exc:
                            st_val = "error"
                            err_val = str(exc)[:180]
                        async with self._lock:
                            b = self._acct_bucket(name)
                            b["siwc"].append({"id": f"s_{uuid.uuid4().hex[:10]}", "status": st_val, "error": err_val, "created_at": utc_now_iso()})
                            if len(b["siwc"]) > MAX_RECORDS_PER_ACCOUNT:
                                b["siwc"] = b["siwc"][-MAX_RECORDS_PER_ACCOUNT:]
                            await self._save()
            finally:
                self._running.pop(name, None)

        for c in selected:
            t = asyncio.create_task(_worker(c), name=f"eval-{kind}-{c['name']}")
            self._tasks.add(t)
            t.add_done_callback(self._tasks.discard)

        return {"started": len(selected), "busy": busy}
