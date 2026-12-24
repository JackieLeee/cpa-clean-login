"""Adopt manual detection observations into the policy (protection) ledger."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable

from .cpa_client import CPAClient
from .models import ProtectionAccountRecord, ProtectionEvent, ProtectionState, utc_now_iso
from .native_eval import NativeEvalService


def _map_candy_to_policy(candy_status: str | None) -> tuple[str | None, str]:
    if candy_status == "correct":
        return "pass", "手动采纳：糖果答对"
    if candy_status == "wrong":
        return "degraded", "手动采纳：糖果答错"
    return "inconclusive", "手动采纳：糖果无有效结论"


class PolicyAdoptionService:
    def __init__(
        self,
        store: Any,
        cpa_client_provider: Callable[[], CPAClient],
        native_eval: NativeEvalService,
        protection_engine: Any,
    ) -> None:
        self.store = store
        self._cpa_provider = cpa_client_provider
        self._native = native_eval
        self._engine = protection_engine

    async def adopt_observation(
        self,
        *,
        cpa_name: str,
        kind: str,
        record_id: str,
        apply_routing: bool = True,
    ) -> dict[str, Any]:
        rec_row = self._native.get_record_detail(cpa_name, kind, record_id)
        if not rec_row:
            raise ValueError("观测记录不存在")

        st = self.store.get_protection_state()
        prec = st.accounts.get(cpa_name) or ProtectionAccountRecord(cpa_name=cpa_name)
        now_iso = utc_now_iso()
        now_ts = datetime.now(timezone.utc).timestamp()

        k = kind.strip().lower()
        if not NativeEvalService.is_record_adoptable_for_policy(rec_row, kind=k if k in ("audio", "candy") else "audio"):
            raise ValueError("该观测不可采纳进风控（非 manual 来源、历史遗留记录、对比/attest 或非标糖果题）")
        if k == "audio":
            status = rec_row.get("status")
            prec.audio_status = status  # type: ignore[assignment]
            prec.audio_http_status = rec_row.get("http_status")
            prec.audio_message = str(rec_row.get("message") or "")[:240]
            prec.audio_checked_at = now_iso
            if status == "unavailable":
                prec.health_verdict = "degraded"
            elif status == "ok" and prec.candy_status != "degraded":
                prec.health_verdict = "healthy"
            message = f"采纳手动音频探针：{status}"
        elif k == "candy":
            c_stat, c_msg = _map_candy_to_policy(str(rec_row.get("status") or ""))
            prec.candy_status = c_stat  # type: ignore[assignment]
            prec.candy_message = c_msg
            prec.candy_checked_at = now_iso
            if c_stat == "degraded":
                prec.health_verdict = "degraded"
            elif c_stat == "pass" and prec.audio_status != "unavailable":
                prec.health_verdict = "healthy"
            message = c_msg
        else:
            raise ValueError(f"不支持采纳的观测类型: {kind}")

        st.accounts[cpa_name] = prec
        self._engine._append_event(
            st,
            ProtectionEvent(
                cpa_name=cpa_name,
                category="health",
                kind=f"adopt_{k}",
                message=message,
            ),
        )
        await self.store.save_protection_state(st)
        await self._native.mark_record_adopted(cpa_name, k, record_id)

        if apply_routing:
            cpa = self._cpa_provider()
            creds = await cpa.list_codex_credentials(include_proxy_url=False)
            cred = next((c for c in creds if c.get("name") == cpa_name), None)
            if cred is not None:
                await self._engine._reconcile_routing(
                    cpa,
                    cred,
                    prec,
                    st.policy,
                    now_ts,
                    st,
                    reason_override=message,
                )
                await self.store.save_protection_state(st)

        return {"ok": True, "cpa_name": cpa_name, "kind": k, "record_id": record_id}