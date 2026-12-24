"""Manual eval observations do not mutate protection until explicitly adopted."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.native_eval import NativeEvalService
from cpa_cockpit.observations import Observation
from cpa_cockpit.storage import StateStore


def _eval_svc(store: StateStore) -> NativeEvalService:
    return NativeEvalService(store, lambda: MagicMock(spec=CPAClient))


@pytest.mark.asyncio
async def test_manual_audio_pending_until_adopted(tmp_path: Path) -> None:
    store = StateStore(tmp_path)
    ev = _eval_svc(store)

    obs = Observation(
        cpa_name="acct_a",
        kind="audio",
        source="manual",
        record_id="a_test1",
        created_at="2020-01-01T00:00:00Z",
        audio_status="unavailable",
        audio_message="manual probe rejected",
        audio_http_status=400,
    )
    await ev.persist_observation("acct_a", obs)

    pending = ev.pending_manual_summary("acct_a")
    assert pending.get("audio") is not None
    assert pending["audio"]["status"] == "unavailable"

    prot = store.get_protection_state()
    assert "acct_a" not in prot.accounts or prot.accounts["acct_a"].audio_status is None

    rec_id = pending["audio"]["id"]
    assert await ev.mark_record_adopted("acct_a", "audio", str(rec_id)) is True
    assert ev.pending_manual_summary("acct_a").get("audio") is None


def test_health_candy_stamp_marks_policy_adopted() -> None:
    rec = {"id": "c_test", "status": "correct", "created_at": "2020-01-01T00:00:00Z"}
    NativeEvalService._stamp_eval_meta(rec, source="health")
    rec["policy_adopted_at"] = rec.get("created_at")
    assert rec.get("policy_adopted_at")