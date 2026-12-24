"""Regression tests for PR #7 review findings."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.models import AccountRecord, utc_now_iso
from cpa_cockpit.native_eval import CANDY_EXPECTED_ANSWER, NativeEvalService
from cpa_cockpit.observations import Observation
from cpa_cockpit.policy_adoption import PolicyAdoptionService
from cpa_cockpit.storage import StateStore


def _eval_svc(store: StateStore) -> NativeEvalService:
    return NativeEvalService(store, lambda: MagicMock(spec=CPAClient))


def test_legacy_eval_records_without_source_not_pending(tmp_path: Path) -> None:
    ev = _eval_svc(StateStore(tmp_path))
    ev._records["acct"] = {
        "candies": [
            {
                "id": "c_old",
                "status": "wrong",
                "expected": CANDY_EXPECTED_ANSWER,
                "created_at": "2019-01-01T00:00:00Z",
            }
        ],
        "audio": [{"id": "a_old", "status": "ok", "created_at": "2019-01-01T00:00:00Z"}],
    }
    pending = ev.pending_manual_summary("acct")
    assert pending.get("candy") is None
    assert pending.get("audio") is None
    assert not NativeEvalService.is_record_adoptable_for_policy(ev._records["acct"]["candies"][0], kind="candy")


@pytest.mark.asyncio
async def test_compare_candy_not_pending_or_adoptable(tmp_path: Path) -> None:
    store = StateStore(tmp_path)
    ev = _eval_svc(store)
    rec = {
        "id": "c_cmp",
        "status": "correct",
        "expected": 15,
        "created_at": utc_now_iso(),
    }
    NativeEvalService._stamp_eval_meta(rec, source="compare")
    rec["policy_adopted_at"] = rec["created_at"]
    rec["adoptable_for_policy"] = False
    ev._records["acct"] = {"candies": [rec]}
    assert ev.pending_manual_summary("acct").get("candy") is None
    assert not NativeEvalService.is_record_adoptable_for_policy(rec, kind="candy")


@pytest.mark.asyncio
async def test_attestation_candy_probe_does_not_persist_to_candies_bucket(tmp_path: Path) -> None:
    store = StateStore(tmp_path)
    ev = _eval_svc(store)
    cpa = MagicMock(spec=CPAClient)

    async def fake_call(*_a, **_k):
        return 200, "答案 21", ""

    ev_mod = "cpa_cockpit.native_eval._call_codex_responses"
    import cpa_cockpit.native_eval as ne

    orig = ne._call_codex_responses
    ne._call_codex_responses = fake_call  # type: ignore[assignment]
    try:
        rows = await ev.run_candy_sync(
            cpa, {"name": "acct"}, model="m", effort="low", runs=1, source="attestation", persist=False
        )
        assert rows
        assert not ev._records.get("acct", {}).get("candies")
    finally:
        ne._call_codex_responses = orig  # type: ignore[assignment]


@pytest.mark.asyncio
async def test_manual_standard_candy_pending_and_adoptable(tmp_path: Path) -> None:
    store = StateStore(tmp_path)
    ev = _eval_svc(store)
    rec = {
        "id": "c_man",
        "status": "correct",
        "expected": CANDY_EXPECTED_ANSWER,
        "created_at": utc_now_iso(),
    }
    NativeEvalService._stamp_eval_meta(rec, source="manual")
    ev._records["acct"] = {"candies": [rec]}
    pending = ev.pending_manual_summary("acct")
    assert pending.get("candy") is not None
    assert NativeEvalService.is_record_adoptable_for_policy(rec, kind="candy")


@pytest.mark.asyncio
async def test_policy_adoption_rejects_compare_candy(tmp_path: Path) -> None:
    store = StateStore(tmp_path)
    ev = _eval_svc(store)
    rec = {
        "id": "c_cmp2",
        "status": "correct",
        "expected": 15,
        "created_at": utc_now_iso(),
        "source": "compare",
        "adoptable_for_policy": False,
    }
    ev._records["acct"] = {"candies": [rec]}
    engine = MagicMock()
    engine._append_event = MagicMock()
    svc = PolicyAdoptionService(store, lambda: MagicMock(spec=CPAClient), ev, engine)
    with pytest.raises(ValueError, match="不可采纳"):
        await svc.adopt_observation(cpa_name="acct", kind="candy", record_id="c_cmp2")


@pytest.mark.asyncio
async def test_soft_delete_restore_blocked_when_active_exists(tmp_path: Path) -> None:
    store = StateStore(tmp_path)
    rec = AccountRecord(
        account_key="key1",
        cpa_name="cpa1",
        email="a@example.com",
        created_at=utc_now_iso(),
    )
    await store.save_account(rec)
    assert await store.soft_delete_account("key1")
    assert store.get_account("key1") is None
    assert await store.restore_account_from_trash("key1")
    assert store.get_account("key1") is not None
    assert not await store.restore_account_from_trash("key1")


@pytest.mark.asyncio
async def test_both_audio_and_candy_can_be_pending_independently(tmp_path: Path) -> None:
    store = StateStore(tmp_path)
    ev = _eval_svc(store)
    audio = {"id": "a1", "status": "ok", "source": "manual", "created_at": utc_now_iso()}
    candy = {
        "id": "c1",
        "status": "wrong",
        "expected": CANDY_EXPECTED_ANSWER,
        "source": "manual",
        "adoptable_for_policy": True,
        "created_at": utc_now_iso(),
    }
    ev._records["acct"] = {"audio": [audio], "candies": [candy]}
    pending = ev.pending_manual_summary("acct")
    assert pending.get("audio") and pending.get("candy")


@pytest.mark.asyncio
async def test_manual_nonstandard_candy_not_pending(tmp_path: Path) -> None:
    store = StateStore(tmp_path)
    ev = _eval_svc(store)
    rec = {
        "id": "c_sum",
        "status": "correct",
        "expected": 15,
        "created_at": utc_now_iso(),
    }
    NativeEvalService._stamp_eval_meta(rec, source="manual")
    ev._records["acct"] = {"candies": [rec]}
    assert ev.pending_manual_summary("acct").get("candy") is None