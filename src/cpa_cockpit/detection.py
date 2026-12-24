"""Detection boundary: probes CPA credentials and returns observations only."""

from __future__ import annotations

import uuid
from typing import Any, Callable

from .audio_probe import probe_credential_audio
from .cpa_client import CPAClient
from .eval_bank import get_bank_question, list_bank_questions
from .models import utc_now_iso
from .native_eval import (
    CANDY_EXPECTED_ANSWER,
    CANDY_PROMPT,
    NativeEvalService,
    PELICAN_PROMPTS,
    _call_codex_responses,
    extract_pelican_markup,
    parse_candy_answer,
)
from .observations import Observation, ObservationSource


class DetectionService:
    """Facade over NativeEvalService + audio probes; no protection.json writes."""

    def __init__(
        self,
        native_eval: NativeEvalService,
        cpa_client_provider: Callable[[], CPAClient],
        *,
        responses_url: str | None = None,
    ) -> None:
        self._native = native_eval
        self._cpa_provider = cpa_client_provider
        self._responses_url = responses_url or native_eval._responses_url

    async def probe_audio(
        self,
        cred: dict[str, Any],
        *,
        model: str,
        source: ObservationSource = "manual",
    ) -> Observation:
        cpa = self._cpa_provider()
        cpa_name = str(cred.get("name") or "")
        res = await probe_credential_audio(cpa, cred, model=model, probe_url=self._responses_url)
        rid = f"a_{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        obs = Observation(
            cpa_name=cpa_name,
            kind="audio",
            source=source,
            record_id=rid,
            created_at=now,
            model=model,
            audio_status=res.get("status"),
            audio_http_status=res.get("http_status"),
            audio_message=str(res.get("message") or "")[:240],
        )
        await self._native.persist_observation(cpa_name, obs)
        return obs

    async def probe_candy(
        self,
        cred: dict[str, Any],
        *,
        model: str,
        effort: str,
        runs: int = 1,
        source: ObservationSource = "manual",
        prompt: str | None = None,
        expected_answer: int | None = None,
    ) -> list[Observation]:
        cpa = self._cpa_provider()
        cpa_name = str(cred.get("name") or "")
        use_prompt = prompt or CANDY_PROMPT
        out: list[Observation] = []
        for _ in range(max(1, min(5, int(runs)))):
            recs = await self._native.run_candy_sync(
                cpa,
                cred,
                model=model,
                effort=effort,
                runs=1,
                prompt=use_prompt,
                source=source,
                expected_answer=expected_answer,
            )
            for r in recs:
                out.append(
                    Observation(
                        cpa_name=cpa_name,
                        kind="candy",
                        source=source,
                        record_id=str(r.get("id") or ""),
                        created_at=str(r.get("created_at") or utc_now_iso()),
                        model=model,
                        effort=effort,
                        candy_status=str(r.get("status") or "error"),
                        candy_answer=r.get("answer"),
                        candy_expected=r.get("expected", CANDY_EXPECTED_ANSWER),
                        excerpt=r.get("excerpt"),
                        error=r.get("error"),
                        duration_ms=r.get("duration_ms"),
                    )
                )
        return out

    async def compare_accounts(
        self,
        creds: list[dict[str, Any]],
        *,
        question_id: str,
        model: str,
        effort: str,
    ) -> dict[str, Any]:
        """Run the same bank question across accounts (sequential, low concurrency)."""
        q = get_bank_question(question_id)
        cpa = self._cpa_provider()
        session_id = f"cmp_{uuid.uuid4().hex[:8]}"
        now = utc_now_iso()
        results: list[dict[str, Any]] = []
        for cred in creds:
            name = str(cred.get("name") or "")
            if not name:
                continue
            t0_obs: Observation | None = None
            if q.kind == "candy":
                exp = int(q.expected) if isinstance(q.expected, int) else None
                lst = await self.probe_candy(
                    cred,
                    model=model,
                    effort=effort,
                    runs=1,
                    source="compare",
                    prompt=q.prompt,
                    expected_answer=exp,
                )
                t0_obs = lst[-1] if lst else None
            elif q.kind == "pelican":
                lang, prompt = PELICAN_PROMPTS.get(q.variant or "original", PELICAN_PROMPTS["original"])
                http_status, text, raw_err = await _call_codex_responses(
                    cpa,
                    cred,
                    model=model,
                    effort=effort,
                    prompt=prompt,
                    responses_url=self._responses_url,
                )
                rid = f"c_{uuid.uuid4().hex[:10]}"
                if 200 <= http_status < 300:
                    code = extract_pelican_markup(text)
                    status = "completed" if code else "error"
                else:
                    status = "error"
                    code = ""
                obs = Observation(
                    cpa_name=name,
                    kind="compare",
                    source="compare",
                    record_id=rid,
                    created_at=utc_now_iso(),
                    model=model,
                    effort=effort,
                    extra={
                        "question_id": question_id,
                        "session_id": session_id,
                        "prompt_kind": q.kind,
                        "status": status,
                        "excerpt": (text or raw_err or "")[-400:],
                        "code_len": len(code or ""),
                    },
                )
                await self._native.persist_observation(name, obs)
                t0_obs = obs
            else:
                obs = await self.probe_audio(cred, model=model, source="compare")
                t0_obs = obs
            row = {
                "cpa_name": name,
                "observation_id": t0_obs.record_id if t0_obs else None,
                "kind": q.kind,
                "status": t0_obs.candy_status or t0_obs.audio_status if t0_obs else "error",
                "adoptable_for_policy": False,
            }
            if t0_obs and t0_obs.kind == "candy":
                row["answer"] = t0_obs.candy_answer
                row["expected"] = t0_obs.candy_expected
            results.append(row)
        session = {
            "session_id": session_id,
            "question_id": question_id,
            "question_title": q.title,
            "model": model,
            "effort": effort,
            "created_at": now,
            "results": results,
        }
        await self._native.append_compare_session(session)
        return session

    async def run_attestation(
        self,
        cred: dict[str, Any],
        *,
        model_a: str,
        model_b: str,
        effort: str,
    ) -> Observation:
        """Display-only model A/B candy latency fingerprint; default off at API layer."""
        cpa = self._cpa_provider()
        cpa_name = str(cred.get("name") or "")
        lst_a = await self._native.run_candy_sync(
            cpa, cred, model=model_a, effort=effort, runs=1, source="attestation", persist=False
        )
        lst_b = await self._native.run_candy_sync(
            cpa, cred, model=model_b, effort=effort, runs=1, source="attestation", persist=False
        )
        rid = f"att_{uuid.uuid4().hex[:8]}"
        obs = Observation(
            cpa_name=cpa_name,
            kind="attestation",
            source="attestation",
            record_id=rid,
            created_at=utc_now_iso(),
            model=f"{model_a}|{model_b}",
            effort=effort,
            extra={
                "model_a": model_a,
                "model_b": model_b,
                "answer_a": lst_a[-1].get("answer") if lst_a else None,
                "answer_b": lst_b[-1].get("answer") if lst_b else None,
                "status_a": lst_a[-1].get("status") if lst_a else None,
                "status_b": lst_b[-1].get("status") if lst_b else None,
                "display_only": True,
            },
        )
        await self._native.persist_observation(cpa_name, obs)
        return obs

    @staticmethod
    def list_questions() -> list[dict[str, Any]]:
        return list_bank_questions()