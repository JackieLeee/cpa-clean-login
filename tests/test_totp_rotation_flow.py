"""Assisted vault TOTP rotation: pending secret, confirm, cancel."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.session_manager import SessionManager
from cpa_cockpit.storage import StateStore
from cpa_cockpit.totp_rotation import (
    distinct_new_secrets_from_vault,
    extract_totp_candidates_from_text,
    normalize_pending_secret,
    resolve_capture_from_candidates,
)
from test_app_and_vnc import FakeCPAServer, _headers


OLD_SECRET = "JBSWY3DPEHPK3PXP"
NEW_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
OTHER_SECRET = "MFRGG43FMZQXIZLT"
EMAIL = "rotate-2fa@example.com"


@pytest.fixture
def vault_client(tmp_store: StateStore) -> TestClient:
    app = create_app(store=tmp_store)
    client = TestClient(app)
    created = client.patch(
        f"/api/vault/{EMAIL}",
        headers=_headers(),
        json={"password": "pw", "totp_secret": OLD_SECRET},
    )
    assert created.status_code == 200
    return client


def test_pending_secret_does_not_overwrite_vault(vault_client: TestClient) -> None:
    start = vault_client.post(
        f"/api/vault/{EMAIL}/totp-rotation/start",
        headers=_headers(),
        json={},
    )
    assert start.status_code == 200
    assert start.json()["totp_rotation"]["active"] is True

    pending = vault_client.put(
        f"/api/vault/{EMAIL}/totp-rotation/pending",
        headers=_headers(),
        json={"secret": NEW_SECRET},
    )
    assert pending.status_code == 200
    assert pending.json()["totp_rotation"]["has_pending_secret"] is True

    full = vault_client.get(f"/api/vault/{EMAIL}", headers=_headers()).json()
    assert full["entry"]["totp_secret"] == OLD_SECRET


def test_start_again_preserves_pending_secret(vault_client: TestClient, tmp_store: StateStore) -> None:
    vault_client.post(f"/api/vault/{EMAIL}/totp-rotation/start", headers=_headers(), json={})
    vault_client.put(
        f"/api/vault/{EMAIL}/totp-rotation/pending",
        headers=_headers(),
        json={"secret": NEW_SECRET},
    )

    again = vault_client.post(f"/api/vault/{EMAIL}/totp-rotation/start", headers=_headers(), json={})
    assert again.status_code == 200
    rot = again.json()["totp_rotation"]
    assert rot["has_pending_secret"] is True
    assert rot["pending_secret"] == NEW_SECRET

    stored = tmp_store.get_totp_rotation(EMAIL)
    assert stored is not None
    assert stored.pending_new_secret == NEW_SECRET

    full = vault_client.get(f"/api/vault/{EMAIL}", headers=_headers()).json()
    assert full["entry"]["totp_secret"] == OLD_SECRET


def test_confirm_replaces_vault_and_clears_pending(vault_client: TestClient, tmp_store: StateStore) -> None:
    vault_client.post(f"/api/vault/{EMAIL}/totp-rotation/start", headers=_headers(), json={})
    vault_client.put(
        f"/api/vault/{EMAIL}/totp-rotation/pending",
        headers=_headers(),
        json={"secret": NEW_SECRET},
    )

    confirm = vault_client.post(
        f"/api/vault/{EMAIL}/totp-rotation/confirm",
        headers=_headers(),
        json={},
    )
    assert confirm.status_code == 200
    assert confirm.json()["entry"]["totp_secret"] == NEW_SECRET
    assert confirm.json()["totp_rotation"]["active"] is False
    assert tmp_store.get_totp_rotation(EMAIL) is None


def test_cancel_and_fail_leave_old_secret(vault_client: TestClient) -> None:
    vault_client.post(f"/api/vault/{EMAIL}/totp-rotation/start", headers=_headers(), json={})
    vault_client.put(
        f"/api/vault/{EMAIL}/totp-rotation/pending",
        headers=_headers(),
        json={"secret": NEW_SECRET},
    )

    cancel = vault_client.post(
        f"/api/vault/{EMAIL}/totp-rotation/cancel",
        headers=_headers(),
        json={},
    )
    assert cancel.status_code == 200
    assert cancel.json()["entry"]["totp_secret"] == OLD_SECRET
    assert cancel.json()["totp_rotation"]["active"] is False


def test_old_secret_codes_available_during_flow(vault_client: TestClient) -> None:
    vault_client.post(f"/api/vault/{EMAIL}/totp-rotation/start", headers=_headers(), json={})
    vault_client.put(
        f"/api/vault/{EMAIL}/totp-rotation/pending",
        headers=_headers(),
        json={"secret": NEW_SECRET},
    )

    old_code = vault_client.post(
        "/api/tools/totp",
        headers=_headers(),
        json={"secret": OLD_SECRET},
    )
    new_code = vault_client.post(
        f"/api/vault/{EMAIL}/totp-rotation/pending-totp",
        headers=_headers(),
        json={},
    )
    assert old_code.status_code == 200
    assert new_code.status_code == 200
    assert old_code.json()["code"] != new_code.json()["code"]

    full = vault_client.get(f"/api/vault/{EMAIL}", headers=_headers()).json()
    assert full["entry"]["totp_secret"] == OLD_SECRET


def test_rotation_state_file_mode(tmp_store: StateStore, vault_client: TestClient) -> None:
    vault_client.post(f"/api/vault/{EMAIL}/totp-rotation/start", headers=_headers(), json={})
    mode = stat.S_IMODE(os.stat(tmp_store.vault_totp_rotation_path).st_mode)
    assert mode == stat.S_IRUSR | stat.S_IWUSR


def test_extract_otpauth_from_text() -> None:
    uri = "otpauth://totp/OpenAI:user?secret=JBSWY3DPEHPK3PXP&issuer=OpenAI"
    blob = f"Scan this code\n{uri}\nDone"
    found = extract_totp_candidates_from_text(blob)
    assert any(normalize_pending_secret(x) == OLD_SECRET for x in found)


@pytest.mark.parametrize(
    "blob",
    [
        "Your secret key\nJBSW Y3DP EHPK 3PXP\n",
        "jbsw y3dp ehpk 3pxp",
        "<div class=\"secret\">JBSW-Y3DP-EHPK-3PXP</div>",
    ],
)
def test_extract_grouped_base32_secrets(blob: str) -> None:
    found = extract_totp_candidates_from_text(blob)
    assert any(normalize_pending_secret(x) == OLD_SECRET for x in found)


def test_extract_ignores_ordinary_words() -> None:
    prose = (
        "OpenAI Account Security Settings\n"
        "Manage your password and sign-in methods here.\n"
        "Contact support if you cannot access your email.\n"
    )
    assert extract_totp_candidates_from_text(prose) == []


@pytest.mark.parametrize(
    "blob",
    [
        "JBSW Y3DP EHPK 3PXP\nEnter code",
        "JBSW Y3DP EHPK 3PXP Enter the code",
        "JBSW Y3DP EHPK 3PXP\nNEXT",
    ],
)
def test_extract_grouped_secret_does_not_swallow_following_words(blob: str) -> None:
    found = extract_totp_candidates_from_text(blob)
    norms = [normalize_pending_secret(x) for x in found]
    assert OLD_SECRET in norms
    assert "JBSWY3DPEHPK3PXPENTE" not in norms
    assert "JBSWY3DPEHPK3PXPNEXT" not in norms


def test_extract_multiline_grouped_secret() -> None:
    blob = "GEZD GNBV GY3T QOJQ\nGEZD GNBV GY3T QOJQ"
    found = extract_totp_candidates_from_text(blob)
    assert any(normalize_pending_secret(x) == NEW_SECRET for x in found)


@pytest.mark.parametrize(
    "blob",
    [
        "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ",
        "gezd gnbv gy3t qojq gezd gnbv gy3t qojq",
        "GEZD\tGNBV\tGY3T\tQOJQ\tGEZD\tGNBV\tGY3T\tQOJQ",
        "GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ",
        "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ COPY",
    ],
)
def test_extract_one_line_eight_group_secret(blob: str) -> None:
    found = extract_totp_candidates_from_text(blob)
    assert [normalize_pending_secret(x) for x in found] == [NEW_SECRET]


@pytest.mark.parametrize(
    "blob",
    [
        "JBSW Y3DP EHPK 3PXP.",
        "JBSW Y3DP EHPK 3PXP,",
        "JBSW Y3DP EHPK 3PXP:",
        "(JBSW Y3DP EHPK 3PXP)",
    ],
)
def test_extract_grouped_secret_beside_punctuation(blob: str) -> None:
    found = extract_totp_candidates_from_text(blob)
    assert [normalize_pending_secret(x) for x in found] == [OLD_SECRET]


def test_extract_no_shifted_fragment_after_copy_code() -> None:
    found = extract_totp_candidates_from_text("JBSW Y3DP EHPK 3PXP COPY CODE")
    assert [normalize_pending_secret(x) for x in found] == [OLD_SECRET]


def test_extract_ignores_common_word_quad_runs() -> None:
    assert extract_totp_candidates_from_text("Please read THIS HELP PAGE NEXT TIME") == []
    assert extract_totp_candidates_from_text("THIS HELP PAGE NEXT") == []
    assert extract_totp_candidates_from_text("AUTH ENTI CATO RAPP") == []


@pytest.mark.parametrize(
    "blob",
    [
        "JBSW Y3DP EHPK 3PXP SHOW",
        "JBSW Y3DP EHPK 3PXP TYPE",
        "JBSW Y3DP EHPK 3PXP COPY",
        "JBSW Y3DP EHPK 3PXP DONE",
        "JBSW Y3DP EHPK 3PXP NEXT",
        "JBSW Y3DP EHPK 3PXP  CODE",
        "key JBSW Y3DP EHPK 3PXP code",
        "Copy JBSW Y3DP EHPK 3PXP",
    ],
)
def test_extract_grouped_secret_ignores_same_line_adjacent_words(blob: str) -> None:
    found = extract_totp_candidates_from_text(blob)
    assert [normalize_pending_secret(x) for x in found] == [OLD_SECRET]


def test_capture_does_not_store_prose_only_candidates(vault_client: TestClient) -> None:
    vault_client.post(f"/api/vault/{EMAIL}/totp-rotation/start", headers=_headers(), json={})
    manager = vault_client.app.state.manager  # type: ignore[attr-defined]
    prose_candidates = extract_totp_candidates_from_text(
        "OpenAI settings\nManage your password here.\nTHIS HELP PAGE NEXT\n"
    )
    assert prose_candidates == []

    with patch.object(
        manager,
        "extract_totp_candidates_from_session",
        new=AsyncMock(return_value=prose_candidates),
    ):
        cap = vault_client.post(
            f"/api/vault/{EMAIL}/totp-rotation/capture-from-session",
            headers=_headers(),
            json={"session_id": "sess-test-prose"},
        )
    assert cap.status_code == 200
    assert cap.json()["captured"] is False
    assert _store_from_client(vault_client).get_totp_rotation(EMAIL).pending_new_secret == ""


def test_capture_ambiguous_when_multiple_new_secrets(vault_client: TestClient) -> None:
    vault_client.post(f"/api/vault/{EMAIL}/totp-rotation/start", headers=_headers(), json={})
    vault_client.put(
        f"/api/vault/{EMAIL}/totp-rotation/pending",
        headers=_headers(),
        json={"secret": NEW_SECRET},
    )

    manager = vault_client.app.state.manager  # type: ignore[attr-defined]

    with patch.object(
        manager,
        "extract_totp_candidates_from_session",
        new=AsyncMock(return_value=[NEW_SECRET, OTHER_SECRET]),
    ):
        cap = vault_client.post(
            f"/api/vault/{EMAIL}/totp-rotation/capture-from-session",
            headers=_headers(),
            json={"session_id": "sess-test-123"},
        )
    assert cap.status_code == 200
    body = cap.json()
    assert body["captured"] is False
    assert body.get("ambiguous") is True
    assert body["totp_rotation"]["pending_secret"] == NEW_SECRET

    full = vault_client.get(f"/api/vault/{EMAIL}", headers=_headers()).json()
    assert full["entry"]["totp_secret"] == OLD_SECRET
    rot = _store_from_client(vault_client).get_totp_rotation(EMAIL)
    assert rot is not None
    assert rot.pending_new_secret == NEW_SECRET


def _store_from_client(client: TestClient) -> StateStore:
    return client.app.state.store  # type: ignore[attr-defined]


def test_resolve_capture_single_vs_ambiguous() -> None:
    assert resolve_capture_from_candidates([NEW_SECRET], current_vault_secret=OLD_SECRET) == ("saved", NEW_SECRET)
    assert resolve_capture_from_candidates([], current_vault_secret=OLD_SECRET) == ("none", None)
    amb = resolve_capture_from_candidates([NEW_SECRET, OTHER_SECRET], current_vault_secret=OLD_SECRET)
    assert amb == ("ambiguous", None)
    assert distinct_new_secrets_from_vault([OLD_SECRET, NEW_SECRET], current_vault_secret=OLD_SECRET) == [NEW_SECRET]


def test_capture_from_session_persists_pending(
    tmp_store: StateStore,
    identity_generator: Any,
    fake_worker_script: Path,
    python_exe: str,
) -> None:
    fake_cpa = FakeCPAServer()
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=fake_cpa.transport()),
        identity_generator=identity_generator,
        auto_probe_enabled=False,
        worker_command=[python_exe, str(fake_worker_script)],
    )
    app = create_app(store=tmp_store, session_manager=manager)
    with TestClient(app) as client:
        imp = client.post(
            "/api/proxies/import-range",
            headers=_headers(),
            json={"host": "127.0.0.1", "start_port": 7901, "count": 1, "protocol": "http"},
        )
        assert imp.status_code == 200
        proxy_id = client.get("/api/proxies", headers=_headers()).json()["proxies"][0]["id"]

        client.patch(
            f"/api/vault/{EMAIL}",
            headers=_headers(),
            json={"password": "pw", "totp_secret": OLD_SECRET},
        )
        client.post(f"/api/vault/{EMAIL}/totp-rotation/start", headers=_headers(), json={})

        login = client.post(
            "/api/login/start",
            headers=_headers(),
            json={"mode": "new", "proxy_id": proxy_id},
        )
        assert login.status_code == 200
        session_id = login.json()["session"]["session_id"]

        cap = client.post(
            f"/api/vault/{EMAIL}/totp-rotation/capture-from-session",
            headers=_headers(),
            json={"session_id": session_id},
        )
        assert cap.status_code == 200
        assert cap.json()["captured"] is True
        entry = client.get(f"/api/vault/{EMAIL}", headers=_headers()).json()["entry"]
        assert entry["totp_secret"] == OLD_SECRET
        rot = client.get(f"/api/vault/{EMAIL}/totp-rotation", headers=_headers()).json()["totp_rotation"]
        assert rot["has_pending_secret"] is True
        assert rot["pending_secret"] == NEW_SECRET


def test_vault_list_does_not_expose_pending_secret(vault_client: TestClient) -> None:
    vault_client.post(f"/api/vault/{EMAIL}/totp-rotation/start", headers=_headers(), json={})
    vault_client.put(
        f"/api/vault/{EMAIL}/totp-rotation/pending",
        headers=_headers(),
        json={"secret": NEW_SECRET},
    )
    listed = vault_client.get("/api/vault", headers=_headers()).json()["entries"]
    row = next(e for e in listed if e["email"] == EMAIL)
    assert "pending_secret" not in row
    assert row.get("totp_rotation_has_pending") is True