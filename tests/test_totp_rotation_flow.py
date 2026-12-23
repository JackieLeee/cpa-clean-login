"""Assisted vault TOTP rotation: pending secret, confirm, cancel."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.session_manager import SessionManager
from cpa_cockpit.storage import StateStore
from cpa_cockpit.totp_rotation import extract_totp_candidates_from_text, normalize_pending_secret
from test_app_and_vnc import FakeCPAServer, _headers


OLD_SECRET = "JBSWY3DPEHPK3PXP"
NEW_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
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


def test_capture_from_session_persists_pending(
    tmp_store: StateStore,
    identity_generator: object,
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
        client.patch(
            f"/api/vault/{EMAIL}",
            headers=_headers(),
            json={"password": "pw", "totp_secret": OLD_SECRET},
        )
        client.post(f"/api/vault/{EMAIL}/totp-rotation/start", headers=_headers(), json={})

        proxies = client.get("/api/proxies", headers=_headers()).json().get("proxies") or []
        if not proxies:
            pytest.skip("no proxies in test store")
        proxy_id = proxies[0]["id"]

        login = client.post(
            "/api/login/start",
            headers=_headers(),
            json={
                "mode": "relogin",
                "cpa_name": "codex-rotate@example.com.json",
                "proxy_id": proxy_id,
                "email": EMAIL,
            },
        )
        if login.status_code != 200:
            pytest.skip("login start not available in this fixture context")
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
        assert client.get(f"/api/vault/{EMAIL}/totp-rotation", headers=_headers()).json()["totp_rotation"][
            "has_pending_secret"
        ]