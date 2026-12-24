"""Atomic on-disk storage for config, proxies, and isolated account directories."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .config import apply_env_overrides, resolve_data_dir
from .models import (
    AccountRecord,
    AppConfig,
    ProtectionState,
    ProxyEntry,
    SavedAccountCredential,
    VaultTotpRotationRecord,
    utc_now_iso,
)


def ensure_dir(path: Path, mode: int = 0o700) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    return path


def atomic_write_json(path: Path, payload: Any, mode: int = 0o600) -> None:
    """Write JSON atomically via temp file + fsync + os.replace with restrictive permissions."""
    ensure_dir(path.parent, 0o700)
    raw = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def read_json_if_exists(path: Path) -> Any | None:
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def make_account_key(provider: str, identifier: str) -> str:
    """Derive deterministic, filesystem-safe account directory key."""
    norm = f"{provider.strip().lower()}:{identifier.strip().lower()}"
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]
    return f"{provider.strip().lower()}_{digest}"


class StateStore:
    """Thread/async-safe persistent state store under DATA_DIR."""

    def __init__(self, data_dir: str | Path | None = None) -> None:
        self.data_dir = resolve_data_dir(data_dir)
        ensure_dir(self.data_dir, 0o700)
        ensure_dir(self.accounts_root, 0o700)
        self.config_path = self.data_dir / "config.json"
        self.proxies_path = self.data_dir / "proxies.json"
        self.protection_path = self.data_dir / "protection.json"
        self.vault_path = self.data_dir / "account_vault.json"
        self.vault_totp_rotation_path = self.data_dir / "vault_totp_rotation.json"
        self._lock = asyncio.Lock()
        self._admin_token_generated_on_boot: str | None = None
        self._bootstrap_config()

    @property
    def accounts_root(self) -> Path:
        return self.data_dir / "accounts"

    @property
    def generated_admin_token(self) -> str | None:
        return self._admin_token_generated_on_boot

    def _bootstrap_config(self) -> None:
        raw = read_json_if_exists(self.config_path)
        if raw is None:
            cfg = apply_env_overrides(AppConfig())
            if not cfg.admin_token:
                token = secrets.token_urlsafe(32)
                cfg = cfg.model_copy(update={"admin_token": token})
                self._admin_token_generated_on_boot = token
            atomic_write_json(self.config_path, cfg.model_dump(mode="json"))
        else:
            cfg = apply_env_overrides(AppConfig.model_validate(raw))
            if not cfg.admin_token:
                token = secrets.token_urlsafe(32)
                cfg = cfg.model_copy(update={"admin_token": token})
                self._admin_token_generated_on_boot = token
                atomic_write_json(self.config_path, cfg.model_dump(mode="json"))

        if not self.proxies_path.exists():
            atomic_write_json(self.proxies_path, {"schema_version": 1, "proxies": []})

    def get_config(self) -> AppConfig:
        raw = read_json_if_exists(self.config_path) or {}
        return apply_env_overrides(AppConfig.model_validate(raw))

    async def save_config(self, cfg: AppConfig) -> AppConfig:
        async with self._lock:
            atomic_write_json(self.config_path, cfg.model_dump(mode="json"))
            return apply_env_overrides(cfg)

    # ---- Proxies ----

    def list_proxies(self) -> list[ProxyEntry]:
        raw = read_json_if_exists(self.proxies_path) or {"proxies": []}
        items = raw.get("proxies", [])
        return [ProxyEntry.model_validate(item) for item in items]

    def get_proxy(self, proxy_id: str) -> ProxyEntry | None:
        for proxy in self.list_proxies():
            if proxy.id == proxy_id:
                return proxy
        return None

    async def save_proxies(self, proxies: list[ProxyEntry]) -> None:
        async with self._lock:
            payload = {
                "schema_version": 1,
                "updated_at": utc_now_iso(),
                "proxies": [p.model_dump(mode="json") for p in proxies],
            }
            atomic_write_json(self.proxies_path, payload)

    async def upsert_proxy(self, entry: ProxyEntry) -> ProxyEntry:
        async with self._lock:
            proxies = self.list_proxies()
            updated = False
            for idx, existing in enumerate(proxies):
                if existing.id == entry.id:
                    proxies[idx] = entry
                    updated = True
                    break
            if not updated:
                proxies.append(entry)
            payload = {
                "schema_version": 1,
                "updated_at": utc_now_iso(),
                "proxies": [p.model_dump(mode="json") for p in proxies],
            }
            atomic_write_json(self.proxies_path, payload)
            return entry

    async def record_proxy_binding(self, proxy_id: str, identifier: str) -> None:
        """Record a distinct account identifier that has been bound to proxy_id."""
        clean = (identifier or "").strip()
        if not proxy_id or not clean:
            return
        async with self._lock:
            proxies = self.list_proxies()
            changed = False
            for idx, existing in enumerate(proxies):
                if existing.id != proxy_id:
                    continue
                lower_set = {item.lower() for item in existing.bound_history}
                if clean.lower() not in lower_set:
                    proxies[idx] = existing.model_copy(
                        update={"bound_history": [*existing.bound_history, clean]}
                    )
                    changed = True
                break
            if changed:
                atomic_write_json(
                    self.proxies_path,
                    {
                        "schema_version": 1,
                        "updated_at": utc_now_iso(),
                        "proxies": [p.model_dump(mode="json") for p in proxies],
                    },
                )

    async def sync_proxy_binding_history(self, occupancy: dict[str, list[dict[str, Any]]]) -> list[ProxyEntry]:
        """Seed/update bound_history from currently occupied accounts and persist only if changed."""
        async with self._lock:
            proxies = self.list_proxies()
            changed = False
            for idx, existing in enumerate(proxies):
                occ = occupancy.get(existing.id) or []
                if not occ:
                    continue
                history = list(existing.bound_history)
                lower_set = {item.lower() for item in history}
                added = False
                for item in occ:
                    ident = str(item.get("email") or item.get("cpa_name") or "").strip()
                    if ident and ident.lower() not in lower_set:
                        history.append(ident)
                        lower_set.add(ident.lower())
                        added = True
                if added:
                    proxies[idx] = existing.model_copy(update={"bound_history": history})
                    changed = True
            if changed:
                atomic_write_json(
                    self.proxies_path,
                    {
                        "schema_version": 1,
                        "updated_at": utc_now_iso(),
                        "proxies": [p.model_dump(mode="json") for p in proxies],
                    },
                )
            return proxies

    async def delete_proxy(self, proxy_id: str) -> bool:
        async with self._lock:
            proxies = self.list_proxies()
            filtered = [p for p in proxies if p.id != proxy_id]
            if len(filtered) == len(proxies):
                return False
            payload = {
                "schema_version": 1,
                "updated_at": utc_now_iso(),
                "proxies": [p.model_dump(mode="json") for p in filtered],
            }
            atomic_write_json(self.proxies_path, payload)
            return True

    # ---- Accounts & Identities ----

    def account_dir(self, account_key: str) -> Path:
        return self.accounts_root / account_key

    def staging_dir(self, session_id: str) -> Path:
        return self.accounts_root / f"_pending_{session_id}"

    def record_path(self, account_key: str) -> Path:
        return self.account_dir(account_key) / "record.json"

    def identity_path(self, account_key: str) -> Path:
        return self.account_dir(account_key) / "identity.json"

    def profile_dir(self, account_key: str) -> Path:
        return self.account_dir(account_key) / "profile"

    def list_accounts(self) -> list[AccountRecord]:
        if not self.accounts_root.exists():
            return []
        records: list[AccountRecord] = []
        for entry in sorted(self.accounts_root.iterdir()):
            if not entry.is_dir() or entry.name.startswith("_pending_"):
                continue
            rec_path = entry / "record.json"
            raw = read_json_if_exists(rec_path)
            if raw:
                records.append(AccountRecord.model_validate(raw))
        return records

    def get_account(self, account_key: str) -> AccountRecord | None:
        raw = read_json_if_exists(self.record_path(account_key))
        return AccountRecord.model_validate(raw) if raw else None

    def find_account_by_cpa_name(self, cpa_name: str) -> AccountRecord | None:
        for rec in self.list_accounts():
            if rec.cpa_name == cpa_name:
                return rec
        return None

    async def save_account(self, record: AccountRecord) -> AccountRecord:
        async with self._lock:
            acct_dir = ensure_dir(self.account_dir(record.account_key), 0o700)
            ensure_dir(acct_dir / "profile", 0o700)
            atomic_write_json(acct_dir / "record.json", record.model_dump(mode="json"))
            return record

    def get_identity(self, account_key: str) -> dict[str, Any] | None:
        return read_json_if_exists(self.identity_path(account_key))

    async def save_identity(self, account_key: str, identity: dict[str, Any]) -> None:
        async with self._lock:
            acct_dir = ensure_dir(self.account_dir(account_key), 0o700)
            ensure_dir(acct_dir / "profile", 0o700)
            atomic_write_json(acct_dir / "identity.json", identity)

    async def rotate_identity_and_wipe_profile(
        self, account_key: str, new_identity: dict[str, Any]
    ) -> None:
        """Replace pinned identity.json and wipe the persistent Firefox profile."""
        async with self._lock:
            acct_dir = ensure_dir(self.account_dir(account_key), 0o700)
            prof_dir = acct_dir / "profile"
            if prof_dir.exists():
                shutil.rmtree(prof_dir)
            ensure_dir(prof_dir, 0o700)
            atomic_write_json(acct_dir / "identity.json", new_identity)

    async def prepare_staging(self, session_id: str, identity: dict[str, Any]) -> Path:
        async with self._lock:
            sdir = self.staging_dir(session_id)
            if sdir.exists():
                shutil.rmtree(sdir)
            ensure_dir(sdir, 0o700)
            ensure_dir(sdir / "profile", 0o700)
            atomic_write_json(sdir / "identity.json", identity)
            return sdir

    async def promote_staging(
        self,
        session_id: str,
        record: AccountRecord,
        *,
        overwrite: bool = False,
    ) -> AccountRecord:
        """Move staging directory atomically into final accounts/<account_key>/."""
        async with self._lock:
            sdir = self.staging_dir(session_id)
            target_dir = self.account_dir(record.account_key)
            if not sdir.exists():
                raise FileNotFoundError(f"Staging dir missing for session {session_id}")
            if target_dir.exists():
                if not overwrite:
                    raise FileExistsError(f"Account {record.account_key} already exists")
                shutil.rmtree(target_dir)
            os.replace(sdir, target_dir)
            ensure_dir(target_dir / "profile", 0o700)
            atomic_write_json(target_dir / "record.json", record.model_dump(mode="json"))
            return record

    async def cleanup_staging(self, session_id: str) -> None:
        async with self._lock:
            sdir = self.staging_dir(session_id)
            if sdir.exists():
                shutil.rmtree(sdir, ignore_errors=True)

    @property
    def trash_root(self) -> Path:
        return self.data_dir / "account_trash"

    async def delete_account(self, account_key: str, *, permanent: bool = False) -> bool:
        if permanent:
            return await self._hard_delete_account(account_key)
        return await self.soft_delete_account(account_key)

    async def _hard_delete_account(self, account_key: str) -> bool:
        async with self._lock:
            target = self.account_dir(account_key)
            if not target.exists():
                trash_tgt = self.trash_root / account_key
                if trash_tgt.exists():
                    shutil.rmtree(trash_tgt)
                    return True
                return False
            shutil.rmtree(target)
            return True

    async def soft_delete_account(self, account_key: str) -> bool:
        async with self._lock:
            src = self.account_dir(account_key)
            if not src.exists():
                return False
            ensure_dir(self.trash_root, 0o700)
            dst = self.trash_root / account_key
            if dst.exists():
                shutil.rmtree(dst)
            shutil.move(str(src), str(dst))
            meta_path = self.trash_root / "trash_index.json"
            index = read_json_if_exists(meta_path) or {"items": []}
            items = list(index.get("items") or []) if isinstance(index, dict) else []
            items = [i for i in items if not (isinstance(i, dict) and i.get("account_key") == account_key)]
            items.append(
                {
                    "account_key": account_key,
                    "trashed_at": utc_now_iso(),
                }
            )
            atomic_write_json(meta_path, {"schema_version": 1, "items": items}, mode=0o600)
            return True

    async def restore_account_from_trash(self, account_key: str) -> bool:
        async with self._lock:
            src = self.trash_root / account_key
            if not src.exists():
                return False
            dst = self.account_dir(account_key)
            if dst.exists():
                return False
            shutil.move(str(src), str(dst))
            meta_path = self.trash_root / "trash_index.json"
            index = read_json_if_exists(meta_path) or {"items": []}
            items = [i for i in (index.get("items") or []) if i.get("account_key") != account_key]
            atomic_write_json(meta_path, {"schema_version": 1, "items": items}, mode=0o600)
            return True

    def list_trashed_accounts(self) -> list[dict[str, Any]]:
        meta = read_json_if_exists(self.trash_root / "trash_index.json") or {}
        items = meta.get("items") if isinstance(meta, dict) else []
        if not isinstance(items, list):
            return []
        out: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            key = str(item.get("account_key") or "")
            if not key:
                continue
            rec_raw = read_json_if_exists(self.trash_root / key / "record.json")
            cpa_name = rec_raw.get("cpa_name") if isinstance(rec_raw, dict) else None
            out.append(
                {
                    "account_key": key,
                    "cpa_name": cpa_name,
                    "trashed_at": item.get("trashed_at"),
                }
            )
        return out

    # ---- Unified Protection Center v2 ----

    def get_protection_state(self) -> ProtectionState:
        raw = read_json_if_exists(self.protection_path)
        if not raw:
            return ProtectionState()
        return ProtectionState.model_validate(raw)

    async def save_protection_state(self, state: ProtectionState) -> ProtectionState:
        async with self._lock:
            atomic_write_json(self.protection_path, state.model_dump(mode="json"), mode=0o600)
            return state

    # ---- Account Credential Vault ----

    def list_vault_entries(self) -> list[SavedAccountCredential]:
        raw = read_json_if_exists(self.vault_path)
        if not raw or not isinstance(raw, dict):
            return []
        items = raw.get("entries") or {}
        if not isinstance(items, dict):
            return []
        result = [SavedAccountCredential.model_validate(v) for v in items.values()]
        result.sort(key=lambda e: e.email.lower())
        return result

    def get_vault_entry(self, email: str) -> SavedAccountCredential | None:
        key = (email or "").strip().lower()
        if not key:
            return None
        raw = read_json_if_exists(self.vault_path)
        if not raw or not isinstance(raw, dict):
            return None
        items = raw.get("entries") or {}
        data = items.get(key)
        return SavedAccountCredential.model_validate(data) if data else None

    async def upsert_vault_entries(self, entries: list[SavedAccountCredential]) -> list[SavedAccountCredential]:
        async with self._lock:
            raw = read_json_if_exists(self.vault_path)
            items: dict[str, Any] = {}
            if isinstance(raw, dict) and isinstance(raw.get("entries"), dict):
                items = dict(raw["entries"])
            saved: list[SavedAccountCredential] = []
            for entry in entries:
                key = entry.email.strip().lower()
                if not key:
                    continue
                norm = entry.model_copy(update={"email": entry.email.strip(), "updated_at": utc_now_iso()})
                items[key] = norm.model_dump(mode="json")
                saved.append(norm)
            atomic_write_json(
                self.vault_path,
                {"schema_version": 1, "updated_at": utc_now_iso(), "entries": items},
                mode=0o600,
            )
            return saved

    async def delete_vault_entry(self, email: str) -> bool:
        key = (email or "").strip().lower()
        if not key:
            return False
        async with self._lock:
            raw = read_json_if_exists(self.vault_path)
            if not isinstance(raw, dict) or not isinstance(raw.get("entries"), dict):
                return False
            items = dict(raw["entries"])
            if key not in items:
                return False
            del items[key]
            atomic_write_json(
                self.vault_path,
                {"schema_version": 1, "updated_at": utc_now_iso(), "entries": items},
                mode=0o600,
            )
            return True

    # ---- Vault TOTP rotation (pending new secret until confirm) ----

    def _read_totp_rotation_items(self) -> dict[str, Any]:
        raw = read_json_if_exists(self.vault_totp_rotation_path)
        if not isinstance(raw, dict) or not isinstance(raw.get("pending"), dict):
            return {}
        return dict(raw["pending"])

    def get_totp_rotation(self, email: str) -> VaultTotpRotationRecord | None:
        key = (email or "").strip().lower()
        if not key:
            return None
        data = self._read_totp_rotation_items().get(key)
        return VaultTotpRotationRecord.model_validate(data) if data else None

    def list_totp_rotations(self) -> dict[str, VaultTotpRotationRecord]:
        items = self._read_totp_rotation_items()
        out: dict[str, VaultTotpRotationRecord] = {}
        for k, v in items.items():
            try:
                out[k] = VaultTotpRotationRecord.model_validate(v)
            except Exception:
                continue
        return out

    async def upsert_totp_rotation(self, record: VaultTotpRotationRecord) -> VaultTotpRotationRecord:
        key = record.email.strip().lower()
        if not key:
            raise ValueError("email required")
        norm = record.model_copy(update={"email": record.email.strip()})
        async with self._lock:
            pending = self._read_totp_rotation_items()
            pending[key] = norm.model_dump(mode="json")
            atomic_write_json(
                self.vault_totp_rotation_path,
                {"schema_version": 1, "updated_at": utc_now_iso(), "pending": pending},
                mode=0o600,
            )
            return norm

    async def clear_totp_rotation(self, email: str) -> bool:
        key = (email or "").strip().lower()
        if not key:
            return False
        async with self._lock:
            pending = self._read_totp_rotation_items()
            if key not in pending:
                return False
            del pending[key]
            atomic_write_json(
                self.vault_totp_rotation_path,
                {"schema_version": 1, "updated_at": utc_now_iso(), "pending": pending},
                mode=0o600,
            )
            return True
