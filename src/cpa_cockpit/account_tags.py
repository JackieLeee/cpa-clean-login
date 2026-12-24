"""Display-only user tags for accounts (no routing side effects)."""

from __future__ import annotations

from typing import Any

from .models import utc_now_iso
from .storage import StateStore, atomic_write_json, read_json_if_exists

DEFAULT_TAGS = ("正常", "降智", "观察", "清仓")


class AccountTagsStore:
    def __init__(self, store: StateStore) -> None:
        self._path = store.data_dir / "account_tags.json"
        self._store = store

    def _load(self) -> dict[str, list[str]]:
        raw = read_json_if_exists(self._path)
        if not isinstance(raw, dict):
            return {}
        tags = raw.get("tags")
        if not isinstance(tags, dict):
            return {}
        out: dict[str, list[str]] = {}
        for k, v in tags.items():
            if isinstance(k, str) and isinstance(v, list):
                out[k] = [str(x).strip() for x in v if str(x).strip()]
        return out

    async def get_all(self) -> dict[str, list[str]]:
        return self._load()

    async def set_tags(self, cpa_name: str, tags: list[str]) -> list[str]:
        clean = []
        seen: set[str] = set()
        for t in tags:
            s = (t or "").strip()
            if s and s not in seen:
                seen.add(s)
                clean.append(s)
        data = self._load()
        data[cpa_name] = clean
        async with self._store._lock:
            atomic_write_json(
                self._path,
                {"schema_version": 1, "updated_at": utc_now_iso(), "tags": data},
                mode=0o600,
            )
        return clean

    def list_defaults(self) -> list[str]:
        return list(DEFAULT_TAGS)