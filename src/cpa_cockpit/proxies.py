"""Clash 50-port proxy pool management, YAML import, probing, and occupancy tracking."""

from __future__ import annotations

import asyncio
import os
import secrets
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import yaml

from .models import (
    AccountRecord,
    ClashYamlImportRequest,
    LocalClashImportRequest,
    ProxyCreateRequest,
    ProxyEntry,
    ProxyProbeResult,
    ProxyProtocol,
    ProxyRangeImportRequest,
    ProxyUpdateRequest,
    redact_proxy_secrets,
    utc_now_iso,
    validate_proxy_parts,
)
from .storage import StateStore


def _proxy_dedup_key(protocol: str, host: str, port: int) -> tuple[str, str, int]:
    return (protocol.lower(), host.lower(), int(port))


def _normalize_clash_listen_host(raw_listen: str | None, default_host: str) -> str:
    val = (raw_listen or "").strip()
    if not val or val in ("0.0.0.0", "::", "[::]", "*"):
        return default_host
    return val.strip("[]")


def create_proxy_entry(req: ProxyCreateRequest) -> ProxyEntry:
    proto, host, port, user, pwd = validate_proxy_parts(
        req.protocol, req.host, req.port, req.username, req.password
    )
    now = utc_now_iso()
    return ProxyEntry(
        id=f"px_{secrets.token_hex(6)}",
        label=req.label.strip() or f"{host}:{port}",
        protocol=proto,
        host=host,
        port=port,
        username=user,
        password=pwd,
        source="manual",
        created_at=now,
        updated_at=now,
    )


def update_proxy_entry(existing: ProxyEntry, patch: ProxyUpdateRequest) -> ProxyEntry:
    protocol = patch.protocol if patch.protocol is not None else existing.protocol
    host = patch.host if patch.host is not None else existing.host
    port = patch.port if patch.port is not None else existing.port
    if patch.clear_auth:
        username = None
        password = None
    else:
        username = patch.username if patch.username is not None else existing.username
        if patch.password is not None and patch.password != "":
            password = patch.password
        else:
            password = existing.password

    proto, clean_host, clean_port, clean_user, clean_pass = validate_proxy_parts(
        protocol, host, port, username, password
    )
    new_label = patch.label.strip() if patch.label is not None and patch.label.strip() else existing.label
    return existing.model_copy(
        update={
            "label": new_label,
            "protocol": proto,
            "host": clean_host,
            "port": clean_port,
            "username": clean_user,
            "password": clean_pass,
            "updated_at": utc_now_iso(),
        }
    )


async def import_port_range(store: StateStore, req: ProxyRangeImportRequest) -> dict[str, Any]:
    """Batch-generate proxy entries for a contiguous Clash port range (e.g. 50 ports)."""
    if req.start_port + req.count - 1 > 65535:
        raise ValueError("Port range exceeds 65535")

    validate_proxy_parts(req.protocol, req.host, req.start_port, req.username, req.password)

    existing = store.list_proxies()
    index_by_key = {_proxy_dedup_key(p.protocol, p.host, p.port): idx for idx, p in enumerate(existing)}

    added: list[ProxyEntry] = []
    updated_labels = 0
    skipped = 0
    dirty = False
    prefix = req.label_prefix.strip() or "clash"
    now = utc_now_iso()

    for idx in range(req.count):
        port = req.start_port + idx
        label = f"{prefix}-{port}"
        key = _proxy_dedup_key(req.protocol, req.host, port)
        if key in index_by_key:
            cur_idx = index_by_key[key]
            cur = existing[cur_idx]
            if req.overwrite_labels and label != cur.label:
                existing[cur_idx] = cur.model_copy(update={"label": label, "updated_at": now})
                updated_labels += 1
                dirty = True
            else:
                skipped += 1
            continue
        entry = ProxyEntry(
            id=f"px_{secrets.token_hex(6)}",
            label=label,
            protocol=req.protocol,
            host=req.host.strip(),
            port=port,
            username=req.username.strip() if req.username and req.username.strip() else None,
            password=req.password if req.password else None,
            source="clash-range",
            created_at=now,
            updated_at=now,
        )
        index_by_key[key] = len(existing)
        added.append(entry)
        existing.append(entry)
        dirty = True

    if dirty:
        await store.save_proxies(existing)

    return {
        "added_count": len(added),
        "updated_count": updated_labels,
        "skipped_count": skipped,
        "added_ids": [p.id for p in added],
    }


def _parse_clash_listeners_from_yaml(yaml_text: str, default_host: str) -> list[dict[str, Any]]:
    doc = yaml.safe_load(yaml_text)
    if not isinstance(doc, dict):
        raise ValueError("Clash YAML root must be a mapping")

    parsed: list[dict[str, Any]] = []
    listeners = doc.get("listeners")
    if isinstance(listeners, list):
        for item in listeners:
            if not isinstance(item, dict):
                continue
            raw_type = str(item.get("type") or "").strip().lower()
            if raw_type in ("mixed", "http"):
                proto: ProxyProtocol = "http"
            elif raw_type == "https":
                proto = "https"
            elif raw_type in ("socks", "socks5"):
                proto = "socks5"
            else:
                continue

            port_val = item.get("port")
            if not isinstance(port_val, int):
                try:
                    port_val = int(str(port_val))
                except (TypeError, ValueError):
                    continue

            host = _normalize_clash_listen_host(item.get("listen"), default_host)
            name = str(item.get("name") or f"clash-{port_val}").strip()
            proxy_target = str(item.get("proxy") or "").strip()
            label = f"{name} ({proxy_target})" if proxy_target else name

            username = None
            password = None
            users = item.get("users")
            if isinstance(users, list) and users:
                first = users[0]
                if isinstance(first, dict) and first.get("username"):
                    username = str(first["username"])
                    password = str(first.get("password") or "") or None

            parsed.append(
                {
                    "label": label,
                    "protocol": proto,
                    "host": host,
                    "port": port_val,
                    "username": username,
                    "password": password,
                }
            )

    if not parsed:
        # Fallback for single-listener Clash configs without `listeners:`
        bind_addr = _normalize_clash_listen_host(doc.get("bind-address"), default_host)
        for field, proto, name in (
            ("mixed-port", "http", "mixed"),
            ("port", "http", "http"),
            ("socks-port", "socks5", "socks"),
        ):
            port_val = doc.get(field)
            if isinstance(port_val, int) and 1 <= port_val <= 65535:
                parsed.append(
                    {
                        "label": f"clash-{name}-{port_val}",
                        "protocol": proto,
                        "host": bind_addr,
                        "port": port_val,
                        "username": None,
                        "password": None,
                    }
                )

    return parsed


async def import_clash_yaml(store: StateStore, req: ClashYamlImportRequest) -> dict[str, Any]:
    """Import listeners from Clash / Mihomo YAML configuration."""
    candidates = _parse_clash_listeners_from_yaml(req.yaml_text, req.default_host.strip() or "127.0.0.1")
    if not candidates:
        raise ValueError("No supported listeners (mixed/http/socks) found in Clash YAML")

    existing = store.list_proxies()
    index_by_key = {_proxy_dedup_key(p.protocol, p.host, p.port): idx for idx, p in enumerate(existing)}
    added: list[ProxyEntry] = []
    updated_labels = 0
    skipped = 0
    dirty = False
    now = utc_now_iso()

    for item in candidates:
        proto, host, port, user, pwd = validate_proxy_parts(
            item["protocol"], item["host"], item["port"], item["username"], item["password"]
        )
        key = _proxy_dedup_key(proto, host, port)
        if key in index_by_key:
            cur_idx = index_by_key[key]
            cur = existing[cur_idx]
            if req.overwrite_labels and item["label"] != cur.label:
                existing[cur_idx] = cur.model_copy(update={"label": item["label"], "updated_at": now})
                updated_labels += 1
                dirty = True
            else:
                skipped += 1
            continue
        entry = ProxyEntry(
            id=f"px_{secrets.token_hex(6)}",
            label=item["label"],
            protocol=proto,
            host=host,
            port=port,
            username=user,
            password=pwd,
            source="clash-yaml",
            created_at=now,
            updated_at=now,
        )
        index_by_key[key] = len(existing)
        added.append(entry)
        existing.append(entry)
        dirty = True

    if dirty:
        await store.save_proxies(existing)

    return {
        "added_count": len(added),
        "updated_count": updated_labels,
        "skipped_count": skipped,
        "added_ids": [p.id for p in added],
    }


def _common_clash_config_paths() -> list[Path]:
    home = Path.home()
    return [
        home / ".config" / "mihomo" / "config.yaml",
        home / ".config" / "mihomo" / "config.yml",
        home / ".config" / "clash" / "config.yaml",
        home / ".config" / "clash" / "config.yml",
        Path("/etc/mihomo/config.yaml"),
        Path("/etc/mihomo/config.yml"),
        Path("/etc/clash/config.yaml"),
        Path("/etc/clash/config.yml"),
        Path("/opt/mihomo/config.yaml"),
        Path("/opt/mihomo/config.yml"),
        Path("/opt/clash/config.yaml"),
        Path("/opt/clash/config.yml"),
        home / "mihomo" / "config.yaml",
        home / "clash" / "config.yaml",
    ]


def _extract_clash_paths_from_proc(proc_root: Path) -> list[Path]:
    """Scan Linux /proc/<pid>/cmdline for running clash/mihomo processes and extract -f / -d configs."""
    if not proc_root.exists():
        return []
    found: list[Path] = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        cmdline_path = entry / "cmdline"
        try:
            raw = cmdline_path.read_bytes()
        except OSError:
            continue
        if not raw:
            continue
        args = [a for a in raw.decode("utf-8", errors="ignore").split("\x00") if a]
        if not args:
            continue
        exe_name = Path(args[0]).name.lower()
        if not any(tok in exe_name for tok in ("clash", "mihomo")):
            continue

        try:
            cwd = (entry / "cwd").resolve()
        except OSError:
            cwd = Path("/")

        def resolve_arg(p_str: str) -> Path:
            p = Path(p_str)
            return p if p.is_absolute() else (cwd / p)

        explicit_file: Path | None = None
        config_dir: Path | None = None
        idx = 1
        while idx < len(args):
            arg = args[idx]
            if arg in ("-f", "--config") and idx + 1 < len(args):
                explicit_file = resolve_arg(args[idx + 1])
                idx += 2
                continue
            if arg.startswith("-f") and len(arg) > 2:
                explicit_file = resolve_arg(arg[2:])
            elif arg.startswith("--config="):
                explicit_file = resolve_arg(arg.split("=", 1)[1])
            elif arg in ("-d", "--dir") and idx + 1 < len(args):
                config_dir = resolve_arg(args[idx + 1])
                idx += 2
                continue
            elif arg.startswith("-d") and len(arg) > 2:
                config_dir = resolve_arg(arg[2:])
            elif arg.startswith("--dir="):
                config_dir = resolve_arg(arg.split("=", 1)[1])
            idx += 1

        if explicit_file is not None:
            found.append(explicit_file)
        elif config_dir is not None:
            for name in ("config.yaml", "config.yml"):
                candidate = config_dir / name
                if candidate.exists():
                    found.append(candidate)
    return found


def discover_local_clash_configs(
    proc_root: Path = Path("/proc"),
    extra_paths: list[Path] | None = None,
) -> list[dict[str, Any]]:
    """Discover Clash/Mihomo config files on the local host and inspect listener counts."""
    raw_candidates: list[tuple[Path, str]] = []
    for p in _extract_clash_paths_from_proc(proc_root):
        raw_candidates.append((p, "process"))
    for p in extra_paths or []:
        raw_candidates.append((p, "common_path"))
    for p in _common_clash_config_paths():
        raw_candidates.append((p, "common_path"))

    results: list[dict[str, Any]] = []
    seen_resolved: set[str] = set()

    for path_obj, source in raw_candidates:
        try:
            resolved = str(path_obj.expanduser().resolve())
        except OSError:
            resolved = str(path_obj)
        if resolved in seen_resolved:
            continue
        if not path_obj.exists() or not path_obj.is_file():
            continue
        seen_resolved.add(resolved)

        readable = os.access(path_obj, os.R_OK)
        listener_count = 0
        error: str | None = None
        if not readable:
            error = "Permission denied (cannot read config file)"
        else:
            try:
                text = path_obj.read_text(encoding="utf-8", errors="replace")
                listeners = _parse_clash_listeners_from_yaml(text, "127.0.0.1")
                listener_count = len(listeners)
            except Exception as exc:
                error = str(exc)[:200]

        results.append(
            {
                "path": resolved,
                "source": source,
                "readable": readable,
                "listener_count": listener_count,
                "error": error,
            }
        )

    results.sort(
        key=lambda item: (
            0 if (item["readable"] and item["listener_count"] > 0) else 1,
            0 if item["source"] == "process" else 1,
            -int(item["listener_count"]),
            item["path"],
        )
    )
    return results


async def import_local_clash_file(
    store: StateStore,
    req: LocalClashImportRequest,
    *,
    proc_root: Path = Path("/proc"),
    extra_paths: list[Path] | None = None,
) -> dict[str, Any]:
    """Read a local Clash/Mihomo YAML config (explicit or auto-discovered) and import listeners."""
    chosen: Path | None = None
    if req.path and req.path.strip():
        chosen = Path(req.path.strip()).expanduser()
        if not chosen.exists() or not chosen.is_file():
            raise ValueError(f"Clash config file not found: {chosen}")
    else:
        candidates = discover_local_clash_configs(proc_root=proc_root, extra_paths=extra_paths)
        usable = [c for c in candidates if c["readable"] and c["listener_count"] > 0]
        if not usable:
            unreadable = [c["path"] for c in candidates if not c["readable"]]
            if unreadable:
                raise ValueError(
                    f"Found Clash config(s) but cannot read without permissions: {', '.join(unreadable)}"
                )
            raise ValueError(
                "No local Clash/Mihomo config with supported listeners found; specify the file path or paste YAML manually."
            )
        chosen = Path(usable[0]["path"])

    try:
        yaml_text = chosen.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Failed to read Clash config {chosen}: {exc}") from exc

    res = await import_clash_yaml(
        store,
        ClashYamlImportRequest(
            yaml_text=yaml_text,
            default_host=req.default_host.strip() or "127.0.0.1",
            overwrite_labels=req.overwrite_labels,
        ),
    )
    return {**res, "config_path": str(chosen)}


def _parse_geo_response(data: Any) -> tuple[str | None, str | None, str | None]:
    if not isinstance(data, dict):
        return None, None, None
    exit_ip = data.get("ip") or data.get("query") or data.get("origin")
    country = data.get("country_code") or data.get("country") or data.get("countryCode")
    asn = None
    conn = data.get("connection")
    if isinstance(conn, dict):
        asn_num = conn.get("asn")
        isp = conn.get("isp") or conn.get("org")
        if asn_num or isp:
            asn = f"AS{asn_num} {isp}".strip() if asn_num else str(isp)
    elif data.get("org") or data.get("asn"):
        asn = str(data.get("asn") or data.get("org"))
    return (
        str(exit_ip).strip() if exit_ip else None,
        str(country).strip() if country else None,
        str(asn).strip() if asn else None,
    )


async def probe_proxy(
    entry: ProxyEntry,
    *,
    probe_url: str = "https://ipwho.is/",
    openai_probe_url: str = "https://auth.openai.com/",
    timeout: float = 12.0,
    transport_factory: Any = None,
) -> ProxyProbeResult:
    """Probe proxy reachability, exit IP/geo, latency, and OpenAI auth reachability."""
    proxy_url = entry.build_url(redact=False)
    t0 = time.monotonic()
    try:
        client_kwargs: dict[str, Any] = {"timeout": timeout, "follow_redirects": True}
        if transport_factory is not None:
            client_kwargs["transport"] = transport_factory(proxy_url)
        else:
            client_kwargs["proxy"] = proxy_url

        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.get(probe_url)
            latency_ms = int((time.monotonic() - t0) * 1000)
            if resp.status_code >= 400:
                return ProxyProbeResult(
                    ok=False,
                    latency_ms=latency_ms,
                    error=f"Probe URL returned HTTP {resp.status_code}",
                )
            try:
                exit_ip, country, asn = _parse_geo_response(resp.json())
            except Exception:
                exit_ip, country, asn = resp.text.strip()[:64] or None, None, None

            openai_ok: bool | None = None
            if openai_probe_url:
                try:
                    o_resp = await client.head(openai_probe_url)
                    if o_resp.status_code == 405:
                        o_resp = await client.get(openai_probe_url)
                    openai_ok = o_resp.status_code < 500
                except Exception:
                    openai_ok = False

            return ProxyProbeResult(
                ok=bool(exit_ip),
                exit_ip=exit_ip,
                country=country,
                asn=asn,
                latency_ms=latency_ms,
                openai_ok=openai_ok,
            )
    except Exception as exc:
        safe_err = redact_proxy_secrets(str(exc), [entry])
        return ProxyProbeResult(
            ok=False,
            latency_ms=int((time.monotonic() - t0) * 1000),
            error=safe_err[:300] or type(exc).__name__,
        )


async def measure_proxy_latency(
    entry: ProxyEntry,
    *,
    target_url: str = "https://auth.openai.com/",
    timeout: float = 6.0,
    transport_factory: Any = None,
) -> dict[str, Any]:
    """Lightweight single-request RTT check through the proxy (no GeoIP lookup)."""
    proxy_url = entry.build_url(redact=False)
    t0 = time.monotonic()
    try:
        client_kwargs: dict[str, Any] = {"timeout": timeout, "follow_redirects": True}
        if transport_factory is not None:
            client_kwargs["transport"] = transport_factory(proxy_url)
        else:
            client_kwargs["proxy"] = proxy_url
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.head(target_url)
            if resp.status_code == 405:
                resp = await client.get(target_url)
            latency_ms = int((time.monotonic() - t0) * 1000)
            ok = resp.status_code < 500
            return {
                "ok": ok,
                "latency_ms": latency_ms,
                "status_code": resp.status_code,
                "error": None if ok else f"HTTP {resp.status_code}",
            }
    except Exception as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": False,
            "latency_ms": latency_ms,
            "status_code": None,
            "error": redact_proxy_secrets(str(exc), [entry])[:200],
        }


async def probe_proxies_batch(
    store: StateStore,
    *,
    proxy_ids: list[str] | None = None,
    max_concurrency: int = 8,
    transport_factory: Any = None,
) -> list[ProxyEntry]:
    """Concurrently probe selected (or all) proxies and persist results atomically."""
    cfg = store.get_config()
    proxies = store.list_proxies()
    target_set = set(proxy_ids) if proxy_ids else None
    targets = [p for p in proxies if target_set is None or p.id in target_set]
    if not targets:
        return []

    sem = asyncio.Semaphore(max(1, max_concurrency))

    async def run_one(p: ProxyEntry) -> tuple[str, ProxyProbeResult]:
        async with sem:
            res = await probe_proxy(
                p,
                probe_url=cfg.probe_url,
                openai_probe_url=cfg.openai_probe_url,
                transport_factory=transport_factory,
            )
            return p.id, res

    results = dict(await asyncio.gather(*(run_one(p) for p in targets)))

    # Re-read under lock logic via save_proxies after merging latest list
    latest = store.list_proxies()
    updated_entries: list[ProxyEntry] = []
    for idx, p in enumerate(latest):
        if p.id in results:
            latest[idx] = p.model_copy(update={"last_probe": results[p.id]})
            updated_entries.append(latest[idx])
    await store.save_proxies(latest)
    return updated_entries


def normalize_proxy_url_key(raw_url: str | None) -> str:
    """Normalize proxy URL for matching against CPA proxy_url."""
    if not raw_url:
        return ""
    parsed = urlparse(raw_url.strip())
    if not parsed.scheme or not parsed.hostname or not parsed.port:
        return raw_url.strip().lower()
    return f"{parsed.scheme.lower()}://{parsed.hostname.lower()}:{parsed.port}"


def compute_proxy_occupancy(
    proxies: list[ProxyEntry],
    accounts: list[AccountRecord],
    cpa_creds: list[dict[str, Any]] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Map each proxy_id to the Codex accounts bound to it (local + CPA proxy_url)."""
    occupancy: dict[str, list[dict[str, Any]]] = {p.id: [] for p in proxies}
    url_to_proxy_id = {normalize_proxy_url_key(p.build_url(redact=False)): p.id for p in proxies}

    seen_per_proxy: dict[str, set[str]] = {p.id: set() for p in proxies}

    for acct in accounts:
        if acct.proxy_id and acct.proxy_id in occupancy:
            seen_per_proxy[acct.proxy_id].add(acct.cpa_name)
            occupancy[acct.proxy_id].append(
                {
                    "account_key": acct.account_key,
                    "cpa_name": acct.cpa_name,
                    "email": acct.email,
                    "source": "bound",
                }
            )

    if cpa_creds:
        for cred in cpa_creds:
            cpa_name = str(cred.get("name") or "")
            p_key = normalize_proxy_url_key(cred.get("proxy_url"))
            pid = url_to_proxy_id.get(p_key)
            if pid and cpa_name and cpa_name not in seen_per_proxy[pid]:
                seen_per_proxy[pid].add(cpa_name)
                occupancy[pid].append(
                    {
                        "account_key": None,
                        "cpa_name": cpa_name,
                        "email": cred.get("email"),
                        "source": "cpa_only",
                    }
                )

    return occupancy
