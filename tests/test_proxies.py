"""Tests for Clash 50-port range import, YAML parsing, probing, redaction, and occupancy."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from cpa_clean_login.models import (
    AccountRecord,
    ClashYamlImportRequest,
    LocalClashImportRequest,
    ProxyCreateRequest,
    ProxyRangeImportRequest,
)
from cpa_clean_login.proxies import (
    compute_proxy_occupancy,
    create_proxy_entry,
    discover_local_clash_configs,
    import_clash_yaml,
    import_local_clash_file,
    import_port_range,
    probe_proxy,
)
from cpa_clean_login.storage import StateStore


@pytest.mark.asyncio
async def test_import_50_clash_ports_and_dedup(tmp_store: StateStore) -> None:
    res1 = await import_port_range(
        tmp_store,
        ProxyRangeImportRequest(host="127.0.0.1", start_port=7890, count=50, protocol="http", label_prefix="clash"),
    )
    assert res1["added_count"] == 50
    assert res1["skipped_count"] == 0

    # Re-importing overlapping range skips duplicates
    res2 = await import_port_range(
        tmp_store,
        ProxyRangeImportRequest(host="127.0.0.1", start_port=7935, count=10, protocol="http"),
    )
    assert res2["skipped_count"] == 5
    assert res2["added_count"] == 5
    assert len(tmp_store.list_proxies()) == 55


@pytest.mark.asyncio
async def test_import_clash_yaml_listeners(tmp_store: StateStore) -> None:
    yaml_text = """
listeners:
  - name: us-01
    type: mixed
    port: 7890
    listen: 0.0.0.0
    proxy: US-Node-01
  - name: jp-02
    type: socks
    port: 7891
    listen: "::"
    proxy: JP-Node-02
    users:
      - username: alice
        password: secret-password-xyz
"""
    res = await import_clash_yaml(tmp_store, ClashYamlImportRequest(yaml_text=yaml_text, default_host="127.0.0.1"))
    assert res["added_count"] == 2
    proxies = tmp_store.list_proxies()
    assert proxies[0].label == "us-01 (US-Node-01)"
    assert proxies[0].protocol == "http"
    assert proxies[0].host == "127.0.0.1"

    assert proxies[1].protocol == "socks5"
    assert proxies[1].username == "alice"
    assert proxies[1].password == "secret-password-xyz"
    pub = proxies[1].to_public()
    assert "secret-password-xyz" not in pub.display_url
    assert pub.has_auth is True


@pytest.mark.asyncio
async def test_probe_proxy_success_and_secret_redaction() -> None:
    entry = create_proxy_entry(
        ProxyCreateRequest(
            label="auth-node",
            protocol="http",
            host="127.0.0.1",
            port=7999,
            username="u1",
            password="very-secret-password",
        )
    )

    def ok_handler(request: httpx.Request) -> httpx.Response:
        if "ipwho.is" in str(request.url):
            return httpx.Response(
                200,
                json={"ip": "198.51.100.42", "country_code": "US", "connection": {"asn": 15169, "isp": "ExampleNet"}},
            )
        return httpx.Response(200)

    res = await probe_proxy(entry, transport_factory=lambda _p: httpx.MockTransport(ok_handler))
    assert res.ok is True
    assert res.exit_ip == "198.51.100.42"
    assert res.country == "US"
    assert res.openai_ok is True

    def fail_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"failed via {entry.build_url(redact=False)}")

    res_err = await probe_proxy(entry, transport_factory=lambda _p: httpx.MockTransport(fail_handler))
    assert res_err.ok is False
    assert "very-secret-password" not in (res_err.error or "")
    assert "***" in (res_err.error or "")


@pytest.mark.asyncio
async def test_compute_proxy_occupancy(tmp_store: StateStore) -> None:
    await import_port_range(
        tmp_store,
        ProxyRangeImportRequest(host="127.0.0.1", start_port=7890, count=2),
    )
    proxies = tmp_store.list_proxies()
    accts = [
        AccountRecord(account_key="codex_1", cpa_name="codex-1.json", email="1@a.com", proxy_id=proxies[0].id),
    ]
    cpa_creds = [
        {"name": "codex-1.json", "email": "1@a.com", "proxy_url": "http://127.0.0.1:7890"},
        {"name": "codex-2.json", "email": "2@a.com", "proxy_url": "http://127.0.0.1:7891"},
    ]
    occ = compute_proxy_occupancy(proxies, accts, cpa_creds)
    assert len(occ[proxies[0].id]) == 1
    assert occ[proxies[0].id][0]["source"] == "bound"
    assert len(occ[proxies[1].id]) == 1
    assert occ[proxies[1].id][0]["source"] == "cpa_only"


@pytest.mark.asyncio
async def test_discover_and_import_local_clash_configs(tmp_path: Path, tmp_store: StateStore) -> None:
    # Create mock /proc tree with -f and -d flags
    proc_root = tmp_path / "proc"
    cfg_a = tmp_path / "mihomo-a.yaml"
    cfg_a.write_text(
        "listeners:\n  - name: p1\n    type: mixed\n    port: 7910\n    proxy: Node-1\n  - name: p2\n    type: mixed\n    port: 7911\n    proxy: Node-2\n",
        encoding="utf-8",
    )
    dir_b = tmp_path / "clash-dir"
    dir_b.mkdir()
    (dir_b / "config.yaml").write_text("mixed-port: 7890\n", encoding="utf-8")

    pid1 = proc_root / "101"
    pid1.mkdir(parents=True)
    (pid1 / "cmdline").write_bytes(f"/usr/local/bin/mihomo\x00-f\x00{cfg_a}\x00".encode("utf-8"))

    pid2 = proc_root / "102"
    pid2.mkdir(parents=True)
    (pid2 / "cmdline").write_bytes(f"/usr/bin/clash\x00-d\x00{dir_b}\x00".encode("utf-8"))

    candidates = discover_local_clash_configs(proc_root=proc_root)
    paths = [c["path"] for c in candidates]
    assert str(cfg_a.resolve()) in paths
    assert str((dir_b / "config.yaml").resolve()) in paths
    # Process with 2 listeners should sort before 1 listener
    assert candidates[0]["path"] == str(cfg_a.resolve())
    assert candidates[0]["source"] == "process"
    assert candidates[0]["listener_count"] == 2

    # Auto-pick import
    res_auto = await import_local_clash_file(
        tmp_store, LocalClashImportRequest(), proc_root=proc_root
    )
    assert res_auto["added_count"] == 2
    assert res_auto["config_path"] == str(cfg_a.resolve())

    # Explicit path import
    res_explicit = await import_local_clash_file(
        tmp_store,
        LocalClashImportRequest(path=str(dir_b / "config.yaml")),
        proc_root=proc_root,
    )
    assert res_explicit["added_count"] == 1

    # Missing explicit path raises ValueError
    with pytest.raises(ValueError, match="not found"):
        await import_local_clash_file(
            tmp_store, LocalClashImportRequest(path=str(tmp_path / "nope.yaml")), proc_root=proc_root
        )
