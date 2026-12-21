"""Contract sanity tests for the Go c-shared CPAMP/CPA bridge plugin."""

from __future__ import annotations

import re
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent.parent / "cpa-plugin"


def test_cpa_plugin_files_and_abi_exports() -> None:
    main_go = (PLUGIN_DIR / "main.go").read_text(encoding="utf-8")
    config_go = (PLUGIN_DIR / "config.go").read_text(encoding="utf-8")
    ui_go = (PLUGIN_DIR / "ui.go").read_text(encoding="utf-8")
    build_sh = (PLUGIN_DIR / "build.sh").read_text(encoding="utf-8")
    go_mod = (PLUGIN_DIR / "go.mod").read_text(encoding="utf-8")

    # Zero external Go dependencies for reliable offline Ubuntu builds
    assert "require " not in go_mod

    # Required C ABI v1 exports
    for sym in (
        "//export cliproxy_plugin_init",
        "//export cliproxyPluginCall",
        "//export cliproxyPluginFree",
        "//export cliproxyPluginShutdown",
    ):
        assert sym in main_go

    # Required RPC lifecycle and management methods
    for method in (
        '"plugin.register"',
        '"plugin.reconfigure"',
        '"management.register"',
        '"management.handle"',
        '"config_yaml"',
        '"/plugins/cpa-cockpit/status"',
        '"/v0/resource/plugins/cpa-cockpit/ui"',
        '"plugin.quiesce"',
    ):
        assert method in main_go
    assert 'resourceRootPath            = "/"' not in main_go

    # Config keys supported
    for key in ('"sidecar_url"', '"health_check_url"', '"menu_title"'):
        assert key in config_go

    # Embed HTML format verbs match arguments and point to status probe
    verbs = re.findall(r"(?<!%)%[sq]", ui_go)
    assert len(verbs) == 13
    assert "/v8/management%s" in ui_go
    assert "<iframe" in ui_go
    assert "frameFallback" in ui_go
    assert "frameLoading" in ui_go

    # Build script enforces cross-CPU baseline per official CLIProxyAPI docs
    assert "buildmode=c-shared" in build_sh
    assert "GOAMD64" in build_sh
    assert "GOARM64" in build_sh
