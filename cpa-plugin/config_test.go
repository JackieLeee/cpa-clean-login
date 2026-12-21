package main

import (
	"strings"
	"testing"
)

func TestParseConfigYAML(t *testing.T) {
	raw := []byte(`
# comment line
sidecar_url: "http://login.lan/"
health_check_url: 'http://127.0.0.1:8320/'
menu_title: "Clean Login 控制台" # inline comment
`)
	cfg := parseConfigYAML(raw)
	if cfg.SidecarURL != "http://login.lan" {
		t.Fatalf("unexpected sidecar_url: %q", cfg.SidecarURL)
	}
	if cfg.HealthCheckURL != "http://127.0.0.1:8320" {
		t.Fatalf("unexpected health_check_url: %q", cfg.HealthCheckURL)
	}
	if cfg.MenuTitle != "Clean Login 控制台" {
		t.Fatalf("unexpected menu_title: %q", cfg.MenuTitle)
	}
	if got := cfg.effectiveHealthURL(); got != "http://127.0.0.1:8320/api/auth/status" {
		t.Fatalf("unexpected effectiveHealthURL: %q", got)
	}
}

func TestRenderEmbedHTML(t *testing.T) {
	cfg := pluginConfig{
		SidecarURL: "http://login.lan",
		MenuTitle:  "Clean Login",
	}
	page := string(renderEmbedHTML(cfg))
	for _, needle := range []string{"<iframe", "http://login.lan", "/v8/management/plugins/cpa-clean-login/status"} {
		if !strings.Contains(page, needle) {
			t.Fatalf("expected HTML to contain %q", needle)
		}
	}
}
