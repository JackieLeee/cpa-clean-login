package main

import (
	"encoding/json"
	"strings"
)

const (
	defaultSidecarURL = "http://login.lan"
	defaultMenuTitle  = "Clean Login"
)

type pluginConfig struct {
	SidecarURL     string
	HealthCheckURL string
	MenuTitle      string
}

func defaultPluginConfig() pluginConfig {
	return pluginConfig{
		SidecarURL: defaultSidecarURL,
		MenuTitle:  defaultMenuTitle,
	}
}

func (c pluginConfig) effectiveHealthURL() string {
	base := strings.TrimSpace(c.HealthCheckURL)
	if base == "" {
		base = strings.TrimSpace(c.SidecarURL)
	}
	base = strings.TrimRight(base, "/")
	if base == "" {
		base = defaultSidecarURL
	}
	return base + "/api/auth/status"
}

func parseConfigYAML(raw []byte) pluginConfig {
	cfg := defaultPluginConfig()
	if len(raw) == 0 {
		return cfg
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		idx := strings.IndexByte(trimmed, ':')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:idx])
		val := strings.TrimSpace(trimmed[idx+1:])
		// Strip trailing inline comment when not wrapped in quotes
		if len(val) > 0 && val[0] != '"' && val[0] != '\'' {
			if cIdx := strings.Index(val, " #"); cIdx >= 0 {
				val = strings.TrimSpace(val[:cIdx])
			}
		}
		val = stripYAMLQuotes(val)
		switch key {
		case "sidecar_url":
			if val != "" {
				cfg.SidecarURL = strings.TrimRight(val, "/")
			}
		case "health_check_url":
			cfg.HealthCheckURL = strings.TrimRight(val, "/")
		case "menu_title":
			if val != "" {
				cfg.MenuTitle = val
			}
		}
	}
	return cfg
}

func stripYAMLQuotes(val string) string {
	if len(val) >= 2 {
		if val[0] == '"' && val[len(val)-1] == '"' {
			var decoded string
			if err := json.Unmarshal([]byte(val), &decoded); err == nil {
				return decoded
			}
			return val[1 : len(val)-1]
		}
		if val[0] == '\'' && val[len(val)-1] == '\'' {
			return strings.ReplaceAll(val[1:len(val)-1], "''", "'")
		}
	}
	return val
}

func normalizeRequestPath(path string) string {
	p := strings.TrimSpace(path)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}
