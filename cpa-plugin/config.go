package main

import (
	"encoding/json"
	"strings"
)

const (
	defaultSidecarURL = "http://login.lan"
	defaultMenuTitle  = "CPA Cockpit"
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
		val = stripInlineYAMLComment(val)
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

func stripInlineYAMLComment(val string) string {
	if val == "" {
		return val
	}
	if val[0] == '"' {
		escaped := false
		for i := 1; i < len(val); i++ {
			if escaped {
				escaped = false
				continue
			}
			if val[i] == '\\' {
				escaped = true
				continue
			}
			if val[i] == '"' {
				return strings.TrimSpace(val[:i+1])
			}
		}
		return val
	}
	if val[0] == '\'' {
		for i := 1; i < len(val); i++ {
			if val[i] == '\'' {
				if i+1 < len(val) && val[i+1] == '\'' {
					i++
					continue
				}
				return strings.TrimSpace(val[:i+1])
			}
		}
		return val
	}
	if cIdx := strings.Index(val, " #"); cIdx >= 0 {
		return strings.TrimSpace(val[:cIdx])
	}
	return val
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
