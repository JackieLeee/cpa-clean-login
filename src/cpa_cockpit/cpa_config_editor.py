"""Safe read-only inspection and optional comment-preserving hardening of CPA config.yaml."""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

RECOMMENDED_ROUTING: dict[str, Any] = {
    "strategy": "round-robin",
    "session-affinity": True,
    "session-affinity-ttl": "6h",
    "session-affinity-subagents": True,
    "session-affinity-rebind-on": "quota",
}

RECOMMENDED_CPA_YAML = (
    "routing:\n"
    '  strategy: "round-robin"\n'
    "  session-affinity: true\n"
    '  session-affinity-ttl: "6h"\n'
    "  session-affinity-subagents: true\n"
    '  session-affinity-rebind-on: "quota"'
)

SIWC_IDENTIFIER_KEY = "signin-with-chatgpt-identifier"
DEFAULT_SAFE_SIWC_IDENTIFIER = "Codex Desktop"
SIWC_IDENTIFIER_PRESETS = ["Codex Desktop", "OpenAI Codex", "Codex CLI"]

_DEFAULT_CANDIDATES = (
    Path.home() / "cliproxyapi" / "config.yaml",
    Path("/etc/cliproxyapi/config.yaml"),
)

_ROUTING_HEADER_RE = re.compile(r"^routing:\s*(?:#.*)?$")
_KEY_LINE_RE = re.compile(r"^(\s+)([A-Za-z0-9_-]+)\s*:(.*)$")


def _format_yaml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return f'"{value}"'
    return str(value)


def resolve_cpa_config_path(configured_path: str = "") -> dict[str, Any]:
    """Resolve explicit or auto-detected local CPA config.yaml path without reading secrets."""
    cleaned = (configured_path or "").strip()
    if cleaned:
        p = Path(cleaned).expanduser()
        exists = p.is_file()
        writable = False
        if exists:
            writable = os.access(p, os.W_OK)
        return {
            "configured_path": cleaned,
            "resolved_path": str(p.resolve()) if exists else str(p),
            "exists": exists,
            "writable": writable,
            "auto_detected": False,
        }

    for candidate in _DEFAULT_CANDIDATES:
        if candidate.is_file():
            return {
                "configured_path": "",
                "resolved_path": str(candidate.resolve()),
                "exists": True,
                "writable": os.access(candidate, os.W_OK),
                "auto_detected": True,
            }
    return {
        "configured_path": "",
        "resolved_path": None,
        "exists": False,
        "writable": False,
        "auto_detected": False,
    }


def read_local_cpa_routing(path: Path) -> dict[str, Any]:
    """Read ONLY the 5 non-secret routing keys from a local CPA config.yaml."""
    try:
        if not path.is_file():
            return {"available": False, "source": "local_file"}
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"available": False, "source": "local_file"}
        routing = data.get("routing")
        if not isinstance(routing, dict):
            routing = {}
        return {
            "available": True,
            "source": "local_file",
            "strategy": routing.get("strategy"),
            "session_affinity": (
                routing.get("session-affinity")
                if "session-affinity" in routing
                else routing.get("session_affinity")
            ),
            "session_affinity_ttl": routing.get("session-affinity-ttl") or routing.get("session_affinity_ttl"),
            "session_affinity_subagents": (
                routing.get("session-affinity-subagents")
                if "session-affinity-subagents" in routing
                else routing.get("session_affinity_subagents")
            ),
            "session_affinity_rebind_on": (
                routing.get("session-affinity-rebind-on")
                or routing.get("session_affinity_rebind_on")
            ),
        }
    except Exception:
        return {"available": False, "source": "local_file"}


def _patch_routing_yaml_text(original: str, updates: dict[str, Any]) -> tuple[str, list[str]]:
    """Surgically update/insert keys inside the top-level routing: block while preserving comments."""
    eol = "\r\n" if "\r\n" in original else "\n"
    lines = original.splitlines()
    had_trailing_nl = original.endswith("\n")

    start_idx: int | None = None
    for idx, line in enumerate(lines):
        if _ROUTING_HEADER_RE.match(line):
            start_idx = idx
            break

    changed_keys: list[str] = []
    if start_idx is None:
        out = list(lines)
        if out and out[-1].strip() != "":
            out.append("")
        out.append("routing:")
        for k, v in updates.items():
            out.append(f"  {k}: {_format_yaml_scalar(v)}")
            changed_keys.append(k)
        result = eol.join(out) + eol
        return result, changed_keys

    # Determine end of routing block (exclusive) and child indentation
    end_idx = len(lines)
    child_indent = "  "
    saw_indented = False
    for idx in range(start_idx + 1, len(lines)):
        line = lines[idx]
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            if line[0].isspace():
                continue
            # Top-level comment ends the block
            end_idx = idx
            break
        if line[0].isspace():
            if not saw_indented:
                leading = line[: len(line) - len(line.lstrip(" "))]
                if leading:
                    child_indent = leading
                saw_indented = True
            continue
        end_idx = idx
        break

    seen_keys: set[str] = set()
    # Update existing matching keys inside routing block (only direct children matching child_indent)
    for idx in range(start_idx + 1, end_idx):
        m = _KEY_LINE_RE.match(lines[idx])
        if not m:
            continue
        indent, key, rest = m.group(1), m.group(2), m.group(3)
        if len(indent) != len(child_indent):
            continue
        if key not in updates:
            continue
        seen_keys.add(key)
        desired_val = _format_yaml_scalar(updates[key])
        # Preserve inline comment if present (outside quotes)
        comment = ""
        raw_val = rest
        in_quote: str | None = None
        for ci, ch in enumerate(rest):
            if ch in ("'", '"') and (ci == 0 or rest[ci - 1] != "\\"):
                if in_quote == ch:
                    in_quote = None
                elif in_quote is None:
                    in_quote = ch
            elif ch == "#" and in_quote is None and ci > 0 and rest[ci - 1].isspace():
                comment = "  " + rest[ci:].strip()
                raw_val = rest[:ci]
                break
        if raw_val.strip().strip('"').strip("'") != str(desired_val).strip('"'):
            changed_keys.append(key)
        elif str(updates[key]).lower() == "true" and raw_val.strip() != "true":
            changed_keys.append(key)
        elif str(updates[key]).lower() == "false" and raw_val.strip() != "false":
            changed_keys.append(key)
        lines[idx] = f"{indent}{key}: {desired_val}{comment}"

    # Find last non-blank line inside routing block to insert missing keys cleanly
    missing = [k for k in updates if k not in seen_keys]
    if missing:
        insert_at = end_idx
        while insert_at > start_idx + 1 and lines[insert_at - 1].strip() == "":
            insert_at -= 1
        new_lines = [f"{child_indent}{k}: {_format_yaml_scalar(updates[k])}" for k in missing]
        lines[insert_at:insert_at] = new_lines
        changed_keys.extend(missing)

    result = eol.join(lines) + (eol if had_trailing_nl else "")
    return result, changed_keys


def apply_cpa_routing_hardening(path_str: str) -> dict[str, Any]:
    """Backup and atomically harden the routing section of a local CPA config.yaml."""
    cleaned = (path_str or "").strip()
    if not cleaned:
        raise ValueError("未指定 CPA config.yaml 路径")
    target = Path(cleaned).expanduser()
    if not target.is_file():
        raise FileNotFoundError(f"找不到 CPA 配置文件：{target}")
    if target.suffix.lower() not in (".yaml", ".yml"):
        raise ValueError(f"仅支持 .yaml / .yml 配置文件：{target.name}")

    original_text = target.read_text(encoding="utf-8")
    parsed_before = yaml.safe_load(original_text)
    if not isinstance(parsed_before, dict):
        raise ValueError("CPA 配置文件根节点不是有效的 YAML 映射对象")

    updated_text, changed_keys = _patch_routing_yaml_text(original_text, RECOMMENDED_ROUTING)
    parsed_after = yaml.safe_load(updated_text)
    if not isinstance(parsed_after, dict) or not isinstance(parsed_after.get("routing"), dict):
        raise ValueError("写入前校验失败：routing 段格式无效")
    routing_after = parsed_after["routing"]
    for k, expected in RECOMMENDED_ROUTING.items():
        if routing_after.get(k) != expected:
            raise ValueError(f"写入前校验失败：routing.{k} = {routing_after.get(k)!r}，期望 {expected!r}")

    orig_mode = target.stat().st_mode & 0o777
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup_path = target.with_name(f"{target.name}.bak.cockpit.{stamp}")
    shutil.copy2(target, backup_path)
    try:
        os.chmod(backup_path, orig_mode)
    except OSError:
        pass

    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(updated_text)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_path, orig_mode)
        except OSError:
            pass
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "ok": True,
        "path": str(target.resolve()),
        "backup_path": str(backup_path.resolve()),
        "changed_keys": changed_keys,
        "restart_hint": "systemctl --user restart cliproxyapi.service",
    }


def _extract_inline_comment(rest: str) -> str:
    in_quote: str | None = None
    for ci, ch in enumerate(rest):
        if ch in ("'", '"') and (ci == 0 or rest[ci - 1] != "\\"):
            if in_quote == ch:
                in_quote = None
            elif in_quote is None:
                in_quote = ch
        elif ch == "#" and in_quote is None and ci > 0 and rest[ci - 1].isspace():
            return "  " + rest[ci:].strip()
    return ""


def read_local_cpa_siwc_identifier(path: Path) -> dict[str, Any]:
    """Read top-level signin-with-chatgpt-identifier from local CPA config.yaml."""
    try:
        if not path.is_file():
            return {"available": False, "source": "local_file"}
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"available": False, "source": "local_file"}
        raw = data.get(SIWC_IDENTIFIER_KEY)
        if raw is None:
            raw = data.get("signin_with_chatgpt_identifier")
        val = str(raw).strip() if raw is not None and str(raw).strip() else None
        effective = val or "CLIProxyAPI"
        return {
            "available": True,
            "source": "local_file",
            "identifier": val,
            "effective": effective,
            "is_default_cpa": effective.lower() == "cliproxyapi",
        }
    except Exception:
        return {"available": False, "source": "local_file"}


def _patch_top_level_scalar_yaml(original: str, key: str, value: str) -> tuple[str, bool]:
    """Update, uncomment, or append a top-level string scalar in YAML while preserving comments."""
    eol = "\r\n" if "\r\n" in original else "\n"
    lines = original.splitlines()
    had_trailing_nl = original.endswith("\n")
    formatted = _format_yaml_scalar(value)
    active_re = re.compile(rf"^{re.escape(key)}\s*:(.*)$")
    commented_re = re.compile(rf"^#\s*{re.escape(key)}\s*:(.*)$")

    for idx, line in enumerate(lines):
        m = active_re.match(line)
        if m:
            comment = _extract_inline_comment(m.group(1))
            new_line = f"{key}: {formatted}{comment}"
            changed = lines[idx] != new_line
            lines[idx] = new_line
            return eol.join(lines) + (eol if had_trailing_nl else ""), changed

    for idx, line in enumerate(lines):
        m = commented_re.match(line)
        if m:
            comment = _extract_inline_comment(m.group(1))
            lines[idx] = f"{key}: {formatted}{comment}"
            return eol.join(lines) + (eol if had_trailing_nl else ""), True

    if lines and lines[-1].strip() != "":
        lines.append("")
    lines.append(f"{key}: {formatted}")
    return eol.join(lines) + eol, True


def _validate_siwc_identifier(identifier: str) -> str:
    clean = (identifier or "").strip()
    if not (1 <= len(clean) <= 64):
        raise ValueError("SIWC 标识长度需在 1 到 64 个字符之间")
    if any(ch in clean for ch in ('"', "'", "\\", "\n", "\r", "\t")) or any(ord(ch) < 32 for ch in clean):
        raise ValueError("SIWC 标识不能包含引号、反斜杠或控制字符")
    return clean


def apply_cpa_siwc_identifier(path_str: str | Path, identifier: str) -> dict[str, Any]:
    """Backup and atomically update signin-with-chatgpt-identifier in local CPA config.yaml."""
    clean_id = _validate_siwc_identifier(identifier)
    cleaned_path = str(path_str or "").strip()
    if not cleaned_path:
        raise ValueError("未指定 CPA config.yaml 路径")
    target = Path(cleaned_path).expanduser()
    if not target.is_file():
        raise FileNotFoundError(f"找不到 CPA 配置文件：{target}")
    if target.suffix.lower() not in (".yaml", ".yml"):
        raise ValueError(f"仅支持 .yaml / .yml 配置文件：{target.name}")

    original_text = target.read_text(encoding="utf-8")
    parsed_before = yaml.safe_load(original_text)
    if not isinstance(parsed_before, dict):
        raise ValueError("CPA 配置文件根节点不是有效的 YAML 映射对象")

    updated_text, changed = _patch_top_level_scalar_yaml(original_text, SIWC_IDENTIFIER_KEY, clean_id)
    parsed_after = yaml.safe_load(updated_text)
    if not isinstance(parsed_after, dict) or parsed_after.get(SIWC_IDENTIFIER_KEY) != clean_id:
        raise ValueError(f"写入前校验失败：{SIWC_IDENTIFIER_KEY} 解析结果不匹配")

    orig_mode = target.stat().st_mode & 0o777
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup_path = target.with_name(f"{target.name}.bak.cockpit.{stamp}")
    shutil.copy2(target, backup_path)
    try:
        os.chmod(backup_path, orig_mode)
    except OSError:
        pass

    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(updated_text)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_path, orig_mode)
        except OSError:
            pass
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "ok": True,
        "identifier": clean_id,
        "changed": changed,
        "path": str(target.resolve()),
        "backup_path": str(backup_path.resolve()),
        "restart_hint": "systemctl --user restart cliproxyapi.service",
    }


DOT_CHANNEL_NAME = "chatgpt-dot"


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _section_end(lines: list[str], key_line_idx: int) -> int:
    base = _line_indent(lines[key_line_idx])
    for i in range(key_line_idx + 1, len(lines)):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _line_indent(lines[i]) <= base:
            return i
    return len(lines)


def _find_key_line(lines: list[str], start: int, end: int, key: str, indent: int) -> int | None:
    prefix = " " * indent
    pat = re.compile(rf"^{re.escape(prefix)}{re.escape(key)}\s*:(.*)$")
    for i in range(start, end):
        if pat.match(lines[i]):
            return i
    return None


def _parse_config_version(data: dict[str, Any]) -> int | None:
    raw = data.get("config-version")
    if raw is None:
        raw = data.get("config_version")
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _cpa_prefers_v8_dot_layout(data: dict[str, Any]) -> bool:
    version = _parse_config_version(data)
    if version is not None and version >= 8:
        return True
    api_keys = data.get("api-keys")
    return isinstance(api_keys, dict) and "openai-compatibility" in api_keys


def _compat_lists_from_parsed(data: dict[str, Any]) -> dict[str, list[Any] | None]:
    legacy = data.get("openai-compatibility")
    legacy_list = legacy if isinstance(legacy, list) else None
    v8_list: list[Any] | None = None
    api_keys = data.get("api-keys")
    if isinstance(api_keys, dict):
        inner = api_keys.get("openai-compatibility")
        if isinstance(inner, list):
            v8_list = inner
    return {"legacy": legacy_list, "v8": v8_list}


def _dot_entry_from_list_item(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    if str(item.get("name") or "").strip() != DOT_CHANNEL_NAME:
        return None
    return item


def _scan_dot_channel_locations(data: dict[str, Any]) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for storage, lst in _compat_lists_from_parsed(data).items():
        if not lst:
            continue
        for item in lst:
            if _dot_entry_from_list_item(item) is not None:
                found.append({"storage": storage})
                break
    return found


def _dot_entry_has_direct_proxy(entry: dict[str, Any], *, storage: str) -> bool:
    if storage == "v8":
        keys = entry.get("keys")
        if isinstance(keys, list):
            for k in keys:
                if isinstance(k, dict) and str(k.get("proxy-url") or "").strip().lower() == "direct":
                    return True
        return False
    keys = entry.get("api-key-entries")
    if isinstance(keys, list):
        for k in keys:
            if isinstance(k, dict) and str(k.get("proxy-url") or "").strip().lower() == "direct":
                return True
    return False


def read_local_cpa_dot_channel(path: Path) -> dict[str, Any]:
    """Read whether chatgpt-dot is mounted in CPA config (no API keys returned)."""
    try:
        if not path.is_file():
            return {"available": False, "source": "local_file"}
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"available": False, "source": "local_file"}
        locations = _scan_dot_channel_locations(data)
        if not locations:
            return {
                "available": True,
                "source": "local_file",
                "mounted": False,
                "storage": None,
                "model_count": 0,
                "has_direct_proxy": False,
            }
        storage = locations[0]["storage"]
        lst = _compat_lists_from_parsed(data)[storage] or []
        entry: dict[str, Any] | None = None
        for item in lst:
            entry = _dot_entry_from_list_item(item)
            if entry is not None:
                break
        models = entry.get("models") if entry else None
        model_count = len(models) if isinstance(models, list) else 0
        return {
            "available": True,
            "source": "local_file",
            "mounted": True,
            "storage": storage,
            "model_count": model_count,
            "has_direct_proxy": bool(entry and _dot_entry_has_direct_proxy(entry, storage=storage)),
            "base_url": str(entry.get("base-url") or "").strip() if entry else None,
        }
    except Exception:
        return {"available": False, "source": "local_file"}


def _list_item_name(lines: list[str], start: int, end: int) -> str | None:
    first = lines[start].strip()
    m = re.match(r'^-\s+name:\s*"?([^"#\s]+)"?', first)
    if m:
        return m.group(1).strip()
    for i in range(start, min(end, start + 8)):
        stripped = lines[i].strip().lstrip("-").strip()
        m2 = re.match(r'^name:\s*"?([^"#]+)"?', stripped)
        if m2:
            return m2.group(1).strip()
    return None


def _list_item_ranges(lines: list[str], region_start: int, region_end: int, dash_indent: int) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    i = region_start
    while i < region_end:
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if _line_indent(line) == dash_indent and line.lstrip().startswith("- "):
            start = i
            i += 1
            while i < region_end:
                nxt = lines[i]
                if not nxt.strip():
                    i += 1
                    continue
                ind = _line_indent(nxt)
                if ind <= dash_indent and nxt.lstrip().startswith("- "):
                    break
                if ind <= dash_indent and not nxt.strip().startswith("#"):
                    break
                i += 1
            ranges.append((start, i))
            continue
        i += 1
    return ranges


def _openai_compat_region(lines: list[str], storage: str) -> tuple[int, int, int] | None:
    if storage == "legacy":
        key_line = _find_key_line(lines, 0, len(lines), "openai-compatibility", 0)
        if key_line is None:
            return None
        block_end = _section_end(lines, key_line)
        key_indent = _line_indent(lines[key_line])
        dash_indent = key_indent + 2
        for i in range(key_line + 1, block_end):
            if lines[i].strip().startswith("- "):
                dash_indent = _line_indent(lines[i])
                return i, block_end, dash_indent
        return block_end, block_end, dash_indent
    api_keys_line = _find_key_line(lines, 0, len(lines), "api-keys", 0)
    if api_keys_line is None:
        return None
    api_keys_end = _section_end(lines, api_keys_line)
    child_indent = _line_indent(lines[api_keys_line]) + 2
    oci_line = _find_key_line(lines, api_keys_line + 1, api_keys_end, "openai-compatibility", child_indent)
    if oci_line is None:
        return None
    oci_end = _section_end(lines, oci_line)
    dash_indent = _line_indent(lines[oci_line]) + 2
    for i in range(oci_line + 1, oci_end):
        if lines[i].strip().startswith("- "):
            dash_indent = _line_indent(lines[i])
            return i, oci_end, dash_indent
    return oci_end, oci_end, dash_indent


def _find_dot_list_item_range(lines: list[str], storage: str) -> tuple[int, int] | None:
    region = _openai_compat_region(lines, storage)
    if not region:
        return None
    region_start, region_end, dash_indent = region
    for start, end in _list_item_ranges(lines, region_start, region_end, dash_indent):
        if _list_item_name(lines, start, end) == DOT_CHANNEL_NAME:
            return start, end
    return None


def _remove_dot_items_in_storage(lines: list[str], storage: str) -> bool:
    region = _openai_compat_region(lines, storage)
    if not region:
        return False
    region_start, region_end, dash_indent = region
    changed = False
    for start, end in reversed(_list_item_ranges(lines, region_start, region_end, dash_indent)):
        if _list_item_name(lines, start, end) == DOT_CHANNEL_NAME:
            del lines[start:end]
            if start < len(lines) and start > 0 and not lines[start - 1].strip() and (
                start >= len(lines) or not lines[start].strip()
            ):
                del lines[start - 1]
            changed = True
    return changed


def _build_dot_entry_dict(
    *,
    bridge_url: str,
    api_key: str,
    models: list[str],
    model_prefix: str,
    v8: bool,
) -> dict[str, Any]:
    base = (bridge_url or "http://127.0.0.1:14326").strip().rstrip("/")
    if not base.endswith("/v1"):
        base = base + "/v1"
    key_val = (api_key or "").strip()
    prefix = (model_prefix or "").strip()
    clean_models = list(dict.fromkeys(str(m).strip() for m in (models or []) if str(m).strip()))
    if not clean_models:
        clean_models = ["gpt-6.3-astra", "gpt-6.2-astra", "gpt-image-2-codex"]
    model_entries = [
        {"name": m, "alias": f"{prefix}{m}" if prefix else m}
        for m in clean_models
    ]
    if v8:
        return {
            "name": DOT_CHANNEL_NAME,
            "base-url": base,
            "keys": [{"api-key": key_val, "proxy-url": "direct"}],
            "models": model_entries,
        }
    return {
        "name": DOT_CHANNEL_NAME,
        "base-url": base,
        "api-key-entries": [{"api-key": key_val}],
        "models": model_entries,
    }


def _format_dot_entry_lines(entry: dict[str, Any], *, v8: bool, dash_indent: int) -> list[str]:
    child = " " * (dash_indent + 2)
    grand = " " * (dash_indent + 4)
    great = " " * (dash_indent + 6)
    dash = " " * dash_indent
    lines = [f"{dash}- name: {_format_yaml_scalar(entry['name'])}"]
    lines.append(f"{child}base-url: {_format_yaml_scalar(entry['base-url'])}")
    if v8:
        lines.append(f"{child}keys:")
        for key_obj in entry.get("keys") or []:
            if not isinstance(key_obj, dict):
                continue
            lines.append(f"{grand}- api-key: {_format_yaml_scalar(key_obj.get('api-key', ''))}")
            proxy = key_obj.get("proxy-url")
            if proxy:
                lines.append(f"{grand}  proxy-url: {_format_yaml_scalar(proxy)}")
    else:
        lines.append(f"{child}api-key-entries:")
        for key_obj in entry.get("api-key-entries") or []:
            if not isinstance(key_obj, dict):
                continue
            lines.append(f"{grand}- api-key: {_format_yaml_scalar(key_obj.get('api-key', ''))}")
            proxy = key_obj.get("proxy-url")
            if proxy:
                lines.append(f"{great}proxy-url: {_format_yaml_scalar(proxy)}")
    lines.append(f"{child}models:")
    for model_obj in entry.get("models") or []:
        if not isinstance(model_obj, dict):
            continue
        lines.append(f"{grand}- name: {_format_yaml_scalar(model_obj.get('name', ''))}")
        lines.append(f"{grand}  alias: {_format_yaml_scalar(model_obj.get('alias', ''))}")
    return lines


def _insert_lines_before(lines: list[str], index: int, new_lines: list[str]) -> None:
    if index > 0 and lines[index - 1].strip() and new_lines:
        new_lines = [""] + new_lines
    for offset, row in enumerate(new_lines):
        lines.insert(index + offset, row)


def _append_v8_openai_compat_block(lines: list[str], entry_lines: list[str]) -> None:
    if lines and lines[-1].strip() != "":
        lines.append("")
    lines.append("api-keys:")
    lines.append("  openai-compatibility:")
    lines.extend(entry_lines)


def _append_legacy_openai_compat_block(lines: list[str], entry_lines: list[str]) -> None:
    if lines and lines[-1].strip() != "":
        lines.append("")
    lines.append("openai-compatibility:")
    lines.extend(entry_lines)


def _ensure_v8_openai_compat_and_insert(lines: list[str], entry_lines: list[str]) -> None:
    api_keys_line = _find_key_line(lines, 0, len(lines), "api-keys", 0)
    if api_keys_line is None:
        _append_v8_openai_compat_block(lines, entry_lines)
        return
    api_keys_end = _section_end(lines, api_keys_line)
    child_indent = _line_indent(lines[api_keys_line]) + 2
    oci_line = _find_key_line(lines, api_keys_line + 1, api_keys_end, "openai-compatibility", child_indent)
    if oci_line is None:
        insert_at = api_keys_end
        block = [f"{' ' * child_indent}openai-compatibility:"] + entry_lines
        _insert_lines_before(lines, insert_at, block)
        return
    region = _openai_compat_region(lines, "v8")
    assert region is not None
    _, insert_at, _ = region
    _insert_lines_before(lines, insert_at, entry_lines)


def _ensure_legacy_openai_compat_and_insert(lines: list[str], entry_lines: list[str]) -> None:
    key_line = _find_key_line(lines, 0, len(lines), "openai-compatibility", 0)
    if key_line is None:
        _append_legacy_openai_compat_block(lines, entry_lines)
        return
    region = _openai_compat_region(lines, "legacy")
    assert region is not None
    _, insert_at, _ = region
    _insert_lines_before(lines, insert_at, entry_lines)


def _patch_cpa_dot_channel_text(
    original: str,
    *,
    remove: bool,
    entry: dict[str, Any] | None,
    write_storage: str,
) -> str:
    eol = "\r\n" if "\r\n" in original else "\n"
    had_trailing_nl = original.endswith("\n")
    lines = original.splitlines()

    replace_range = _find_dot_list_item_range(lines, write_storage) if not remove else None
    for storage in ("v8", "legacy"):
        if storage == write_storage and replace_range:
            continue
        _remove_dot_items_in_storage(lines, storage)

    if not remove and entry is not None:
        v8 = write_storage == "v8"
        region = _openai_compat_region(lines, write_storage)
        dash_indent = region[2] if region else (4 if v8 else 2)
        entry_lines = _format_dot_entry_lines(entry, v8=v8, dash_indent=dash_indent)
        if replace_range:
            start, end = replace_range
            lines[start:end] = entry_lines
        elif v8:
            _ensure_v8_openai_compat_and_insert(lines, entry_lines)
        else:
            _ensure_legacy_openai_compat_and_insert(lines, entry_lines)

    result = eol.join(lines) + (eol if had_trailing_nl else "")
    return result


def _choose_dot_write_storage(parsed: dict[str, Any]) -> str:
    locations = _scan_dot_channel_locations(parsed)
    if any(loc["storage"] == "v8" for loc in locations):
        return "v8"
    if any(loc["storage"] == "legacy" for loc in locations):
        return "legacy"
    return "v8" if _cpa_prefers_v8_dot_layout(parsed) else "legacy"


def _verify_dot_channel_yaml(text: str, *, remove: bool, write_storage: str) -> None:
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("写入前 YAML 校验失败：根节点无效")
    locations = _scan_dot_channel_locations(data)
    if remove:
        if locations:
            raise ValueError("写入前校验失败：chatgpt-dot 条目仍未移除")
        return
    if len(locations) != 1:
        raise ValueError("写入前校验失败：chatgpt-dot 条目数量异常")
    if locations[0]["storage"] != write_storage:
        raise ValueError("写入前校验失败：chatgpt-dot 写入位置不匹配")
    lst = _compat_lists_from_parsed(data)[write_storage] or []
    entry: dict[str, Any] | None = None
    for item in lst:
        entry = _dot_entry_from_list_item(item)
        if entry is not None:
            break
    if entry is None:
        raise ValueError("写入前校验失败：未找到 chatgpt-dot 条目")
    if write_storage == "v8" and not _dot_entry_has_direct_proxy(entry, storage="v8"):
        raise ValueError("写入前校验失败：v8 chatgpt-dot 缺少 keys[].proxy-url: direct")


def _atomic_write_config_text(target: Path, updated_text: str) -> Path:
    orig_mode = target.stat().st_mode & 0o777
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup_path = target.with_name(f"{target.name}.bak.cockpit.{stamp}")
    shutil.copy2(target, backup_path)
    try:
        os.chmod(backup_path, orig_mode)
    except OSError:
        pass

    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(updated_text)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_path, orig_mode)
        except OSError:
            pass
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return backup_path


def apply_cpa_dot_channel(
    path_str: str,
    *,
    bridge_url: str,
    api_key: str,
    models: list[str],
    model_prefix: str = "dot/",
    remove: bool = False,
) -> dict[str, Any]:
    """Upsert or remove the chatgpt-dot openai-compatibility entry in CPA config.yaml."""
    cleaned = (path_str or "").strip()
    if not cleaned:
        raise ValueError("未指定 CPA config.yaml 路径")
    target = Path(cleaned).expanduser()
    if not target.is_file():
        raise FileNotFoundError(f"找不到 CPA 配置文件：{target}")
    if target.suffix.lower() not in (".yaml", ".yml"):
        raise ValueError(f"仅支持 .yaml / .yml 配置文件：{target.name}")

    original_text = target.read_text(encoding="utf-8")
    parsed = yaml.safe_load(original_text)
    if not isinstance(parsed, dict):
        raise ValueError("CPA 配置文件根节点不是有效的 YAML 映射对象")

    write_storage = _choose_dot_write_storage(parsed)
    entry_dict: dict[str, Any] | None = None
    if remove:
        action = "removed"
    else:
        key_val = (api_key or "").strip()
        if not key_val:
            raise ValueError("ChatGPT Dot 桥接服务未返回有效 caller API Key（cae_...）")
        entry_dict = _build_dot_entry_dict(
            bridge_url=bridge_url,
            api_key=key_val,
            models=models,
            model_prefix=model_prefix,
            v8=write_storage == "v8",
        )
        action = "upserted"

    updated_text = _patch_cpa_dot_channel_text(
        original_text,
        remove=remove,
        entry=entry_dict,
        write_storage=write_storage,
    )
    _verify_dot_channel_yaml(updated_text, remove=remove, write_storage=write_storage)
    backup_path = _atomic_write_config_text(target, updated_text)

    had_dot_before = bool(_scan_dot_channel_locations(parsed))
    if remove and not had_dot_before:
        action = "noop_removed"

    return {
        "ok": True,
        "action": action,
        "channel_name": DOT_CHANNEL_NAME,
        "storage": None if remove else write_storage,
        "path": str(target.resolve()),
        "backup_path": str(backup_path.resolve()),
        "restart_hint": "systemctl --user restart cliproxyapi.service",
    }
