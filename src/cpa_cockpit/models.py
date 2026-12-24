"""Pydantic data models for CPA Cockpit."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from urllib.parse import quote
import uuid

from pydantic import BaseModel, Field, field_validator


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat()


ProxyProtocol = Literal["http", "https", "socks5", "socks5h"]
ProxySource = Literal["clash-range", "clash-yaml", "manual"]
OsFamily = Literal["windows", "macos", "linux"]


def validate_proxy_parts(
    protocol: str,
    host: str,
    port: int,
    username: str | None = None,
    password: str | None = None,
) -> tuple[ProxyProtocol, str, int, str | None, str | None]:
    """Validate proxy components to match CPA v8 OAuth session proxy rules."""
    proto = (protocol or "").strip().lower()
    if proto not in ("http", "https", "socks5", "socks5h"):
        raise ValueError(f"Unsupported proxy protocol: {protocol!r}")

    clean_host = (host or "").strip()
    if not clean_host:
        raise ValueError("Proxy host must not be empty")
    if any(c in clean_host for c in ("/", "?", "#", "@", " ", "\t", "\n", "\r")):
        raise ValueError(f"Invalid proxy host: {clean_host!r}")
    if clean_host.endswith(":"):
        raise ValueError(f"Invalid proxy host: {clean_host!r}")

    if not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError(f"Proxy port must be between 1 and 65535, got {port!r}")

    clean_user = username.strip() if isinstance(username, str) and username.strip() else None
    clean_pass = password if isinstance(password, str) and password != "" else None
    if clean_pass is not None and clean_user is None:
        raise ValueError("Proxy password requires a username")

    return proto, clean_host, port, clean_user, clean_pass  # type: ignore[return-value]


def format_proxy_url(
    protocol: str,
    host: str,
    port: int,
    username: str | None = None,
    password: str | None = None,
    *,
    redact: bool = False,
) -> str:
    """Format a validated proxy URL, optionally redacting credentials."""
    proto, clean_host, clean_port, clean_user, clean_pass = validate_proxy_parts(
        protocol, host, port, username, password
    )
    host_part = f"[{clean_host}]" if ":" in clean_host and not clean_host.startswith("[") else clean_host
    auth_part = ""
    if clean_user is not None:
        user_enc = quote(clean_user, safe="")
        if clean_pass is not None:
            pass_enc = "***" if redact else quote(clean_pass, safe="")
            auth_part = f"{user_enc}:{pass_enc}@"
        else:
            auth_part = f"{user_enc}@"
    return f"{proto}://{auth_part}{host_part}:{clean_port}"


def redact_proxy_secrets(text: str, proxies: list[ProxyEntry] | None = None) -> str:
    """Scrub any raw proxy credentials from log or error messages."""
    if not text:
        return text
    result = text
    if proxies:
        for proxy in proxies:
            if proxy.password:
                raw_url = proxy.build_url(redact=False)
                redacted_url = proxy.build_url(redact=True)
                result = result.replace(raw_url, redacted_url)
                result = result.replace(proxy.password, "***")
                result = result.replace(quote(proxy.password, safe=""), "***")
    return result


class AppConfig(BaseModel):
    """Persistent application configuration."""

    cpa_base_url: str = "http://127.0.0.1:8317"
    cpa_management_key: str = ""
    cpa_config_path: str = ""
    admin_token: str = ""
    listen_host: str = "0.0.0.0"
    listen_port: int = 8320
    display_width: int = 1280
    display_height: int = 820
    default_os: OsFamily = "macos"
    score_url: str = "https://ip.net.coffee/claude/"
    identity_check_url: str = "https://who.1ms.dog"
    score_timeout_sec: int = 90
    identity_check_timeout_sec: int = 60
    login_timeout_sec: int = 600
    probe_url: str = "https://ipwho.is/"
    openai_probe_url: str = "https://auth.openai.com/"
    auto_prune_missing_accounts: bool = False
    auto_identity_check_on_new: bool = True
    auto_probe_on_add: bool = True
    enable_websockets_on_new: bool = True
    prewarm_browser_worker: bool = True
    auto_siwc_on_new: bool = False
    enable_model_attestation: bool = False

    @field_validator("cpa_base_url")
    @classmethod
    def normalize_cpa_url(cls, v: str) -> str:
        return v.strip().rstrip("/")


class SettingsPublic(BaseModel):
    """Redacted settings returned to the Web UI."""

    cpa_base_url: str
    cpa_management_key_set: bool
    cpa_management_key_masked: str
    cpa_config_path: str = ""
    listen_host: str
    listen_port: int
    display_width: int
    display_height: int
    default_os: OsFamily
    score_url: str
    identity_check_url: str
    score_timeout_sec: int
    identity_check_timeout_sec: int
    login_timeout_sec: int
    probe_url: str
    openai_probe_url: str
    auto_prune_missing_accounts: bool = False
    auto_identity_check_on_new: bool = True
    auto_probe_on_add: bool = True
    enable_websockets_on_new: bool = True
    prewarm_browser_worker: bool = True
    auto_siwc_on_new: bool = False
    enable_model_attestation: bool = False


class SettingsUpdateRequest(BaseModel):
    """Partial update payload for settings."""

    cpa_base_url: str | None = None
    cpa_management_key: str | None = None
    cpa_config_path: str | None = None
    display_width: int | None = Field(default=None, ge=800, le=3840)
    display_height: int | None = Field(default=None, ge=600, le=2160)
    default_os: OsFamily | None = None
    score_url: str | None = None
    identity_check_url: str | None = None
    score_timeout_sec: int | None = Field(default=None, ge=15, le=300)
    identity_check_timeout_sec: int | None = Field(default=None, ge=15, le=300)
    login_timeout_sec: int | None = Field(default=None, ge=60, le=1800)
    probe_url: str | None = None
    openai_probe_url: str | None = None
    auto_prune_missing_accounts: bool | None = None
    auto_identity_check_on_new: bool | None = None
    auto_probe_on_add: bool | None = None
    enable_websockets_on_new: bool | None = None
    prewarm_browser_worker: bool | None = None
    auto_siwc_on_new: bool | None = None
    enable_model_attestation: bool | None = None


class ProxyProbeResult(BaseModel):
    """Result of lightweight HTTP connectivity probe."""

    ok: bool
    exit_ip: str | None = None
    country: str | None = None
    asn: str | None = None
    latency_ms: int | None = None
    openai_ok: bool | None = None
    error: str | None = None
    checked_at: str = Field(default_factory=utc_now_iso)


class ProxyScoreResult(BaseModel):
    """Result of headless browser IP purity/trust check."""

    status: Literal["done", "error", "timeout"]
    score: float | None = None
    label: str | None = None
    exit_ip: str | None = None
    claude_ip: str | None = None
    raw_summary: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    checked_at: str = Field(default_factory=utc_now_iso)


class ProxyAccountHistoryEntry(BaseModel):
    """Permanent per-proxy history entry tracking an account's tenure and risk outcomes."""

    identifier: str
    cpa_name: str | None = None
    first_bound_at: str = Field(default_factory=utc_now_iso)
    last_seen_at: str = Field(default_factory=utc_now_iso)
    unbound_at: str | None = None
    active: bool = True
    ever_degraded: bool = False
    ever_audio_bad: bool = False
    ever_529_cooldown: bool = False
    degraded_at: str | None = None
    max_continuous_days: float = 0.0


class ProxyCleanlinessBreakdown(BaseModel):
    """5-dimension score components (sum before penalties = 0..100)."""

    degrade_score: float = 0.0
    purity_score: float = 0.0
    history_score: float = 0.0
    stability_score: float = 0.0
    latency_score: float = 0.0
    penalties: float = 0.0


class ProxyCleanlinessScore(BaseModel):
    """Computed 5-dimension cleanliness score for node recommendation."""

    total: float
    grade: Literal["S", "A", "B", "C", "D"]
    recommended: bool = False
    reachable: bool = True
    ip_collision: bool = False
    ip_collision_with: list[str] = Field(default_factory=list)
    history_count: int = 0
    degraded_count: int = 0
    degrade_rate: float | None = None
    avg_continuous_days: float | None = None
    max_continuous_days: float | None = None
    recent_degrade_7d: bool = False
    flags: list[str] = Field(default_factory=list)
    breakdown: ProxyCleanlinessBreakdown


class ProxyEntry(BaseModel):
    """Stored proxy definition (internal; may contain raw password)."""

    id: str
    label: str
    protocol: ProxyProtocol = "http"
    host: str
    port: int
    username: str | None = None
    password: str | None = None
    source: ProxySource = "manual"
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    last_probe: ProxyProbeResult | None = None
    last_score: ProxyScoreResult | None = None
    bound_history: list[str] = Field(default_factory=list)
    account_ledger: dict[str, ProxyAccountHistoryEntry] = Field(default_factory=dict)

    def build_url(self, *, redact: bool = False) -> str:
        return format_proxy_url(
            self.protocol,
            self.host,
            self.port,
            self.username,
            self.password,
            redact=redact,
        )

    def to_public(
        self,
        bound_accounts: list[dict[str, Any]] | None = None,
        cleanliness: ProxyCleanlinessScore | None = None,
    ) -> ProxyPublic:
        history = list(self.bound_history)
        ledger_list = sorted(
            self.account_ledger.values(),
            key=lambda e: (not e.active, e.first_bound_at),
        )
        return ProxyPublic(
            id=self.id,
            label=self.label,
            protocol=self.protocol,
            host=self.host,
            port=self.port,
            username=self.username,
            has_auth=bool(self.username),
            display_url=self.build_url(redact=True),
            source=self.source,
            created_at=self.created_at,
            updated_at=self.updated_at,
            last_probe=self.last_probe,
            last_score=self.last_score,
            bound_accounts=bound_accounts or [],
            bound_history=history,
            bound_history_count=max(len(history), len(ledger_list)),
            account_ledger=ledger_list,
            cleanliness=cleanliness,
        )


class ProxyPublic(BaseModel):
    """Sanitized proxy payload exposed over HTTP API (never includes raw password)."""

    id: str
    label: str
    protocol: ProxyProtocol
    host: str
    port: int
    username: str | None = None
    has_auth: bool = False
    display_url: str
    source: ProxySource
    created_at: str
    updated_at: str
    last_probe: ProxyProbeResult | None = None
    last_score: ProxyScoreResult | None = None
    bound_accounts: list[dict[str, Any]] = Field(default_factory=list)
    bound_history: list[str] = Field(default_factory=list)
    bound_history_count: int = 0
    account_ledger: list[ProxyAccountHistoryEntry] = Field(default_factory=list)
    cleanliness: ProxyCleanlinessScore | None = None


class ProxyCreateRequest(BaseModel):
    label: str
    protocol: ProxyProtocol = "http"
    host: str
    port: int = Field(ge=1, le=65535)
    username: str | None = None
    password: str | None = None


class ProxyUpdateRequest(BaseModel):
    label: str | None = None
    protocol: ProxyProtocol | None = None
    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    username: str | None = None
    password: str | None = None
    clear_auth: bool = False


class ProxyRangeImportRequest(BaseModel):
    host: str = "127.0.0.1"
    start_port: int = Field(ge=1, le=65535)
    count: int = Field(ge=1, le=500)
    protocol: ProxyProtocol = "http"
    username: str | None = None
    password: str | None = None
    label_prefix: str = "clash"
    overwrite_labels: bool = False


class ClashYamlImportRequest(BaseModel):
    yaml_text: str
    default_host: str = "127.0.0.1"
    overwrite_labels: bool = False


class LocalClashImportRequest(BaseModel):
    path: str | None = None
    default_host: str = "127.0.0.1"
    overwrite_labels: bool = False


class ProxyScoreBatchRequest(BaseModel):
    proxy_ids: list[str] | None = None
    only_unscored: bool = False


class IdentityCheckResult(BaseModel):
    """Structured result of headless fingerprint self-check."""

    status: Literal["pass", "warn", "fail", "error"]
    verdict_text: str | None = None
    webdriver_clean: bool | None = None
    webgl_match: bool | None = None
    webrtc_leak: bool | None = None
    timezone: str | None = None
    exit_ip: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    checked_at: str = Field(default_factory=utc_now_iso)


class AccountRecord(BaseModel):
    """Persistent binding between a CPA Codex credential and an isolated Camoucat identity."""

    account_key: str
    provider: str = "codex"
    cpa_name: str
    email: str | None = None
    account_id: str | None = None
    proxy_id: str | None = None
    os_family: OsFamily = "macos"
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    last_login_at: str | None = None
    last_identity_check: IdentityCheckResult | None = None


class AccountBindRequest(BaseModel):
    proxy_id: str
    os_family: OsFamily | None = None
    force_shared_proxy: bool = False


class RotateFingerprintRequest(BaseModel):
    os_family: OsFamily | None = None
    confirm: bool = False


LoginMode = Literal["new", "relogin", "siwc_bind"]
LoginStatus = Literal[
    "starting",
    "awaiting_login",
    "callback_captured",
    "exchanging",
    "reconciling",
    "done",
    "conflict",
    "error",
    "cancelled",
]


class LoginStartRequest(BaseModel):
    mode: LoginMode = "new"
    proxy_id: str | None = None
    cpa_name: str | None = None
    os_family: OsFamily | None = None
    force_shared_proxy: bool = False
    replace_active: bool = False
    fast_drain: bool = False


class LoginSessionState(BaseModel):
    session_id: str
    mode: LoginMode
    status: LoginStatus
    provider: str = "codex"
    proxy_id: str
    target_cpa_name: str | None = None
    oauth_state: str | None = None
    vnc_ws_token: str | None = None
    os_family: OsFamily | None = None
    identity_summary: dict[str, Any] | None = None
    auto_check_job_id: str | None = None
    pages: list[dict[str, Any]] = Field(default_factory=list)
    error: str | None = None
    result_account_key: str | None = None
    result_cpa_name: str | None = None
    conflict_existing_key: str | None = None
    siwc_status: str | None = None
    siwc_chained: bool = False
    fast_drain: bool = False
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class LoginPasteRequest(BaseModel):
    text: str = Field(min_length=1, max_length=4096)
    press_enter: bool = False


class TotpRequest(BaseModel):
    secret: str = Field(min_length=4, max_length=2048)


class LoginFocusRequest(BaseModel):
    index: int = Field(ge=0)


class LoginCallbackRequest(BaseModel):
    redirect_url: str = Field(min_length=10, max_length=8192)


class LoginConflictResolveRequest(BaseModel):
    resolution: Literal["keep_existing", "replace_profile"]


class LoginRotateFingerprintRequest(BaseModel):
    os_family: OsFamily | None = None


class BackgroundJobState(BaseModel):
    job_id: str
    kind: Literal["score", "score_batch", "identity_check"]
    target_id: str
    status: Literal["running", "done", "error", "cancelled"]
    progress: dict[str, Any] | None = None
    result: dict[str, Any] | None = None
    error: str | None = None
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class PriorityTier(BaseModel):
    """Target priority & weight when 529 hit count reaches min_hits."""

    min_hits: int = Field(ge=0)
    priority: int = Field(ge=-1000, le=100000)
    weight: int = Field(ge=0, le=1000000)


def default_priority_tiers() -> list[PriorityTier]:
    """Default 529-count-to-routing ladder."""
    return [
        PriorityTier(min_hits=0, priority=100, weight=10),
        PriorityTier(min_hits=1, priority=80, weight=5),
        PriorityTier(min_hits=2, priority=50, weight=2),
        PriorityTier(min_hits=3, priority=10, weight=1),
    ]


def _normalize_str_list(value: list[str]) -> list[str]:
    seen: set[str] = set()
    cleaned: list[str] = []
    for item in value:
        s = (item or "").strip()
        if s and s not in seen:
            seen.add(s)
            cleaned.append(s)
    return cleaned


def _validate_priority_tiers(value: list[PriorityTier]) -> list[PriorityTier]:
    if not value:
        raise ValueError("At least one priority tier is required")
    by_hits: dict[int, PriorityTier] = {}
    for tier in value:
        by_hits[tier.min_hits] = tier
    ordered = [by_hits[k] for k in sorted(by_hits.keys())]
    if ordered[0].min_hits != 0:
        raise ValueError("First priority tier must start at min_hits=0")
    return ordered


class AccountRoutingUpdateRequest(BaseModel):
    """Manual priority/weight/lock update for a single CPA credential."""

    priority: int | None = Field(default=None, ge=-1000, le=100000)
    weight: int | None = Field(default=None, ge=0, le=1000000)
    locked: bool | None = None


class AccountExcludedModelsRequest(BaseModel):
    excluded_models: list[str] = Field(default_factory=list)


class SavedAccountCredential(BaseModel):
    """Stored login credentials mapped 1:1 to an account email (persisted with 0600 perms)."""

    email: str
    password: str = ""
    totp_secret: str = ""
    email_code_url: str = ""
    note: str = ""
    updated_at: str = Field(default_factory=utc_now_iso)


class VaultParseRequest(BaseModel):
    text: str = Field(min_length=1, max_length=65536)


class VaultImportRequest(BaseModel):
    text: str = Field(min_length=1, max_length=65536)


class VaultUpsertRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = ""
    totp_secret: str = ""
    email_code_url: str = ""
    note: str = ""


class VaultPatchRequest(BaseModel):
    """Partial update for a saved credential (omitted/blank secret fields keep existing values)."""

    password: str | None = None
    totp_secret: str | None = None
    email_code_url: str | None = None
    note: str | None = None
    clear_password: bool = False
    clear_totp: bool = False
    clear_email_code_url: bool = False


class EmailCodeFetchRequest(BaseModel):
    url: str = Field(min_length=8, max_length=4096)
    proxy_id: str | None = None


class VaultTotpRotationRecord(BaseModel):
    """Persisted pending state for assisted TOTP rotation (secrets stay off the vault until confirm)."""

    email: str
    started_at: str = Field(default_factory=utc_now_iso)
    session_id: str | None = None
    pending_new_secret: str = ""


class VaultTotpRotationStartRequest(BaseModel):
    session_id: str | None = None


class VaultTotpRotationPendingRequest(BaseModel):
    secret: str = Field(min_length=4, max_length=4096)


class VaultTotpRotationCaptureRequest(BaseModel):
    session_id: str = Field(min_length=8, max_length=128)


# ---- Unified Protection Center v2 (Single Arbiter: Quota + 529 + Cooldown + Health + Alerts) ----

AudioProbeStatus = Literal["ok", "unavailable", "error"]
HealthVerdict = Literal["healthy", "degraded", "unknown", "free_skipped"]
ProtectionPresetName = Literal["conservative", "balanced", "throughput", "custom"]
ProtectionVerdictState = Literal[
    "disabled",
    "requires_sign_in",
    "fast_drain",
    "locked",
    "true_idle",
    "cooldown",
    "quota_brake",
    "health_degraded",
    "overload_529",
    "healthy",
]
ProtectionEventCategory = Literal[
    "routing",
    "quota",
    "cooldown",
    "true_idle",
    "overload_529",
    "health",
    "audit",
    "notify",
    "error",
]


class NotificationConfig(BaseModel):
    """Outbound alert settings (ntfy & Bark)."""

    ntfy_server: str = "https://ntfy.sh"
    ntfy_topic: str = ""
    ntfy_username: str = ""
    ntfy_password: str = ""
    bark_url: str = ""


class NotificationConfigUpdate(BaseModel):
    ntfy_server: str | None = None
    ntfy_topic: str | None = None
    ntfy_username: str | None = None
    ntfy_password: str | None = None
    clear_ntfy_password: bool = False
    bark_url: str | None = None
    clear_bark_url: bool = False


class NotificationTestRequest(BaseModel):
    title: str = "CPA Cockpit 测试通知"
    message: str = "如果你收到这条消息，说明 ntfy / Bark 通知配置正常。"
    ntfy_server: str | None = None
    ntfy_topic: str | None = None
    ntfy_username: str | None = None
    ntfy_password: str | None = None
    bark_url: str | None = None


class RoutingPolicyConfig(BaseModel):
    adjust_priority: bool = True
    sync_weight: bool = True
    normal_priority: int = Field(default=100, ge=-1000, le=100000)
    normal_weight: int = Field(default=10, ge=0, le=1000000)
    fast_drain_priority: int = Field(default=500, ge=-1000, le=100000)
    fast_drain_weight: int = Field(default=100, ge=1, le=1000000)
    degraded_priority: int = Field(default=0, ge=-1000, le=100000)
    degraded_weight: int = Field(default=0, ge=0, le=1000000)
    clear_affinity_on_degrade: bool = False
    locked_accounts: list[str] = Field(default_factory=list)

    @field_validator("locked_accounts")
    @classmethod
    def normalize_locked_accounts(cls, value: list[str]) -> list[str]:
        return _normalize_str_list(value)


class RoutingPolicyUpdate(BaseModel):
    adjust_priority: bool | None = None
    sync_weight: bool | None = None
    normal_priority: int | None = Field(default=None, ge=-1000, le=100000)
    normal_weight: int | None = Field(default=None, ge=0, le=1000000)
    fast_drain_priority: int | None = Field(default=None, ge=-1000, le=100000)
    fast_drain_weight: int | None = Field(default=None, ge=1, le=1000000)
    degraded_priority: int | None = Field(default=None, ge=-1000, le=100000)
    degraded_weight: int | None = Field(default=None, ge=0, le=1000000)
    clear_affinity_on_degrade: bool | None = None
    locked_accounts: list[str] | None = None


class QuotaGuardConfig(BaseModel):
    enabled: bool = False
    interval_minutes: int = Field(default=5, ge=1, le=360)
    active_only_background: bool = True
    new_account_days: int = Field(default=14, ge=1, le=365)
    new_account_weekly_limit_pct: int = Field(default=80, ge=10, le=100)
    old_account_weekly_limit_pct: int = Field(default=95, ge=10, le=100)
    five_hour_warn_pct: int = Field(default=65, ge=0, le=100)
    five_hour_warn_priority: int = Field(default=50, ge=-1000, le=100000)
    five_hour_warn_weight: int = Field(default=3, ge=0, le=1000000)
    five_hour_limit_pct: int = Field(default=80, ge=10, le=100)


class QuotaGuardUpdate(BaseModel):
    enabled: bool | None = None
    interval_minutes: int | None = Field(default=None, ge=1, le=360)
    active_only_background: bool | None = None
    new_account_days: int | None = Field(default=None, ge=1, le=365)
    new_account_weekly_limit_pct: int | None = Field(default=None, ge=10, le=100)
    old_account_weekly_limit_pct: int | None = Field(default=None, ge=10, le=100)
    five_hour_warn_pct: int | None = Field(default=None, ge=0, le=100)
    five_hour_warn_priority: int | None = Field(default=None, ge=-1000, le=100000)
    five_hour_warn_weight: int | None = Field(default=None, ge=0, le=1000000)
    five_hour_limit_pct: int | None = Field(default=None, ge=10, le=100)


class Overload529Config(BaseModel):
    enabled: bool = False
    poll_interval_sec: int = Field(default=15, ge=5, le=300)
    window_minutes: int = Field(default=60, ge=5, le=1440)
    dedup_seconds: int = Field(default=10, ge=1, le=300)
    cooldown_on_hits: int = Field(default=4, ge=0, le=50)
    tiers: list[PriorityTier] = Field(default_factory=default_priority_tiers)

    @field_validator("tiers")
    @classmethod
    def validate_tiers(cls, value: list[PriorityTier]) -> list[PriorityTier]:
        return _validate_priority_tiers(value)


class Overload529Update(BaseModel):
    enabled: bool | None = None
    poll_interval_sec: int | None = Field(default=None, ge=5, le=300)
    window_minutes: int | None = Field(default=None, ge=5, le=1440)
    dedup_seconds: int | None = Field(default=None, ge=1, le=300)
    cooldown_on_hits: int | None = Field(default=None, ge=0, le=50)
    tiers: list[PriorityTier] | None = None


class CooldownConfig(BaseModel):
    enabled: bool = True
    hours: int = Field(default=48, ge=1, le=720)
    skip_probes_in_cooldown: bool = True


class CooldownUpdate(BaseModel):
    enabled: bool | None = None
    hours: int | None = Field(default=None, ge=1, le=720)
    skip_probes_in_cooldown: bool | None = None


class HealthProbeConfig(BaseModel):
    enabled: bool = False
    interval_minutes: int = Field(default=180, ge=10, le=1440)
    model: str = "gpt-6.3-astra"
    effort: Literal["none", "low", "medium", "high", "xhigh", "max"] = "low"
    confirmation_effort: Literal["medium", "high"] = "medium"
    skip_free: bool = True
    enable_audio_probe: bool = True
    enable_candy_eval: bool = True
    audio_probe_url: str = "https://chatgpt.com/backend-api/codex/responses"
    audio_probe_concurrency: int = Field(default=3, ge=1, le=10)
    candy_recovery_delay_sec: int = Field(default=240, ge=0, le=1800)
    degrade_action: Literal["model_isolate", "full_isolate"] = "model_isolate"
    degrade_fallback_priority: int = Field(default=80, ge=-1000, le=100000)
    degrade_fallback_weight: int = Field(default=6, ge=0, le=1000000)
    true_idle_initial_hours: float = Field(default=36.0, ge=1.0, le=720.0)
    true_idle_max_continuous_hours: float = Field(default=96.0, ge=12.0, le=720.0)
    low_priority_retest_hours: float = Field(default=24.0, ge=1.0, le=168.0)
    include_patterns: list[str] = Field(default_factory=list)
    exclude_patterns: list[str] = Field(default_factory=list)

    @field_validator("include_patterns", "exclude_patterns")
    @classmethod
    def normalize_patterns(cls, value: list[str]) -> list[str]:
        return _normalize_str_list(value)


class HealthProbeUpdate(BaseModel):
    enabled: bool | None = None
    interval_minutes: int | None = Field(default=None, ge=10, le=1440)
    model: str | None = None
    effort: Literal["none", "low", "medium", "high", "xhigh", "max"] | None = None
    confirmation_effort: Literal["medium", "high"] | None = None
    skip_free: bool | None = None
    enable_audio_probe: bool | None = None
    enable_candy_eval: bool | None = None
    audio_probe_url: str | None = None
    audio_probe_concurrency: int | None = Field(default=None, ge=1, le=10)
    candy_recovery_delay_sec: int | None = Field(default=None, ge=0, le=1800)
    degrade_action: Literal["model_isolate", "full_isolate"] | None = None
    degrade_fallback_priority: int | None = Field(default=None, ge=-1000, le=100000)
    degrade_fallback_weight: int | None = Field(default=None, ge=0, le=1000000)
    true_idle_initial_hours: float | None = Field(default=None, ge=1.0, le=720.0)
    true_idle_max_continuous_hours: float | None = Field(default=None, ge=12.0, le=720.0)
    low_priority_retest_hours: float | None = Field(default=None, ge=1.0, le=168.0)
    include_patterns: list[str] | None = None
    exclude_patterns: list[str] | None = None


class ModelRoutingRule(BaseModel):
    """Per-model exposure cap, selection priority, gates, and isolation rule."""

    id: str = ""
    model: str = "gpt-6.3-astra"
    enabled: bool = True
    exposure_mode: Literal["all", "percent", "count"] = "percent"
    exposure_percent: int = Field(default=30, ge=1, le=100)
    exposure_count: int = Field(default=5, ge=1, le=1000)
    min_accounts: int = Field(default=1, ge=0, le=1000)
    selection_strategy: Literal[
        "balanced_health", "cleanest_proxy", "oldest_first", "most_quota", "plan_tier"
    ] = "balanced_health"
    isolation_mode: Literal["shared_spillover", "dedicated_exclusive"] = "shared_spillover"
    exclusive_block_models: list[str] = Field(default_factory=list)
    require_audio_ok: bool = True
    require_candy_ok: bool = False
    min_account_age_days: int = Field(default=0, ge=0, le=3650)
    max_weekly_used_pct: int = Field(default=100, ge=10, le=100)
    max_five_hour_used_pct: int = Field(default=100, ge=10, le=100)
    min_proxy_cleanliness: int = Field(default=0, ge=0, le=100)
    tier_priority: int | None = Field(default=None, ge=-1000, le=100000)
    tier_weight: int | None = Field(default=None, ge=0, le=1000000)

    @field_validator("id", mode="before")
    @classmethod
    def ensure_id(cls, value: Any) -> str:
        text = str(value or "").strip()
        return text if text else f"mr_{uuid.uuid4().hex[:8]}"

    @field_validator("model")
    @classmethod
    def normalize_model(cls, value: str) -> str:
        return (value or "").strip() or "gpt-6.3-astra"

    @field_validator("exclusive_block_models")
    @classmethod
    def normalize_block_models(cls, value: list[str]) -> list[str]:
        return _normalize_str_list(value)


class ModelRoutingConfig(BaseModel):
    """Global config for fine-grained per-model routing rules."""

    enabled: bool = False
    sticky_hysteresis_bonus: float = Field(default=15.0, ge=0.0, le=100.0)
    rules: list[ModelRoutingRule] = Field(default_factory=list)


class ModelRoutingUpdate(BaseModel):
    enabled: bool | None = None
    sticky_hysteresis_bonus: float | None = Field(default=None, ge=0.0, le=100.0)
    rules: list[ModelRoutingRule] | None = None


class ProtectionPolicy(BaseModel):
    """Unified anti-ban protection and scheduling policy."""

    preset: ProtectionPresetName = "balanced"
    routing: RoutingPolicyConfig = Field(default_factory=RoutingPolicyConfig)
    quota_guard: QuotaGuardConfig = Field(default_factory=QuotaGuardConfig)
    overload_529: Overload529Config = Field(default_factory=Overload529Config)
    cooldown: CooldownConfig = Field(default_factory=CooldownConfig)
    health_probe: HealthProbeConfig = Field(default_factory=HealthProbeConfig)
    model_routing: ModelRoutingConfig = Field(default_factory=ModelRoutingConfig)
    notifications: NotificationConfig = Field(default_factory=NotificationConfig)


class ProtectionPolicyUpdate(BaseModel):
    preset: ProtectionPresetName | None = None
    routing: RoutingPolicyUpdate | None = None
    quota_guard: QuotaGuardUpdate | None = None
    overload_529: Overload529Update | None = None
    cooldown: CooldownUpdate | None = None
    health_probe: HealthProbeUpdate | None = None
    model_routing: ModelRoutingUpdate | None = None
    notifications: NotificationConfigUpdate | None = None


class DotBridgeConfig(BaseModel):
    """Optional ChatGPT Dot bridge settings (disabled by default globally and per account)."""

    enabled: bool = False
    bridge_url: str = "http://127.0.0.1:14326"
    model_prefix: str = "dot/"
    auto_failover: bool = True
    active_cpa_name: str | None = None
    last_synced_at: str | None = None
    last_error: str | None = None


class DotBridgeConfigUpdate(BaseModel):
    enabled: bool | None = None
    bridge_url: str | None = None
    model_prefix: str | None = None
    auto_failover: bool | None = None


class AccountDotToggleRequest(BaseModel):
    enabled: bool
    cpa_names: list[str] | None = None
    activate_now: bool = False


class DotBridgeApplyCpaRequest(BaseModel):
    cpa_config_path: str | None = None
    remove: bool = False
    models: list[str] | None = None


class DotEvalRequest(BaseModel):
    test_type: Literal["ping", "candy", "pelican"] = "candy"
    cpa_names: list[str] | None = None
    model: str = "gpt-6.3-astra"
    effort: str = "low"
    pelican_variant: Literal["original", "all-in-one"] = "original"


class ProtectionAccountRecord(BaseModel):
    """Unified per-account risk, quota, cooldown, 529, and health probe state."""

    cpa_name: str
    # 529 overload history
    hit_timestamps: list[float] = Field(default_factory=list)
    total_529_hits: int = 0
    last_529_at: str | None = None
    last_529_source: Literal["log", "credential_status", "manual"] | None = None
    last_529_excerpt: str | None = None
    last_seen_cred_error_sig: str | None = None
    # Auth validity (wham/usage)
    auth_status: Literal["ok", "requires_sign_in", "error", "unknown"] | None = None
    auth_message: str | None = None
    auth_checked_at: str | None = None
    # Quota soft-brake
    five_hour_used_pct: float | None = None
    five_hour_reset_at: str | None = None
    weekly_used_pct: float | None = None
    weekly_reset_at: str | None = None
    quota_updated_at: str | None = None
    quota_throttled: bool = False
    quota_throttle_reason: str | None = None
    quota_throttled_until: str | None = None
    last_seen_request_total: int | None = None
    # Cooldown quarantine
    cooldown_started_at: str | None = None
    cooldown_until: str | None = None
    cooldown_reason: str | None = None
    # Timed true idle (CPA credential disabled for duration; separate from low-priority cooldown)
    true_idle_started_at: str | None = None
    true_idle_until: str | None = None
    true_idle_reason: str | None = None
    true_idle_pre_disabled: bool = False
    true_idle_disable_applied: bool = False
    true_idle_disable_error: str | None = None
    true_idle_release_pending: bool = False
    true_idle_request_baseline: int | None = None
    true_idle_series_started_at: str | None = None
    true_idle_next_checkpoint_at: str | None = None
    true_idle_checkpoint_index: int = 0
    true_idle_health_managed: bool = False
    # Set when health-managed true idle hits the continuous cap; blocks re-entering true idle until recovery.
    health_managed_cap_reached_at: str | None = None
    health_confirmation_pending: bool = False
    health_last_probe_at: str | None = None
    # Health probes
    audio_status: AudioProbeStatus | None = None
    audio_http_status: int | None = None
    audio_message: str | None = None
    audio_checked_at: str | None = None
    candy_status: Literal["pass", "degraded", "inconclusive"] | None = None
    candy_message: str | None = None
    candy_checked_at: str | None = None
    health_verdict: HealthVerdict = "unknown"
    # Routing sync tracking
    fast_drain: bool = False
    dot_enabled: bool = False
    dot_candy_status: Literal["unknown", "correct", "wrong", "error"] = "unknown"
    dot_candy_answer: int | None = None
    dot_candy_model: str | None = None
    dot_candy_latency_ms: int | None = None
    dot_candy_checked_at: str | None = None
    dot_candy_snippet: str | None = None
    dot_pelican_status: Literal["unknown", "completed", "error"] = "unknown"
    dot_pelican_model: str | None = None
    dot_pelican_checked_at: str | None = None
    dot_pelican_markup: str | None = None
    dot_last_test_ok: bool | None = None
    dot_last_test_at: str | None = None
    dot_last_test_error: str | None = None
    managed_priority: int | None = None
    managed_weight: int | None = None
    isolated_models: list[str] = Field(default_factory=list)
    last_applied_at: str | None = None
    last_transition_at: str | None = None


class ProtectionEvent(BaseModel):
    timestamp: str = Field(default_factory=utc_now_iso)
    cpa_name: str | None = None
    category: ProtectionEventCategory
    kind: str
    message: str
    priority: int | None = None
    weight: int | None = None


class ProtectionState(BaseModel):
    schema_version: int = 2
    policy: ProtectionPolicy = Field(default_factory=ProtectionPolicy)
    last_log_timestamp: int | None = None
    logs_disabled: bool = False
    last_529_poll_at: str | None = None
    last_quota_sync_at: str | None = None
    last_health_run_at: str | None = None
    last_health_summary: str | None = None
    last_error: str | None = None
    accounts: dict[str, ProtectionAccountRecord] = Field(default_factory=dict)
    dot_bridge: DotBridgeConfig = Field(default_factory=DotBridgeConfig)
    model_rule_memberships: dict[str, list[str]] = Field(default_factory=dict)
    recent_events: list[ProtectionEvent] = Field(default_factory=list)


class ProtectionInspectRequest(BaseModel):
    mode: Literal["full", "audio_only", "candy_only"] = "full"
    cpa_names: list[str] | None = None


class ProtectionCooldownBatchRequest(BaseModel):
    cpa_names: list[str] = Field(min_length=1)
    hours: float = Field(ge=0.0, le=720.0)
    reason: str = "手动低优先"
    restore_routing: bool = True


class ProtectionTrueIdleBatchRequest(BaseModel):
    cpa_names: list[str] = Field(min_length=1)
    hours: float = Field(ge=0.0, le=720.0)
    reason: str = "手动真静置"
    restore_routing: bool = True


class ProtectionReset529Request(BaseModel):
    cpa_name: str | None = None


class AccountFastDrainRequest(BaseModel):
    enabled: bool
    cpa_names: list[str] | None = None


class TokenImportFileItem(BaseModel):
    filename: str = ""
    content: str = ""


class TokenImportPreviewRequest(BaseModel):
    text: str | None = None
    files: list[TokenImportFileItem] = Field(default_factory=list)


class TokenImportExecuteRequest(BaseModel):
    text: str | None = None
    files: list[TokenImportFileItem] = Field(default_factory=list)
    proxy_mode: Literal["auto_clean", "keep_json", "fixed", "none"] = "auto_clean"
    fixed_proxy_id: str | None = None
    enable_websockets: bool = True
    fast_drain: bool = False
    dot_enabled: bool = False
    skip_existing: bool = True


class SafetyApplyRequest(BaseModel):
    harden_cockpit: bool = True
    enable_websockets: bool = True
    write_cpa_config: bool = False
    cpa_config_path: str | None = None
