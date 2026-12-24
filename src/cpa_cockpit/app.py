"""FastAPI application, REST endpoints, admin auth, and WebSocket noVNC RFB bridge."""

from __future__ import annotations

import asyncio
import hmac
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .config import merge_settings_update, to_public_settings
from .cpa_client import CPAClientError
from .cpa_config_editor import (
    DEFAULT_SAFE_SIWC_IDENTIFIER,
    SIWC_IDENTIFIER_PRESETS,
    apply_cpa_dot_channel,
    apply_cpa_siwc_identifier,
    read_local_cpa_siwc_identifier,
    resolve_cpa_config_path,
)
from .credentials_vault import (
    fetch_email_verification_code,
    parse_credential_batch,
    summarize_vault_entry,
)
from .dot_bridge import DotBridgeError
from .models import (
    AccountBindRequest,
    AccountDotToggleRequest,
    AccountExcludedModelsRequest,
    AccountFastDrainRequest,
    AccountRoutingUpdateRequest,
    ClashYamlImportRequest,
    DotBridgeApplyCpaRequest,
    DotBridgeConfigUpdate,
    DotEvalRequest,
    EmailCodeFetchRequest,
    LocalClashImportRequest,
    LoginCallbackRequest,
    LoginConflictResolveRequest,
    LoginFocusRequest,
    LoginPasteRequest,
    LoginRotateFingerprintRequest,
    LoginStartRequest,
    NotificationTestRequest,
    ProtectionCooldownBatchRequest,
    ProtectionTrueIdleBatchRequest,
    ProtectionInspectRequest,
    ProtectionPolicyUpdate,
    ProtectionReset529Request,
    ProxyCreateRequest,
    ProxyRangeImportRequest,
    ProxyScoreBatchRequest,
    ProxyUpdateRequest,
    RotateFingerprintRequest,
    SafetyApplyRequest,
    SavedAccountCredential,
    SettingsUpdateRequest,
    TokenImportExecuteRequest,
    TokenImportPreviewRequest,
    TotpRequest,
    VaultImportRequest,
    VaultParseRequest,
    VaultPatchRequest,
    VaultTotpRotationCaptureRequest,
    VaultTotpRotationPendingRequest,
    VaultTotpRotationRecord,
    VaultTotpRotationStartRequest,
    VaultUpsertRequest,
)
from .proxies import (
    compute_proxy_occupancy,
    create_proxy_entry,
    discover_local_clash_configs,
    import_clash_yaml,
    import_local_clash_file,
    import_port_range,
    measure_proxy_latency,
    probe_proxies_batch,
    update_proxy_entry,
)
from .model_routing import build_model_routing_template
from .proxy_scoring import score_all_proxies, sync_proxy_account_ledger
from .session_manager import SessionError, SessionManager
from .storage import StateStore
from .totp import generate_totp
from .totp_rotation import (
    apply_rotation_confirm,
    normalize_pending_secret,
    resolve_capture_from_candidates,
    rotation_status_payload,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _extract_bearer_or_header(authorization: str | None, x_admin_token: str | None) -> str:
    if authorization:
        parts = authorization.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
    if x_admin_token:
        return x_admin_token.strip()
    return ""


def create_app(
    *,
    store: StateStore | None = None,
    session_manager: SessionManager | None = None,
) -> FastAPI:
    state_store = store or StateStore()
    manager = session_manager or SessionManager(state_store)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        manager.protection.start()
        manager.start_prewarm()
        try:
            yield
        finally:
            await manager.protection.stop()
            await manager.shutdown()

    app = FastAPI(title="CPA Cockpit", version="0.2.0", lifespan=lifespan)
    app.add_middleware(GZipMiddleware, minimum_size=512)

    @app.middleware("http")
    async def _static_cache_headers(request: Any, call_next: Any) -> Any:
        response = await call_next(request)
        if request.method in ("GET", "HEAD") and response.status_code in (200, 304):
            path = request.url.path
            if path.startswith("/vendor/novnc/") or path == "/favicon.svg":
                response.headers.setdefault("Cache-Control", "public, max-age=86400")
            elif path in ("/", "/app.js", "/protection.js", "/flowchart.js", "/dot.js", "/styles.css"):
                response.headers.setdefault("Cache-Control", "no-cache")
        return response

    app.state.store = state_store
    app.state.manager = manager

    @app.exception_handler(SessionError)
    async def _session_error_handler(_request: Any, exc: SessionError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": str(exc), "code": exc.code},
        )

    @app.exception_handler(CPAClientError)
    async def _cpa_error_handler(_request: Any, exc: CPAClientError) -> JSONResponse:
        return JSONResponse(
            status_code=502,
            content={"error": str(exc), "code": "cpa_error", "cpa_status": exc.status_code},
        )

    def require_admin(
        authorization: str | None = Header(default=None),
        x_admin_token: str | None = Header(default=None),
    ) -> None:
        expected = state_store.get_config().admin_token
        provided = _extract_bearer_or_header(authorization, x_admin_token)
        if not expected or not provided or not hmac.compare_digest(provided, expected):
            raise HTTPException(status_code=401, detail="Invalid or missing admin token")

    @app.get("/api/auth/status")
    async def auth_status(
        authorization: str | None = Header(default=None),
        x_admin_token: str | None = Header(default=None),
    ) -> dict[str, bool]:
        expected = state_store.get_config().admin_token
        provided = _extract_bearer_or_header(authorization, x_admin_token)
        ok = bool(expected and provided and hmac.compare_digest(provided, expected))
        return {"authenticated": ok}

    @app.get("/api/health", dependencies=[Depends(require_admin)])
    async def health() -> dict[str, Any]:
        env = manager.environment_health()
        cpa_status: dict[str, Any] = {"ok": False, "error": None}
        try:
            cpa_status = await manager.get_cpa_client().ping()
        except Exception as exc:
            cpa_status = {"ok": False, "error": str(exc)}
        return {
            "ok": True,
            "data_dir": str(state_store.data_dir),
            "cpa": cpa_status,
            "environment": env,
            "prewarm": manager.get_prewarm_status(),
            "active_login": manager.get_active_login_state(),
        }

    # ---- Settings ----

    @app.get("/api/settings", dependencies=[Depends(require_admin)])
    async def get_settings() -> Any:
        return to_public_settings(state_store.get_config())

    @app.put("/api/settings", dependencies=[Depends(require_admin)])
    async def put_settings(body: SettingsUpdateRequest) -> Any:
        cfg = state_store.get_config()
        updated = merge_settings_update(cfg, body)
        saved = await state_store.save_config(updated)
        return to_public_settings(saved)

    @app.post("/api/settings/test-cpa", dependencies=[Depends(require_admin)])
    async def test_cpa() -> dict[str, Any]:
        res = await manager.get_cpa_client().ping()
        creds = await manager.get_cpa_client().list_codex_credentials(include_proxy_url=False)
        return {"ok": True, "server_id": res.get("server_id"), "codex_count": len(creds)}

    @app.get("/api/settings/cpa-siwc-identifier", dependencies=[Depends(require_admin)])
    async def get_cpa_siwc_identifier() -> dict[str, Any]:
        path_info = resolve_cpa_config_path(state_store.get_config().cpa_config_path)
        current: dict[str, Any] = {
            "available": False,
            "identifier": None,
            "effective": "CLIProxyAPI",
            "is_default_cpa": True,
        }
        if path_info["exists"] and path_info["resolved_path"]:
            current = read_local_cpa_siwc_identifier(Path(path_info["resolved_path"]))
        return {
            **path_info,
            **current,
            "recommended_default": DEFAULT_SAFE_SIWC_IDENTIFIER,
            "presets": list(SIWC_IDENTIFIER_PRESETS),
        }

    @app.put("/api/settings/cpa-siwc-identifier", dependencies=[Depends(require_admin)])
    async def put_cpa_siwc_identifier(body: dict[str, Any]) -> dict[str, Any]:
        path_info = resolve_cpa_config_path(state_store.get_config().cpa_config_path)
        if not path_info["exists"] or not path_info["resolved_path"]:
            raise HTTPException(status_code=404, detail="未找到本地 CPA config.yaml，请先在上方填写配置文件路径")
        if not path_info["writable"]:
            raise HTTPException(status_code=403, detail=f"CPA 配置文件不可写：{path_info['resolved_path']}")
        try:
            return apply_cpa_siwc_identifier(
                path_info["resolved_path"],
                str(body.get("identifier") or ""),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # ---- Proxies ----

    @app.get("/api/proxies", dependencies=[Depends(require_admin)])
    async def list_proxies() -> dict[str, Any]:
        proxies = state_store.list_proxies()
        accounts = state_store.list_accounts()
        cpa_creds: list[dict[str, Any]] = []
        try:
            cpa_creds = await manager.get_cached_codex_credentials(include_proxy_url=True)
        except Exception:
            pass
        occ = compute_proxy_occupancy(proxies, accounts, cpa_creds)
        p_state = state_store.get_protection_state()
        proxies, ledger_changed = sync_proxy_account_ledger(proxies, occ, accounts, cpa_creds, p_state)
        if ledger_changed:
            await state_store.save_proxies(proxies)
        scores, recommended_id = score_all_proxies(proxies, occ)
        return {
            "proxies": [
                p.to_public(bound_accounts=occ.get(p.id, []), cleanliness=scores.get(p.id)).model_dump(mode="json")
                for p in proxies
            ],
            "recommended_proxy_id": recommended_id,
        }

    @app.get("/api/proxies/{proxy_id}/latency", dependencies=[Depends(require_admin)])
    async def api_proxy_latency(proxy_id: str) -> dict[str, Any]:
        proxy = state_store.get_proxy(proxy_id)
        if not proxy:
            raise HTTPException(status_code=404, detail="Proxy not found")
        cfg = state_store.get_config()
        target = cfg.openai_probe_url or cfg.probe_url or "https://auth.openai.com/"
        res = await measure_proxy_latency(proxy, target_url=target, timeout=6.0)
        return {"proxy_id": proxy_id, "label": proxy.label, **res}

    @app.post("/api/proxies", dependencies=[Depends(require_admin)])
    async def create_proxy(body: ProxyCreateRequest) -> dict[str, Any]:
        try:
            entry = create_proxy_entry(body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await state_store.upsert_proxy(entry)
        started = manager.schedule_auto_probe([entry.id])
        return {"proxy": entry.to_public().model_dump(mode="json"), "auto_probe_started": started}

    @app.post("/api/proxies/import-range", dependencies=[Depends(require_admin)])
    async def api_import_range(body: ProxyRangeImportRequest) -> dict[str, Any]:
        try:
            res = await import_port_range(state_store, body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        res["auto_probe_started"] = manager.schedule_auto_probe(res.get("added_ids") or [])
        return res

    @app.post("/api/proxies/import-clash", dependencies=[Depends(require_admin)])
    async def api_import_clash(body: ClashYamlImportRequest) -> dict[str, Any]:
        try:
            res = await import_clash_yaml(state_store, body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        res["auto_probe_started"] = manager.schedule_auto_probe(res.get("added_ids") or [])
        return res

    @app.get("/api/proxies/discover-clash", dependencies=[Depends(require_admin)])
    async def api_discover_clash() -> dict[str, Any]:
        return {"candidates": discover_local_clash_configs()}

    @app.post("/api/proxies/import-local-clash", dependencies=[Depends(require_admin)])
    async def api_import_local_clash(body: LocalClashImportRequest) -> dict[str, Any]:
        try:
            res = await import_local_clash_file(state_store, body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        res["auto_probe_started"] = manager.schedule_auto_probe(res.get("added_ids") or [])
        return res

    @app.put("/api/proxies/{proxy_id}", dependencies=[Depends(require_admin)])
    async def api_update_proxy(proxy_id: str, body: ProxyUpdateRequest) -> dict[str, Any]:
        existing = state_store.get_proxy(proxy_id)
        if not existing:
            raise HTTPException(status_code=404, detail="Proxy not found")
        try:
            updated = update_proxy_entry(existing, body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await state_store.upsert_proxy(updated)
        sync_res = await manager.sync_proxy_to_bound_accounts(proxy_id)
        return {
            "proxy": updated.to_public().model_dump(mode="json"),
            "cpa_sync": sync_res,
        }

    @app.delete("/api/proxies/{proxy_id}", dependencies=[Depends(require_admin)])
    async def api_delete_proxy(proxy_id: str) -> dict[str, Any]:
        bound = [a for a in state_store.list_accounts() if a.proxy_id == proxy_id]
        if bound:
            raise HTTPException(
                status_code=409,
                detail=f"Proxy is still bound to {', '.join(a.cpa_name for a in bound)}. Rebind them first.",
            )
        deleted = await state_store.delete_proxy(proxy_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Proxy not found")
        return {"deleted": True}

    @app.post("/api/proxies/probe", dependencies=[Depends(require_admin)])
    async def api_probe_proxies(body: dict[str, Any] | None = None) -> dict[str, Any]:
        proxy_ids = (body or {}).get("proxy_ids")
        if proxy_ids is not None and not isinstance(proxy_ids, list):
            raise HTTPException(status_code=400, detail="proxy_ids must be a list")
        updated = await probe_proxies_batch(state_store, proxy_ids=proxy_ids)
        return {"probed_count": len(updated)}

    @app.post("/api/proxies/score-batch", dependencies=[Depends(require_admin)])
    async def api_score_proxies_batch(body: ProxyScoreBatchRequest | None = None) -> dict[str, Any]:
        req = body or ProxyScoreBatchRequest()
        job = await manager.start_batch_proxy_score_job(
            proxy_ids=req.proxy_ids,
            only_unscored=req.only_unscored,
        )
        return {"job": job.model_dump(mode="json")}

    @app.post("/api/proxies/{proxy_id}/score", dependencies=[Depends(require_admin)])
    async def api_score_proxy(proxy_id: str) -> dict[str, Any]:
        job = await manager.start_proxy_score_job(proxy_id)
        return {"job": job.model_dump(mode="json")}

    @app.get("/api/jobs/{job_id}", dependencies=[Depends(require_admin)])
    async def api_get_job(job_id: str) -> dict[str, Any]:
        job = manager.get_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found")
        return {"job": job.model_dump(mode="json")}

    @app.post("/api/jobs/{job_id}/cancel", dependencies=[Depends(require_admin)])
    async def api_cancel_job(job_id: str) -> dict[str, Any]:
        job = await manager.cancel_job(job_id)
        return {"job": job.model_dump(mode="json")}

    # ---- Accounts ----

    @app.get("/api/accounts", dependencies=[Depends(require_admin)])
    async def api_list_accounts() -> dict[str, Any]:
        return await manager.list_merged_accounts()

    @app.post("/api/accounts/prune-missing", dependencies=[Depends(require_admin)])
    async def api_prune_missing_accounts() -> dict[str, Any]:
        return await manager.prune_missing_accounts()

    @app.post("/api/accounts/{cpa_name}/bind", dependencies=[Depends(require_admin)])
    async def api_bind_account(cpa_name: str, body: AccountBindRequest) -> dict[str, Any]:
        rec = await manager.bind_account_proxy(cpa_name, body)
        return {"account": rec.model_dump(mode="json")}

    @app.post("/api/accounts/{account_key}/rotate-fingerprint", dependencies=[Depends(require_admin)])
    async def api_rotate_fingerprint(account_key: str, body: RotateFingerprintRequest) -> dict[str, Any]:
        return await manager.rotate_fingerprint(
            account_key,
            os_family=body.os_family,
            confirm=body.confirm,
        )

    @app.post("/api/accounts/{account_key}/identity-check", dependencies=[Depends(require_admin)])
    async def api_identity_check(account_key: str) -> dict[str, Any]:
        job = await manager.start_identity_check_job(account_key)
        return {"job": job.model_dump(mode="json")}

    @app.delete("/api/accounts/{account_key}", dependencies=[Depends(require_admin)])
    async def api_delete_local_isolation(
        account_key: str,
        permanent: bool = Query(default=False),
    ) -> dict[str, Any]:
        deleted = await state_store.delete_account(account_key, permanent=permanent)
        if not deleted:
            raise HTTPException(status_code=404, detail="Account isolation record not found")
        return {"deleted": True, "permanent": permanent, "trashed": not permanent}

    @app.get("/api/accounts/trash", dependencies=[Depends(require_admin)])
    async def api_list_trash() -> dict[str, Any]:
        return {"items": state_store.list_trashed_accounts()}

    @app.post("/api/accounts/trash/{account_key}/restore", dependencies=[Depends(require_admin)])
    async def api_restore_trash(account_key: str) -> dict[str, Any]:
        ok = await state_store.restore_account_from_trash(account_key)
        if not ok:
            raise HTTPException(status_code=404, detail="Trash entry not found or account already exists")
        return {"restored": True, "account_key": account_key}

    @app.get("/api/accounts/tags", dependencies=[Depends(require_admin)])
    async def api_get_tags() -> dict[str, Any]:
        tags = await manager.account_tags.get_all()
        return {"tags": tags, "defaults": manager.account_tags.list_defaults()}

    @app.put("/api/accounts/{cpa_name}/tags", dependencies=[Depends(require_admin)])
    async def api_set_tags(cpa_name: str, body: dict[str, Any]) -> dict[str, Any]:
        raw = body.get("tags") or []
        if not isinstance(raw, list):
            raise HTTPException(status_code=400, detail="tags must be a list")
        saved = await manager.account_tags.set_tags(cpa_name, [str(t) for t in raw])
        return {"cpa_name": cpa_name, "tags": saved}

    @app.get("/api/models/codex", dependencies=[Depends(require_admin)])
    async def api_list_codex_models() -> dict[str, Any]:
        models = await manager.get_cpa_client().list_codex_models()
        return {"models": models}

    @app.post("/api/accounts/{cpa_name}/excluded-models", dependencies=[Depends(require_admin)])
    async def api_account_excluded_models(
        cpa_name: str,
        body: AccountExcludedModelsRequest,
    ) -> dict[str, Any]:
        clean = [str(m).strip() for m in (body.excluded_models or []) if str(m).strip()]
        dedup = list(dict.fromkeys(clean))
        await manager.get_cpa_client().patch_credential_excluded_models(cpa_name, dedup)
        manager.invalidate_cpa_cache()
        return {"ok": True, "cpa_name": cpa_name, "excluded_models": dedup}

    @app.post("/api/accounts/dot-batch", dependencies=[Depends(require_admin)])
    async def api_accounts_dot_batch(body: AccountDotToggleRequest) -> dict[str, Any]:
        names = [str(n) for n in (body.cpa_names or []) if str(n).strip()]
        if not names:
            raise HTTPException(status_code=400, detail="cpa_names is required")
        snap = await manager.protection.set_account_dot_enabled(names, body.enabled)
        if not body.enabled:
            cfg = manager.protection.get_dot_bridge_config()
            if cfg.active_cpa_name and cfg.active_cpa_name in set(names):
                await manager.disconnect_dot_bridge()
        return {"ok": True, "enabled": body.enabled, "count": len(names), "protection": snap}

    @app.post("/api/accounts/{cpa_name}/dot", dependencies=[Depends(require_admin)])
    async def api_account_dot(cpa_name: str, body: AccountDotToggleRequest) -> dict[str, Any]:
        snap = await manager.protection.set_account_dot_enabled([cpa_name], body.enabled)
        dot_status = None
        cfg = manager.protection.get_dot_bridge_config()
        if body.enabled and body.activate_now and cfg.enabled:
            dot_status = await manager.sync_dot_bridge_account(cpa_name)
        elif not body.enabled and cfg.active_cpa_name == cpa_name:
            await manager.disconnect_dot_bridge()
        return {"ok": True, "cpa_name": cpa_name, "enabled": body.enabled, "protection": snap, "dot_bridge": dot_status}

    @app.get("/api/dot-bridge/status", dependencies=[Depends(require_admin)])
    async def api_dot_bridge_status() -> dict[str, Any]:
        return await manager.get_dot_bridge_status()

    @app.put("/api/dot-bridge/config", dependencies=[Depends(require_admin)])
    async def api_dot_bridge_config(body: DotBridgeConfigUpdate) -> dict[str, Any]:
        await manager.protection.update_dot_bridge_config(body)
        if body.enabled is False:
            await manager.disconnect_dot_bridge()
        return await manager.get_dot_bridge_status()

    @app.post("/api/dot-bridge/sync", dependencies=[Depends(require_admin)])
    async def api_dot_bridge_sync(body: dict[str, Any] | None = None) -> dict[str, Any]:
        name = str(body.get("cpa_name") or "").strip() if isinstance(body, dict) else ""
        return await manager.sync_dot_bridge_account(name or None)

    @app.post("/api/dot-bridge/refresh-models", dependencies=[Depends(require_admin)])
    async def api_dot_bridge_refresh_models() -> dict[str, Any]:
        client = manager._get_dot_bridge_client()
        try:
            await client.refresh_models()
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return await manager.get_dot_bridge_status()

    @app.post("/api/dot-bridge/test", dependencies=[Depends(require_admin)])
    async def api_dot_bridge_test(body: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = body if isinstance(body, dict) else {}
        model = str(payload.get("model") or "").strip() or None
        effort = str(payload.get("effort") or "low").strip() or "low"
        prompt = str(payload.get("prompt") or "").strip() or None
        try:
            return await manager.test_dot_bridge(model=model, effort=effort, prompt=prompt)
        except DotBridgeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.post("/api/dot-bridge/eval", dependencies=[Depends(require_admin)])
    async def api_dot_bridge_eval(body: DotEvalRequest) -> dict[str, Any]:
        return await manager.run_dot_bridge_eval(body)

    @app.get("/api/dot-bridge/pelican/{cpa_name}", dependencies=[Depends(require_admin)])
    async def api_dot_bridge_pelican(cpa_name: str) -> dict[str, Any]:
        st = state_store.get_protection_state()
        rec = st.accounts.get(cpa_name)
        if rec is None or not rec.dot_pelican_markup:
            raise HTTPException(status_code=404, detail="该账号暂无 Dot 鹈鹕绘图记录")
        return {
            "cpa_name": cpa_name,
            "markup": rec.dot_pelican_markup,
            "model": rec.dot_pelican_model,
            "checked_at": rec.dot_pelican_checked_at,
        }

    @app.post("/api/dot-bridge/apply-cpa", dependencies=[Depends(require_admin)])
    async def api_dot_bridge_apply_cpa(body: DotBridgeApplyCpaRequest) -> dict[str, Any]:
        cfg = state_store.get_config()
        p_info = resolve_cpa_config_path(body.cpa_config_path or cfg.cpa_config_path)
        if not p_info.get("exists") or not p_info.get("resolved_path"):
            raise HTTPException(status_code=404, detail="找不到 CPA config.yaml，请先在系统设置配置路径")
        dot_cfg = manager.protection.get_dot_bridge_config()
        api_key = ""
        models = list(body.models or [])
        if not body.remove:
            try:
                live = await manager._get_dot_bridge_client(dot_cfg.bridge_url).get_state()
                api_key = str(live.get("api_key") or "")
                if not models:
                    models = list(live.get("models") or [])
            except Exception as exc:
                raise HTTPException(status_code=502, detail=f"读取 Dot 桥接服务密钥失败：{exc}") from exc
        try:
            return apply_cpa_dot_channel(
                p_info["resolved_path"],
                bridge_url=dot_cfg.bridge_url,
                api_key=api_key,
                models=models,
                model_prefix=dot_cfg.model_prefix,
                remove=body.remove,
            )
        except (ValueError, FileNotFoundError, PermissionError, OSError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/accounts/import-tokens/preview", dependencies=[Depends(require_admin)])
    async def api_accounts_import_tokens_preview(body: TokenImportPreviewRequest) -> dict[str, Any]:
        return await manager.preview_token_import(body)

    @app.post("/api/accounts/import-tokens", dependencies=[Depends(require_admin)])
    async def api_accounts_import_tokens(body: TokenImportExecuteRequest) -> dict[str, Any]:
        return await manager.execute_token_import(body)

    @app.post("/api/accounts/fast-drain-batch", dependencies=[Depends(require_admin)])
    async def api_accounts_fast_drain_batch(body: AccountFastDrainRequest) -> dict[str, Any]:
        names = [str(n) for n in (body.cpa_names or []) if str(n).strip()]
        if not names:
            raise HTTPException(status_code=400, detail="cpa_names is required")
        snap = await manager.protection.set_fast_drain(names, body.enabled)
        manager.invalidate_cpa_cache()
        return {"ok": True, "enabled": body.enabled, "count": len(names), "protection": snap}

    @app.post("/api/accounts/{cpa_name}/fast-drain", dependencies=[Depends(require_admin)])
    async def api_account_fast_drain(cpa_name: str, body: AccountFastDrainRequest) -> dict[str, Any]:
        snap = await manager.protection.set_fast_drain([cpa_name], body.enabled)
        manager.invalidate_cpa_cache()
        return {"ok": True, "cpa_name": cpa_name, "enabled": body.enabled, "protection": snap}

    @app.post("/api/accounts/{cpa_name}/routing", dependencies=[Depends(require_admin)])
    async def api_set_account_routing(cpa_name: str, body: AccountRoutingUpdateRequest) -> dict[str, Any]:
        res = await manager.protection.set_account_routing(cpa_name, body)
        manager.invalidate_cpa_cache()
        return res

    @app.post("/api/accounts/{cpa_name}/clear-affinity", dependencies=[Depends(require_admin)])
    async def api_clear_account_affinity(cpa_name: str) -> dict[str, Any]:
        return await manager.get_cpa_client().clear_session_affinity(cpa_name)

    @app.get("/api/accounts/{cpa_name}/siwc-status", dependencies=[Depends(require_admin)])
    async def api_account_siwc_status(cpa_name: str) -> dict[str, Any]:
        return await manager.get_cpa_client().get_siwc_status(cpa_name)

    # ---- Unified Protection Center v2 (Single Arbiter) ----

    @app.get("/api/protection", dependencies=[Depends(require_admin)])
    async def api_get_protection() -> dict[str, Any]:
        return manager.protection.get_snapshot()

    @app.put("/api/protection/policy", dependencies=[Depends(require_admin)])
    async def api_update_protection_policy(body: ProtectionPolicyUpdate) -> dict[str, Any]:
        return await manager.protection.update_policy(body)

    @app.post("/api/protection/simulate", dependencies=[Depends(require_admin)])
    async def api_protection_simulate(body: ProtectionPolicyUpdate | None = None) -> dict[str, Any]:
        cpa_creds: list[dict[str, Any]] = []
        try:
            cpa_creds = await manager.get_cached_codex_credentials(include_proxy_url=True)
        except Exception:
            cpa_creds = []
        local_accounts = state_store.list_accounts()
        local_created_map = {a.cpa_name: a.created_at for a in local_accounts}
        proxy_scores = manager.build_proxy_score_map(cpa_creds, local_accounts=local_accounts)
        return await manager.protection.simulate_policy(
            body,
            creds=cpa_creds if cpa_creds else None,
            proxy_scores=proxy_scores,
            local_created_map=local_created_map,
        )

    @app.post("/api/protection/model-routing/apply", dependencies=[Depends(require_admin)])
    async def api_protection_model_routing_apply() -> dict[str, Any]:
        cpa_creds = await manager.get_cached_codex_credentials(include_proxy_url=True)
        local_accounts = state_store.list_accounts()
        local_created_map = {a.cpa_name: a.created_at for a in local_accounts}
        proxy_scores = manager.build_proxy_score_map(cpa_creds, local_accounts=local_accounts)
        res = await manager.protection.reconcile_model_routing(
            creds=cpa_creds,
            proxy_scores=proxy_scores,
            local_created_map=local_created_map,
        )
        manager.invalidate_cpa_cache()
        return res

    @app.get("/api/protection/model-routing/template/{template_name}", dependencies=[Depends(require_admin)])
    async def api_protection_model_routing_template(template_name: str) -> dict[str, Any]:
        models: list[str] | None = None
        try:
            models = await manager.get_cpa_client().list_codex_models()
        except Exception:
            models = None
        try:
            tpl = build_model_routing_template(template_name, available_models=models)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return tpl.model_dump(mode="json")

    @app.post("/api/protection/preset/{preset_name}", dependencies=[Depends(require_admin)])
    async def api_apply_protection_preset(preset_name: str) -> dict[str, Any]:
        try:
            return await manager.protection.apply_preset(preset_name)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/protection/sync-quotas", dependencies=[Depends(require_admin)])
    async def api_protection_sync_quotas(body: dict[str, Any] | None = None) -> dict[str, Any]:
        names = None
        if isinstance(body, dict) and isinstance(body.get("cpa_names"), list):
            names = [str(n) for n in body["cpa_names"] if n]
        local_created_map = {a.cpa_name: a.created_at for a in state_store.list_accounts()}
        res = await manager.protection.sync_quotas(cpa_names=names, local_created_map=local_created_map)
        manager.invalidate_cpa_cache()
        return res

    @app.post("/api/protection/scan-529", dependencies=[Depends(require_admin)])
    async def api_protection_scan_529() -> dict[str, Any]:
        res = await manager.protection.scan_529_once()
        manager.invalidate_cpa_cache()
        return res

    @app.post("/api/protection/reset-529", dependencies=[Depends(require_admin)])
    async def api_protection_reset_529(body: ProtectionReset529Request | None = None) -> dict[str, Any]:
        target = body.cpa_name if body else None
        res = await manager.protection.reset_529(cpa_name=target)
        manager.invalidate_cpa_cache()
        return res

    @app.post("/api/protection/inspect", dependencies=[Depends(require_admin)])
    async def api_protection_inspect(
        body: ProtectionInspectRequest | None = None,
        sync: bool = Query(default=False),
    ) -> dict[str, Any]:
        req = body or ProtectionInspectRequest()
        if sync:
            return await manager.protection.run_health_inspection(cpa_names=req.cpa_names, mode=req.mode)
        started = manager.protection.trigger_health_inspection(cpa_names=req.cpa_names, mode=req.mode)
        if not started:
            raise HTTPException(status_code=409, detail="健康巡检正在运行中，请稍候")
        return {"started": True, "protection": manager.protection.get_snapshot()}

    @app.post("/api/protection/cooldown", dependencies=[Depends(require_admin)])
    async def api_protection_cooldown(body: ProtectionCooldownBatchRequest) -> dict[str, Any]:
        res = await manager.protection.set_cooldown_batch(
            body.cpa_names,
            hours=body.hours,
            reason=body.reason,
            restore_routing=body.restore_routing,
        )
        manager.invalidate_cpa_cache()
        return res

    @app.post("/api/protection/true-idle", dependencies=[Depends(require_admin)])
    async def api_protection_true_idle(body: ProtectionTrueIdleBatchRequest) -> dict[str, Any]:
        res = await manager.protection.set_true_idle_batch(
            body.cpa_names,
            hours=body.hours,
            reason=body.reason,
            restore_routing=body.restore_routing,
        )
        manager.invalidate_cpa_cache()
        return res

    @app.post("/api/protection/test-notification", dependencies=[Depends(require_admin)])
    async def api_protection_test_notification(body: NotificationTestRequest | None = None) -> dict[str, Any]:
        req = body or NotificationTestRequest()
        return await manager.protection.test_notification(req.title, req.message, overrides=req)

    @app.get("/api/protection/safety-audit", dependencies=[Depends(require_admin)])
    async def api_protection_safety_audit() -> dict[str, Any]:
        return await manager.get_safety_audit()

    @app.post("/api/protection/safety-apply", dependencies=[Depends(require_admin)])
    async def api_protection_safety_apply(body: SafetyApplyRequest | None = None) -> dict[str, Any]:
        req = body or SafetyApplyRequest()
        try:
            return await manager.apply_safety_hardening(req)
        except (FileNotFoundError, ValueError, PermissionError, OSError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ---- Native Self-Contained Codex Eval (Zero External Plugin Dependency) ----

    @app.get("/api/eval/state", dependencies=[Depends(require_admin)])
    async def api_native_eval_state() -> dict[str, Any]:
        creds: list[dict[str, Any]] = []
        cpa_error: str | None = None
        try:
            creds = await manager.get_cpa_client().list_codex_credentials(include_proxy_url=False)
        except Exception as exc:
            cpa_error = str(exc)
        summaries = manager.native_eval.get_all_summaries(creds)
        p_snap = manager.protection.get_snapshot()
        p_accounts = p_snap.get("accounts") or {}
        rows: list[dict[str, Any]] = []
        cred_by_name = {str(c.get("name")): c for c in creds if c.get("name")}
        for name, ev in summaries["accounts"].items():
            cred = cred_by_name.get(name, {})
            pm = p_accounts.get(name, {})
            pending = manager.native_eval.pending_manual_summary(name)
            rows.append(
                {
                    "cpa_name": name,
                    "email": cred.get("email"),
                    "plan_type": cred.get("plan_type"),
                    "priority": cred.get("priority") if cred.get("priority") is not None else 0,
                    "weight": cred.get("weight") if cred.get("weight") is not None else 1,
                    "disabled": bool(cred.get("disabled")),
                    "unavailable": bool(cred.get("unavailable")),
                    "missing_in_cpa": name not in cred_by_name and not cpa_error,
                    "hits_529_window": pm.get("hits_529_window", 0),
                    "routing_locked": pm.get("locked", False),
                    "in_cooldown": pm.get("in_cooldown", False),
                    "protection_state": pm.get("protection_state", "healthy"),
                    "policy_audio_status": pm.get("audio_status"),
                    "policy_audio_message": pm.get("audio_message"),
                    "policy_candy_status": pm.get("candy_status"),
                    "audio_status": (ev["audio"][-1].get("status") if ev["audio"] else None),
                    "audio_message": (ev["audio"][-1].get("message") if ev["audio"] else None),
                    "health_verdict": pm.get("health_verdict", "unknown"),
                    "manual_eval_pending": pending,
                    "running": ev["running"],
                    "candies": ev["candies"],
                    "pelicans": ev["pelicans"],
                    "audio": ev["audio"],
                    "siwc": ev["siwc"],
                }
            )
        return {
            "builtin": True,
            "running_count": summaries["running_count"],
            "cpa_error": cpa_error,
            "accounts": rows,
            "compare_sessions": manager.native_eval.list_compare_sessions(),
            "bank_questions": manager.detection.list_questions(),
        }

    @app.post("/api/eval/compare", dependencies=[Depends(require_admin)])
    async def api_eval_compare(body: dict[str, Any]) -> dict[str, Any]:
        names = body.get("cpa_names") or []
        if not isinstance(names, list) or not names:
            raise HTTPException(status_code=400, detail="cpa_names required")
        qid = str(body.get("question_id") or "candy_classic")
        model = str(body.get("model") or "gpt-6.3-astra")
        effort = str(body.get("effort") or "low")
        creds = await manager.get_cpa_client().list_codex_credentials(include_proxy_url=False)
        by_name = {str(c.get("name")): c for c in creds if c.get("name")}
        selected = [by_name[n] for n in names if n in by_name]
        if not selected:
            raise HTTPException(status_code=400, detail="No matching credentials")
        return await manager.detection.compare_accounts(
            selected,
            question_id=qid,
            model=model,
            effort=effort,
        )

    @app.post("/api/protection/adopt-observation", dependencies=[Depends(require_admin)])
    async def api_adopt_observation(body: dict[str, Any]) -> dict[str, Any]:
        try:
            return await manager.policy_adoption.adopt_observation(
                cpa_name=str(body.get("cpa_name") or ""),
                kind=str(body.get("kind") or ""),
                record_id=str(body.get("record_id") or ""),
                apply_routing=bool(body.get("apply_routing", True)),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/eval/bank", dependencies=[Depends(require_admin)])
    async def api_eval_bank() -> dict[str, Any]:
        return {"questions": manager.detection.list_questions()}

    @app.post("/api/eval/attest", dependencies=[Depends(require_admin)])
    async def api_eval_attest(body: dict[str, Any]) -> dict[str, Any]:
        cfg = state_store.get_config()
        if not getattr(cfg, "enable_model_attestation", False):
            raise HTTPException(status_code=403, detail="模型 attest 未开启（仅展示、默认关闭）")
        name = str(body.get("cpa_name") or "")
        creds = await manager.get_cpa_client().list_codex_credentials(include_proxy_url=False)
        cred = next((c for c in creds if c.get("name") == name), None)
        if cred is None:
            raise HTTPException(status_code=404, detail="Credential not found")
        obs = await manager.detection.run_attestation(
            cred,
            model_a=str(body.get("model_a") or body.get("model") or "gpt-6.3-astra"),
            model_b=str(body.get("model_b") or body.get("model") or "gpt-6.3-astra"),
            effort=str(body.get("effort") or "low"),
        )
        return {"observation": obs.to_eval_record()}

    @app.post("/api/eval/run", dependencies=[Depends(require_admin)])
    async def api_native_eval_run(body: dict[str, Any]) -> dict[str, Any]:
        kind = str(body.get("kind") or "candy").strip().lower()
        if kind not in ("candy", "pelican", "audio", "siwc"):
            raise HTTPException(status_code=400, detail=f"Unsupported eval kind: {kind}")
        return await manager.native_eval.start_batch(
            kind=kind,
            cpa_names=body.get("cpa_names") or None,
            run_all=bool(body.get("all", False)),
            model=str(body.get("model") or "gpt-6.3-astra").strip(),
            effort=str(body.get("effort") or "low").strip(),
            runs=int(body.get("runs") or 1),
            variant=str(body.get("variant") or "original").strip(),
            concurrency=int(body.get("concurrency") or 3),
        )

    @app.post("/api/eval/cancel", dependencies=[Depends(require_admin)])
    async def api_native_eval_cancel(body: dict[str, Any] | None = None) -> dict[str, Any]:
        names = (body or {}).get("cpa_names") or None
        return await manager.native_eval.cancel(names)

    @app.delete("/api/eval/records/{scope}", dependencies=[Depends(require_admin)])
    async def api_native_eval_clear(scope: str) -> dict[str, Any]:
        if scope not in ("all", "candy", "pelican", "audio", "siwc"):
            raise HTTPException(status_code=400, detail=f"Unsupported record scope: {scope}")
        return await manager.native_eval.clear_records(scope)

    @app.get("/api/eval/record/{kind}", dependencies=[Depends(require_admin)])
    async def api_native_eval_record(
        kind: str,
        cpa_name: str = Query(...),
        id: str = Query(...),
    ) -> dict[str, Any]:
        rec = manager.native_eval.get_record_detail(cpa_name, kind, id)
        if not rec:
            raise HTTPException(status_code=404, detail="Eval record not found")
        return rec

    # ---- Login Sessions ----

    @app.post("/api/accounts/enable-websockets", dependencies=[Depends(require_admin)])
    async def api_accounts_enable_websockets(body: dict[str, Any] | None = None) -> dict[str, Any]:
        names = None
        if isinstance(body, dict) and isinstance(body.get("cpa_names"), list):
            names = [str(n) for n in body["cpa_names"] if n]
        return await manager.enable_websockets_batch(cpa_names=names)

    @app.post("/api/login/start", dependencies=[Depends(require_admin)])
    async def api_login_start(body: LoginStartRequest) -> dict[str, Any]:
        session = await manager.start_login(
            mode=body.mode,
            proxy_id=body.proxy_id,
            cpa_name=body.cpa_name,
            os_family=body.os_family,
            force_shared_proxy=body.force_shared_proxy,
            replace_active=body.replace_active,
            fast_drain=body.fast_drain,
        )
        return {"session": session.model_dump(mode="json")}

    @app.get("/api/login/active", dependencies=[Depends(require_admin)])
    async def api_login_active() -> dict[str, Any]:
        state = manager.get_active_login_state()
        return {"session": state.model_dump(mode="json") if state else None}

    @app.get("/api/login/{session_id}", dependencies=[Depends(require_admin)])
    async def api_login_get(session_id: str) -> dict[str, Any]:
        state = manager.get_session_state(session_id)
        if not state:
            raise HTTPException(status_code=404, detail="Session not found")
        return {"session": state.model_dump(mode="json")}

    @app.post("/api/login/{session_id}/paste", dependencies=[Depends(require_admin)])
    async def api_login_paste(session_id: str, body: LoginPasteRequest) -> dict[str, Any]:
        await manager.send_worker_command(
            session_id,
            {"cmd": "paste_text", "text": body.text, "press_enter": body.press_enter},
        )
        return {"ok": True}

    @app.post("/api/tools/totp", dependencies=[Depends(require_admin)])
    async def api_tools_totp(body: TotpRequest) -> dict[str, Any]:
        try:
            return generate_totp(body.secret)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/login/{session_id}/focus", dependencies=[Depends(require_admin)])
    async def api_login_focus(session_id: str, body: LoginFocusRequest) -> dict[str, Any]:
        await manager.send_worker_command(session_id, {"cmd": "focus_page", "index": body.index})
        return {"ok": True}

    @app.post("/api/login/{session_id}/callback", dependencies=[Depends(require_admin)])
    async def api_login_callback(session_id: str, body: LoginCallbackRequest) -> dict[str, Any]:
        state = await manager.complete_oauth_callback(session_id, body.redirect_url)
        return {"session": state.model_dump(mode="json")}

    @app.post("/api/login/{session_id}/resolve-conflict", dependencies=[Depends(require_admin)])
    async def api_login_resolve_conflict(session_id: str, body: LoginConflictResolveRequest) -> dict[str, Any]:
        state = await manager.resolve_conflict(session_id, body.resolution)
        return {"session": state.model_dump(mode="json")}

    @app.post("/api/login/{session_id}/rotate-fingerprint", dependencies=[Depends(require_admin)])
    async def api_login_rotate_fingerprint(
        session_id: str,
        body: LoginRotateFingerprintRequest | None = None,
    ) -> dict[str, Any]:
        state = await manager.rotate_active_login_fingerprint(
            session_id,
            os_family=body.os_family if body else None,
        )
        return {"session": state.model_dump(mode="json")}

    @app.post("/api/login/{session_id}/cancel", dependencies=[Depends(require_admin)])
    async def api_login_cancel(session_id: str) -> dict[str, Any]:
        state = await manager.cancel_login(session_id)
        return {"session": state.model_dump(mode="json")}

    # ---- Account Credential Vault (aaa----bbb----ccc----ddd) ----

    @app.get("/api/vault", dependencies=[Depends(require_admin)])
    async def api_list_vault() -> dict[str, Any]:
        entries = state_store.list_vault_entries()
        rotations = state_store.list_totp_rotations()
        summaries = []
        for e in entries:
            rot = rotations.get(e.email.strip().lower())
            summaries.append(
                summarize_vault_entry(
                    e,
                    totp_rotation_active=rot is not None,
                    totp_rotation_has_pending=bool(rot and rot.pending_new_secret),
                )
            )
        return {"entries": summaries}

    @app.get("/api/vault/{email}", dependencies=[Depends(require_admin)])
    async def api_get_vault_entry(email: str) -> dict[str, Any]:
        entry = state_store.get_vault_entry(email)
        if not entry:
            raise HTTPException(status_code=404, detail="Vault entry not found")
        rot = state_store.get_totp_rotation(email)
        return {
            "entry": entry.model_dump(mode="json"),
            "totp_rotation": rotation_status_payload(rot, include_pending_secret=True),
        }

    @app.post("/api/vault/parse", dependencies=[Depends(require_admin)])
    async def api_parse_vault(body: VaultParseRequest) -> dict[str, Any]:
        parsed = parse_credential_batch(body.text)
        return {
            "entries": [e.model_dump(mode="json") for e in parsed["entries"]],
            "errors": parsed["errors"],
        }

    @app.post("/api/vault/import", dependencies=[Depends(require_admin)])
    async def api_import_vault(body: VaultImportRequest) -> dict[str, Any]:
        parsed = parse_credential_batch(body.text)
        if not parsed["entries"]:
            err_msg = parsed["errors"][0]["error"] if parsed["errors"] else "未解析到有效凭据（已跳过无法识别或缺少邮箱的行）"
            raise HTTPException(status_code=400, detail=err_msg)
        saved = await state_store.upsert_vault_entries(parsed["entries"])
        return {
            "imported_count": len(saved),
            "skipped_count": parsed["skipped_count"],
            "emails": [e.email for e in saved],
            "errors": parsed["errors"],
        }

    @app.put("/api/vault/{email}", dependencies=[Depends(require_admin)])
    async def api_upsert_vault_entry(email: str, body: VaultUpsertRequest) -> dict[str, Any]:
        target_email = (body.email or email).strip()
        entry = SavedAccountCredential(
            email=target_email,
            password=body.password,
            totp_secret=body.totp_secret.strip(),
            email_code_url=body.email_code_url.strip(),
            note=body.note.strip(),
        )
        saved = await state_store.upsert_vault_entries([entry])
        return {"entry": saved[0].model_dump(mode="json")}

    @app.patch("/api/vault/{email}", dependencies=[Depends(require_admin)])
    async def api_patch_vault_entry(email: str, body: VaultPatchRequest) -> dict[str, Any]:
        target_email = (email or "").strip()
        existing = state_store.get_vault_entry(target_email)
        cur_pass = existing.password if existing else ""
        cur_totp = existing.totp_secret if existing else ""
        cur_url = existing.email_code_url if existing else ""
        cur_note = existing.note if existing else ""

        if body.clear_password:
            new_pass = ""
        elif body.password is not None and body.password != "":
            new_pass = body.password
        else:
            new_pass = cur_pass

        if body.clear_totp:
            new_totp = ""
        elif body.totp_secret is not None and body.totp_secret.strip() != "":
            new_totp = body.totp_secret.strip()
        else:
            new_totp = cur_totp

        if body.clear_email_code_url:
            new_url = ""
        elif body.email_code_url is not None:
            new_url = body.email_code_url.strip()
        else:
            new_url = cur_url

        new_note = body.note.strip() if body.note is not None else cur_note
        entry = SavedAccountCredential(
            email=existing.email if existing else target_email,
            password=new_pass,
            totp_secret=new_totp,
            email_code_url=new_url,
            note=new_note,
        )
        saved = await state_store.upsert_vault_entries([entry])
        return {"entry": saved[0].model_dump(mode="json"), "summary": summarize_vault_entry(saved[0])}

    @app.delete("/api/vault/{email}", dependencies=[Depends(require_admin)])
    async def api_delete_vault_entry(email: str) -> dict[str, Any]:
        deleted = await state_store.delete_vault_entry(email)
        if not deleted:
            raise HTTPException(status_code=404, detail="Vault entry not found")
        await state_store.clear_totp_rotation(email)
        return {"deleted": True}

    def _vault_email_key(email: str) -> str:
        key = (email or "").strip()
        if not key:
            raise HTTPException(status_code=400, detail="Invalid email")
        return key

    @app.get("/api/vault/{email}/totp-rotation", dependencies=[Depends(require_admin)])
    async def api_totp_rotation_status(email: str) -> dict[str, Any]:
        target = _vault_email_key(email)
        entry = state_store.get_vault_entry(target)
        if not entry:
            raise HTTPException(status_code=404, detail="Vault entry not found")
        rot = state_store.get_totp_rotation(target)
        return {"totp_rotation": rotation_status_payload(rot, include_pending_secret=True)}

    @app.post("/api/vault/{email}/totp-rotation/start", dependencies=[Depends(require_admin)])
    async def api_totp_rotation_start(email: str, body: VaultTotpRotationStartRequest | None = None) -> dict[str, Any]:
        target = _vault_email_key(email)
        entry = state_store.get_vault_entry(target)
        if not entry:
            raise HTTPException(status_code=404, detail="Vault entry not found")
        if not entry.totp_secret:
            raise HTTPException(status_code=400, detail="凭据库中尚无 2FA 密钥，无法开始更换流程")
        session_id = (body.session_id if body else None) or None
        if session_id:
            sess = manager.get_session_state(session_id)
            if not sess:
                raise HTTPException(status_code=404, detail="登录会话不存在")
        existing_rot = state_store.get_totp_rotation(target)
        if existing_rot:
            updates: dict[str, Any] = {}
            if session_id:
                updates["session_id"] = session_id
            record = existing_rot.model_copy(update=updates) if updates else existing_rot
        else:
            record = VaultTotpRotationRecord(
                email=entry.email,
                session_id=session_id,
                pending_new_secret="",
            )
        saved = await state_store.upsert_totp_rotation(record)
        return {"totp_rotation": rotation_status_payload(saved, include_pending_secret=True)}

    @app.put("/api/vault/{email}/totp-rotation/pending", dependencies=[Depends(require_admin)])
    async def api_totp_rotation_set_pending(email: str, body: VaultTotpRotationPendingRequest) -> dict[str, Any]:
        target = _vault_email_key(email)
        entry = state_store.get_vault_entry(target)
        if not entry:
            raise HTTPException(status_code=404, detail="Vault entry not found")
        rot = state_store.get_totp_rotation(target)
        if not rot:
            raise HTTPException(status_code=409, detail="尚未开始更换 2FA 流程")
        try:
            norm = normalize_pending_secret(body.secret)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        updated = await state_store.upsert_totp_rotation(
            rot.model_copy(update={"pending_new_secret": norm})
        )
        return {"totp_rotation": rotation_status_payload(updated, include_pending_secret=True)}

    @app.post("/api/vault/{email}/totp-rotation/pending-totp", dependencies=[Depends(require_admin)])
    async def api_totp_rotation_pending_totp(email: str) -> dict[str, Any]:
        target = _vault_email_key(email)
        rot = state_store.get_totp_rotation(target)
        if not rot or not rot.pending_new_secret:
            raise HTTPException(status_code=409, detail="没有待确认的新 2FA 密钥")
        try:
            return generate_totp(rot.pending_new_secret)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/vault/{email}/totp-rotation/capture-from-session", dependencies=[Depends(require_admin)])
    async def api_totp_rotation_capture(email: str, body: VaultTotpRotationCaptureRequest) -> dict[str, Any]:
        target = _vault_email_key(email)
        entry = state_store.get_vault_entry(target)
        if not entry:
            raise HTTPException(status_code=404, detail="Vault entry not found")
        rot = state_store.get_totp_rotation(target)
        if not rot:
            raise HTTPException(status_code=409, detail="尚未开始更换 2FA 流程")
        try:
            raw_candidates = await manager.extract_totp_candidates_from_session(body.session_id)
        except SessionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        outcome, chosen = resolve_capture_from_candidates(
            raw_candidates,
            current_vault_secret=entry.totp_secret,
        )
        if outcome == "ambiguous":
            return {
                "captured": False,
                "candidate_count": len(raw_candidates),
                "ambiguous": True,
                "totp_rotation": rotation_status_payload(rot, include_pending_secret=True),
                "message": "页面上发现多个可能的新 2FA 密钥，请手动粘贴其中一个",
            }
        if outcome != "saved" or not chosen:
            return {
                "captured": False,
                "candidate_count": len(raw_candidates),
                "totp_rotation": rotation_status_payload(rot, include_pending_secret=True),
                "message": "页面上未找到与当前不同的新 2FA 密钥，请手动粘贴",
            }
        updated = await state_store.upsert_totp_rotation(
            rot.model_copy(update={"pending_new_secret": chosen, "session_id": body.session_id})
        )
        return {
            "captured": True,
            "candidate_count": len(raw_candidates),
            "totp_rotation": rotation_status_payload(updated, include_pending_secret=True),
            "message": "已保存待确认的新 2FA 密钥",
        }

    @app.post("/api/vault/{email}/totp-rotation/confirm", dependencies=[Depends(require_admin)])
    async def api_totp_rotation_confirm(email: str) -> dict[str, Any]:
        target = _vault_email_key(email)
        entry = state_store.get_vault_entry(target)
        if not entry:
            raise HTTPException(status_code=404, detail="Vault entry not found")
        rot = state_store.get_totp_rotation(target)
        if not rot:
            raise HTTPException(status_code=409, detail="尚未开始更换 2FA 流程")
        try:
            new_entry = apply_rotation_confirm(entry, rot)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        saved = await state_store.upsert_vault_entries([new_entry])
        await state_store.clear_totp_rotation(target)
        return {
            "entry": saved[0].model_dump(mode="json"),
            "summary": summarize_vault_entry(saved[0]),
            "totp_rotation": rotation_status_payload(None),
        }

    @app.post("/api/vault/{email}/totp-rotation/cancel", dependencies=[Depends(require_admin)])
    async def api_totp_rotation_cancel(email: str) -> dict[str, Any]:
        target = _vault_email_key(email)
        entry = state_store.get_vault_entry(target)
        if not entry:
            raise HTTPException(status_code=404, detail="Vault entry not found")
        cleared = await state_store.clear_totp_rotation(target)
        if not cleared:
            raise HTTPException(status_code=409, detail="当前没有进行中的更换 2FA 流程")
        return {
            "cancelled": True,
            "entry": entry.model_dump(mode="json"),
            "totp_rotation": rotation_status_payload(None),
        }

    @app.post("/api/vault/fetch-email-code", dependencies=[Depends(require_admin)])
    async def api_fetch_email_code(body: EmailCodeFetchRequest) -> dict[str, Any]:
        proxy_url: str | None = None
        if body.proxy_id:
            px = state_store.get_proxy(body.proxy_id)
            if px:
                proxy_url = px.build_url(redact=False)
        try:
            return await fetch_email_verification_code(body.url, proxy_url=proxy_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"提取验证码失败: {exc}") from exc

    # ---- WebSocket VNC RFB Bridge ----

    @app.websocket("/ws/vnc/{session_id}")
    async def ws_vnc_bridge(
        websocket: WebSocket,
        session_id: str,
        token: str = Query(default=""),
    ) -> None:
        rt = manager.get_session_runtime(session_id)
        if (
            not rt
            or not rt.state.vnc_ws_token
            or not token
            or not hmac.compare_digest(token, rt.state.vnc_ws_token)
            or rt.vnc_port is None
            or rt.state.status not in ("starting", "awaiting_login", "callback_captured", "exchanging")
        ):
            await websocket.close(code=1008)
            return

        # Negotiate 'binary' subprotocol if offered by noVNC RFB client
        subproto = "binary" if "binary" in websocket.headers.get("sec-websocket-protocol", "") else None
        await websocket.accept(subprotocol=subproto)

        reader: asyncio.StreamReader | None = None
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", rt.vnc_port)

            async def ws_to_tcp() -> None:
                assert writer is not None
                try:
                    while True:
                        msg = await websocket.receive()
                        if msg.get("type") == "websocket.disconnect":
                            break
                        data = msg.get("bytes")
                        if data is None and msg.get("text") is not None:
                            data = msg["text"].encode("utf-8")
                        if data:
                            writer.write(data)
                            await writer.drain()
                except WebSocketDisconnect:
                    pass

            async def tcp_to_ws() -> None:
                assert reader is not None
                while True:
                    chunk = await reader.read(65536)
                    if not chunk:
                        break
                    await websocket.send_bytes(chunk)

            t1 = asyncio.create_task(ws_to_tcp())
            t2 = asyncio.create_task(tcp_to_ws())
            done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            for d in done:
                _ = d.exception() if not d.cancelled() else None
        except Exception:
            pass
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            try:
                await websocket.close()
            except Exception:
                pass

    # ---- Static Web UI ----

    @app.api_route("/", methods=["GET", "HEAD"])
    async def index_page() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    app.mount("/", StaticFiles(directory=str(STATIC_DIR)), name="static")
    return app
