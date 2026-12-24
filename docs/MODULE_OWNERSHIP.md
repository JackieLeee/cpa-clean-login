# CPA Cockpit 三模块字段所有权

本文档定义 **检测（Detection）**、**风控（Policy）**、**账号（Account）** 三域对各持久化字段的唯一写入权责。实现入口见 `observations.py`、`detection.py`、`policy_adoption.py`、`protection_engine.py`、`account_view.py`、`storage.py`。

## 检测域（Detection）

**职责**：向指定 CPA 凭据发起探针（糖果 / 鹈鹕 / 音频 / 对比题 / 可选模型 attest），只产出观测结果。

| 存储 | 字段 | 说明 |
|------|------|------|
| `eval_records.json` | `accounts[*].{candies,pelicans,audio,siwc,compares,attestations}` | 全量历史；含 `source`（`manual`/`health`）、`policy_adopted_at` |
| （无） | 不写 `protection.json` | 手动评测禁止直写风控账本 |

## 风控域（Policy）

**职责**：根据策略、观测采纳、529/配额/调度，维护保护账本并同步 CPA `priority`/`weight`/`disabled`/`excluded_models`。

| 存储 | 字段 | 说明 |
|------|------|------|
| `protection.json` | `policy` | 全局策略预设 |
| `protection.json` | `accounts[<cpa_name>].{cooldown_*,true_idle_*,529,quota,health_verdict,audio_*,candy_*,isolated_models,...}` | 已**采纳**的健康与分流状态 |
| `protection.json` | `dot_bridge`、`model_rule_memberships`、`recent_events` | Dot 与模型路由成员 |
| CPA 服务端 | `priority`,`weight`,`disabled`,`excluded_models`,`proxy_url` | 由 `ProtectionEngine._reconcile_routing` 等写入 |

定时健康巡检（含 PR #6 复核/检查点）在引擎内完成「观测 → 决策 → 写账本」；**手动**评测须经 `POST /api/protection/adopt-observation` 显式采纳。

## 账号域（Account）

**职责**：本地隔离目录、凭据库、标签、回收站、列表投影（不改变风控决策）。

| 存储 | 字段 | 说明 |
|------|------|------|
| `accounts/<key>/record.json` | `AccountRecord` | `cpa_name`、`proxy_id`、邮箱等 |
| `accounts/<key>/identity.json`、`profile/` | 浏览器指纹与 Cookie |
| `account_vault.json` | 登录凭据 | PR #5 `vault_totp_rotation.json` 为待确认轮换 |
| `account_tags.json` | `tags[<cpa_name>]` | **仅展示**，不触发路由 |
| `account_trash/` | 软删的隔离目录副本 | 不修改 CPA 凭据 |
| `proxies.json` | 代理定义与 `last_probe`/`last_score` | 绑定关系由账号+CPA 推导 |

`GET /api/accounts` 响应由 `account_view.build_merged_accounts_payload` 组装，形状与历史 API 兼容。