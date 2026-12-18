# 引擎（qz-engine）→ 协议对照

服务把引擎的会话快照、核对结果、提醒和事件记录转成协议类型。引擎、服务和协议都只见线路 id；线路在 sing-box 里的出站标签是 `qz_config::line_tag(线路 id)`，标签与 id 的互换由联网包（qz-net）在收发控制接口时完成。引擎的 `present::StatusView`（服务端拼好文案的状态视图）不再下发：状态文案改由前端渲染。

## 会话快照 `SessionSnapshot` → `StatusSnapshot`

| 引擎 | 协议 | 转换 |
|---|---|---|
| `stage` | `stage` | `Running` → `connected`；其余小写同名 |
| `health` | `health` | 小写同名 |
| `message` | `failure_detail` | 只在 `Failed` 阶段：引擎的说明文字脱敏后放进 `failure_detail`；其他阶段不下发（前端按代码渲染） |
| `failure`（`session::FailureReason`） | `failure` | 逐个对应：`NoLine` → `no_line`，`ForeignCore` → `foreign_core`，`OtherVpn` → `other_vpn`，`ConfigRejected` → `config_rejected`，`CoreFailed` → `core_failed`，`RestartFailed` → `restart_failed`，`StopFailed` → `stop_failed`。两边都只在 `Failed` 阶段有值。服务连接前发现另一个 sing-box 或其他 VPN 时调用 `Session::refuse_start`，由引擎进入 `Failed` |
| `line_retry`（`session::LineRetry { attempt, next_at }`） | `line_retry { attempt, next_at }` | 原样。已连接、最近一轮核对探测失败（超时或出错）时有值，按 5、15、30、60 秒重试；满 3 分钟加 `EXIT_UNREACHABLE` 变红，但不判失败、不重启、不暂停流量。协议校验只允许它在 `connected` 阶段出现 |
| `desired_line` | `selected_line` | |
| `active_line` | `active_line` | |
| `previous_line` | `previous_line` | |
| `last_switch_closed` | `last_switch_closed` | |
| `verification` | `verification` | 见下节 |
| `started` | `connected_since` | |
| `checking` | `checking` | |
| `restart_at` | `restart.reconnect_at` | `Restarting` 阶段：有值是倒计时目标，`None` 是正在重启。重启次数用完进入 `Failed`（`RestartFailed`）后引擎不再有下次时间，`reconnect_at` 填 `None`（协议校验要求这时必须为空）。其他阶段不发 `restart` |
| `last_core_exit_at` | `restart.core_stopped_at` | 没有退出时间时不发 `restart`（`RestartFailed` 也允许不带 `restart`） |
| `restart_attempt` | `restart.attempt` | |
| `mode`（`Hot`/`Single`） | `switch_mode`（`seamless`/`restart`） | |
| `loaded_mode` | `loaded_switch_mode` | |
| `switching_hot` | `switching_seamless` | |
| `busy` | — | 不下发；正在处理时新请求回 `busy` 错误 |

## 核对结果 `VerificationResult` → `Verification`

| 引擎 | 协议 | 转换 |
|---|---|---|
| `line_id` | `line_id` | |
| `at` | `checked_at` | |
| `overall()` | `overall` | `Ok`/`Info`/`Warning`/`Danger` → `ok`/`info`/`warning`/`danger` |
| `exit_ip` | `exit_ip` | 有 `EXIT_LEAK` 时先 `qz_proto::mask_ip`（这时出口就是真实 IP） |
| `domain_exit_ip` | `domain_exit_ip` | 等于真实 IP 时同样遮蔽 |
| `real_ip` | `real_ip_masked` | 一律 `mask_ip` |
| `expected_ips` | `expected_ips` | 最多 16 条 |
| `dns_through_tunnel` | `dns_through_tunnel` | |
| `china_reachable` | `china_reachable` | |
| `dns_attempts` | — | 不下发，只进事件记录和诊断包 |
| `findings[].code` | `findings[].code` | 见下表 |
| `findings[].verdict` | `findings[].verdict` | 同上换成小写 |
| `findings[].message` | — | 不下发；前端按代码和参数渲染 |

## 结论代码

| 引擎 `codes::` | 协议 `FindingCode` | 备注 |
|---|---|---|
| `EXIT_OK` | `exit_ok` | |
| `EXIT_LEARNED` | `exit_learned` | 学习模式本轮首次记下出口时发（这时不再发 `EXIT_OK`） |
| `COLOCATED` | `colocated` | |
| `EXIT_IP_CHANGED` | `exit_ip_changed` | 引擎已自动记下新出口，级别 `Info`，与协议"出口变化由服务自动接受、不需要人工确认"一致 |
| `EXIT_LEAK` | `exit_leak` | |
| `EXIT_VIA_RELAY` | `exit_via_relay` | 只对 `via_relay` 为真的线路发（引擎字段 `server_is_relay`） |
| `EXIT_MISMATCH` | `exit_mismatch` | |
| `DOMAIN_EXIT_MISMATCH` | `domain_exit_mismatch` | |
| `EXIT_UNREACHABLE` | `exit_unreachable` | |
| `EXIT_PROBE_FAILED` | `exit_probe_failed` | |
| `CHINA_UNREACHABLE` | `china_unreachable` | |
| `SPLIT_BROKEN` | `split_broken` | |
| `DNS_BYPASS` | `dns_bypass` | |
| `DDNS_CHANGING` | `ddns_changing` | |
| `DDNS_UNVERIFIED` | `ddns_unverified` | |
| `EXIT_UNVERIFIED` | `exit_unverified` | |
| `DOMAIN_PROBE_FAILED` | `domain_probe_failed` | |
| `DNS_PROBE_FAILED` | `dns_probe_failed` | |

引擎的 18 个代码与协议的 18 个 `FindingCode` 一一对应。

## 线路核对设置

| 引擎 | 协议 | 转换 |
|---|---|---|
| `ExitCheck::Learn` | `LineVerifyMode::Learn` | |
| `ExitCheck::FixedIp { ips }` | `LineVerifyMode::Fixed { exits }` | 两边都只收 IPv4 地址或网段；协议校验格式、条数（≤16）和重复 |
| `ExitCheck::FollowDomain { domain, grace_minutes }` | `LineVerifyMode::FollowDomain { domain }` | `grace_minutes` 不经协议设置，服务用引擎默认值 10 |
| `server_is_relay` | `LineVerification.via_relay` | 同义，名字以协议为准 |
| `LineMemory.learned_ip` / `learned_at` | `remembered_exit` / `remembered_at`（学习模式） | |
| `LineMemory.last_confirmed_ip` / `last_confirmed_at` | `remembered_exit` / `remembered_at`（跟随域名模式） | |
| `LineMemory.first_mismatch_at` | — | 不下发 |

## 提醒 `Alert` → 事件 `alert`

| 引擎 | 协议 | 转换 |
|---|---|---|
| `code` | `code` | 原样（大写下划线，如 `EXIT_LEAK`、`RECOVERED`） |
| `level`（`Verdict`） | `level`（`Level`） | `Ok` → `ok`，`Info` → `info`，`Warning` → `warn`，`Danger` → `danger` |
| `title` / `message` | `title` / `message` | 服务写好的文字，原样下发 |
| `at` | `at` | |
| — | `offer_switch` | 服务挑一条可切换的线路（常用优先，按用户顺序） |

## 事件记录 `EventSink::write(kind, …)` → 活动记录 `ActivityKind`

| 引擎 kind | 协议 kind |
|---|---|
| `desired-exit` | `line_selected` |
| `network` | `network_changed` |
| `core-started` | 事件数据 `{"restart": false}` → `connected`；`{"restart": true}`（自动重启后重新连上）→ `reconnected` |
| `start-failed` | `connect_failed` |
| `switch` | `line_switched` |
| `switch-fallback` | `switch_fallback` |
| `self-heal` | `self_healed` |
| `self-heal-failed` | `self_heal_failed` |
| `core-exit` | `core_stopped` |
| `reconnect` | `reconnected` |
| `stopped` | `disconnected` |
| `verify` | 按结论级别：`check_passed` / `check_warning` / `check_failed` |
| `alert` | `alert` |
| `state` | 不进活动页（只写事件文件和诊断包） |

`EventLevel` 的 `Info`/`Ok`/`Warn`/`Danger` 对应 `Level` 的 `info`/`ok`/`warn`/`danger`。
