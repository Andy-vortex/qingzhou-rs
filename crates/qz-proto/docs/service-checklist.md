# 服务实现清单

每个请求由服务的哪类能力实现，依赖哪个包，以及协议要求但仍没有包提供的数据。能力分类：

- **会话**：qz-engine 的 `Session` 及其宿主。
- **存储**：qz-store。线路库、密钥库（DPAPI，原语来自 qz-winsys）、订阅（地址按密钥保存）、偏好、分流、核对记忆、脱敏用的标签密钥，以及各自的修订号 `revision`。
- **联网**：qz-net。订阅下载、服务器域名解析、sing-box 控制接口客户端、出口核对的探测。
- **导入**：qz-node。
- **配置**：qz-config。
- **诊断**：qz-diag。
- **系统**：qz-winsys。
- **传输**：qz-winsvc 的命名管道，按 qz-proto 编解码。

线路标识的口径：引擎、服务、存储和协议都只见线路 id。线路在 sing-box 里的出站标签是 `qz_config::line_tag(线路 id)`；标签与 id 的互换由 qz-net 在收发控制接口时完成，日志里的出站标签同样换回线路 id 后才进协议（`ConnectionInfo.line_id`）。

## 请求

| 请求 | 能力 | 依赖 | 备注 |
|---|---|---|---|
| `ping` | 传输 | qz-proto | |
| `get_status` | 会话 + 存储 + 诊断 + 系统 | qz-engine（快照含 `failure`、`line_retry`）、qz-store（直连程序数）、qz-diag（端口提醒）、qz-winsys（进程列表判断 `foreign_core`） | 按 engine-mapping.md 转换 |
| `get_app_info` | 存储 | 服务自身版本、启动时 `sing-box version` 的结果 | `rules_updated_at` 见缺口 |
| `connect` / `disconnect` / `reconnect_now` | 会话 + 配置 + 联网 | qz-engine、qz-config、qz-node（出站）、qz-net（控制接口、探测）、qz-winsvc（进程监管） | 连接前发现另一个 sing-box 或其他 VPN 时调 `Session::refuse_start`，由引擎进入 `Failed`（`foreign_core` / `other_vpn`） |
| `select_line` | 会话 + 存储 | qz-engine `switch_to`、qz-store | 持久化 `DesiredLineChanged` |
| `verify_now` | 会话 + 联网 | qz-engine、qz-net（探测） | |
| `list_lines` | 存储 | qz-store | 由线路、订阅、核对记忆和最近一次核对汇总 |
| `rename_line` / `delete_lines` / `reorder_lines` / `set_line_pinned` | 存储 | qz-store | 删除正在使用的线路：断开前先切走或拒绝，由服务决定并回 `busy`/`invalid_argument` |
| `set_line_verification` | 存储 + 会话 | qz-store、qz-engine `ExitCheck` | 改动后清掉该线路的核对记忆再核对 |
| `refresh_subscriptions` | 联网 + 导入 + 存储 | qz-net（下载）、qz-node `import`、qz-store | 先回 `ack`，进度用 `lines_changed` |
| `remove_subscription` | 存储 | qz-store | 连同线路删除 |
| `preview_import` | 联网 + 导入 + 存储 | qz-net（订阅来源先下载）、qz-node `import`（`InsecurePolicy::Allow` 解析，把需要确认的标成 `insecure_tls`）、qz-store（比对已存线路） | 解析结果放内存、按 `preview_id` 保存、设过期；单条内容超过单条线路允许的大小时标 `too_large` 并跳过 |
| `confirm_import` | 导入 + 存储 | qz-node、qz-store | 只导入 `accept` 中的；需要不校验证书而不在 `allow_insecure` 中的报 `insecure_not_allowed`；超出线路上限报 `too_many` |
| `get_routing` / `set_routing` | 存储 + 配置 | qz-store、qz-config | 校验 `program_lines` 引用的线路存在；改动下次连接生效 |
| `list_running_programs` | 系统 | qz-winsys `process` | 只取 exe 文件名，忽略大小写去重、排序、截到 512 个 |
| `get_preferences` / `set_preferences` | 存储 + 诊断 | qz-store、qz-diag（排查模式开关） | `troubleshoot` 开启时由服务定结束时间 |
| `list_activity` | 诊断 | qz-diag `EventLog` | 序号由服务分配，见下 |
| `tail_core_log` / `clear_core_log` | 诊断 | qz-diag `CoreLog::display` / `clear_display` | 序号、时间戳由服务补，见下 |
| `export_diagnostics` | 诊断 | qz-diag `export_bundle` | 写到服务自己的目录，算 SHA-256，登记 `export_id` 和过期时间 |
| `read_diagnostics_chunk` | 诊断 | qz-proto `DiagnosticsChunk::from_bytes` | 只读登记过的导出物；过期或不存在回 `not_found` |
| `update_rules` | 配置 | 见缺口 | 只在已连接时执行；未连接时回 `not_connected`，`message` 用"连接后才能更新规则。"（`ErrorInfo::with_message`） |
| `prepare_quit` | 会话 | qz-engine `stop` | 断开完成后才回 `ack` |

## 事件

| 事件 | 来源 |
|---|---|
| `status` | 会话每次变化（`take_notices`、`complete`、`tick` 之后）以及端口提醒、外来核心检测变化时 |
| `activity` | qz-diag `EventLog` 的订阅；引擎事件种类按 engine-mapping.md 映射（`core-started` 带 `{"restart": true}` 记为 `reconnected`） |
| `core_log` | qz-diag `CoreLog` 新行，按批（每批不超过 500 行） |
| `lines_changed` | qz-store 里线路、订阅变化，订阅开始/结束更新 |
| `routing_changed` / `preferences_changed` | qz-store 变化 |
| `alert` | qz-engine `Notice::Alert`；端口用尽等系统提醒 |

## 已由各包提供

1. **线路重试 `line_retry`**：已由引擎提供（`session::LineRetry`，已连接且最近一轮探测失败时有值；不暂停流量、不重启）。
2. **学习模式首次记录 `exit_learned`**：已由引擎提供（结论代码 `EXIT_LEARNED`）。
3. **失败原因 `failure`**：已由引擎提供（`session::FailureReason` 七个值与协议一一对应；外来核心和其他 VPN 由服务判断后经 `Session::refuse_start` 交给引擎）。
4. **自动重启后重新连上**：已由引擎提供（`core-started` 事件数据 `{"restart": true}`）。
5. **订阅下载与定时更新**：下载由 qz-net 提供，订阅记录（地址、更新时间、上次错误）由 qz-store 提供；服务负责调度和把失败归类为 `SubscriptionErrorCode`。
6. **存储层**：由 qz-store 提供（线路库、密钥库、订阅、偏好、分流、核对记忆、脱敏标签密钥）。
7. **中转判断 `via_relay`**：所有线路服务器的域名解析由 qz-net 提供，服务把结果交给引擎核对。

## 仍是缺口

无。原先列在这里的两项都已实现：

1. **其他 VPN 检测 `other_vpn`**：由 qz-winsys 的 `vpn::detect` 提供，服务只在连接前检查一次，发现别的 VPN 接管网络时拒绝连接（`other_vpn_active`，失败详情里带网卡名）。`foreign_core`（另一个 sing-box）用 qz-winsys 的进程列表判断。
2. **规则集更新与 `rules_updated_at`**：下载由 qz-net 的 `RuleSetFetcher` 提供，服务在出口核对通过的连接期间自动更新（也可手动 `update_rules`），新文件先经网络核心检查再原子替换；`rules_updated_at` 在应用信息里给出。

## 由服务补齐的转换（不缺包，但要服务写）

1. **活动记录序号**：qz-diag `EventLog` 的记录没有递增序号，分页需要的 `seq` 和 `next_before` 由服务分配；活动种类是自由字符串，按 engine-mapping.md 映射到 `ActivityKind`。
2. **核心日志行**：qz-diag `CoreLog::display` 给的是 `ActivityEntry { time: 字符串, exit_tag, reason: 文字 }`，没有序号和毫秒时间戳，由服务补；`exit_tag` 是出站标签，按上面的口径换成线路 id。
3. **导入预览的暂存与过期**：qz-node 只做解析，暂存、过期和 `duplicate_of`（与 qz-store 里的线路比对）由服务实现。
4. **诊断包导出物的登记、SHA-256 和过期**：qz-diag 写包，登记表、哈希、过期清理由服务实现。qz-diag 生成的文件名以中文开头，协议已允许（只禁止目录、空白、Windows 不允许的字符和首尾点）。
5. **重启信息**：`Restarting` 阶段按引擎 `restart_at` / `last_core_exit_at` / `restart_attempt` 填 `restart`；重启次数用完进入 `Failed`（`restart_failed`）后照样填第几次和上次退出时间，`reconnect_at` 填空，不要编造时间。
6. **AnyTLS**：前端列了 `anytls`，qz-node 不支持，协议已去掉。
## 安全要求（实现时必须满足）

- 所有入站消息用 `ClientMessage::from_json` 解析（含校验）；失败用 `InboundError::to_failure()` 回复。
- 服务发出的消息一律走 `ServerMessage::to_frame()`（先校验再编码）。
- 真实 IP 只发 `mask_ip` 后的形式。
- 不按界面给的路径读写任何文件。
- 帧缓冲用 `FrameBuffer`，读到的负载用完即丢（它是 `Zeroizing<String>`）。
