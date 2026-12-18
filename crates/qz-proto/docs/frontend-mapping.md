# 前端 `types.ts` / `backend.ts` → 协议对照

前端的后端接口（`app/src/lib/backend/types.ts`、`backend.ts`）以协议为准改写，TauriBackend 直接使用 `bindings/` 里生成的类型。下表按前端现有字段逐项列出：**同名**（只是驼峰改下划线）、**改名**、**改形状**、**删除**、**协议新增**。

通用规则：

- 字段名一律 snake_case（`selectedLineId` → `selected_line`）。
- 时间一律是 Unix 毫秒数字（`Timestamp = number`），不再是 ISO 字符串。
- "不存在"一律是 `null`，字段本身总在。
- 带数据的枚举是可辨识联合：请求、响应、事件和嵌套枚举用 `type` 区分，顶层消息用 `kind`，系统提醒用 `kind`。
- 状态快照只给事实和代码，文案由前端 `copy.ts` 渲染；活动记录和提醒（`alert` 事件）的文字由服务写好下发，前端原样显示。

## 状态：`StatusSnapshot`

| 前端 | 协议 | 说明 |
|---|---|---|
| `stage` | `stage` | 取值相同：`idle` `starting` `connected` `switching` `restarting` `stopping` `failed` |
| — | `health` | 新增：`gray` `green` `yellow` `red` |
| `selectedLineId` | `selected_line` | 改名 |
| `activeLineId` | `active_line` | 改名 |
| `previousLineId` | `previous_line` | 改名 |
| `connectedAt` | `connected_since` | 改名，毫秒数 |
| `verification` | `verification` | 改形状，见下 |
| `checking` | `checking` | 同名 |
| `switchMode` | `switch_mode` | 取值相同：`seamless` `restart` |
| — | `loaded_switch_mode` | 新增：正在运行的核心按哪种方式加载；与 `switch_mode` 不同时表示下次连接才生效 |
| — | `switching_seamless` | 新增：当前这次切换是否全程不出隧道（文案"切换期间不会用真实 IP"用它，而不是用偏好） |
| — | `last_switch_closed` | 新增：上次无缝切换关闭的旧连接数 |
| `restart.coreStoppedAt` | `restart.core_stopped_at` | 改名 |
| `restart.reconnectAt` | `restart.reconnect_at` | 改名；倒计时由前端按它计算。`restart` 出现在 `restarting` 阶段，以及 `failed` 且原因为 `restart_failed` 时（重启次数用完）；后一种情况 `reconnect_at` 一定为 `null`，只有第几次和上次核心退出时间 |
| `restart.attempt` | `restart.attempt` | 同名 |
| `lineRetry.attempt` / `nextAt` | `line_retry.attempt` / `next_at` | 改名改义：线路不应答（最近一轮核对超时或出错），服务正在按 5、15、30、60 秒重试核对；**流量不暂停、不重启、阶段不变**，满 3 分钟后结论加 `exit_unreachable`、健康度变红。只在 `connected` 阶段出现；前端"正在重试，流量已暂停"的文案要改 |
| `failure` | `failure` | 改值：删除 `elevation_denied`（服务本身已提权，连接不再弹 UAC）；**删除 `line_unreachable`，改看 `line_retry` 与结论 `exit_unreachable`**（线路不应答时阶段仍是 `connected`）；保留 `core_failed` `restart_failed` `no_line`；新增 `foreign_core` `other_vpn` `config_rejected` `stop_failed`。只在 `failed` 阶段出现 |
| — | `failure_detail` | 新增：脱敏后的技术细节，诊断视图用 |
| `foreignProxy` | `foreign_core` | 改名 |
| `directAppCount` | `direct_program_count` | 改名 |
| `notices[]` | `notices[]` | 改形状：`{ id: number, at, notice: { kind: "ports_exhausted", protocol, top_program } }`；`id` 由字符串改为数字 |
| — | `updated_at` | 新增 |

### `Verification`

| 前端 | 协议 | 说明 |
|---|---|---|
| — | `line_id` | 新增：核对的是哪条线路 |
| `checkedAt` | `checked_at` | 改名 |
| `overall`（`ok`/`warn`/`danger`） | `overall`（`ok`/`info`/`warning`/`danger`） | 改值：`warn` → `warning`；新增 `info`（例如出口 IP 自动更新），前端按"正常"展示 |
| `exitIp` | `exit_ip` | 改名。**出现 `exit_leak` 时它已经是遮蔽形式**（`198.51.x.x`），前端不要再调用 `maskIp` |
| `domainExitIp` | `domain_exit_ip` | 改名 |
| `realIp` | `real_ip_masked` | 改名改义：服务只发遮蔽形式，前端直接显示 |
| `expectedIp`（单个） | `expected_ips`（数组） | 改形状：固定模式可能有多个地址或网段，显示时用顿号连接 |
| `dnsThroughTunnel` | `dns_through_tunnel` | 改名 |
| — | `china_reachable` | 新增 |
| `findings: FindingCode[]` | `findings: { code, verdict }[]` | 改形状，代码见下 |

### 结论代码 `FindingCode`

| 前端 | 协议 |
|---|---|
| `exit_ok` `exit_learned` `exit_ip_changed` `exit_leak` `exit_unreachable` `exit_mismatch` `exit_probe_failed` `domain_probe_failed` `dns_probe_failed` `china_unreachable` | 同名 |
| `domain_mismatch` | `domain_exit_mismatch` |
| `dns_bypassed` | `dns_bypass` |
| `china_split_broken` | `split_broken` |
| — | 新增 `colocated`（跟随域名模式下出口就是本地网络）、`exit_via_relay`（声明为中转的线路从某条线路的服务器出去了，危险）、`ddns_changing`、`ddns_unverified`、`exit_unverified` |

`exit_ip_changed` 现在是 `info` 级：服务已自动记下新出口 IP，前端只提示，**删除"接受新出口 IP"按钮**（`ActionId` 里的 `accept_exit_ip`）。

## 线路：`LineList` / `Line` / `LineGroup`

| 前端 | 协议 | 说明 |
|---|---|---|
| `LineList.groups` | `LineList.subscriptions` | 改形状：只列订阅；手动导入的线路（`source.type == "manual"`）由前端归成"手动"组 |
| — | `LineList.revision` `LineList.selected` | 新增 |
| `Line.id` `name` `pinned` `transport` | 同名 | `transport` 为短小写标签，如 `reality` `ws` `grpc` |
| `Line.protocol` | `kind` | 改名；取值删除 `anytls`（导入模块不支持），新增 `shadowtls` |
| `Line.groupId` | `source` | 改形状：`{ type: "manual" }` 或 `{ type: "subscription", subscription_id }` |
| `Line.insecure` | `insecure_tls` | 改名 |
| `Line.checkMode`（`learn`/`fixed_ip`/`dynamic_dns`/`none`） | `verification.mode.type`（`learn`/`fixed`/`follow_domain`） | 改名改值：`fixed_ip` → `fixed`（带 `exits`），`dynamic_dns` → `follow_domain`（带 `domain`），**删除 `none`**（核对总要做；`presentChecks` 里 `checkMode === 'none'` 的分支删除） |
| — | `verification.via_relay` | 新增：线路服务器只是中转，出口在别处 |
| — | `verification.remembered_exit` / `remembered_at` | 新增：学习模式记住的出口、跟随域名模式上次一致的出口 |
| — | `server` `usable` `unusable_reason` `has_secret` `last_check` | 新增 |
| `LineGroup.id` `name` `updating` | `SubscriptionSummary.id` `name` `updating` | 同名 |
| `LineGroup.kind` | — | 删除（订阅表里都是订阅） |
| `LineGroup.updatedAt` | `updated_at` | 改名 |
| `LineGroup.lastError`（代码） | `last_error`（`{ code, at, detail }`） | 改形状；代码 `network` `too_large` `unrecognized` `http_status` 相同 |
| — | `host` `line_count` | 新增；订阅地址本身永不下发 |

## 导入：两步

| 前端 | 协议 | 说明 |
|---|---|---|
| `previewImport(source)` | 请求 `preview_import { source }` → 响应 `import_preview` | |
| `ImportSource.kind` | `ImportSource.type` | 改名；`fileName` → `file_name`；订阅地址只收 `https://` 且不能带用户名密码 |
| `ImportPreview.previewId` | `preview_id` | 改名 |
| `ImportPreview.source` | `source` | 同义（`text`/`file`/`subscription`） |
| `ImportPreview.groupName` | `group_name` | 改名，只有订阅来源有 |
| `ImportPreview.candidates` | `entries` | 改名 |
| `ImportPreview.truncated` | `truncated` | 同名 |
| — | `expires_at` `format` `base64_wrapped` | 新增 |
| `ImportCandidate.key`（字符串） | `PreviewEntry.index`（数字） | 改名改类型 |
| `ImportCandidate.name`（必有） | `name`（可空） | 改为可空，前端无名时显示"未命名" |
| `ImportCandidate.protocol` | `kind` | 改名 |
| `ImportCandidate.detected` | `detected` | 同名 |
| `ImportCandidate.status` | `rejection == null` | 改形状 |
| `ImportCandidate.warnings`（代码数组） | `warnings: { code, note }[]` + `insecure_tls: boolean` | 改形状：是否需要确认看 `insecure_tls`；警告代码扩充（见 `ImportWarningCode`） |
| `ImportCandidate.reason` | `rejection.reason` + `rejection.message` | 改形状；`unrecognized` → `unknown_format`，`local_address`/`reserved_address` → `server_rejected`，其余同名；新增 `not_text` `subscription_address` `malformed` `unsupported_feature` `invalid_field` `insecure_not_allowed` `too_many` `too_large`（这一条超过单条线路允许的大小，被跳过；建议文案"这一条内容过大，已跳过。"） |
| — | `server` `duplicate_of` | 新增：服务器展示文本、与已有线路重复时指向那条线路（确认后更新它） |
| `commitImport(commit)` | 请求 `confirm_import { preview_id, accept, allow_insecure, group_name }` → 响应 `import_result` | `accept` / `allow_insecure` 改为序号数组；`allow_insecure` 必须是 `accept` 的子集 |
| `ImportResult.added` / `updated`（数量） | `added` / `updated`（线路 id 数组） | 改形状，数量取长度 |
| `ImportResult.failed[]`（`{name, reason}`） | `failed[]`（`{ index, name, rejection }`） | 改形状 |
| `ImportResult.groupId` | `subscription_id` | 改名，非订阅来源为 `null` |
| — | `unchanged` | 新增 |
| `BackendErrorCode` `preview_empty` / `preview_nothing_found` / `preview_fetch_failed` / `preview_too_large` | `ErrorCode` `import_empty` / `nothing_to_import` / `fetch_failed` / `import_too_large` | 改名 |

## 分流

| 前端 | 协议 | 说明 |
|---|---|---|
| `getRouting()` | `get_routing` → `routing` | |
| `setRouting(rules)` | `set_routing { base_revision, direct_programs, program_lines }` → `routing` | 整体替换；可带 `base_revision` 防并发覆盖 |
| `RoutingRules.directApps: DirectApp[]` | `direct_programs: string[]` | 改形状：只有 exe 文件名；删除 `id` 和显示名 `name` |
| `RoutingRules.lineApps: LineApp[]` | `program_lines: { program, line_id }[]` | 改形状 |
| `pickProgram()` | `list_running_programs` → `running_programs { programs, truncated }` | 改义：不做文件选择对话框，只列当前运行中的程序名 |
| `ProgramRef.name` | — | 删除 |

## 偏好

| 前端 | 协议 | 说明 |
|---|---|---|
| `theme` | `theme` | 同值 `system` `light` `dark` |
| `closeToTray` | `close_to_tray` | |
| `launchAtLogin` | `launch_at_login` | 由界面进程按用户身份落实，服务只保存 |
| `connectOnLaunch` | `connect_on_launch` | |
| `seamlessSwitch`（布尔） | `switch_mode`（`seamless`/`restart`） | 改形状 |
| `hideAfterConnect` | `hide_after_connect` | |
| `blockDomesticEncryptedDns` | — | **删除**：这条规则常开，不做开关 |
| `troubleshootUntil` | `PreferencesView.troubleshoot_until`（读）、补丁 `troubleshoot: boolean`（写） | 改形状：结束时间由服务决定 |
| — | `PreferencesView.revision`、补丁 `base_revision` | 新增 |

## 活动与日志

| 前端 | 协议 | 说明 |
|---|---|---|
| `listEvents()` | `list_activity { before, limit, kinds }` → `activity { entries, next_before }` | 改为分页，最新在前 |
| `onEvent` | 事件 `activity` | |
| `EventEntry.id`（字符串） | `seq`（数字） | 改名改类型 |
| `EventEntry.level`（`info`/`warn`/`danger`） | `level`（`info`/`ok`/`warn`/`danger`） | 新增 `ok` |
| `EventEntry.kind` | `kind` | 现有取值全部保留；新增 `connect_failed` `switch_fallback` `network_changed` `self_healed` `self_heal_failed` `alert` `lines_changed` |
| `EventEntry.params` | `message` | 改义：服务写好的中文句子，前端 `eventText` 模板删除 |
| `listCoreLog()` / `onCoreLog` | `tail_core_log { after, max_lines }` / 事件 `core_log { lines }` | 事件按批推送 |
| `CoreLogEntry.id` | `seq` | 改名改类型 |
| `CoreLogEntry.route` | `connection.route` | 取值相同 |
| `CoreLogEntry.lineId` | `connection.line_id` | |
| `CoreLogEntry.target` `error` | `connection.target` `error` | |
| `CoreLogEntry.reason`（`RouteReason` 代码） | `connection.reason`（服务写好的文字） | 改义：前端 `copy.activity.reasons` 删除 |
| — | `level` `text` | 新增：原始日志行（已脱敏）；没有 `connection` 的行是普通日志 |
| `clearCoreLog()` | `clear_core_log` | |

## 其他

| 前端 | 协议 | 说明 |
|---|---|---|
| `getAppInfo()` | `get_app_info` → `app_info` | `version` → `service_version`（界面自己的版本由壳提供），`coreVersion` → `sing_box_version`，`rulesUpdatedAt` → `rules_updated_at` |
| `exportDiagnostics()` | `export_diagnostics` → `diagnostics_exported { export_id, file_name, size_bytes, sha256 }`，再循环 `read_diagnostics_chunk` | 界面取回后核对 SHA-256，按用户选的位置用用户权限保存 |
| `openDataFolder()` | — | **删除**：界面不接触服务的数据目录 |
| `acceptExitIp(lineId)` | — | **删除** |
| `recheck()` | `verify_now` | 改名 |
| `deleteLine(id)` | `delete_lines { line_ids: [id] }` | |
| `deleteGroup(id)` | `remove_subscription` | |
| `updateSubscription(id)` | `refresh_subscriptions { subscription_id }` → `ack` | 进度看 `lines_changed` 里的 `updating` / `last_error` |
| `setLinePinned` | `set_line_pinned` | |
| — | `set_line_verification { line_id, mode, via_relay }` | 新增 |
| 关闭窗口且未开"关到托盘"、托盘"退出" | `prepare_quit` | 只有明确退出才断开；界面崩溃、被结束、只是关窗都不断开 |
| `updateRules()` | `update_rules` → `ack` | 只能在已连接时执行；未连接时回 `failure`，错误码 `not_connected`，服务给的 `message` 是"连接后才能更新规则。"，前端在这个场景显示这句 |
| `BackendErrorCode.invalid` | `invalid_argument` | 其余 `busy` `not_found` `internal` 同名；`unavailable` 是壳的连接状态，不在协议里 |
| — | `ErrorCode.not_connected` | 新增：请求只能在已连接时执行，目前只用于 `update_rules`；通用文案"连接后才能进行这项操作。"（与 `ErrorCode::default_message` 一致），具体场景的文案见上面 `update_rules` 一行 |

`ErrorCode` 和 `RejectReason` 的每个取值在 `copy.ts` 里都要有文案；错误码的通用文案不绑定具体功能，按场景的说法由服务在 `message` 里给出或由前端按请求选择。
