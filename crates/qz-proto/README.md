# qz-proto：界面与后台服务之间的通信协议（v1）

本 crate 只定义"管道里传什么"：帧格式、握手、请求/响应、服务端推送的事件、错误模型和各项上限。不做任何 I/O，管道的读写由 `qz-winsvc`（服务侧）和 `app/src-tauri`（界面侧）负责。

## 帧格式

```
+----------------------+------------------------------+
| 长度 u32（小端）      | UTF-8 JSON，长度为前面的值      |
+----------------------+------------------------------+
```

- 单帧负载上限 `MAX_FRAME_LEN` = 4 MiB。长度为 0 或超过上限时，读到 4 字节帧头就立即报错，不会先分配内存；这两种错误说明流已失步，必须断开连接（`FrameError::is_fatal`）。
- 负载不是合法 UTF-8 或 JSON 时，帧边界仍然可知：跳过这一帧（`FrameError::skip_len`），可以回一个错误后继续。
- 上限的依据：界面发来的最大消息是导入预览请求，粘贴文本或文件内容最多 `MAX_IMPORT_TEXT_BYTES` = 1.5 MiB；校验只允许换行、回车、制表这三种控制字符，JSON 转义最多把它变成两倍，所以不到 3 MiB。服务发出的最大消息（500 条线路的列表、1000 条的导入预览）同样在 3.5 MiB 以内。订阅内容由服务自己下载，不经过管道。`tests/limits.rs` 把每种消息的每个列表填满、每个字符串填到上限并全用四字节字符，验证仍能装进一帧。
- 纯函数接口：`split_frame`（切出一帧，不解析 JSON）、`decode`（切出并解析）、`encode` / `encode_payload`（编码），以及给传输层用的 `FrameBuffer`（处理一次多帧、半帧、粘包）。

## 握手

1. 界面连上管道后的第一帧必须是 `{"kind":"hello","protocol":{"major":2,"minor":0},"client_version":"…"}`。
2. 服务用 `accept_hello` 作答：
   - 主版本相同：回 `welcome`，带协商后的版本（取较小的次版本）、服务程序版本、sing-box 版本和服务接受的帧上限；之后开始推送事件、接受请求。
   - 主版本不同或 hello 本身不合法：回 `rejected`（错误码 `version_mismatch` / `invalid_argument`），然后断开。
3. 界面用 `check_welcome` 核对服务的回答。
4. 握手完成前收到其他消息：回 `failure`（`handshake_required`）并断开。这一步由传输层实现。

## 版本与向前兼容

- 同一主版本内只允许"加"，每次加都提升次版本：新的请求种类、新的事件种类、读取方可缺省的新字段（`#[serde(default)]`）。
- 读取方忽略不认识的字段。不认识的字段在解析时就被丢弃，不会进入业务逻辑，所以也夹带不进配置。
- 不认识的请求种类不忽略：服务回 `failure`（`unsupported_request`），并带上原请求 id（`ClientMessage::from_json` 会尽量取回 id）。理由：界面发出的操作要么执行、要么明确失败，不能静默吞掉。
- 不认识的事件种类：界面跳过（`InboundErrorKind::UnsupportedEvent`），因为事件只是通知。
- 改名、删除、给枚举加新值都属于不兼容修改，需要提升主版本。原因：枚举按取值严格解析，旧的一方遇到不认识的取值时整条消息解析失败（例如带新错误码的 `failure`、含新拒绝原因的 `import_preview`），而不是只丢掉那个值；提升主版本让握手直接以 `version_mismatch` 拒绝，不会连上之后才零散出错。
- 以上规则从第一次正式发布（0.1.0，协议 1.0）起生效。0.2.0 为 AnyTLS 和 OpenVPN 线路加了枚举值，协议是 2.0。

## 消息一览

所有带数据的枚举都用内部标签：顶层消息用 `kind`，请求、响应、事件和其余带数据的枚举用 `type`，取值一律 snake_case，方便 TypeScript 做可辨识联合。

| 方向 | `kind` | 内容 |
|---|---|---|
| 界面 → 服务 | `hello` | 握手 |
| 界面 → 服务 | `request` | `id` + `request`，可并发，答复顺序不定 |
| 服务 → 界面 | `welcome` / `rejected` | 握手结果 |
| 服务 → 界面 | `response` | `id` + `response` |
| 服务 → 界面 | `failure` | `id`（帧坏到取不出 id 时为 null）+ `error` |
| 服务 → 界面 | `event` | 主动推送 |

请求（`request.type`）及其答复（`response.type`）：

| 请求 | 答复 | 说明 |
|---|---|---|
| `ping` | `pong` | 存活检查 |
| `get_status` | `status` | 结构化状态快照（见下） |
| `get_app_info` | `app_info` | 服务版本、sing-box 版本、规则集更新时间 |
| `connect` / `disconnect` / `reconnect_now` | `ack` | 进展经 `status` 事件推送 |
| `select_line` | `ack` | 未连接时改选，已连接时切换 |
| `verify_now` | `ack` | 立即复查出口 |
| `list_lines` | `lines` | 线路和订阅（只含展示字段，订阅地址不回传） |
| `rename_line` / `delete_lines` / `reorder_lines` / `set_line_pinned` | `lines` | `pinned` 即"常用"（星标） |
| `set_line_verification` | `lines` | 设置出口核对方式和 `via_relay`（见下） |
| `refresh_subscriptions` | `ack` | 更新一个或全部订阅；进度和结果看 `lines_changed` 里的 `updating` / `last_error` |
| `remove_subscription` | `lines` | 连同其线路删除 |
| `preview_import` | `import_preview` | 导入第一步（见下） |
| `confirm_import` | `import_result` | 导入第二步 |
| `get_routing` / `set_routing` | `routing` | 直连程序、程序→线路指定；整体替换，可带 `base_revision` |
| `list_running_programs` | `running_programs` | 当前运行中的程序（只有 exe 名，去重排序，最多 512 个），供"添加程序"菜单 |
| `get_preferences` / `set_preferences` | `preferences` | 修改用补丁，可带 `base_revision` 防并发覆盖 |
| `list_activity` | `activity` | 活动记录分页，最新在前，可按种类过滤 |
| `tail_core_log` | `core_log` | 核心日志尾部，可用 `after` 增量轮询 |
| `clear_core_log` | `ack` | 清空显示用的核心日志（不动日志文件） |
| `export_diagnostics` | `diagnostics_exported` | 服务准备诊断包，返回 `export_id`、文件名、大小、SHA-256 |
| `read_diagnostics_chunk` | `diagnostics_chunk` | 按 `offset` / `max_len` 分块读取，数据为 base64，带 `eof` |
| `update_rules` | `ack` | 立即更新规则集；只能在已连接时执行，未连接时回 `failure`（`not_connected`）；另一次更新（自动或手动）正在进行时立即回 `busy` |
| `prepare_quit` | `ack` | 用户明确选择退出轻舟（含关窗且未开"关到托盘"）：先断开，网络恢复后才答复 |
| `get_access` | `access` | 本界面的权限级别（`full` 完全 / `guest` 受限访客）、是否已有管理者、"允许其他账户控制"的当前值；访客也可调用 |
| `set_shared_control` | `access` | 打开或关闭"允许这台电脑上的其他账户控制轻舟"（默认关）；只有完全权限的界面能改，立即对已连接的界面生效 |
| `take_over_management` | `access` | 把管理者改为发出请求的账户；只有以管理员身份运行的界面能发（SYSTEM 不行），"允许其他账户控制"保持不变；之后该账户不提升也是管理者 |
| `get_routing_suggestions` | `routing_suggestions` | 可一键加入直连名单的建议（目前只有 `awesun`：检测到向日葵且它的程序名还没在名单里时给出，`programs` 是要加的名字）；服务只建议不加入，用户确认后界面用 `set_routing` 加入 |
| `get_line_fingerprints` | `line_fingerprints` | 一条线路每个密钥的指纹（SHA-256 前 8 位十六进制，与旧版显示的值一致），WireGuard 另给由私钥推出的公钥；按需计算，不进线路列表、事件和日志 |
| `run_self_test` | `self_test` | 只读自检，逐项给出结果；同一时间只跑一次（另一个在跑时回 `busy`），不改变连接，已连接时也可运行；最近一次结果进诊断包。检查项（`SelfTestCheck`）：`install_dir`、`core_file`、`core_tamper`（故意拿对不上的期望值请服务启动核心，确认被拒；不会真启动；已连接或正在连接时跳过）、`core_version`、`config`（每条可用线路按两种切换方式各一项，最多 20 条线路，先查选中的那条；说明句里写线路名和方式；超出的合成一项注明没检查）、`rule_sets`、`data_dir`、`foreign_core`、`other_vpn`、`access`、`programs`（检测到的向日葵与直连程序，仅列出）、`core_trial_run`（未连接时用只监听本机回环的最小配置试运行核心两轮：控制接口、错误密钥被拒、选择器切换、列出并关闭连接、正常停止；已连接或正在连接时跳过；试运行期间 `connect`、`reconnect_now`、`select_line` 立即回 `busy`，重启服务后的恢复连接则等试运行结束再进行）、`core_crash`（未连接时用一份读不进的回环配置启动核心一次，确认能及时发现它退出并取得退出码；已连接或正在连接时跳过）、`connectivity`（三个 HTTPS 探测与系统解析，仅供参考：没连通时是 `skipped` 不是 `failed`）；每项带 `name`（显示用名字），报告带 `os_version`、`run_as`；不认识的检查项读作 `other`，不认识的 `run_as` 读作没给；`service` 只出现在命令行自检里。整次自检最长 240 秒（各步时限之和），界面等待应比它多留余量 |
| `get_line_params` | `line_params` | 一条线路可修改的参数（按协议给出的键和当前值）和密钥槽位（只说有没有值）；订阅线路 `editable` 为 false |
| `set_line_params` | `line_params` | 修改参数或替换密钥，走与导入相同的检查，通过才保存；订阅线路回 `subscription_line`；不能借此关闭证书校验 |
| `export_backup` | `backup_exported` | 准备一份备份文件（可用口令加密），按诊断包的方式分块取回；见"备份与恢复" |
| `preview_restore` | `restore_preview` | 读备份文件，说明恢复会改什么（`needs_passphrase` 或 `ready`）；只在没有连接时可用 |
| `confirm_restore` | `restore_result` | 按预览恢复；只在没有连接时可用 |

**按账户授权。** 管道允许这台电脑上每个交互登录的账户连接。第一个成功设置轻舟的账户成为"管理者"（确认导入、连接、选择线路、改线路、刷新或删除订阅、改分流、改设置、改"允许其他账户控制"；只是打开界面、断开、退出、核对之类不算，失败的请求也不算）；管理者本人、已提升的管理员和 SYSTEM 有完全权限，"允许其他账户控制"打开时所有账户都有完全权限。其他账户是受限访客：可以握手、`ping`、`get_status`（快照只给连接阶段，失败阶段另给失败原因，其余字段为空或默认值）和 `get_access`，其余请求一律回 `not_authorized`（"这台电脑上的轻舟由另一个 Windows 账户管理。"）；访客收不到除精简状态以外的任何事件。界面在握手后调用一次 `get_access`，之后跟着 `access_changed` 事件走：服务只在某个连接自己的权限信息真的变了时（管理者确立或被接管、共享开关变化）把新的权限推给它，访客也会收到；级别变化时服务还会重推一次状态（访客和完全权限看到的状态不同）。

**连接由服务维持。** 只有 `prepare_quit` 会让服务替界面断开连接。界面进程崩溃、被结束、或只是关闭窗口，都不等于断开：服务继续维持连接，下一个连上来的界面会收到当前状态。

事件（`event.type`）：`status`（完整快照，每次变化时发；时长和倒计时由界面按时间戳计算）、`activity`（新活动记录）、`core_log`（新日志行，按批）、`lines_changed`、`routing_changed`、`preferences_changed`、`alert`（需要立刻提醒的事，如真实 IP 外露、已恢复；与某条线路有关时带 `line_id`。完全权限的界面连上后第一次 `get_status` 得到回答之后，若最近一条危险提醒所说的情况此刻仍然成立（同一条线路上：最近一次检查的最严重结论仍是这一项危险、连接意外中断后正在重连、或自动重连已放弃；换线路、重新连接、断开后都要等新的检查），服务把它原样再发给这个连接一次；这个连接已经收到过同一条提醒（例如刚连上时正好赶上广播）就不再发；不发给其他连接，也不发给访客）、`access_changed`（本连接的权限变了，内容是本连接的新权限）。

`routing` 里的 `program_line_states` 与 `program_lines` 一一对应、顺序相同：`{ program, status, reason? }`，`status` 为 `usable`（可用）、`unavailable`（线路现在用不了，`reason` 一句话说明原因，如"线路缺少密钥""线路参数无效""服务器域名解析不了""服务器域名这次没来得及解析"）或 `deleted`（线路已不存在；正常情况下删除线路会连同它的程序指定一起删掉，所以一般看不到）。分流页据此在对应行标出来。连接时如果有程序因为指定的线路用不了而被断网，服务发一条 `warn` 级提醒 `PROGRAM_BLOCKED`，点名程序、线路和原因（多个程序合成一条；同一次连接里内容相同不重复提醒；只涉及一条线路时带 `line_id`），并推送一次 `routing_changed`。

`routing` 里的 `unchecked_programs` 列出"位置未核对"的程序名：手工加入时没在运行或位置不明。正在从 Windows 目录或网络位置运行的名字在加入时就被拒绝（`invalid_argument`，文字说明原因）；每次连接前服务会再查一次，此刻从这些位置运行的名字这次不按分流名单处理，并发 `PROGRAM_SKIPPED` 提醒。连接前服务还会把名单里的名字按正在运行的程序纠正大小写（推送 `routing_changed`，并记活动）。

### 谁写文案

- **状态快照只给事实**：阶段、健康度、当前/待用/离开的线路、核对结论代码（`FindingCode`）和参数（出口 IP、按域名访问的出口、期望出口、真实 IP 的遮蔽形式、DNS 是否经隧道）、时间戳、倒计时目标、失败原因代码、系统提醒（端口用尽）。界面用自己的文案表渲染。
- **活动记录和提醒带服务写好的中文句子**：活动页、提醒小窗、托盘通知原样显示。
- 真实 IP 永不完整下发：`real_ip_masked` 和出现 `exit_leak` 时的 `exit_ip` 都是 `mask_ip` 的结果（`198.51.x.x`、`2001:db8:x::`），校验会拒绝未遮蔽的值。

### 线路的出口核对方式

每条线路有一个 `LineVerifyMode`：

- `learn`（默认）：记住连接后第一次核对到的出口 IP（`exit_learned`）；之后出口变了，服务自动记下新地址并给一条提示（`exit_ip_changed`，`info` 级），不需要用户确认。
- `fixed { exits }`：期望的出口 IPv4 地址或网段，1 到 16 条（如 `198.51.100.7`、`198.51.100.0/24`，前缀不带前导零）。核对只看 IPv4。
- `follow_domain { domain, grace_minutes? }`：出口 IP 应与该域名当前的解析结果一致（ASCII 域名，国际化域名用 punycode，至少两段，最长 253 个字符）。`grace_minutes` 是域名地址变化的宽限分钟数：出口与解析结果不一致时，先按"可能刚换了 IP"提示，持续超过这么多分钟才判不一致。取值 1 到 1440（`MAX_GRACE_MINUTES`），不填按 10（`DEFAULT_GRACE_MINUTES`，旧数据同样按 10）；越界回 `invalid_argument`。服务在线路列表里总是给出实际值。

另有布尔属性 `via_relay`（默认 false）：这条线路的服务器只是中转，出口在别处；出口 IP 等于任一线路的服务器 IP 时判危险（`exit_via_relay`）。无论哪种方式，真实 IP 外露、DNS 被绕过、按域名访问不一致、国内分流失效这几项都照常检查。线路列表项的 `verification` 还给出记住的出口（`remembered_exit` / `remembered_at`）；`insecure_tls` 表示该线路不校验证书，界面要标出来。

### 导入：先预览，再确认

1. `preview_import { source }`：界面把粘贴的文本、文件内容或订阅地址交给服务，**密钥文本只在这一步传一次**。服务解析（订阅先下载），把结果暂存在内存里，返回 `preview_id`、过期时间和逐条预览：序号、名称、协议、服务器展示文本、提示列表、失败原因、是否不校验证书（`insecure_tls`）、是否与已有线路重复（`duplicate_of`）。预览过期后确认返回 `not_found`。
2. `confirm_import { preview_id, accept, allow_insecure, group_name }`：只导入 `accept` 里的条目；不校验证书的条目必须同时出现在 `allow_insecure` 里才导入，否则记为失败（`insecure_not_allowed`）。`allow_insecure` 必须是 `accept` 的子集。

单次预览最多 1000 条（`MAX_PREVIEW_ENTRIES`），超出的丢弃并标 `truncated`。单独一条内容超过单条线路允许的大小时，这一条记为失败（`too_large`）并跳过，其余照常预览。

每条的提示（`warnings`，每条最多 4 个）是 `{ code, note }`：`code` 是稳定的类别（`value_replaced`、`dropped_field`、`insecure_tls` 等），`note` 是服务写好的、给用户看的整句（以句号结尾，不超过 64 字），例如"轻舟用不上“foo”这一项，没有带进来。""这条线路写的浏览器指纹“safari16”轻舟不认识，改用了 chrome。"。同一条线路的提示不按类别合并，只有完全相同的句子不重复。恢复预览里同一条线路的 `notices` 用的是同一句话。较早的服务在 `note` 里只放字段名（除浏览器指纹那一句外）；仍按"字段名"拼句的旧界面会显示成"类别说明（整句）"，内容完整但有些重复。

### 轻舟线路文本（带每条线路设置的导入）

链接、sing-box 配置、Clash、SIP008、WireGuard 配置这些现有格式都带不了轻舟自己的线路设置（核对方式、是否中转、星标、宽限分钟数）。需要连同设置一起导入时（例如从旧版迁移），用轻舟线路文本：粘贴或作为文件导入，预览的 `format` 为 `qingzhou_lines`。

```json
{
  "format": "qingzhou-lines",
  "version": 1,
  "lines": [
    {
      "link": "trojan://…",
      "name": "家里中转",
      "verification": { "type": "follow_domain", "domain": "home.example.net", "grace_minutes": 15 },
      "via_relay": true,
      "pinned": true
    },
    {
      "outbound": { "type": "trojan", "tag": "t", "server": "203.0.113.41", "server_port": 443, "password": "…", "tls": { "enabled": true, "server_name": "out.example.com" } },
      "verification": { "type": "fixed", "exits": ["198.51.100.7", "203.0.113.0/24"] }
    },
    {
      "config": {
        "outbounds": [
          { "type": "shadowsocks", "tag": "ss", "method": "aes-128-gcm", "password": "fake;ss-key-0001", "detour": "stls" },
          { "type": "shadowtls", "tag": "stls", "server": "203.0.113.42", "server_port": 8443, "version": 3, "password": "fake;stls-key-0002",
            "tls": { "enabled": true, "server_name": "www.example.com", "utls": { "enabled": true, "fingerprint": "firefox" } } }
        ]
      },
      "name": "ShadowTLS 示例"
    }
  ]
}
```

- `format` 必须是 `qingzhou-lines`，`version` 目前只能是 `1`；版本不认识时整份拒绝（`invalid_argument`）。
- 每条线路三选一，恰好写一个：`link`（一条分享链接，或一个 WireGuard `.conf`、OpenVPN `.ovpn` 的全文）、`outbound`（一个 sing-box 出站对象；`type` 为 `wireguard` 或 `openvpn-client` 时按 endpoint 读），或 `config`（一个 sing-box 配置片段：对象，含 `outbounds` 和/或 `endpoints` 数组，其余键不读）。`config` 用于在 sing-box 里由几个出站合成的一条线路，例如 Shadowsocks 经 `detour` 连 ShadowTLS：一个 `outbound` 对象放不下，写成 `ss://` 加插件参数的链接又带不了 uTLS 指纹，密码里有分号时也写不进去。它们按现有导入的全部规则解析和检查，且必须恰好读出一条线路：读出零条或多条时这一条失败，`rejection.message` 点名所用的字段（如"config 里只能有一条线路，这里读出了不止一条。"）；写了两个或三个时同样失败并点名写了哪些。
- 可选设置：`name`（显示名，覆盖链接里的名字）、`verification`（与 `LineVerifyMode` 完全相同：`learn`、`fixed { exits }`、`follow_domain { domain, grace_minutes? }`）、`via_relay`（服务器只是中转）、`pinned`（星标）、`grace_minutes`（`follow_domain` 的宽限分钟数的简写，只能与 `follow_domain` 一起用，1 到 1440）。不写的设置取默认值；更新已有线路时，不写的设置保持原值。
- 不认识的字段忽略。认识但值不对的字段让这一条失败，预览里这一条的 `rejection.message` 点名字段（如"设置 verification.exits[0] 的值不对，这一条没有导入。"）。
- 预览里每条的 `settings`（`ImportedSettings { verification?, via_relay?, pinned? }`）给出这一条带的设置，`name` 已是覆盖后的名字；确认导入后这些设置才生效。
- 线路按文本里的顺序入库；与已有线路重复的那条更新原线路（位置不变），带的设置同样生效。

### 诊断包下载

服务不向任何由调用方指定或可影响的路径写文件。`export_diagnostics` 只在服务自己的存储里准备好诊断包，界面用 `read_diagnostics_chunk` 分块取回，核对 SHA-256 后，用用户自己的权限保存到用户选的位置。服务侧的导出物会过期，过期时间由服务实现决定；读已过期的导出物返回 `not_found`。

单块上限 `MAX_DIAGNOSTICS_CHUNK_BYTES` = 1 MiB。base64 把 n 字节编成 4 × ⌈n / 3⌉ 个字符，且这些字符 JSON 都不转义：1 048 576 字节编成 1 398 104 个字符，加上外层字段不到 200 字节，整帧不到 1.4 MiB，约为帧上限的三分之一。`tests/limits.rs` 用满额的一块验证。诊断包总大小上限 256 MiB。

### 备份与恢复

把线路（连同密钥）、订阅、分流、所选线路、服务的偏好和界面自己的一部分偏好放进一个文件，可选用口令加密；在本机或另一台电脑上恢复。文件格式（外层、加密、内容对象、上限、并入规则）由 `crates/qz-backup` 定义，见它的 README；这里写界面与服务之间怎么传、服务怎么做。三个请求都只有完全权限可用，访客一律回 `not_authorized`；后两个只在没有连接时可用。

**导出**

```json
{ "type": "export_backup", "passphrase": "可空", "ui": "{\"closedSuggestions\":[]}" }
```

- `passphrase`：`SecretText`，可缺省、`null` 或空字符串，这三种都表示不加密；否则最多 1024 字节（UTF-8 字节原样使用，不做规范化）。加密用 PBKDF2-HMAC-SHA256 60 万轮派生密钥、AES-256-GCM。
- `ui`：可缺省或 `null`。界面自己的偏好，原样放进备份、恢复时原样交回；写成**一个 JSON 对象的文本**（字符串），不超过 64 KiB、嵌套不超过 16 层。用文本而不是对象，是因为协议里不允许自由格式的 JSON 字段（见"安全约束"）；服务只检查它是对象，不解读内容。
- 服务读出整个线路库，逐条线路写成备份里的参数，并按导入的规则读回核对；读不回的不放进备份，读回有细微差别的放进去并说明。
- 回答：

  ```json
  { "type": "backup_exported", "backup": {
      "file": { "export_id": "…", "file_name": "轻舟备份-20261216-102105.qzbackup", "size_bytes": 21408, "sha256": "…" },
      "encrypted": true,
      "summary": { "lines": 12, "subscriptions": 1, "direct_programs": 2, "program_lines": 1,
                   "notes": [ { "item": "line", "name": "东京 01", "reason": "missing_secrets",
                                "message": "这条线路的密钥在这台电脑上读不出来，没有放进备份。" } ] } } }
  ```

  `file` 与诊断包的 `DiagnosticsExport` 相同：用 `read_diagnostics_chunk`（同一个 `export_id`）分块取回、核对 SHA-256，界面把它存到下载文件夹（或用户选的位置）。文件名形如 `轻舟备份-年月日-时分秒.qzbackup`（本机时间），由服务生成；大小不超过导入文本的上限 `MAX_IMPORT_TEXT_BYTES`（1.5 MiB），恢复时能整份交回。
- 备份文件含全部密钥，服务**只放在内存里，从不写到磁盘**；同一时间只留最近一份（新的导出顶替旧的），最后一个字节被读走后立即清零丢弃，没读完的 5 分钟后清零丢弃，之后再读回 `not_found`。所以界面要一次读完；读失败了就重新导出。
- 和诊断包共用"同一时间只做一个导出"的限制：另一个导出（诊断包或备份）正在准备时回 `busy`（"正在准备另一个诊断包，请稍候再试。"）。
- `summary.notes` 列出没能放进备份或需要说明的条目：

  | `item` | `reason` | `message`（服务原文） |
  |---|---|---|
  | `line` | `missing_secrets` | 这条线路的密钥在这台电脑上读不出来，没有放进备份。 |
  | `line` | `unreadable` | 这条线路的参数没法写成能读回的样子，没有放进备份。 |
  | `line` | `inexact` | 这条线路放进了备份，但恢复后会有细微差别。 |
  | `subscription` | `no_subscription_url` | 这个订阅没有地址，没有放进备份；它的线路按手动添加的线路放进去了。 |
  | `program` | `line_left_out` | 它指定的线路没有放进备份，这一项也略去了。 |
  | `selection` | `line_left_out` | 所选线路没有放进备份，备份里不记所选线路。 |

  `name` 是线路名、订阅名或程序名（所选线路那一条为空）。

**恢复：先预览**

```json
{ "type": "preview_restore", "text": "备份文件全文", "passphrase": null }
```

- `text`：`SecretText`，不超过 1.5 MiB、不能全是空白、不含不允许的控制字符。界面读用户选的文件，服务不打开路径。
- `passphrase`：可缺省；文件加了密时需要。
- 回答 `restore_preview`，`preview.state` 两种：

  ```json
  { "state": "needs_passphrase", "created_at": 1797400000000, "app_version": "0.1.0" }
  ```

  文件加了密而没给口令（或给了空口令）。界面向用户要口令，再发一次 `preview_restore`（带同一份 `text`）。这一步不保留任何东西。

  ```json
  { "state": "ready", "restore_id": "…", "expires_at": 1797400600000, "encrypted": true,
    "created_at": 1797400000000, "app_version": "0.1.0",
    "summary": { "new_lines": 3, "updated_lines": 9, "new_subscriptions": 1, "updated_subscriptions": 0,
                 "direct_programs": 2, "program_lines": 1, "routing_removed": 1,
                 "settings": ["theme", "switch_mode"], "changes_selection": true, "has_ui": true,
                 "skipped": [ { "item": "line", "name": "订阅一", "reason": "subscription_managed",
                                "message": "它属于一个已经在线路库里的订阅，这个订阅的线路以订阅更新为准。" } ] } }
  ```

  - `new_lines` / `updated_lines`：会新增、会更新的线路（与已有线路是同一条的更新原线路，规则见 qz-backup 的 README"恢复：并入现有数据"）。
  - `new_subscriptions`：会新增的订阅；`updated_subscriptions`：备份里地址已经在这里的订阅个数，不重复添加，名字不改。
  - `direct_programs` / `program_lines`：恢复后的直连程序数、指定线路的程序数；备份里没有分流这一部分时为 `null`（分流不动）。
  - `routing_removed`：现有分流里会被替换掉、而备份里没有的条目数（直连与指定线路合计）。
  - `settings`：备份里写了的服务偏好（`theme`、`close_to_tray`、`launch_at_login`、`connect_on_launch`、`switch_mode`、`hide_after_connect`），恢复时逐项覆盖。
  - `changes_selection`：备份选了线路（或选了"不选"），且与现在不同。
  - `has_ui`：备份带界面自己的部分。
  - `skipped`：不会恢复的条目：`line` + `subscription_managed`（属于这里已有的订阅，以订阅更新为准）；`program` / `selection` + `line_left_out`（它指的线路不会恢复）。`message` 是 qz-backup 的原句。
  - `notices`：会恢复、但和文件里写的不完全一样的线路，每句一条：`item` 为 `line`，`name` 为线路名，`reason` 为 `value_replaced`，`message` 为原句（例如"这条线路写的浏览器指纹“safari16”轻舟不认识，改用了 chrome。"，以及导入时"换了值、丢了字段"的其他说明）。与 `skipped`（不会恢复）分开。本程序自己导出的备份这里总是空的。条数上限与 `skipped` 相同（`MAX_BACKUP_NOTES`）；超出时最后一条为"还有 N 条线路有类似情况。"（`name` 为空）。较早的服务不带这个字段，界面按空列表处理。确认时重算的摘要也包括 `notices`。
  - 解开的内容连同计划只放在内存里，凭 `restore_id` 取用；同一时间只留一份待确认的恢复（新的预览顶替旧的，旧的 `restore_id` 随即失效），过期时间与导入预览相同（15 分钟），过期、用过、被顶替时清零丢弃。只有做预览的那个 Windows 账户能确认；退出（`prepare_quit`）、接管管理、切换"允许其他账户控制"时丢弃。某个账户在还没有管理者时成为管理者，它自己的预览和备份文件保留，别的账户的丢弃。
- 错误：

  | 情况 | `code` | `message` |
  |---|---|---|
  | 有连接（阶段不是空闲或失败） | `busy` | 请先断开连接，再恢复备份。 |
  | 口令不对，或文件被改动、截断 | `invalid_argument` | 口令不对，或者备份文件已损坏。 |
  | 不是轻舟的备份文件 | `invalid_argument` | 这个文件不是轻舟的备份文件。 |
  | 外层缺字段或坏了 | `invalid_argument` | 备份文件已损坏，无法读取。 |
  | 版本不认识（较新的轻舟写的） | `invalid_argument` | 这个备份文件来自更新版本的轻舟，请先把轻舟更新到最新版本再恢复。 |
  | 加密方式或轮数不认识（只接受 60 万到 200 万轮） | `invalid_argument` | 这个备份文件用了本版轻舟不认识的加密方式，请先把轻舟更新到最新版本再恢复。 |
  | 文件太大（协议校验就拒绝） | `import_too_large` | 备份文件太大，不是轻舟做的备份。 |
  | 文件是空的或只有空白（协议校验就拒绝） | `invalid_argument` | 备份文件是空的。 |
  | 内容不合规则、恢复后会超出线路或订阅上限 | `invalid_argument` | qz-backup 给的那句中文（如"恢复后线路会超过 500 条的上限（现有 … 条，要新增 … 条），请先删掉一些线路。"）；`detail` 只带字段路径，如 `lines[3].verification.exits[0]` |

  这几种都不另设错误码：界面按"刚才有没有带口令"决定是否留在口令框，`message` 直接显示。没有新增错误码，是为了不让旧界面的错误码表失效。`detail` 只会是字段路径，从不含口令、文件内容或其中的值。

**恢复：确认**

```json
{ "type": "confirm_restore", "restore_id": "…" }
```

- 服务拿着连接锁做：写入期间不会开始任何连接，用户这时发的 `connect`、`reconnect_now`、`select_line` 立即回 `busy`（"正在恢复备份，请稍候再连接。"）；重启服务后的自动恢复连接等写完再进行。进锁后再确认一次没有连接（有连接回 `busy`，文字同上一节）。
- 预览之后线路库可能被改过（别的界面加了线路、改了分流）：确认时按当前的线路库重新算一遍，与预览时给用户看的摘要不一致就什么都不写，回 `conflict`（"线路或设置在预览之后有变化，请重新选择备份文件再看一次。"）。这次预览也随之用掉。
- 写入顺序（qz-backup README"恢复：调用顺序"）：新增订阅 → 更新已有线路 → 一次加入手动线路、每个新订阅一次加入它的线路 → 排序 → 一次写入所有线路的星标、名字、核对方式 → 所选线路 → 分流（经服务自己的分流逻辑：名字规则、256 个上限、程序位置检查、"位置未核对"标记、向日葵等规则全部照常）→ 设置。每一步本身是原子的（加线路时先写密钥库再写线路库，不会出现有线路没密钥的半条线路）；某一步失败就停下，后面的步骤不再写。
- 回答：

  ```json
  { "type": "restore_result", "result": {
      "added_lines": 3, "updated_lines": 9, "added_subscriptions": 1, "updated_subscriptions": 0,
      "routing_replaced": true, "settings_applied": ["theme", "switch_mode"], "selection_changed": true,
      "failed": [], "ui": "{\"closedSuggestions\":[]}" } }
  ```

  计数只算真的写进去的。`failed` 如实列出没写成的部分：失败的那一步一条（`reason` 为 `save_failed`，`message` 为"没有写入：<原因>。之后的各项都没有写入。"；分流被服务的检查拒绝时 `reason` 为 `program_refused`，`message` 为分流检查的原句），之后没轮到的每一项一条（`reason` 为 `not_reached`，`message` 为"前面一步没有完成，这一项没有写入。"）。`item` 多了 `routing`（分流整体）和 `settings`（设置整体）。`ui` 是备份里界面那部分的原文（没有时为 `null`），界面拿去恢复自己的偏好。
- 新增的订阅不会在恢复时立即下载，按订阅自己的更新间隔或用户手动更新时下载。
- 被更新的线路如果在引擎已装入的配置里，照"线路参数变了要重建"处理：下次连接用新参数。
- 偏好里的 `launch_at_login`：服务只改存储里的偏好并推 `preferences_changed`，界面壳收到后照现有逻辑改当前用户的启动项。

**事件与记录**

恢复完成后按实际改了哪些推送 `lines_changed`、`routing_changed`、`preferences_changed`，所有完全权限的界面据此刷新；访客照旧只收到精简状态。口令、文件全文和解开的内容不进活动记录、诊断包、日志和错误的 `detail`。活动记录只写两类：`backup_exported`："导出了备份（12 条线路，已加密）"或"（……，未加密）"；`backup_restored`："从备份恢复了：新增 3 条线路，更新 9 条，新增 1 个订阅，分流设置，2 项设置"（没有的部分不写；有没写成的部分时末尾加"；有 N 项没有完成"，级别为 `warn`）。

**恢复被中断**

确认恢复开始写入前，服务在数据目录写一个进度标记 `restore-progress.json`（先写临时文件再改名替换；只有开始时间、计划的步骤名 `subscriptions`／`lines`／`selection`／`routing`／`settings`、已完成的步骤、计划新增和更新的条数，不含线路名、参数、地址、密钥、口令、订阅地址），每完成一步更新一次，写完（无论全部成功还是如实报告了半途失败）后删除。标记写不成不影响恢复，只在事件日志里记一句"恢复进度标记没能写入（原因），恢复照常进行"。

服务启动时如果发现这个标记（恢复写到一半时服务被结束、断电），记一条 `warn` 级活动（新的 `ActivityKind`：`restore_interrupted`），并作为保留提醒（代码 `RESTORE_INTERRUPTED`，`warn`）发给第一个有完全权限的界面，界面看过（发出下一个请求）后不再出现，访客收不到；然后删除标记。标题"上次从备份恢复被中断了"，正文：

- 写了一部分："已经写入：订阅 1 个、线路 10 条、所选线路；没有写入：分流、设置。可以重新选择备份文件再恢复一次，已经写入的线路不会重复。"
- 一步都没写："还没有写入任何内容；没有写入：……。可以重新选择备份文件再恢复一次，已经写入的线路不会重复。"
- 都写了、只是没收尾："已经写入：……；只是没来得及收尾。可以到线路页和分流页核对一下。"
- 标记读不懂："不清楚写到了哪一步。可以重新选择备份文件再恢复一次，已经写入的线路不会重复。"

步骤的叫法：订阅（带个数）、线路（新增加更新的条数）、所选线路、分流、设置。标记文件不进诊断包：它只在"中断"到"下次启动"之间存在，启动时它的内容已经写进了活动记录，而活动记录本来就在诊断包里。

**耗时与界面等待**

500 条线路、加密时的实测（开发机，`tests/backup.rs` 的 `five_hundred_lines_are_exported_and_restored_in_time`）：

| 请求 | 实测（发布构建） | 实测（调试构建） | 慢机器估计 | 建议界面等待 |
|---|---|---|---|---|
| `export_backup` | 0.07 秒 | 0.2 秒 | 约 3 秒 | 30 秒 |
| `preview_restore` | 0.07 秒 | 0.2 秒 | 约 3 秒 | 30 秒 |
| `confirm_restore` | 0.35 秒 | 2.7 秒 | 约 15 秒 | 60 秒 |

PBKDF2 60 万轮在开发机上约 55 毫秒，占导出和预览的大部分；没有 SHA 指令扩展的老旧或低功耗处理器、系统繁忙时按慢 20 到 50 倍估计。确认的时间大多花在写完后推送 500 条线路的列表上；另外分流的程序位置检查每项最长 4 秒（只对新加入的程序名做）。这些数字说明 30 / 30 / 60 秒的等待留有足够余量。
## 错误模型

`ErrorInfo { code, message, detail }`：`code` 是稳定的 snake_case 错误码（`ErrorCode`），界面可以据此分支；`message` 是给用户看的简体中文，`ErrorCode::default_message` 给出默认文案；`detail` 是可选的技术细节，发送方负责脱敏。

错误码的完整清单和默认文案见 `ErrorCode` 与 `ErrorCode::default_message`（`src/error.rs`）。默认文案是通用说法，不绑定具体功能；需要按场景说明时由服务在 `message` 里给出具体文字。其中 `not_connected` 表示这个请求只能在已连接时执行（默认文案"连接后才能进行这项操作。"），目前只有 `update_rules` 在未连接时这样回答，服务给的文字是"连接后才能更新国内网站名单。"。`subscription_line` 表示这条线路来自订阅，参数以订阅为准，不能用 `set_line_params` 修改。

## 安全约束（写进了类型和校验）

- **没有原始配置**：协议里没有任何自由格式的 JSON 字段（备份里界面自己的那部分写成一个 JSON 对象的文本，服务只检查它是对象、不解读，也不放进配置）；所有文本字段在 `validate()` 里都会拒绝看起来像 sing-box 配置文档的内容（以 `{` 开头且含 `"inbounds"` / `"outbounds"` / `"endpoints"`）。唯一的例外是导入内容本身（用户可以从 sing-box JSON 文件导入节点），它是 `SecretText`，只从界面流向服务，服务只从中挑白名单字段。
- **密钥单向**：可能含密钥的内容（分享链接、文件内容、订阅地址、线路参数里的密钥、备份口令与备份文件全文）只能用 `SecretText` 表示，而 `SecretText` 只出现在界面发给服务的请求里（`ImportSource`、`set_line_params` 的新密钥、`export_backup` 的口令、`preview_restore` 的文件与口令）。服务发出的消息类型图里不含 `SecretText`，由测试遍历类型图强制保证；线路只报告 `has_secret` 布尔值，订阅只报告主机名。`SecretText` 的 `Debug` 只打印长度，校验错误和解码错误都不回显内容（serde 的报错会引用字段值，所以解码错误只保留行列号）。
- **内存清零**：`SecretText` 在 drop 时用 [zeroize](https://crates.io/crates/zeroize) 把整块分配（含空闲容量）清零；克隆也是 `SecretText`，同样清零；序列化只借用内容，不另做副本。`encode` / `to_frame` 把 JSON 直接写进帧缓冲，扩容时旧缓冲先清零，返回的帧是 `Zeroizing<Vec<u8>>`；`FrameBuffer` 清零已消费的字节、扩容留下的旧缓冲和 drop 时的全部存储，交出的负载是 `Zeroizing<String>`，`Debug` 只显示字节数。做不到的地方：含 JSON 转义（`\n`、`\"`、`\uXXXX`）的字符串在解码时要经过 serde_json 的临时缓冲，内部标签枚举也会先被 serde 缓存一遍，这些中间副本释放时不清零；解码失败时为了取回请求 id 做的探测也会复制内容；调用方把帧再拷到别处（管道缓冲、操作系统）之后就管不到了。详见 `SecretText` 的文档注释。
- **订阅地址只收 https**：`http://` 一律拒绝（明文会暴露令牌），带用户名或密码的地址（`user:pass@host`）也拒绝（凭据应放在路径或查询参数里，避免被日志按 URL 的主机部分记下来），两者的错误码都是 `unsafe_url`，并有具体的中文说明（`ValidationError::to_error_info`）。其他协议、没有主机、含空白或反斜杠、超长、含控制字符的地址同样拒绝。
- **服务不按调用方给的路径写文件**：诊断包分块下载，`DiagnosticsExport` 里没有路径字段，文件名由服务生成（不含目录、空白、Windows 不允许的字符和首尾点）。界面也没有任何打开服务数据目录的请求。
- **一律有上限**：每个字符串有字符数上限，每个列表有条数上限（见 `src/limits.rs`），还检查控制字符、双向文字控制符、标识符语法、重复项、引用是否存在、计数是否一致。`ClientMessage::from_json` / `ServerMessage::from_json` 解析后自动调用 `validate()`；`to_frame()` 编码前也会校验。

## 给其他 crate 的用法

```rust
use qz_proto::{ClientMessage, FrameBuffer, ServerMessage};

// 服务侧，每读到一块数据：
buffer.push(&chunk)?;                       // FrameError::BufferFull 为致命错误
while let Some(payload) = buffer.next_payload()? {
    match ClientMessage::from_json(&payload) {
        Ok(message) => { /* 处理 */ }
        Err(e) => write(e.to_failure().to_frame()?), // 带回请求 id
    }
}
```

`PreferencesPatch::apply` 把补丁套到已存偏好上；排查模式（`troubleshoot`）是状态而不是偏好，由服务单独处理。`set_routing` 的程序名校验（文件名格式、忽略大小写去重、同一程序不能既直连又指定线路）在协议里做；`program_lines` 引用的线路是否存在由服务检查。

## 对照与实现清单

- [`docs/frontend-mapping.md`](docs/frontend-mapping.md)：前端 `types.ts` / `backend.ts` 字段到协议字段的逐项对照（改名、删除、新增）。
- [`docs/engine-mapping.md`](docs/engine-mapping.md)：引擎会话快照、核对结论代码、提醒和事件记录到协议的对照。
- [`docs/service-checklist.md`](docs/service-checklist.md)：每个请求由服务的哪类能力实现，以及协议要求但目前没有任何包提供的数据。

## TypeScript 定义

`bindings/` 下是全部类型的 TypeScript 定义（`index.ts` 汇总导出，`limits.ts` 是各项上限常量），由 [ts-rs](https://crates.io/crates/ts-rs) 生成，文档注释会一并带过去。整数（含时间戳、序号）都生成为 `number`：时间戳是 Unix 毫秒，序号也远小于 2^53。

重新生成：

```
cd crates/qz-proto
cargo test --lib export_bindings
```

`cargo test` 本身也会重新生成。测试会先删掉 `bindings/` 里旧的 `.ts` 文件，所以改名或删除的类型不会留下残档。生成物要和代码一起提交；改了类型却没重新生成，提交前的 `cargo test` 会让 `git diff` 显示出差异。ts-rs 只是开发依赖（`#[cfg_attr(test, derive(ts_rs::TS))]`），不会进入正式构建。
