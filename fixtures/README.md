# 对照基准数据（golden fixtures）

`csharp/` 下的文件全部由**上一代 C# 实现**（Qingzhou.Core）导出：导出工具直接调用它已编译的公开 API（配置生成、配置校验、出口核对、状态呈现、连接会话、策略函数），输出是真实代码算出来的，没有手写的期望值。Rust 移植用它们做差分测试：读输入、跑 Rust 实现、与输出逐项比对。

这些文件不要手改。需要更新时，用同一个导出工具对新版 C# 实现重新导出整个目录（导出工具和 C# 源码不在本仓库）。

例外：为了公开发布，这批文件导出后做过一次替换：线路的显示名称（连同由它派生的线路标识）、线路说明和一个 WireGuard 本地地址等，在输入和输出的每一处都已换成中性的值（例如 Northwind、翠湖小站、10.27.0.5）；`config/` 里的 `stdin_sha256` 也已按替换后的文本重新计算。今后重新导出后要再做同样的替换。

## 通用约定

- 文件是 UTF-8（无 BOM）、LF 换行、2 空格缩进的 JSON，末尾有一个换行。同一份 C# 实现重复导出，结果逐字节相同。
- 每个文件的顶层：`format`（目前是 `qingzhou-golden/1`）、`category`、`generator`、`notes`（该文件的格式说明，**以文件里的 notes 为准**）、`case_count`、`cases`。个别文件另有 `constants`。
- 每个用例有 `name`（可读、在文件内唯一）、`input`（重建输入所需的全部数据）、`output`（C# 的结果）。
- 我们自己定义的键一律 snake_case；C# 枚举值保留成员名原样（`Running`、`Green`、`Hot`、`Warning`……）。
- 时间：导出时本地时区被固定为 **UTC+08:00（无夏令时）**。所有 `DateTimeOffset` 写成 `yyyy-MM-ddTHH:mm:ss[.fffffff]+hh:mm`，秒的小数部分只在非零时出现。界面上的 `HH:mm:ss` 来自 `ToLocalTime()`，即这个 +08:00 时区。
- 出口资料（ExitProfile）统一写成：`id, display_name, kind, server, port, peer_public_key, local_address, mtu, keepalive_seconds, server_name, alpn, public_key_sha256, certificate_pem, method, utls_fingerprint, expected{static_ip, ddns_name, ddns_grace_minutes}`；`null` 表示该属性未设置，`mtu`/`keepalive_seconds`/`ddns_grace_minutes` 未设置时是默认值 1280/25/10。
- 浮点数（如 `countdown_fraction`）是 System.Text.Json 的最短往返写法，比较时用容差。
- 字符串（尤其是中文提示）按原样比对：全角标点、省略号 `…`、间隔号 `·`、`2–5` 里的 en dash 都有意义；C# 的字符串长度与截断按 UTF-16 码元计算。

## 目录

| 目录 | 文件 | 内容 |
|---|---|---|
| `config/` | `matrix-hot.json`、`matrix-single.json` | ConfigBuilder：三种出口（WireGuard / Hysteria2 / ShadowTLS+SS2022）的 7 种已加载子集 × 选用哪条 × 直连程序（无 / 向日葵两项）× 走家里线路的程序（无 / home / home-tcp / 两条都有，按可用线路取）× 热切换 / 单出口 |
| | `variants.json` | 其余会影响输出的输入：TUN 网卡名、日志级别、无控制接口、规则目录写法、直连程序名单的各种写法、多程序分组、资料乱序/未知 id/缺密钥、密钥引号与空白、ALPN、指纹与证书、SS2022 方法与 uTLS、WireGuard MTU/keepalive、服务器地址重复与前导零 |
| | `errors.json` | 生成器拒绝的输入（`output.error.message` 是 ConfigException 的原文），包括检查顺序 |
| | `stdin-text.json` | 少量用例的 `ToJson` 原文（交给 sing-box stdin 的字节）与缩进版 |
| `validator/` | `natural.json` | 每个成功生成的配置，用 App 实际会传的参数去校验（几乎都为空列表） |
| | `mutations.json` | 对某个基准配置做一处改动后校验：C# 测试里全部"改一处就必须被拒"的变异表 + 若干补充 |
| | `caller-inputs.json` | 配置不变、调用方传入的名单/线路/模式与配置不符的情况 |
| `verify/` | `exit-verifier.json` | ExitVerifier：脚本化的探测传输层驱动真实核对逻辑，可多轮（DDNS 宽限期） |
| | `worst.json` | VerificationResult 的 Overall / ExitConfirmed / Worst 计算 |
| `presenter/` | `status-presenter.json` | StatusPresenter：PresenterTests 的场景 + 各 Stage×Health、各种核对结果×三条线路、倒计时、失败、切换、空闲、脚注、托盘提示截断等组合 |
| `session/` | `connection-session.json` | ConnectionSession：事件序列 → 每步之后的状态、写出的事件、告警 |
| `policy/` | `policy.json` | 共享常量（强制出口域名、国内加密 DNS、cn-extra 网段、标签、规则集文件名、提示文案……）与纯函数表 |
| | `port-usage.json` | PortUsage.Summarize / ToEventData、IpTables.Rows、节流与闸门序列 |

## 各类格式

### config/

`input`：`exits`（出口资料数组）、`secrets`（`[key, value]` 数组，按顺序调用 `SecretBag.Set`：去首尾空白、去掉一对包围的 `"` 或 `'`、空白值等于删除）、`selected_exit`、`mode`（`Hot`/`Single`）、`rules_directory`、`controller`（`{port, secret}` 或 null）、`tun_interface_name`（null 或空串表示不写 `interface_name`）、`log_level`、`direct_programs`、`home_programs`（`[{name, exit}]`）。

`output`：`usable_exits`（`ConfigBuilder.Usable` 的结果：已知 id 且所需密钥齐全，按 northwind、home、home-tcp 排序）；成功时 `config`（配置对象，键顺序就是生成器的写入顺序）与 `stdin_sha256`（紧凑 `ToJson` 文本的 SHA-256）；失败时 `error`。

规则集路径是 Windows 上的 `Path.Combine(rules_directory, "geoip-cn.srs")`：目录不以 `\` 或 `/` 结尾时插入一个 `\`；目录为空串时只剩文件名。

### validator/

每个用例：`base`（`{file, case}`，指向某个 config 用例）+ `patch`（RFC 6902 子集：`add`/`remove`/`replace`，JSON Pointer 路径，数组上 `add` 是插入、`-` 是追加，路径 `""` 表示整体替换）作用在 `base` 的 `output.config` 上，然后 `ConfigValidator.Validate(patched, inputs...)`。

`inputs`：`loaded_exits`（元素是 id 字符串——取 base 用例 `input.exits` 里的同名资料——或完整资料对象，后者用于测试改过资料的情况）、`mode`、`selected_exit`、`direct_programs`、`rules_directory`、`home_programs`（null 与 `[]` 等价）。

结果：`problems`（校验器按检查顺序给出的文案列表，测试按原文比对）；校验器抛异常时改为 `exception`（`{type, message}`，message 是 .NET 文案，移植只需对应"校验器在此报错/拒绝"）。`test_expectation` 记录 C# 测试对该变异的断言（`contains` / `prefix` / `starts_with_any` / `exact_set` / `nonempty` / `empty` / `any`），`matches_test_expectation` 表示记录的结果是否满足它（当前全部为 true）。`patch_values_rewritten: true` 表示补丁里的本机路径或非文档地址已被替换成占位值，结果是替换后重新校验得到的。

### verify/

`input`：`exit`（所选出口资料）、`all_exits`、`memory_before`（DdnsMemory）、`start_utc`、`dns_retry_delay_ms`（导出时为 0）、`rounds`（每轮：`advance_ticks_before`（100 ns 为单位，先拨钟）、`transport`）。`transport.get` 把核对器请求的**确切 URL** 映射到 `{body}`（返回文本）或 `{error}`（抛出带该文案的 ProbeException）；`transport.resolve` 是系统 DNS 每次尝试依次返回的结果（`addresses, outcome, error, elapsed_ms`）。

`output.rounds[]`：`now_utc`、`result`（全部字段 + 计算出的 `overall`、`exit_confirmed`、`worst`）、`memory_after`、`calls`（传输层调用的多重集合，已排序，不代表调用顺序）、`resolve_calls`。

### presenter/

`input` 对应 PresenterInput 全部字段（`verification` 是存储字段，`overall`/`worst` 由实现自己算）；`output` 是 StatusView 全部字段（含 stats、exits 卡片、checks、托盘各行与 tray_exits）。

### session/

`input`：初始 `desired_exit`、`usable_exits`、`exit_names`、`start_utc`、`options`（SessionOptions，毫秒；除 `ready_poll_ms` = 5 外都是生产默认值）、`controller_endpoint`、`default_verify`（队列为空时假核对返回什么）、`steps`。

步骤：`start`/`stop`/`switch` 发起后不等待；`tick`、`network_changed`、`restart_now`、`verify_now`、`set_mode`、`set_usable`、`dispose` 直接调用；`advance` 拨手动时钟；`crash` 让假核心以 `exit_code` 退出；`core`/`controller`/`build_error`/`core_tail` 改假依赖的行为；`queue_verify` 排入下一次核对的答复（结果、挂起的闸门或抛异常）；`release_pending` 用结果完成挂起的核对；`release_check` 放行被挡住的 `sing-box check`。

每步之后（消息循环排空后）记录：`state`（会话的公开状态）、`events`（这一步写进 EventLog 的条目：kind、level、经 Sanitizer 的 message、data）、`alerts`、`desired_exit_changed`、`fakes`（累计计数：核心启动/停止/检查、BuildConfig 调用、选择器切换、被关闭的连接、FlushDns、核对调用）。

假依赖的行为见文件 notes：它们都同步完成，所以"开始 → 核对完成"可能在同一步里发生；真实环境里核对需要数秒，可能在其间被丢弃。

### policy/

`policy.json`：`constants` 一项是共享常量；其余每项是一个纯函数的 `{input, output}` 表。`port-usage.json` 的行是 `[pid, port]`，名称表里缺失或 null 表示未知进程；`hex` 是 iphlpapi 表的原始字节。

## 数据安全

全部地址是文档保留地址（192.0.2.0/24、198.51.100.0/24、203.0.113.0/24、2001:db8::/32）、协议或代码常量（TUN 地址 172.30.0.1/30 与 fdfe:dcba:9876::1/126、公共 DNS、国内加密 DNS 拦截名单、阿里云大陆网段等），或测试用的无效/保留值（127.0.0.1、10.x、100.100.0.0/16、198.18.x 基准测试段、999.1.1.1 之类）。密钥、密码、证书都是假值：一部分沿用 C# 测试的假数据（base64 解码后是可读的 "fake …" 文本），WireGuard 对端公钥和证书指纹换成了 base64("fake wireguard peer public key!!") 与 base64("fake-spki-sha256-pin-for-tests!!")，证书 PEM 是两段假文本。测试里出现的本机路径、真实公网地址已在导出时替换为 `X:\…` 占位路径和文档地址。
