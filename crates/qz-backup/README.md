# qz-backup：轻舟的备份文件

把线路（连同密钥）、订阅、当前所选线路、分流设置、服务的偏好和界面自己的偏好写进一个 JSON 文件，可选用口令加密；在本机或另一台电脑上读回来恢复。旧版的迁移工具也直接写这种文件（不加密），所以格式只用 Node 自带模块就能读写，`tests/node/backup.mjs` 是一份可运行的参照实现。

本包只有纯函数：不读写磁盘上的服务数据、不碰管道和网络。把它接进服务和界面的工作在别处。

| 做什么 | 函数 |
|---|---|
| 写备份 | `write_backup(&content, &WriteOptions { created_at_ms, app_version, passphrase })` → 文本 |
| 读外层（是否加密、版本、时间） | `read_backup(text)` → `BackupFile` |
| 解密并检查内容 | `BackupFile::open(passphrase)` → `BackupContent` |
| 备份里有什么（不看现有数据） | `ContentSummary::of(&content)`（`describe()` 给出几句中文） |
| 只检查内容 | `validate_content(&content)` |
| 一条线路 → 备份里的线路参数 / 反过来 | `body_from_node(&node)` / `draft_from_line(&line, index)` |
| 读一条线路，连同"和文件里写的不一样"的说明 | `draft_and_notices_from_line(&line, index)` → (线路, 句子列表) |
| 从存储导出 | `store::content_from_store(&快照, ui)`（仅 Windows，下同） |
| 并入现有数据的计划与恢复前的确认信息 | `store::restore_plan(&content, &现有存储的快照)` → `RestorePlan`；`store::preview(&file, &plan)` → `RestorePreview`（`describe()` 给出几句中文） |
| 写入存储时用的换算 | `store::routing_to_store`、`store::apply_settings`、`RestorePlan::final_order` |

## 外层

不加密：

```json
{
  "format": "qingzhou-backup",
  "version": 1,
  "created_at": "2026-12-16T08:00:00.000Z",
  "app_version": "0.1.0",
  "encryption": null,
  "payload": { "lines": [ … ], "subscriptions": [ … ], … }
}
```

加密：

```json
{
  "format": "qingzhou-backup",
  "version": 1,
  "created_at": "2026-12-16T08:00:00.000Z",
  "app_version": "0.1.0",
  "encryption": {
    "kdf": "pbkdf2-hmac-sha256",
    "iterations": 600000,
    "salt": "<16 字节，标准 base64>",
    "cipher": "aes-256-gcm",
    "nonce": "<12 字节，标准 base64>"
  },
  "payload": "<密文后接 16 字节认证标签，标准 base64>"
}
```

| 字段 | 规则 |
|---|---|
| `format` | 必须是 `qingzhou-backup`，否则整份当作"不是备份文件" |
| `version` | 目前只有 `1`；其他数字整份拒绝（`UnsupportedVersion`），不尝试读内容 |
| `created_at` | UTC 时间 `YYYY-MM-DDTHH:MM:SS[.小数]Z`（JavaScript 的 `toISOString()` 正好是这种写法），1970 年到 3000-01-01；写出时带三位毫秒 |
| `app_version` | 可选，可为 `null`；1 到 64 个 `0-9 A-Z a-z . + - _` |
| `encryption` | 不加密为 `null`（缺省也按 `null`）；加密时见下 |
| `payload` | 不加密时是内容对象；加密时是字符串 |

读取时：开头的 UTF-8 BOM 跳过；不认识的字段一律忽略（外层、内容对象、线路条目里都是）；文件大于上限直接拒绝，不解析。

### 加密

- 口令：UTF-8 字节原样使用，不做任何规范化；1 到 1024 字节。界面负责提示强度。
- 密钥：`PBKDF2-HMAC-SHA256(口令, salt, iterations, 32 字节)`。写出时 `iterations` = 600000（OWASP《Password Storage Cheat Sheet》对 PBKDF2-HMAC-SHA256 的当前建议）；读取时只接受 600000 到 2000000，低于下限的不是轻舟写的，高于上限的会让读取过慢。`salt` 16 字节（NIST SP 800-132 要求至少 128 位），每份备份从系统随机数重新取。
- 加密：AES-256-GCM，`nonce` 12 字节（NIST SP 800-38D 推荐长度），系统随机；每份备份的密钥都因 salt 不同而不同，所以随机 nonce 不会重复使用于同一密钥。明文是内容对象的紧凑 JSON（UTF-8）。`payload` = base64(密文 ‖ 16 字节标签)。
- 附加认证数据：外层字段组成的紧凑 JSON 数组的 UTF-8 字节：

  ```
  ["qingzhou-backup",1,created_at,app_version 或 null,"pbkdf2-hmac-sha256",iterations,salt,"aes-256-gcm",nonce]
  ```

  其中 salt 与 nonce 是文件里写的 base64 文本。Node 里就是 `Buffer.from(JSON.stringify([...]), 'utf8')`：这些字段只允许 JSON 不转义的字符，两边产生的字节完全相同。改动 `created_at`、`app_version`、`iterations`、`salt`、`nonce` 中任何一个都会让解密失败；`format`、`version`、`kdf`、`cipher` 改了会在解密前就被拒绝。
- 选型依据：这几样都是 Node 自带 `crypto` 模块现成的（`pbkdf2Sync`、`createCipheriv('aes-256-gcm')`、`setAAD`、`getAuthTag`），迁移工具不需要任何第三方包；Rust 侧用工作区里已经在用的 aws-lc-rs（服务和 rustls 用的同一份），没有新增需要下载的依赖。scrypt 更抗专用硬件，但工作区的依赖里没有现成实现。
- 解密失败（口令错、密文或被认证的外层字段被改、密文被截短）只报"口令不对，或者备份文件已损坏"，不区分是哪一种。

Node 里解开一份加密备份：

```js
const e = doc.encryption;
const key = crypto.pbkdf2Sync(Buffer.from(pass, 'utf8'), Buffer.from(e.salt, 'base64'), e.iterations, 32, 'sha256');
const body = Buffer.from(doc.payload, 'base64');
const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(e.nonce, 'base64'));
d.setAAD(Buffer.from(JSON.stringify(['qingzhou-backup', 1, doc.created_at, doc.app_version ?? null,
  e.kdf, e.iterations, e.salt, e.cipher, e.nonce]), 'utf8'));
d.setAuthTag(body.subarray(body.length - 16));
const content = JSON.parse(Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()]).toString('utf8'));
```

## 内容对象

每一部分都可以缺省（或写 `null`，`selected` 除外），缺省表示"备份里没有这部分，恢复时不动它"。

```json
{
  "lines": [ … ],
  "subscriptions": [ { "name": "示例订阅", "url": "https://sub.example.com/link?token=…" } ],
  "selected": 0,
  "routing": {
    "direct_programs": ["example-direct.exe"],
    "program_lines": [ { "program": "example-app.exe", "line": 3 } ]
  },
  "settings": { "theme": "dark", "close_to_tray": true, "launch_at_login": false,
                "connect_on_launch": true, "switch_mode": "restart", "hide_after_connect": false },
  "ui": { "closedSuggestions": ["awesun.exe|awesun_guard.exe"] }
}
```

完整的例子见 `tests/data/sample-content.json`。

### `lines`：线路

条目形状就是"轻舟线路文本"（`qingzhou-lines`，见 qz-proto 的 README）的条目，另外加了几项备份需要的字段：

| 字段 | 说明 |
|---|---|
| `link` / `outbound` / `config` | 三者恰好写一个，与轻舟线路文本相同。`link`：一条分享链接或一个 WireGuard `.conf` 的全文。`outbound`：一个 sing-box 出站对象（`type` 为 `wireguard` 或 `openvpn-client` 时是 endpoint 对象）。`config`：一个 sing-box 配置片段，对象里只读 `outbounds` 和 `endpoints` 两个数组（至少有一个，其余键不读、恢复时也不保留），用于由几个出站合成的线路，例如 Shadowsocks 经 `detour` 连 ShadowTLS。都按普通导入的全部规则读取（密钥除外，见表下"恢复时密钥逐字节保留"），必须恰好读出一条线路；读出零条或多条时报在 `lines[i]`，`config` 不是对象或里面没有这两个数组时报在 `lines[i].config`，数组位置写的不是数组时报在 `lines[i].config.outbounds` / `lines[i].config.endpoints` |
| `name` | 显示名，覆盖参数里的名字 |
| `verification` | 与 `LineVerifyMode` 完全相同：`learn`、`fixed { exits }`、`follow_domain { domain, grace_minutes? }`；缺省为 `learn` |
| `grace_minutes` | `follow_domain` 宽限分钟数的简写（只能和 `follow_domain` 一起用），读取时接受，写出时不用 |
| `via_relay` | 服务器只是中转；缺省 false |
| `pinned` | 星标；缺省 false |
| `subscription` | 所属订阅在 `subscriptions` 里的下标；缺省表示手动添加的线路 |
| `source` | 来源：`origin`（`manual` / `file`，只用于不属于订阅的线路）、`format`（`share_link`、`sing_box_json`、`sip008_json`、`clash_yaml`、`wire_guard_conf`、`openvpn_conf`）、`base64_wrapped`；各项可缺省，缺省时取读参数得到的值（手动、参数的格式、未经 base64 包装） |
| `name_edited` | 用户改过名字（订阅更新时保留名字）；缺省 false |
| `insecure_confirmed` | 用户曾允许这条线路不校验证书。不校验证书的线路必须写 `true`，否则这一条不合法（迁移工具：旧版里不校验证书的线路写 `true`） |

本包写出线路参数时（`body_from_node`）：ShadowTLS 写 `config: { "outbounds": [Shadowsocks 出站, ShadowTLS 出站] }`，其余都写 `outbound`；`tag` 是显示名（ShadowTLS 出站是显示名加 `-tls`）；TLS 的服务器名、ALPN、uTLS 指纹只在线路里有值时才写；信任的证书写成 sing-box 的行数组（相邻几行拼成一项，每项不超过 1 KiB，拼回去与原文一字不差）；Hysteria2 端口跳跃时 `server_port` 与 `server_ports` 都写；WireGuard 和 OpenVPN 写 endpoint 形式（OpenVPN 的账号密码还没填时也照写，恢复后仍是待填状态）。这些都是导入能原样读回的写法，`tests/lines.rs` 对每种协议核对"写出再读回得到同一条线路"。

**恢复时密钥逐字节保留，只做校验。** 读线路参数时（`draft_from_line`，经 qz-node 的 `import_text_keeping_secrets`），密码、ShadowTLS 密码、混淆密码这些自由格式的密钥原样取用：只检查不为空、不超过 1024 字节、没有换行或控制字符，不像粘贴、文件、订阅导入和修改参数那样先去首尾空白、再去一对成对的半角引号。这些密钥第一次导入时已经规整过一次，再规整一次会悄悄改掉真实密钥（首尾带空格的被削掉，带两层引号的再去一层）。所以存储里的密钥是什么，导出就写什么，恢复回来还是什么；迁移工具写旧版的密钥时也照原样写，不要自己规整。固定格式的密钥（VMess / VLESS / TUIC 的用户 ID、WireGuard 私钥和预共享密钥）不同：恢复时和普通导入一样，先去首尾空白、再去一对成对的半角引号，然后读成标准写法。这几种只存标准写法，规整不会把它变成另一个有效值，所以一对引号和首尾空白都不影响，读回来是标准写法。读不出来的仍然不合法：带两层引号的、内容本身不对的，以及首尾带换行或制表符的（原样模式下先按原样校验，换行和制表符是控制字符）。这时整份备份报在 `lines[i]`：用户看到"第 N 条线路的参数不完整或不正确，无法恢复。"；`FieldError` 的 `detail` 是导入给出的原因，例如"用户 ID 写得不对……"；服务按 qz-proto 的约定只把字段路径交给界面。迁移工具写固定格式的密钥时建议写标准形式，带一对引号也读得出。

### `subscriptions`：订阅

`name`（显示名）和 `url`（订阅地址，必须是 `https://`，不能带用户名密码，规则与存储相同）。同一份备份里两个订阅的地址不能相同（报在后一个的 `subscriptions[i].url`）。订阅的线路就是 `lines` 里 `subscription` 指向它的那些条目。

### `selected`

当前所选线路在 `lines` 里的下标；`null` 表示不选任何线路；缺省表示不动。写了下标就必须同时有 `lines`。

### `routing`：分流

恢复时整体替换。`direct_programs`：直连程序名；`program_lines`：`{ program, line }`，`line` 是 `lines` 的下标。缺省的列表按空列表处理。程序名的规则与存储、协议、配置生成三处一致：1 到 128 个字符的 `.exe` 文件名，不带文件夹，没有 Windows 不允许的字符、控制字符和双向文字控制符，首尾无空白；不能是轻舟自己的程序、向日葵里不该直连的组件、共享宿主或脚本解释器（`svchost.exe`、`cmd.exe`、`powershell.exe`、`python.exe` 等，清单见 qz-config 的 `SHARED_HOSTS`）；同一列表内忽略大小写不重复；同一程序不能既直连又指定线路。

"位置未核对"的标记不进备份：它是服务在加入名字时按本机情况查出来的，恢复时服务会对恢复进来的名字重新检查。

### `settings`：服务的偏好

`theme`（`system` / `light` / `dark`）、`close_to_tray`、`launch_at_login`、`connect_on_launch`、`switch_mode`（`hot` / `restart`）、`hide_after_connect`。每一项都可缺省，缺省的项保持原值。排查模式是状态不是偏好，不进备份。

### `ui`：界面自己的部分

一个 JSON 对象，键和值由界面定义，本包原样带过去，只限制：必须是对象，紧凑 JSON 不超过 64 KiB，嵌套不超过 16 层。

## 上限

| 项目 | 上限 | 依据 |
|---|---|---|
| 备份文件 | 1.5 MiB | 协议里导入文本的上限 `MAX_IMPORT_TEXT_BYTES`，保证一份备份能经一次请求传给服务。500 条普通线路加密后约几百 KiB |
| 线路 | 500 条 | 存储与协议 `MAX_LINES` |
| 订阅 | 64 个 | 存储与协议 `MAX_SUBSCRIPTIONS` |
| 每个分流列表 | 256 个程序 | 存储与协议 `MAX_PROGRAMS` |
| 程序名 | 128 个字符 | 存储与协议 `MAX_PROGRAM_CHARS` |
| 固定出口 | 16 个 | 存储与协议 `MAX_VERIFY_EXITS` |
| 订阅地址 | 2048 个字符 | 存储与协议 `MAX_URL_CHARS` |
| 名称（清理前） | 4 KiB | 导入的 `MAX_RAW_NAME_BYTES`；清理后最多 64 个字符 |
| 一条 `link` | 16 KiB | 导入的单条链接上限 |
| 一条线路的 `outbound` / `config` | 32 KiB（紧凑 JSON） | 导入接受的最大内联证书 16 KiB 的两倍 |
| `ui` | 64 KiB，16 层 | 本包 |
| 口令 | 1024 字节 | 本包 |
| PBKDF2 次数（读取） | 600000 到 2000000 | 见"加密" |

常量都在 `src/limits.rs`，与存储、协议相同的那些由编译期检查保证一致。

## 错误

`BackupError` 的每种错误都有给用户看的一句中文（`message()`）。与某个字段有关的错误带 `FieldError { path, message, detail }`：`path` 是从外层或内容对象顶部算起的路径，例如 `lines[3].verification.exits[0]`、`routing.program_lines[0].line`、`encryption.salt`；`message` 是通俗中文，不出现英文术语，线路叫"线路"；`detail` 是给日志看的技术细节（可能带协议或字段名），从不含密钥。

| 错误 | 什么时候 |
|---|---|
| `TooLarge` | 文件或写出的结果超过 1.5 MiB |
| `NotBackup` | 不是 JSON 对象，或 `format` 不对 |
| `UnsupportedVersion` | `version` 不认识 |
| `Damaged` | 外层缺字段、类型不对、base64 坏了、被截断 |
| `UnsupportedEncryption` | `kdf`、`cipher` 不认识，或 `iterations` 不在接受范围 |
| `PassphraseRequired` | 文件加了密，没给口令 |
| `WrongPassphraseOrDamaged` | 解密失败 |
| `BadPassphrase` | 写备份时口令为空或过长 |
| `Invalid` | 内容不合规则（计数、取值、引用、某条线路读不出来） |

一份内容要么整体合格，要么报出第一处问题；不会只恢复其中一部分。

## 密钥的处理

线路参数和订阅地址放在用完即清零的类型里（`LineBody`、`BackupSubscription`），`Debug` 输出不含它们；口令派生的密钥、明文缓冲和写出的文本都是清零缓冲，并且按最终大小一次分配，扩容不会留下副本。做不到的地方：serde_json 读取带转义字符的字符串时用的临时缓冲不清零；导入读线路时自己构造的字符串归导入管；操作系统可能把内存换出到磁盘。

## 做不到逐字段还原的地方

存储 → 备份 → 存储（`tests/store.rs` 用真实存储逐字段核对）之后，下面这些不同或不在备份里：

- 线路的标识、加入时间：恢复时由存储重新生成。线路状态（可用 / 缺密钥）由存储重新判断。
- 出口核对的记忆（记住的出口和时间）：不进备份，恢复后重新学习。
- 订阅的加入时间、上次更新时间、上次更新失败的记录：恢复时由存储重新记；更新时间会是恢复的时刻。
- 线路列表、分流、偏好的修订号：恢复后重新计数。
- 偏好里本版不认识、原样保留的字段（较新版本写的）：存储不对外提供，进不了备份。
- 排查模式的结束时间：是状态，不是偏好。
- "允许这台电脑上的其他账户控制轻舟"、管理者账户：与本机账户绑定，不进备份；恢复后按当前权限规则。
- "位置未核对"的程序标记：见 `routing`。
- 解析过的服务器地址缓存、诊断包标签密钥：本机数据。
- 线路的去重键：恢复时按线路参数重新计算；存储里的值本来就由同一算法算出，只有手工改过文件才会不同。
- 理论上的两种情况（任何导入都产生不了，只有手工改过存储文件才会出现）：域名服务器的线路把 TLS 服务器名清空了（读回时会按服务器域名补上）；Hysteria2 端口跳跃只有一段且就是服务器端口（读回时变成不跳跃）。`content_from_store` 会把读回后与原线路不同的线路列在 `inexact_lines`，把读不回来的线路略去并列在 `unrestorable_lines`。
- 缺密钥的线路备份不了（列在 `skipped_lines`）；没有订阅地址的订阅不进备份，它的线路按手动线路备份（列在 `subscriptions_without_url`）；指向被略去线路的分流条目和选择一并略去（`dropped_programs`、`selection_dropped`）。

## 给接线的人

### 导出

1. 读存储：`Store::lines()`，每条 `Store::node(id)`（失败记为 `None`）；`Store::subscriptions()` 与各自的 `Store::subscription_url(id)`；`selected_line()`、`routing().routing`、`preferences().preferences`，组成 `store::StoreSnapshot`。
2. `store::content_from_store(&snapshot, ui)`，`ui` 是界面交来的对象。把 `ExportReport` 里不为空的项告诉用户。
3. `write_backup`，`created_at_ms` 取当前时间，`app_version` 取产品版本。

### 恢复：并入现有数据

恢复只在没有连接时进行（由服务判断），所以不考虑正在使用的线路。规则（`store::restore_plan` 实现）：

- **线路**：并入现有线路库。按存储现有的去重键（协议、服务器、端口、TLS 服务器名、传输，不含密钥）找重复：手动添加的线路只和现有的手动线路比，订阅里的线路只和同一个（已存在的）订阅的线路比，先到先得，每条现有线路最多被匹配一次。重复的更新原线路（`LineAction::Update`，`replace_line`：保留原线路的编号、位置和它在分流里被指向的关系，参数和密钥换成备份里的）；不重复的新增（`Add`）；现有而备份里没有的线路不动。属于一个已存在订阅、但这个订阅里没有对应线路的备份线路跳过（`Skip`，理由写明）：已存在订阅的线路以订阅更新为准。备份里写了的每条线路设置（星标、出口核对方式、是否中转、改过的名字）对新增和更新的线路都生效，没写的保持原值（新增的取默认值）。
- **订阅**：按地址并入，现有订阅里已有相同地址的不重复添加（`SubscriptionAction::Existing`，名字不改）。
- **分流**：备份里有这一部分时整体替换成备份里的。现有的直连程序和程序指定里，备份没有的都会消失（`RestorePlan::routing_loss`，预览给出个数）；指向更新线路的程序指定，备份里也有的就保留。备份里指向被跳过线路的程序指定不写入，列在跳过项里。
- **设置**：备份里写了的项覆盖，没写的不动。
- **所选线路**：备份里写了就改成它（`null` 改为不选）；它指向的线路被跳过时不改，列在跳过项里。
- **上限**：现有线路加新增超过 500 条、现有订阅加新增超过 64 个时，`restore_plan` 直接报错（路径 `lines` / `subscriptions`），什么都不写。

每条线路读出时如果有值被换掉（例如不认识的浏览器指纹名改用 chrome）或字段被丢掉，句子放在 `RestoreLine::notices` 里（同一句只出现一次；名字、局域网地址、已确认的不校验证书这类提示不算）：这条线路照样恢复，只是和文件里写的不完全一样。本包自己写出的线路读回时这里总是空的（`tests/lines.rs` 核对）。

`store::preview(&file, &plan)` 给出确认信息 `RestorePreview`：新增几条、更新几条线路，新增几个订阅、几个已存在，恢复后直连程序和指定线路的程序各几个，现有分流里会消失几个，带哪几项设置（按设置页上的名字），所选线路改成哪条或不选，是否带界面偏好，跳过哪些条目及原因；`describe()` 把这些写成几句中文。

### 恢复：调用顺序

1. `read_backup` → 若 `is_encrypted()` 向用户要口令 → `open(passphrase)`。
2. 读现有存储组成 `StoreSnapshot`（与导出相同），`store::restore_plan(&content, &snapshot)`，`store::preview(&file, &plan)` 给用户确认。确认前存储有变动的话重做这一步。
3. 用户确认后按这个顺序写存储（`tests/store.rs` 的 `apply` 就是这样做的）：
   1. 记下现有线路的顺序；每个 `SubscriptionAction::Add` 的订阅 `add_subscription(name, url)`，记下新标识（`Existing` 的用现有标识）；
   2. 每条 `Update(标识)` 的线路 `replace_line(标识, new_line)`；
   3. 不属于订阅的 `Add` 线路按备份顺序一次 `add_lines`；每个新增订阅的 `Add` 线路一次 `replace_subscription_lines(新订阅标识, 这些线路)`，按 `RefreshOutcome::added` 的顺序对应；
   4. `reorder_lines(plan.final_order(&原有顺序, &各条线路的标识))`：原有线路位置不变，新增的按备份顺序接在后面；
   5. 每条恢复了的线路：`pinned` 有值时 `set_pinned`，`rename` 有值时 `rename_line`，`exit_check` 有值时 `set_exit_check`；
   6. `selection`：`Select(i)` 时 `select_line(第 i 条的标识)`，`Clear` 时 `select_line(None)`；
   7. `routing` 有值时 `store::routing_to_store(&routing, &各条线路的标识)`（被跳过的线路标识为 `None`，指向它们的条目自动略去），再经服务自己的分流设置逻辑写入（要走服务对程序位置的检查，不要直接调 `Store::set_routing`）；
   8. `settings` 有值时 `store::apply_settings(&settings, &当前偏好)` 后 `set_preferences`；
   9. `ui` 交回界面。
4. 新增的订阅恢复后要不要立即更新，由服务决定。

这一串写入不是一个事务：中途失败时已写的部分留下。建议服务在开始前确认快照仍是最新的，失败时把已完成的步骤告诉用户。

### 协议请求的设计估计

下表是设计备份格式时对协议请求的估计。实际的请求、字段和等待时间以 [`crates/qz-proto/README.md`](../qz-proto/README.md) 的“备份与恢复”为准（例如确认恢复时用的是 `restore_id`）。

| 请求 | 答复 | 权限 | 等待 |
|---|---|---|---|
| `export_backup { passphrase?: SecretText, ui }` | 与诊断包相同的分块下载：`backup_exported { export_id, file_name, size, sha256 }`，之后 `read_backup_chunk` | 完全权限（备份里有全部密钥） | 不加密时一秒以内；加密时 PBKDF2 约 0.2 到 1 秒（与机器有关），界面等待 10 秒足够 |
| `preview_restore { text: SecretText, passphrase?: SecretText }` | `restore_preview { preview_id, expires_at, encrypted, created_at, app_version, 上面 RestorePreview 的各项 }`，或错误 `passphrase_required` / `wrong_passphrase_or_damaged` / `invalid_argument`（带字段路径） | 完全权限 | 同上，加上每条线路走一遍导入，500 条约一秒；10 秒足够 |
| `confirm_restore { preview_id, parts }` | `restore_result`（各部分恢复了多少，哪些没有） | 完全权限 | 几次存储写入，数秒以内；15 秒足够 |

口令和备份文本只在这两步各传一次，按 `SecretText` 处理；1.5 MiB 的备份转义后不到 3 MiB，能装进一帧。服务不应按调用方给的路径读写文件，和诊断包一样由界面读写用户选的文件。

### 界面保存的偏好（给 `ui` 用）

- 服务的偏好（主题、关到托盘、开机启动、启动后自动连接、切换方式、连上后收起）在服务的存储里，走 `settings`，不要在 `ui` 里重复。"开机启动"由界面壳按这个偏好去改当前用户的 `Run` 项，本身不另存。
- 界面壳：窗口位置、大小、是否最大化（`app_config_dir` 下的 `window-state.json`）。与屏幕布局有关，建议不进备份。
- 前端：浏览器存储 `qingzhou.ui` 里的 `closedSuggestions`（用户关掉的首页建议，最多 20 组）。可以放进 `ui`。

## 依赖

| 依赖 | 版本 | 许可证 | 用途 |
|---|---|---|---|
| aws-lc-rs | 1.20 | ISC AND (Apache-2.0 OR ISC) | PBKDF2-HMAC-SHA256、AES-256-GCM；工作区里服务和 rustls 已在用 |
| base64 | 0.22 | MIT OR Apache-2.0 | salt、nonce、密文的编码；qz-node 已在用 |
| getrandom | 0.4 | MIT OR Apache-2.0 | 系统随机数；工作区共用 |
| zeroize | 1.9 | Apache-2.0 OR MIT | 清零；工作区共用 |
| serde_json | 1 | MIT OR Apache-2.0 | 工作区共用 |
| qz-node、qz-proto、qz-config、qz-store | 本仓库 | | 线路模型与导入、协议类型与上限、程序名规则、存储类型 |

## 测试

`cargo test -p qz-backup`：

- `tests/envelope.rs`：不加密与加密的往返、口令错、密文任一字节被改、外层每个参数被改、截断、超限、版本不认识、各部分缺省、不认识的字段、BOM、固定的加密样例（`tests/data/sample-encrypted.json`，口令见 `tests/common/mod.rs`，由 Node 脚本生成，守住格式不被无意改动）。
- `tests/content.rs`：每类非法值的字段路径与中文句子。
- `tests/lines.rs`：每种协议（Shadowsocks、ShadowTLS、VMess、VLESS、Trojan、Hysteria2、TUIC、AnyTLS、WireGuard、OpenVPN 及其各种变体）写出再读回得到同一条线路，直接读回和经加密文件读回都核对；首尾带空格、带一层或两层引号、带全角引号或全角空格的密钥恢复时逐字节保留，同样的文字普通导入仍规整；固定格式的密钥带一对引号或首尾空白时读成标准写法，带两层引号、内容不对或首尾带换行、制表符的整条拒绝并在 `detail` 里写明原因。
- `tests/store.rs`（Windows）：真实存储里的一份线路库备份后恢复到空存储，逐字段相同；存储里首尾带空格、带一层或两层引号、带全角引号或全角空格的密钥，导出（不加密和加密各一次）后恢复到空存储或恢复回原存储，读回逐字节相同，导出也不报"读回有差异"；恢复到已有数据的存储时按上面的规则并入（重复线路保留编号和分流指向、同地址订阅不重复加、多余线路不动、分流整体替换并算出消失几条、预览的每一项和中文句子）；超过线路上限时整份拒绝；缺密钥、读不回来、读回有差异的线路如实报告。
- `tests/node_interop.rs`：本机有 `node` 时，核对 Node 脚本写的不加密备份轻舟能读、Node 能解开固定样例、双方互相解开对方加密的备份；没有 `node` 时跳过并在输出里说明。
