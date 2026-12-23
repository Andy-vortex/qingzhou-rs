# 轻舟界面（app）

Tauri v2 窗口里的界面前端：Vite + TypeScript（strict）+ Svelte 5（runes）。不用组件库和 CSS 框架，设计令牌全部是 CSS 变量。界面完全离线：系统字体、无远程资源、无遥测。

界面不提权、不碰网络配置，只通过 `Backend` 读状态、发操作。数据一律是后台服务通信协议的类型，直接从生成的绑定引入（别名 `@proto` 指向 `../crates/qz-proto/bindings`，在 `vite.config.ts` 和 `tsconfig.json` 里配置，不复制、不修改那个目录）。Tauri 窗口里走壳的对接约定（`TauriTransport`），普通浏览器里自动换成说同一套协议的假实现（`MockTransport`）。

## 命令

| 命令 | 作用 |
|---|---|
| `npm run dev` | 开发服务器，固定 `localhost:1420`（strictPort），Tauri 的 `devUrl` 连这里 |
| `npm run build` | 产出 `dist/`，Tauri 的 `frontendDist` |
| `npm run check` | `svelte-check`，警告也算失败 |
| `npm run test` | Vitest 单元测试 |
| `npm run lint` | 设计令牌检查：样式里的字号、字重、行高、间距、圆角、描边、颜色、阴影、时长、曲线必须来自令牌 |

## 目录

```
src/
  main.ts                 入口：按 ?view= 选主窗口 / 提醒气泡
  App.svelte              主窗口：自绘标题栏 + 左侧导航 + 内容区
  styles/tokens.css       全部设计令牌（唯一允许出现原始数值的文件）
  styles/base.css         底色柔光、4 级字号类、两种材质、焦点环、按下反馈、退化
  lib/backend/types.ts    只放协议之外的类型：与壳的约定（连接状态、壳的错误、壳信息、导航、提醒小窗）
  lib/backend/backend.ts  Transport（与壳的约定 A–D）、Backend（每个协议请求一个方法）、BackendError
  lib/backend/tauri.ts    TauriTransport：qz_request / qz:event / qz_link / qz:link / qz_retry_link / qz_shell_info / qz:navigate / qz:window
  lib/backend/mock*.ts    MockTransport（说协议的假后端）、示例数据、导入识别（仅演示用）
  lib/diagnostics.ts      诊断包分块取回、核对 SHA-256、交给浏览器下载
  lib/shell/toast.ts      提醒小窗：toast_current / qz:toast / toast_action
  lib/backend/scenarios.ts / scenario-ids.ts   可一键切换的命名状态
  lib/present/*.ts        状态 → 视图的纯函数（状态区、检查项、线路、活动、导入）
  lib/copy.ts             所有用户可见文案
  lib/state/app.svelte.ts 全局状态与动作
  lib/ui/                 按下反馈、动效曲线、主题
  lib/shell/window.ts     窗口按钮（Tauri 官方窗口接口）
  components/             Button、Switch、Segmented、Panel、Menu、TextField、Checkbox、StatusRing 等
  pages/                  主页、线路（含导入流程）、分流、活动、设置
  views/                  提醒气泡（独立小窗口；托盘菜单用系统原生菜单，由界面壳实现）
  dev/DevPanel.svelte     开发用状态切换面板（生产构建不包含）
scripts/                  令牌检查
tests/                    单元测试
```

## 预览与检查用的 URL 参数

| 参数 | 取值 | 说明 |
|---|---|---|
| `page` | `home` `lines` `routing` `activity` `settings` | 页面 |
| `state` | 见下表 | 假后端直接进入该状态 |
| `theme` | `light` `dark` `system` | 本次会话的主题（不写入偏好） |
| `view` | `toast` | 提醒气泡的独立页面 |
| `kind` | `danger` `recovered` `tray` | 提醒气泡的种类（配合 `view=toast`；内容取自当前状态，种类与状态对不上时不显示） |
| `menu` | `last` | 线路页加载后自动滚到底并打开最后一条线路的菜单（看菜单向上翻转） |
| `frame` | `default`（976×680）`min`（776×600）`compact`（840×640，低于 860 断点）`wide`（1280×800） | 在浏览器里模拟窗口尺寸 |
| `freeze` | `1` | 冻结时钟、关闭所有动效，截图得到稳定的终态 |
| `motion` | `reduce` | 模拟系统"减少动态效果" |
| `transparency` | `reduce` | 模拟系统"减少透明度" |
| `dev` | `1` | 打开状态切换面板（只在 `npm run dev` 下有效；也可按 Ctrl+Shift+D） |

示例：`/?page=home&state=warn-dns&theme=dark&freeze=1`、`/?view=toast&kind=danger&state=danger-leak&theme=dark`、`/?page=lines&state=many-lines&menu=last&freeze=1`。

### 状态（`state=`）

| 值 | 含义 | 建议页面 |
|---|---|---|
| `empty` | 首次使用，没有线路 | home、lines |
| `idle` | 未连接 | home |
| `idle-foreign` | 另一个代理程序在运行，不能连接 | home |
| `starting` | 连接中 | home |
| `checking` | 已连接，正在检查线路 | home |
| `guest-idle` | 另一个 Windows 账户管理轻舟（访客），未连接：只读页 | home |
| `guest-connected` | 同上，已连接 | home |
| `guest-elevated` | 访客，但界面以管理员身份运行：可接管管理 | home |
| `self-test-connected` | 有连接时运行自检：网络核心试运行一项为“已跳过” | settings |
| `import-own` | 导入轻舟线路文本：预览里每条线路下一行写出它带的设置 | lines |
| `import-replaced` | 导入预览里一条线路有两处被换了值，逐句显示服务的原话 | lines |
| `backup-export` | 设置 › 导出备份面板，口令留空时的提醒与勾选 | settings |
| `backup-exported` | 导出完成：存放位置、摘要、一条“需要留意” | settings |
| `restore-passphrase` / `restore-wrong` | 恢复：要口令 / 口令不对（留在口令框） | settings |
| `restore-preview` | 恢复预览（含“需要留意”：会恢复但和文件里写的不一样的条目）：会新增和更新的线路、会消失的分流（醒目）、会改的设置、不会恢复的条目 | settings |
| `restore-done` | 恢复完成，含一条没能恢复的 | settings |
| `restore-partial` | 恢复写到一半失败：先列出写进去的数字，再列出失败那一步，后面“没有写入”的若干项折叠成“还有 N 项没有写入” | settings |
| `restore-conflict` | 确认时预览已作废（预览后有变化）：原样说明，并给“重新选择备份文件…” | settings |
| `restore-interrupted` / `restore-interrupted-none` / `restore-interrupted-tail` / `restore-interrupted-unknown` | 主页：启动后约 0.3 秒来一条“上次从备份恢复被中断了”的保留提醒（四种正文），按钮“打开备份与恢复” | home |
| `restore-connected` | 有连接时“从备份恢复…”不可用并写明原因 | settings |
| `guide` / `guide-missing` | 设置页打开“使用说明”（示例文字覆盖各种写法）；找不到说明时的提示 | settings |
| `routing-blocked` | 指定线路的程序走的线路用不了：行内写明原因；约 0.3 秒后来一条“有程序暂时不能联网”提醒（查看线路 / 去分流页） | routing |
| `routing-suggestions` | 向日葵建议卡；直连名单里的程序标“位置未核对” | routing |
| `self-test` | 打开设置时自动跑一次自检，全部通过 | settings |
| `self-test-failing` | 同上，2 项未通过（有详情可展开） | settings |
| `params-manual` | 手动添加的线路“线路 A”的参数面板（可改） | lines |
| `params-subscription` | 订阅线路的参数面板（只读，顶部显示原因） | lines |
| `params-insecure` | 不校验证书的线路：“证书校验：已关闭（不安全）”和“改为校验证书” | lines |
| `params-wireguard` | WireGuard 线路：查看指纹与由私钥推出的公钥 | lines |
| `params-openvpn` | OpenVPN 线路还没填账号密码：密码框自动打开，私钥只能重新导入来换 | lines |
| `switched` | 刚无缝切换完，状态区显示关掉的旧连接条数 | home |
| `connected` | 已连接，检查全部正常 | home |
| `switching` / `switching-restart` | 切换线路（无缝 / 断开几秒） | home |
| `warn-dns` | 网址解析可能被别的软件绕开 | home |
| `warn-dns-unknown` | 网址解析暂时无法检测 | home |
| `exit-changed` | 出口 IP 换了，服务已自动记下（info 级，只提示） | home |
| `warn-line-down` | 线路没有应答，正在重试核对（`line_retry`，倒计时按 `next_at` 本地走） | home |
| `warn-ports` | 系统端口用完的提示条 | home |
| `danger-restarting` | 连接服务意外停止，倒计时重连 | home、其他页（顶部危险条） |
| `danger-reconnecting` | 倒计时结束，正在重连 | home |
| `danger-leak` | 正在用真实 IP | home |
| `danger-unreachable` | 线路满 3 分钟没有应答（`exit_unreachable`），下方仍显示重试那一行 | home |
| `danger-relay` | 中转线路没到出口（`exit_via_relay`） | home |
| `failed` / `failed-other-vpn` / `failed-config` / `failed-danger` | 连接服务没能启动 / 其他 VPN 接管网络 / 配置没通过检查（带可展开的“技术细节”） / 自动重连失败 | home |
| `service-down` / `service-incompatible` | 连接状态 unavailable / incompatible，整页提示，可点“重试”（假后端会恢复成未连接）；service-down 时 Windows 报告服务已停止 | 任意 |
| `service-not-installed` / `service-disabled` / `service-starting` / `service-stopping` / `service-paused` / `service-no-answer` | 连不上后台服务时，按 `qz_service_probe` 的结果用通俗话说明：没安装、被禁用、正在启动、正在停止、被暂停、在运行但没回应 | 任意 |
| `request-timeout` | 每类操作第一次以壳的 timeout 拒绝，提示条带“重试” | home |
| `routing-conflict` | 读完分流后修订号被别处改动，第一次保存得到 conflict | 自动到 routing |
| `legacy-running` | 本机还有旧版轻舟在运行（`qz_shell_info.legacy_running`），主页显示警告提示条，“连接”仍可用 | home |
| `switch-mode-pending` | 切换方式已改，正在运行的连接仍按旧方式，设置页显示“下次连接后生效” | 自动到 settings |
| `many-lines` | 订阅里有很多条线路 | 自动到 lines |
| `stopping` | 正在断开 | home |
| `import-preview` / `import-success` / `import-partial` | 导入：确认预览 / 全部成功 / 部分失败 | 自动到 lines |
| `sub-error` | 订阅上次更新失败 | 自动到 lines |

## 规格对照

"规格"指界面设计规格的 B、C、D 节（背景、材质、颜色、字号、间距、动效、控件、文案、设置项）。

### B.1 背景柔光

| 条目 | 实现位置 |
|---|---|
| 不透明底色 + 左上、右下两团静态径向光，不随状态变色、不动 | `styles/base.css` `body` 的 `background-image`；颜色 `--bg` `--glow-a` `--glow-b` 在 `tokens.css` |
| 光团与底色明度差 ≤ 6 L* | `tests/tokens.test.ts`（"glows stay within 6 L*"）；深色光 A 不透明度见"偏离" |

### B.2 两种材质

| 条目 | 实现位置 |
|---|---|
| 毛玻璃只给承载内容的大面板：半透明底 + 30px 模糊 + 1px 细描边 | `.frosted`（`base.css`），用于状态区、各分组面板、提示条、提醒气泡 |
| 玻璃只给小控件：更通透、细亮边、不模糊 | `.glass` 与 `Button.svelte` 的 `.glass`；次按钮、分段滑块、开关关闭态轨道、输入框、菜单触发器 |
| 两者不嵌套；面板之间至少隔 16 | 面板只出现在页面一级；面板内部用行和 1px 分隔线；间距 `--gap-panel` / `--gap-group` |
| 浮层（下拉菜单）不加第二层模糊 | `.solid-float`：不透明底 + S1 阴影 |
| 退化：不支持 backdrop-filter、减少透明度、高对比 | `tokens.css` 的 `@supports not`、`prefers-reduced-transparency`；`base.css` 的 `forced-colors` |

### B.3 颜色

| 条目 | 实现位置 |
|---|---|
| 青瓷强调色只用于"你的选择"（选中行、开关开、主按钮、导航当前项） | `--accent` `--primary-fill`；`Rail.svelte` `Switch.svelte` 行内单选圈 |
| Ink1/2/3、Ok/Warn/Danger 三组状态色 | `tokens.css` 两套主题 |
| 深色主按钮不用整块亮青配深字 | 深色 `--primary-fill` 实色配白字（色值见"偏离"） |
| 文字对比度 WCAG AA | `tests/tokens.test.ts`（正文、状态文字对底色 ≥ 4.5，填充按钮白字 ≥ 4.5） |

### B.4 字号与字重

| 条目 | 实现位置 |
|---|---|
| 只有 24/32、16/24、14/22、12/18 四级，字重只有 400 / 600 | 令牌 `--fs-1..4` `--lh-1..4` `--fw-regular/strong`；类 `.t1..t4`；`npm run lint` 与 `tests/tokens.test.ts` 检查 |
| L1 每屏一次：主页状态标题、各页页标题、倒计时数字 | `Home.svelte` `#status-title`、`PageHeader.svelte`、`StatusRing.svelte` |
| 紧凑窗口不改字号，只收间距 | 各页 `@container window (width < 860px)` 只改 padding / 栅格 |
| 数字等宽 | `body { font-variant-numeric: tabular-nums }`，`.num` |
| 单行截断 + 悬停全文；说明最多 2 行 | `.truncate` + `title`；`.clamp-2` |

### B.5 间距、圆角、描边、阴影、图标

| 条目 | 实现位置 |
|---|---|
| 间距只有 4/8/12/16/24/32 | `--space-1..6` 及语义别名；lint 拒绝其他值 |
| 行高 44、面板内边距 16（紧凑 12）、页面外边距 24（紧凑 16）、分组标题到面板 8、分组之间 24 | `--row-h` `--pad-panel` `--pad-page` `--gap-title` `--gap-group` |
| 圆角只有 6 / 12 / 胶囊；同心规则 | `--radius-control` `--radius-panel` `--radius-pill`；面板里内缩 4px 的行用 `--radius-row`（= 12 − 4 = 8，同心圆角）。令牌检查要求 border-radius 只能是这四个令牌之一 |
| 描边只有 1px，焦点环 2px | `--hairline` `--focus-width` |
| 阴影只有 S1，只用于浮在桌面上的提醒和菜单 | `--shadow-s1`：提醒气泡、窗口内下拉菜单（见"偏离"） |
| 图标 20 网格、线宽固定 1.5、16/20 两档，状态区 32 用 2.4 | `components/icons.ts`、`Icon.svelte`（`vector-effect: non-scaling-stroke`） |
| 取消图标砖；行内图标下移 0.5px；不对称图形右移 1px | `Icon.svelte` 的 `inline` / `asymmetric`；`--icon-optical-y/x` |

### B.6 动效

| 条目 | 实现位置 |
|---|---|
| 快 100 / 中 200 / 慢 320 / 退出 200，减速曲线 (0.2,0,0,1)，退出 (0.4,0,1,1) | `--dur-*` `--ease-*`；脚本侧 `lib/ui/motion.ts` 从 CSS 读同一组令牌 |
| 页面切换淡入并上移 8px | `.enter`（`base.css`），`App.svelte` 的 `.page` |
| 状态区切换不跳变：标题、说明先淡出再淡入（各占中档的一半，新旧文字不同时出现），数字直接换 | `Home.svelte` 的 `{#key}` + `swapIn/swapOut`（`lib/ui/motion.ts` 的 `fadeThrough`）；倒计时数字不做动画 |
| 连接中 → 已连接：弧线从转动处停住并长满一圈，颜色 200ms 过渡 | `StatusRing.svelte`（Web Animations 冻结当前角度，`stroke-dashoffset` 慢档过渡） |
| 提醒气泡上移 12px 淡入；"高级"展开用慢档 | `.rise`；`Settings.svelte` 的 `.reveal` |
| 加载弧 1200ms 一圈；减少动态时位移缩放归零、淡入淡出 ≤ 80ms、加载弧 2000ms | `tokens.css` 的 `prefers-reduced-motion` 与 `[data-motion="reduce"]` |

### B.7 点击手感

| 条目 | 实现位置 |
|---|---|
| 悬停覆盖层快档淡入 | `.hoverable::before`（`base.css`） |
| 按下即时反馈（pointerdown，不等 click）：缩放 0.97 / 70ms / (0.3,0,0.7,1)，覆盖层加深；整行 0.99 | `lib/ui/press.ts`（`press` / `pressRow`），`.pressable[data-pressed]` |
| 抬起 160ms 减速回到 1，无回弹 | `.pressable` 的 `transition` |
| 禁用：不透明度 0.4、无悬停、箭头光标 | `.hoverable:disabled` |
| 焦点环 2px 强调色、外扩 2px、只在键盘操作时出现 | `:focus-visible`（轮廓随圆角外扩，即控件圆角 + 2） |

### B.8 控件

| 控件 | 实现位置 |
|---|---|
| 主按钮 32 / 状态区大按钮 40、细亮边 | `Button.svelte`（`primary`，`size="hero"`，`--edge-fill`） |
| 次按钮（玻璃）、文字按钮、危险按钮（只在危险态） | `Button.svelte` 的 `glass` / `text` / `danger` |
| 开关 40×22、圆点 16、无"开 / 关"字样 | `Switch.svelte` |
| 列表行 44、分隔线、悬停与按下 | 各页 `.rows`；`LineRow.svelte` |
| 输入框 32、标签宽 96 并按输入框中心对齐 | `TextField.svelte`（标签盒与输入框同高） |
| 分组面板：标题 L2 在面板外上方 8px | `Panel.svelte` |
| 状态标签一屏一个 | `Tag.svelte`，主页只用在"线路检查"标题旁；导航状态用圆点 + 文字 |
| 提示条 ≥ 40、毛玻璃、16 图标、32 关闭按钮 | `Banner.svelte` |
| 下拉菜单按最近的滚动容器决定向下或向上，并把高度限制在可见空间里 | `Menu.svelte` + `lib/ui/placement.ts` |
| 状态环 120 / 线宽 3，只有轨道和弧线 | `StatusRing.svelte` |

### C 文案

全部文案集中在 `lib/copy.ts`，组件里不拼接文字（组合句也是 copy.ts 里的函数）。用词：用户导入的是"线路"，"出口"只出现在"出口 IP"里；常驻程序叫"后台服务"，用户开关的是"连接"；"机场"写作"服务商"；国内名单统一叫"国内网站名单"；读不懂的内容写"无法识别"。完整的句子带句号，按钮、标题、标签不带。每条错误都说清发生了什么、该怎么办（后台服务没运行：先重试、再重启电脑、最后重装；界面与服务版本不一致：先退出重开）。日期统一为"12 月 16 日 10:30"。`tests/present.test.ts` 检查各状态的标题、说明和旧术语不再出现。

### D 设置项收拢

| 规格条目 | 处理 |
|---|---|
| 1、2、3、4、5、6（固定线路卡、预设、参数表单、备用线卡） | 公开版没有内置线路，这些整体由"线路"页取代：导入、改名、排序、删除、设为常用、订阅更新 |
| 7 无缝切换 | 设置 › 高级，默认开 |
| 8 直连程序 | 分流页；"添加程序"从正在运行的程序里选，或手输 exe 文件名，不预置任何具体软件；加入前行内确认（默认焦点在"取消"）；卡片标题旁写明"N 个程序直连（真实 IP）" |
| 9 指定线路的程序 | 分流页，每行一个下拉选择线路；所选线路被删时给出警示 |
| 10 关闭到托盘 | 设置第一张卡片，默认开，说明关掉的后果 |
| 11 连上后自动收起 | 设置 › 高级 |
| 12 国内网站名单更新 | 设置 › 高级；"立即更新"只在名单超过 7 天或上次更新失败时出现，连接并通过线路检查前按钮不可用并写明原因 |
| 13 排查模式 | 设置 › 高级，写明会记录完整程序路径（含 Windows 用户名）和"30 分钟后自动关闭"；开启后显示剩余分钟 |
| 14 导出诊断包 | 设置 › 高级，活动页底部也有；两处是同一个组件、同一段行内确认 |
| 15 数据文件夹 | 删除：数据目录归后台服务所有，界面不接触（协议里也没有这个请求） |
| 16 关于 | 页面最底部的两行小字（不做卡片）：版本，许可与署名 |

主设置是一张卡片（关闭到托盘、开机启动、自动连接、主题），下面是默认收起的"高级"，最底部是关于。线路和分流是独立页面。

### 其他要求

| 要求 | 实现位置 |
|---|---|
| 后端接口层，所有页面只依赖接口 | `lib/backend/backend.ts`；页面通过 `lib/state/app.svelte.ts` 调用 |
| 协议类型直接引入，不复制 | 别名 `@proto`；`types.ts` 只留壳约定 |
| 每个协议代码都有文案 | `tests/codes.test.ts` 读生成的绑定，逐个核对 `copy.ts` |
| 壳的对接约定 A–D | `tests/tauri.test.ts`（假的 invoke / listen） |
| 假后端能演示全部状态、两步导入、修订号冲突、分块导出、超时、连接中断 | `MockTransport.loadScenario`、`scenarios.ts`；`tests/mock.test.ts` |
| 开发用状态切换面板，生产不含 | `dev/DevPanel.svelte`，`App.svelte` 里只在 `import.meta.env.DEV` 下动态加载 |
| 自绘标题栏拖动区与窗口按钮位置 | `TitleBar.svelte`（`data-tauri-drag-region`，右侧 3 个 46×32 按钮） |
| 键盘可完整操作 | Tab 顺序按视觉顺序；分段控件方向键 / Home / End；菜单方向键、Esc 关闭并还焦点；线路行上下键移动焦点、Alt+↑/↓ 调整顺序；Ctrl+1..5 切换页面 |
| 可访问性标注 | `role="switch" / radiogroup / menu / menuitemradio / log / alert / status`，`aria-current`、`aria-expanded`、`aria-live` |
| 每个可交互元素都有可访问名称 | `tests/a11y.test.ts`：用 Svelte 服务端渲染把各页面、各状态、导入流程和提醒气泡渲染成 HTML，逐个检查名称不为空 |
| 后台服务的说法 | 没有"以管理员身份"之类的文案；服务未运行时先重试、再重启电脑、最后重装（`tests/toast.test.ts`） |
| 提醒小窗 | 透明无边框窗口 392 宽，136 / 有按钮 180 / 有时间行再 +24；卡片 = 窗口四边各减 16，用不透明浮层材质；`tests/layout-notices-and-tokens.test.ts` 用 tokens 逐项加出这三个高度 |
| 控件对比度 | 输入框、勾选框、单选圈、开关用 `--control-line`（≥ 3:1），占位文字用 `--placeholder`（≥ 4.5:1），数值和算法写在 tokens.css 注释里并有测试 |
| 尺寸也走 tokens | `npm run lint` 还检查 width / height / min-/max- / 列宽 / top 等的固定长度；`tests/layout-notices-and-tokens.test.ts` 检查每个 token 都被用到 |

## 有意偏离规格的地方

1. **深色光 A 的不透明度 0.18（规格写 0.30）**：0.30 时明度比底色高约 8.5 L*，违反同一节"≤ 6"的检查标准；0.18 约 5.3。
2. **深色主按钮 #367F75、深色危险按钮 #C24A35（规格写 #3F8F84、#D2553F）**：规格色配白色 14px 字只有 3.8:1 和 4.1:1，达不到 WCAG AA；改后色相不变，分别 4.7:1 和 4.9:1。
3. **窗口内下拉菜单用 S1 阴影**：规格只给提醒和托盘菜单用 S1（托盘菜单现由系统原生菜单实现）。下拉菜单若不加阴影会和面板融在一起；为了不叠第二层模糊，它用不透明底（不是毛玻璃）。
4. **危险态状态标题不用红色**：只留状态环、"恢复前先别登录账号或付款"、危险按钮三处红色，避免规格 A.3-1c 说的重点过多。
5. **引号用"微软雅黑"的全角字形**：Segoe UI 和"微软雅黑 UI"的弯引号是窄的，夹在中文里显得挤；用一个只覆盖引号和省略号的本地字体别名解决，不下载任何字体。
6. **导入流程是页面内的子视图，不是弹窗**：弹窗会在毛玻璃面板上再叠一层模糊。删除、改名也在行内确认。
7. **"检查项"详情文字统一用 Ink2**：状态靠前面的图标（对勾 / 叹号 / 叉）区分，颜色只上在图标上，避免一列彩色文字。

8. **提醒小窗的时间行用 24px 行高**：t4 字号的时间单独占一行 24（等于标题行高），这样有时间时正好 +24；若改成常规的"4 间距 + 18 行高"则是 +22。

## 备份与恢复

设置页单独一节（不在“高级”里），线路页空状态也有“从备份恢复”入口；访客看不到。导出：口令两栏可留空，留空要勾选“不设口令也要导出”；服务准备好文件后，把回答里的 `file` 原样交给壳的 `qz_save_backup`，由壳分块取回、核对、存到“下载”文件夹（备份内容不进页面），再用 `qz_reveal_download` 指给用户看。浏览器预览里没有壳，保存是假的（只回文件名），演示状态不下载、不弹对话框、不写本地存储。恢复：壳的打开文件对话框 `qz_pick_backup`（返回 null 或 `{ name, text }`；壳的文件类错误带一句中文，原样显示）→ `preview_restore`（要口令时再发一次）→ 预览 → `confirm_restore`。口令只在发请求的那一刻用，用完清空，不写进本地存储；备份文件全文在恢复完成或取消后丢弃。界面自己的偏好（目前只有关掉的分流建议）作为 `ui` 带进备份，恢复时只认识的键才读回。

## 按账户的权限

权限只看链路信息里的 `access`（`qz_link` / `qz:link`），界面不发 `get_access`。访客（`guest`）只显示一页：连接阶段、谁在管理、怎么办；侧边导航收起，只读 `get_status`，不读线路、分流、设置、活动，也不显示提示条。权限在访客与完全之间变化时，界面先显示“正在载入”，再按新权限整页重读。设置 › 高级里的“允许这台电脑上的其他账户控制轻舟”用 `set_shared_control`，当前值取链路信息里的 `shared_control`。`tests/guest.test.ts` 用假后端记下收到的请求种类，守着访客不发会被拒的请求。

## 已知限制

- 诊断包用浏览器下载（Blob + a[download]）保存：壳把它存进当前用户的“下载”文件夹，结束后发 `qz:download`（`{ file_name, ok }`），界面据此提示已保存（文件名以事件里的为准，重名时壳会改名）或失败；30 秒没有结果时提示“结果不确定”。下载名直接用服务给的 file_name；同一时间只有一个下载；blob 地址在收到事件或超时后才释放。这一步封装在 `saveDiagnosticsFile`（`lib/diagnostics.ts`）里，换成壳的保存命令时只改这一个函数。
- 主窗口收进托盘时，每秒一次的显示时钟（`app.now`）暂停：壳在隐藏、显示主窗口时发 `qz:window`（`{ visible }`），启动时 `qz_shell_info` 的 `window_visible` 说明是否一开始就隐藏；获得焦点或页面变为可见也会恢复，页面变为隐藏也会暂停。没有收到这些信号时时钟照常走。`now` 只用于显示，定时动作都在服务和壳里（`tests/window-clock.test.ts`）。
- 托盘菜单由界面壳用系统原生菜单实现；`prepare_quit` 只由壳发送，界面不暴露。
- `tests/a11y.test.ts` 用服务端渲染，靠 onMount 才加载的内容（分流页的程序行、活动页的记录）不在检查范围内；它们的按钮都带 aria-label。
- 导入识别只在假后端里做了演示级的识别（取名称、协议、服务器、明显问题），真正的解析在后台服务。
- 页面进入时的淡入作用在包含毛玻璃面板的容器上，Chromium 在这 200ms 里会暂停面板的背景模糊；背景只是柔光，肉眼几乎看不出。
- 线路排序没有做拖动，只有菜单里的上移 / 下移和 Alt+↑/↓。
