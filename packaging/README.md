# 轻舟 Windows 安装包

本目录是轻舟（Rust 版）Windows 安装包的方案和全部打包文件，写给要构建或修改安装包的人。

```
packaging/
├─ README.md                       本文件：方案、操作步骤、已知缺口
├─ build.ps1                       构建脚本：编译、核对第三方文件、摆放、打包
├─ third-party.lock.psd1           随包第三方文件的版本、来源和 SHA-256（构建前必须填好）
├─ installer/
│  ├─ hooks.nsh                    Tauri NSIS 安装钩子（安装前后、卸载前后）
│  ├─ self-test.cmd                安装后改名为“运行自检.cmd”，双击运行命令行自检
│  └─ qz-setup.ps1                 钩子调用的辅助脚本（检查位置和冲突、一步建目录、核对清单、停/注册/启动/删除服务、数据目录）
├─ notices/
│  ├─ generate-notices.ps1         生成 THIRD-PARTY-NOTICES.txt
│  ├─ about.toml / about.hbs       cargo-about 的许可证白名单和输出模板
│  ├─ npm-licenses.mjs             借前端自己的 Vite 列出打进产物的 npm 依赖及许可证
│  └─ THIRD-PARTY-NOTICES.header.txt  声明文件的模板
├─ third-party/
│  ├─ SING-BOX-NOTICE.template.txt sing-box 说明（版本、许可证、源码获取途径）的模板
│  ├─ RULES-NOTICE.template.txt    规则文件说明的模板
│  └─ gpl-3.0.txt                  GPL 第 3 版全文，原样，可作 -GplText 传入（LF 换行，校验值在清单里）
└─ out/                            构建时生成（已在 .gitignore 里）
```

与之配套的是 `app/src-tauri/tauri.conf.json` 的 `bundle` 一节。

---

## 1. 用什么做安装包

**Tauri v2 自带的 NSIS 打包，全机安装（`installMode: perMachine`，需要管理员权限），加安装钩子。**

理由：

- 界面本来就是 Tauri v2 程序，自带打包会处理 WebView2 运行时、开始菜单快捷方式、卸载信息、升级时先卸旧版、代码签名，不必自己维护一套安装脚本。
- 全机安装是必须的：后台服务以 LocalSystem 身份注册，注册服务需要管理员权限；服务程序和网络核心必须放在普通用户改不了的目录里（否则任何用户替换掉服务程序就能以 SYSTEM 身份运行代码）。
- 服务的注册、停止、删除以及与旧版共存的检查，Tauri 不管，用它提供的四个钩子（`NSIS_HOOK_PREINSTALL`、`NSIS_HOOK_POSTINSTALL`、`NSIS_HOOK_PREUNINSTALL`、`NSIS_HOOK_POSTUNINSTALL`）补上。钩子文件由 `bundle > windows > nsis > installerHooks` 引用。

不用 Tauri 的 MSI（WiX）：WiX 要另写自定义动作才能做同样的事，而且没有 NSIS 钩子这样直接的插入点。也不用自定义 NSIS 模板（`nsis > template`）：那要复制并长期跟进 Tauri 的整份模板，钩子足够。

钩子本身只负责弹提示、决定重试还是中止；具体工作交给 `installer/qz-setup.ps1`（编译时嵌入安装程序，运行时解出到 Windows\Temp 下的一个新文件，以 Windows 目录为当前目录、用 64 位 Windows PowerShell 执行，每个动作用退出码报告结果；放在哪里、为什么见第 11 节）。这一版有意由脚本代办，不给服务程序加安装和卸载子命令（见第 10 节缺口 1）。

### 安装钩子依赖的 Tauri 模板细节

以下内容读 Tauri 当前 NSIS 模板得出，升级 Tauri CLI 时要重新核对：

- `NSIS_HOOK_PREINSTALL` 在 `SetOutPath $INSTDIR` 之后、模板自带的“程序在运行”检查（`CheckIfAppIsRunning`）之前执行；卸载时 `NSIS_HOOK_PREUNINSTALL` 同样在该检查之前。模板的检查用系统的重启管理器只找 `$INSTDIR\Qingzhou.exe`，找到后会提出“结束进程”。钩子先请用户自己退出，所以模板的检查通常什么也找不到；静默安装时钩子直接中止，不会走到模板的强制结束。
- 模板变量 `$UpdateMode`（以 `/UPDATE` 运行时为 1）和 `$DeleteAppDataCheckboxState`（卸载界面勾选“删除应用数据”或带 `/DELETEAPPDATA` 时为 1）被钩子直接使用。`build.ps1` 要求 Tauri CLI 的主次版本与界面依赖的 `tauri` 一致，就是为了不在不知情时换了模板。
- 升级：新安装程序发现已安装的版本时，会在复制文件之前原地运行旧版的卸载程序，然后再执行安装。只有新安装程序本身以 `/UPDATE` 运行时，才给旧卸载程序带上 `/UPDATE`；普通的双击升级不带，旧卸载程序按正常卸载走（会删除服务记录，但不删数据，除非用户在它的界面上勾选并确认）。

## 2. 安装目录布局

默认安装目录是 `C:\Program Files\轻舟`（Tauri 按 `productName` 决定）。

**对安装目录所在位置的要求。** 除了安装目录本身只允许管理员修改（第 3 节），从它的父目录一直到卷的根目录，每一级上级目录都不能被普通用户改名、删除或替换——能把某一级上级目录改名的人，可以把整棵安装目录挪走、在原路径造一棵假的，服务注册的路径就指向了假程序。具体规则（每一级都要满足）：

- 存在，且不是目录链接；
- 所有者是 SYSTEM、Administrators 或 TrustedInstaller；
- 访问控制列表不是 NULL；
- 没有允许项把“删除、删除子项、改权限、取所有权”（以及包含它们的 GENERIC_ALL、MAXIMUM_ALLOWED）授予其他账户。仅继承的允许项不算（它不作用于该目录本身），拒绝项不算，CREATOR OWNER 不算；
- 卷的根目录上“删除”一项豁免（根目录不能被改名或删除），其余各项照查。

服务启动时按这套规则自查（`crates/qz-winsvc/src/installdir.rs`：模块文档的 Ancestors 一段、`REPLACE_RIGHTS`、`check_object` 的 `Rule::Ancestor` 与 `Rule::VolumeRoot` 分支），不通过就拒绝启动网络核心。安装程序在第一步用同样的规则预检（`qz-setup.ps1` 的 `Test-AncestorsSafe` / `Get-AncestorProblems`，退出码 5），提前挡住，免得装好了却用不了。**两边的规则必须保持一致，改一边要同步另一边。** 预检只读，不修改任何上级目录的权限。

实际效果：默认目录（Program Files 下）通过；盘符根下直接新建的文件夹（例如 `D:\轻舟`）在常见的卷权限下通过；用户目录、临时目录以及数据盘上普通用户建的文件夹里的子文件夹通常不通过。

### 安装目录文件清单

**安装脚本与服务自查是同一规则的两份实现，改一边须同步另一边。** 安装程序这一份在 `installer/qz-setup.ps1`（`$ManifestDirs`、`$ManifestFiles`、`$ExecutableExtensions`、`Test-Manifest`，由 `VerifyInstallDir` 在复制完成后调用）；后台服务运行时的自查是另一份（`crates/qz-winsvc`、`crates/qz-service` 一侧）。本节是两边共同对照的准绳。

安装完成后，安装目录里应当恰好是下面这些（全部由 Tauri 的 NSIS 模板按 `tauri.conf.json` 和 `build.ps1` 生成的补充配置放下；安装钩子自己不往安装目录里放任何文件）：

| 路径（相对安装目录） | 类型 | 谁放的 | 内容 |
|---|---|---|---|
| `Qingzhou.exe` | 文件 | 模板，主程序（`mainBinaryName`） | 界面 |
| `QingzhouService.exe` | 文件 | 模板，`bundle.externalBin`（去掉目标三元组后缀） | 后台服务 |
| `uninstall.exe` | 文件 | 模板，`WriteUninstaller` | 卸载程序 |
| `core\` | 目录 | 模板，`bundle.resources` | |
| `core\sing-box.exe` | 文件 | 模板，`bundle.resources` | 网络核心，与上游发布逐字节相同 |
| `rules\` | 目录 | 模板，`bundle.resources` | |
| `rules\geoip-cn.srs` | 文件 | 模板，`bundle.resources` | 自带规则 |
| `rules\geosite-cn.srs` | 文件 | 模板，`bundle.resources` | 自带规则 |
| `licenses\` | 目录 | 模板，`bundle.resources` | |
| `licenses\THIRD-PARTY-NOTICES.txt` | 文件 | 模板，`bundle.resources` | Rust 与前端依赖的许可证声明 |
| `licenses\SING-BOX-NOTICE.txt` | 文件 | 模板，`bundle.resources` | sing-box 的版本、校验值、源码获取途径 |
| `licenses\LICENSE-sing-box.txt` | 文件 | 模板，`bundle.resources` | sing-box 上游的授权声明 |
| `licenses\GPL-3.0.txt` | 文件 | 模板，`bundle.resources` | GPL 第 3 版全文 |
| `licenses\RULES-NOTICE.txt` | 文件 | 模板，`bundle.resources` | 规则文件的来源与许可证 |
| `licenses\LICENSE-qingzhou.txt` | 文件 | 模板，`bundle.resources` | 轻舟自己的许可证（Apache License 2.0 全文），取自仓库根目录的 `LICENSE`，`build.ps1` 转成带 BOM 的 UTF-8、CRLF |
| `licenses\NOTICE-qingzhou.txt` | 文件 | 模板，`bundle.resources` | 轻舟自己的 NOTICE（Apache-2.0 第 4(d) 条），取自仓库根目录的 `NOTICE`，处理同上 |
| `使用说明.txt` | 文件 | 模板，`bundle.resources` | 给用户的使用说明，取自仓库的 `docs/使用说明.md`，`build.ps1` 转成带 BOM 的 UTF-8、CRLF，改用 .txt 扩展名（记事本直接能打开） |
| `运行自检.cmd` | 文件 | 模板，`bundle.resources` | 命令行自检（见第 9 节“命令行自检”），取自 `packaging/installer/self-test.cmd`，原样复制；可执行类文件，必须在清单里 |

核对规则：

- 清单外的**子目录**一律算失败（例如 `Qingzhou.exe.local` 这类能改变 DLL 加载的目录）。
- 清单外的**可执行类文件**一律算失败：`.exe .dll .sys .drv .ocx .cpl .scr .com .efi .mui .winmd .node .msi .msp .mst .msix .appx .ps1 .psm1 .psd1 .ps1xml .bat .cmd .vbs .vbe .js .jse .wsf .wsh .hta .lnk .pif .url .reg .inf .jar .manifest .config .local`，以及没有扩展名的文件。
- 清单外的其他文件只记录、不算失败（安装程序这一份如此；服务一侧可以更严）。
- 安装刚完成时，清单内的文件必须齐全；判断“已有目录是不是轻舟上次安装留下的”时允许缺。
- 目录本身权限受保护（不继承上级）；每个条目不是链接、所有者是 SYSTEM / Administrators / TrustedInstaller、没有允许项把写入类权限给其他账户（仅继承的允许项也算，CREATOR OWNER 除外）。

服务自查的清单是 `crates/qz-service/src/prod.rs` 的 `INSTALL_MANIFEST`，与上表的文件一一对应。服务启动时和每次启动网络核心前，`ProdInstall::verify` 用 `InstallLayout::checked_files` 取出要查的文件，交给 qz-winsvc 的 `verify_install_dir_strict`（只读）：

- 要查哪些文件：必需的四个（`QingzhouService.exe`、`core\sing-box.exe`、`rules\geoip-cn.srs`、`rules\geosite-cn.srs`）总要查，缺了就不通过；可选的（`Qingzhou.exe`、`uninstall.exe`、`licenses\` 下的声明、`使用说明.txt`、`运行自检.cmd`）缺了不算错，在的话同样要查。
- 查什么：安装目录、各级上级目录和上述文件及途经的目录，所有者是否可信、是否只有可信账户能写（规则见本节开头）。
- 清单外的东西：安装目录以及放着清单文件的子目录里，不允许有清单外的可执行类条目（按长文件名和 8.3 短文件名的扩展名判断，也查命名数据流）；清单外的其他文件（文档、图标等）允许存在。不放清单文件的子目录不进入检查。
- 不通过：拒绝启动网络核心，并在事件记录里写明原因。

如果 Tauri 升级后模板往安装目录里多放了文件（例如新的运行库），要同时改这张表、`qz-setup.ps1` 的清单和服务一侧的清单，否则安装会在 `VerifyInstallDir` 处中止（代码 74）。

与代码的对应（读代码核对过）：

| 要求 | 出处 | 布局里的位置 |
|---|---|---|
| 核心在“服务程序所在目录\core\sing-box.exe” | `crates/qz-service/src/prod.rs` 的 `InstallLayout::new`（`CORE_DIR`、`qz_config::constants::CORE_PROGRAM`） | `core\sing-box.exe` |
| 自带规则在“服务程序所在目录\rules\” | 同上（`RULES_DIR`），首次启动或本地副本损坏时由 `crates/qz-service/src/rules.rs::prepare` 复制到数据目录 | `rules\*.srs` |
| 服务从自己的位置推出安装目录 | `crates/qz-service/src/lib.rs::run_from_args`（`current_exe().parent()`） | 服务程序在安装目录顶层 |
| 三个程序名 | `crates/qz-config/src/constants.rs`（`UI_PROGRAM`、`SERVICE_PROGRAM`、`CORE_PROGRAM`），配置把它们列为不走直连 | 名字不能改 |
| 服务启动时记下核心的 SHA-256，每次启动核心前复核 | `prod.rs` 的 `ProdRunner::new` / `CoreCommand.expected_sha256` | 升级时先停服务再换核心，新服务启动时重新记录 |

界面找服务不靠路径：界面经固定的命名管道 `\\.\pipe\Qingzhou.Svc.Control.v1` 连服务（`app/src-tauri/src/service/mod.rs` 的 `SERVICE_PIPE_NAME`，与 `crates/qz-winsvc/src/host.rs` 的 `DEFAULT_PIPE_NAME` 相同），并只信任 SYSTEM 或 Administrators 拥有的管道（`ServerPolicy::privileged()`）。因此界面和服务放在哪里都能互相找到；放在同一目录只是为了让服务能按 `InstallLayout` 找到核心和规则。

文件怎么进安装包：

- `QingzhouService.exe` 走 `bundle.externalBin`：Tauri 要求文件名带目标三元组（`QingzhouService-x86_64-pc-windows-msvc.exe`），安装时去掉后缀放到主程序旁边；Tauri 签名时会一并签它。
- `sing-box.exe`、规则和许可证文件走 `bundle.resources` 的映射写法（源路径 → 安装目录下的相对路径）。资源不会被 Tauri 签名，这正合适：sing-box 应保持与上游发布完全相同的字节。
- 使用说明同样走 `bundle.resources`：`build.ps1` 第 1 步读入仓库的 `docs/使用说明.md`，核对其中的 IPv4 地址都在文档保留网段（192.0.2.0/24、198.51.100.0/24、203.0.113.0/24）、没有完整的分享链接，否则停止；第 6 步把它转成带 BOM 的 UTF-8、CRLF，放到摆放目录顶层的 `使用说明.txt`。改了安装后的文件名，要同时改 `build.ps1` 的 `$UserGuideName`、`qz-setup.ps1` 的 `$UserGuide` 和 `crates/qz-service/src/prod.rs` 的 `INSTALL_MANIFEST`。
- `运行自检.cmd` 同样走 `bundle.resources`：源文件是 `packaging/installer/self-test.cmd`（文件名用 ASCII）。`build.ps1` 第 1 步核对它只含 ASCII、换行全是 CRLF、含调用 `QingzhouService.exe self-test` 的那一行，否则停止；第 6 步原样复制到摆放目录顶层，改名为 `运行自检.cmd`。只用 ASCII 的理由：cmd 按控制台代码页读批处理，纯 ASCII 在任何代码页下读出来都一样，所以不需要 `chcp`；中文安装路径由 cmd 自己展开 `%~dp0`，不受代码页影响；服务程序的中文报告走控制台的 Unicode 接口输出。它是可执行类文件，改名或删掉时要同时改 `build.ps1` 的 `$SelfTestCmdName`、`qz-setup.ps1` 的 `$SelfTestCmd` 和 `prod.rs` 的 `INSTALL_MANIFEST`，否则安装会在 `VerifyInstallDir` 处中止（代码 74），服务也会拒绝启动网络核心。卸载时与其他资源文件一样由 Tauri 的卸载程序删除，钩子不需要另外处理。
- 这两项**不写在 `tauri.conf.json` 里**，而是由 `build.ps1` 生成补充配置 `out/tauri.packaging.conf.json`，以 `--config` 合并。原因：`tauri-build` 在每次 `cargo build` 界面时都会复制 externalBin 和 resources，文件不存在就报错；写进主配置会让平时开发编译界面失败。

## 3. 后台服务的注册、启动、停止、卸载

服务的各项设置以 `crates/qz-winsvc/src/host.rs` 的 `install_plan` 为准，钩子按它执行：

| 项目 | 取值 | 说明 |
|---|---|---|
| 服务名 | `QingzhouSvc` | `DEFAULT_SERVICE_NAME` |
| 显示名 / 说明 | 轻舟后台服务 / 轻舟的后台服务：生成并校验网络配置、管理网络核心。 | `InstallSpec::new` |
| 程序路径 | `"<安装目录>\QingzhouService.exe"`，带引号，无参数 | 不带 `--console` 即以服务方式运行 |
| 账户 | LocalSystem | 建 TUN、改路由需要 |
| 启动类型 | 自动，不延迟 | 不提权的界面无法自己启动服务 |
| 失败后的恢复 | 5 秒、10 秒、30 秒后重启；一天后清零计数；以错误码退出也算失败 | `sc failure` + `sc failureflag 1` |
| 服务 SID 类型 | unrestricted | 受限令牌会妨碍核心配置网络 |
| 依赖项 | 无 | 服务开机后不会自行连接（只在同一次开机内恢复异常退出前的连接），不需要等其他服务 |
| 预关机超时 | 15 秒 | `sc.exe` 不能设置，注册服务时直接写本服务注册表项 `HKLM\SYSTEM\CurrentControlSet\Services\QingzhouSvc` 下的 `PreshutdownTimeout`（DWORD，15000 毫秒）。服务控制管理器在内存里缓存服务配置，直接写注册表的值一般在下次开机后才生效（未实测） |

**由谁执行。** 服务程序只有 `--console` 一个开关（`run_from_args` → `RunMode::from_args`），没有安装或卸载子命令；`qz-winsvc` 里的 `install_plan` / `install` / `uninstall` 写好了但没有入口调用。**这一版有意不给服务程序加子命令，继续由安装钩子代办**：`New-Service` 创建、`sc.exe config / description / failure / failureflag / sidtype` 设置、写注册表设预关机超时、`Win32_Service.Change` 更新程序路径、`sc.exe delete` 删除。以后若加了子命令，只需把 `qz-setup.ps1` 的 `RegisterService` / `RemoveService` 换成调用子命令，钩子的提示和流程不用改。

### 安装（含升级）的顺序

`NSIS_HOOK_PREINSTALL`（模板此前已执行 `SetOutPath $INSTDIR`：目录已按继承权限建出，安装程序的当前目录正指着它）：

0. **准备辅助脚本，移开当前目录**：把 `qz-setup.ps1` 解出到 Windows\Temp 下的一个新文件（理由见第 11 节），再把输出目录（当前目录）移到 Windows 目录（`$WINDIR`），免得安装程序自己占着 `$INSTDIR` 而删不掉它。当前目录必须是只有管理员和系统能写的目录，不能用安装程序自己的插件目录（`$PLUGINSDIR`），理由见第 11 节。
1. **检查安装位置**（`CheckInstallDir`，只读）：拒绝网络路径和磁盘根目录；逐级检查上级目录（规则见第 2 节），有任何一级可被普通用户改名、删除或替换就拒绝（代码 5），提示用默认目录或盘符根下的新文件夹；已有目录里只允许出现轻舟自己的文件名。
2. **检查冲突**（`CheckConflicts`）：按进程名找 `Qingzhou.exe`、`QingzhouService.exe`、`sing-box.exe`，按程序路径区分。本安装目录（或已注册服务所在目录）里的界面在运行 → 请用户从托盘退出；其他位置的任何一个在运行（旧版，或别的 sing-box）→ 请用户在旧版里断开并退出。用户点“重试”再查，点“取消”中止安装。**不结束任何进程。** 静默安装时直接中止。本程序自己的服务和它拉起的核心不算冲突，下一步有序停止。
3. **停止服务**（`StopService`，升级时才有事可做）：请求停止，等服务进入“已停止”（最长 90 秒；服务停止时会先有序断开连接），再等服务进程退出（30 秒），再核对服务目录下的 `core\sing-box.exe` 已退出（15 秒；核心在服务的作业对象里，服务进程一退出它就结束）。任何一步超时都提示“重试 / 取消”，取消就中止安装、不替换文件。
4. **准备安装目录**（`PrepareInstallDir`，紧挨着复制文件）：
   - **轻舟上次安装留下的目录**（不是链接；权限受保护、不继承上级；整棵树所有者可信、只有可信账户能写；内容都在清单内）原样沿用，不改任何权限。
   - **其他空目录**——包括模板 `SetOutPath` 刚按继承权限建出的、别人预先建好的——先删掉，再用 `CreateDirectoryW` 带着收紧后的安全描述符（所有者 Administrators；受保护；SYSTEM、Administrators 完全控制，Users 和应用包只读执行）**一步建出**。新目录从诞生起就只有管理员和系统能写，不存在“先按继承权限建、再改权限”的宽松阶段。`CreateDirectoryW` 在目录已存在时返回失败，不会像 .NET 的建目录接口那样默默沿用别人抢先建的目录。
   - 建好后核对确实是刚建的那个：不是链接、所有者是 Administrators、权限受保护、只有可信账户能写、空。
   - **非空且不是我们的目录**拒绝（代码 2）；空目录删不掉（代码 71，例如有人握着不允许共享删除的句柄）、建不出（代码 72，例如删除和创建之间被人抢先建了同名目录）、建出后核对不对（代码 73），一律中止并提示。
5. **把输出目录设回 `$INSTDIR`**，模板随后按它复制主程序。

然后 Tauri 复制文件、写卸载信息和快捷方式。文件写进的是第 4 步建出（或沿用）的受保护目录，普通用户从写下的那一刻起就改不了。

`NSIS_HOOK_POSTINSTALL`（开头把当前目录设到 Windows 目录，结尾设回 `$INSTDIR`；安装目录在第 6 步核对之前不拿来当当前目录）：

6. **只读核对**（`VerifyInstallDir`）：**只核对，不修正任何所有者或权限。** 目录权限受保护；每个条目不是链接、所有者可信、不允许其他账户写入（代码 70）；内容符合第 2 节的文件清单——清单外的子目录或可执行类文件、清单内文件缺失都算失败（代码 74）。提权的安装程序放下的文件，所有者本来就是 Administrators、权限从受保护的目录继承，不需要修正；出现不符合的条目，说明有不该有的东西，中止、不注册服务。（不能“先把所有者改成管理员组再核对”：那样会替别人放进来的文件洗白。）
7. **准备数据目录**（`PrepareDataDir`）：`%ProgramData%\QingzhouSvc` 不存在就按服务的权限（`datadir.rs` 的 `SERVICE_DIR_SDDL`）一步建好；存在、不是链接、所有者是 SYSTEM 或 Administrators 就沿用（服务启动时会自己重新套上受保护的权限，与 `ensure_secure_dir` 一致）；否则（普通用户抢先建的，或是链接）改名移开为 `QingzhouSvc.untrusted-<日期>-<时间>`（只改名、不删除，留给管理员查看），再一步重建。改名失败（代码 80）或建不出（代码 81）就中止。卸载时“默认保留数据”的行为不变。
8. **注册或更新服务**（`RegisterService`）：不存在就创建；已存在就在程序路径不同时更新路径；然后统一应用上表的设置，包括预关机超时。上次卸载删除的服务记录如果还在“等待删除”（例如“服务”管理窗口开着），最多等 30 秒；还不行就提示重启后再装。
9. **启动服务并等就绪**（`StartService`）：启动后等服务处于“正在运行”且控制管道出现，最长 30 秒。没就绪只给警告、不算安装失败——文件和服务都已就位，服务配置了失败后重启，开机也会自动启动。
10. 删除解出的辅助脚本。

最后 Tauri 的完成页可以以当前用户身份启动界面。

**升级时 Tauri 先运行旧版的卸载程序**（见第 1 节）。旧卸载程序的钩子会停止服务；不带 `/UPDATE` 时还会删除服务，之后由新安装程序第 8 步重新创建（数据目录不受影响）。带 `/UPDATE` 时只停不删，第 8 步只更新配置。旧卸载程序删掉安装目录后，模板的 `SetOutPath` 会重新建出它，第 4 步再按“其他空目录”删掉重建。

**中途中止的后果**：如果在第 3 步之后中止（例如复制文件失败后用户取消），服务已停止但仍注册为自动启动，下次开机会照常启动；文件可能是新旧混合，重新运行安装程序即可修复。在第 4 步之后中止，安装目录是我们一步建出的受保护空目录或轻舟自己的目录，无害；Windows\Temp 下可能留下解出的辅助脚本，那里只有管理员和系统能读写，无害。

**残余风险与建议。**

- **握着旧目录句柄的人。** 第 4 步只沿用“轻舟自己的目录”，其余一律删掉重建；对方事先打开的句柄指向的是被删掉的旧目录对象，对新目录没有任何权限。对方若以不允许共享删除的方式握着句柄，删除失败，安装中止（只能造成“装不上”）。若以允许共享删除的方式握着，旧目录在句柄关闭前处于“待删除”状态：系统支持立即释放名字时，新目录照常建出、与旧句柄无关；不支持时名字仍被占着，创建失败，安装中止。
- **在可新建文件夹的上级目录下安装**（例如数据盘根目录默认允许已登录用户新建文件夹）。普通用户可以抢先建同名目录：非空就被拒绝；空的会被删掉重建；在“删掉”和“重建”之间抢建，`CreateDirectoryW` 失败，安装中止。所以这类位置上对方最多让安装失败，拿不到对新目录的任何权限。上级目录本身不能被他改名或删除（第 1 步已核对），他也无法把我们建好的目录整体挪走。
- **复制之后。** 新目录从诞生起只允许管理员和系统写入，普通用户无法往里放文件、无法改名或删除其中的条目；第 6 步只读核对，若出现清单外的程序文件或不可信所有者就中止。
- **上级目录的权限之后被管理员放宽。** 上级目录预检在安装时做一次，服务每次启动再做一次；之间若有管理员放宽了某一级上级目录的权限，安装程序管不到，由服务启动时的自查拒绝启动网络核心。
- **同一用户的未提权进程。** 安装程序提权运行，但以管理员身份安装时，提权前后是同一个用户。这类进程能写该用户自己的文件（例如安装包本身、用户临时目录），这是所有提权安装程序共有的边界：辅助脚本因此不放在用户临时目录（第 11 节），Add-Type 编译的中间文件也改放 Windows\Temp。安装包本身在用户启动前被替换，不在本方案能防的范围内（代码签名能让用户在提权确认框里看出来）。
- 因此**建议一律使用默认安装目录**（Program Files 下，上级目录只允许管理员写，普通用户连抢建同名目录都做不到）。自选目录只在各级上级目录都通过预检（例如盘符根下新建的文件夹）时才同等安全，且可能被普通用户抢建同名目录导致安装失败。

### 辅助脚本的退出码

`qz-setup.ps1` 每个动作的退出码（脚本开头的注释是准绳，改动时两处同步）。钩子的 `QZ_HELPER` 宏只认下表里的代码；其他任何值（nsExec 的 `error` / `timeout`、8、执行策略禁止脚本时的 1 等）都按“辅助脚本没能运行”提示并中止。

| 动作 | 代码 |
|---|---|
| 任何动作 | 8 PowerShell 处于受限语言模式，脚本不运行 |
| `CheckInstallDir` | 0 可用；2 目录里有不属于轻舟的文件；3 磁盘根目录；4 网络路径；5 某一级上级目录可被普通用户改名、删除或替换；9 出错 |
| `CheckConflicts` | 0 无冲突；10 本程序界面在运行；11 旧版或其他 sing-box 在运行；12 两者都有；9 出错 |
| `StopService` | 0 已停止或未安装；20 未在时限内停下；21 服务进程未退出；22 网络核心未退出；9 出错 |
| `PrepareInstallDir` | 0 沿用轻舟自己的目录或已一步建好；2 已有目录不是轻舟的且非空；70 路径形态不对（文件、链接、根目录、网络路径）；71 已有空目录删不掉；72 一步创建失败（含被抢建）；73 新目录核对不是刚建的那个；9 出错 |
| `VerifyInstallDir` | 0 通过；70 有所有者不可信或允许不可信账户写入的条目、或目录权限不受保护；74 有清单外的子目录或可执行类文件、或清单内文件缺失；9 出错 |
| `PrepareDataDir` | 0 数据目录可信或已一步建好；80 不可信的已有目录改名移开失败；81 创建或核对失败；9 出错 |
| `RegisterService` | 0 已注册或更新；30 旧服务记录等待删除；31 注册或配置失败；32 服务程序不存在；9 出错 |
| `StartService` | 0 已就绪；40 未在时限内就绪；9 出错 |
| `RemoveService` | 0 已删除或本来没有；50 已标记删除、尚未移除；20/21/22 同 `StopService`；9 出错 |
| `RemoveServiceData` | 0 已删除或本来没有；60 服务仍存在；61 数据目录是链接；62 删除失败；63 数据目录不是只有管理员和系统能写，拒绝递归删除；9 出错 |

### 卸载的顺序

`NSIS_HOOK_PREUNINSTALL`（开头把当前目录设到 Windows 目录，卸载程序原来的当前目录不由我们决定；`NSIS_HOOK_POSTUNINSTALL` 开头再设一次）：

1. 本程序的界面在运行就请用户从托盘退出（重试 / 取消）。旧版是否在运行不拦，理由是模板自带的“程序在运行”检查按完整路径认程序，不会误伤旧版：Tauri 打包器 2.11.1（tauri-cli 2.13.1 固定依赖的版本）的 `installer.nsi` 在卸载段以 `"$INSTDIR\${MAINBINARYNAME}.exe"` 调用 `CheckIfAppIsRunning`；`includes/process.nsh` 里这个宏用 `RestartManager_RegisterFile` 向系统的重启管理器登记这一个文件路径，再用 `RmGetList` 列出打开着它的进程、必要时 `RmShutdown`，没有按进程名查找。旧版的 `Qingzhou.exe` 是另一个文件，不在列表里。升级 Tauri CLI 时要重新核对这一点；若改成按名字查找，卸载前钩子就要像安装前一样拦住旧版（代码 11、12）。
2. 不是升级时：停止并删除服务（`RemoveService`，先走与安装时相同的停止流程）；服务记录若暂时删不掉（代码 50），重启后会自动消失，不影响卸载。升级时（`/UPDATE`）：只停止服务。

然后 Tauri 删除文件、快捷方式、卸载信息；勾选了“删除应用数据”时还会删除当前用户的 `%APPDATA%\app.qingzhou.desktop` 和 `%LOCALAPPDATA%\app.qingzhou.desktop`（界面的窗口位置、WebView2 缓存）。

`NSIS_HOOK_POSTUNINSTALL`（升级时整段跳过）：

3. 删除开机自启项 `Qingzhou Shell`（界面写在各账户 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 下，见 `app/src-tauri/src/autostart.rs`）：先删 `HKCU` 的（卸载程序提权运行，这是执行卸载的那个管理员账户的），再遍历 `HKEY_USERS` 下所有已加载的用户账户配置，逐个删掉同名值。用户账户配置指名字以 `S-1-5-21-`（本机和域账户）或 `S-1-12-1-`（微软工作或学校账户，即加入 Entra ID 的电脑）开头、不以 `_Classes` 结尾的项；`.DEFAULT` 和系统账户（`S-1-5-18`、`S-1-5-19`、`S-1-5-20`）不处理。普通用户输入别的管理员凭据卸载时，他自己的项也能删掉，前提是他此刻已登录。没登录的账户配置没加载，删不到（缺口 5）。
   然后删除执行卸载的这个账户的命令行自检报告 `%LOCALAPPDATA%\轻舟\自检报告.txt`（`crates/qz-service/src/console.rs`），文件夹空了就一并删掉（不递归）。全机安装时 Shell 变量上下文是 `all`，`$LOCALAPPDATA` 那时指向全机目录，所以钩子临时切到 `current`，删完切回 `all`。其他账户的报告会留下。
4. **数据目录默认保留。** `%ProgramData%\QingzhouSvc`（`crates/qz-winsvc/src/datadir.rs`）里是导入的线路和 DPAPI 加密的密钥、分流设置、事件记录、日志和规则副本。只有用户在卸载界面勾选了“删除应用数据”，并在随后弹出的确认框里再选“是”（默认按钮是“否”）才删除（`RemoveServiceData`）。删除时不跟随目录链接；数据目录本身是链接就拒绝删除；服务记录还在也拒绝删除。静默卸载带 `/DELETEAPPDATA` 视为已确认。

保留的理由：线路和密钥是用户自己导入的，误删无法恢复；重新安装后服务会继续使用原数据目录。

## 4. 与旧版共存

旧版是免安装的同名程序（`Qingzhou.exe` + `sing-box.exe`），与新版同时运行会争抢 TUN 和路由。原则：**只提示用户自己退出旧版，绝不替用户结束进程。**

**安装程序**（已实现，见第 3 节安装顺序第 2 步）：按进程名找三个程序，按路径区分新旧；发现旧版就请用户在旧版里断开连接、退出，并关掉旧版自己的开机自启，然后点“重试”。卸载新版时不检查旧版（理由见第 3 节“卸载的顺序”第 1 步）。

**新程序首次启动**：

- 已有的：服务每隔一段时间按进程名检查有没有不是自己拉起的 `sing-box.exe`（`crates/qz-service/src/prod.rs` 的 `ProdForeign`，`app.rs` 里定期调用），结果放在状态的 `foreign_core` 字段，界面显示“另一个代理程序在运行，请先关掉它（比如旧版轻舟或命令行窗口）再连接”；连接前也会检查（`requests.rs` 的 `start_refusal`），有就拒绝连接。
- 还缺的：旧版界面在运行但没连接（没有 `sing-box.exe`）时，新版察觉不到；旧版的开机自启项会让它每次开机都起来，第一次冲突要等到用户连接时才暴露。所以界面启动时查一次其他路径下的 `Qingzhou.exe` 并提示（已实现，见缺口 4）。界面不提权，读不到 SYSTEM 进程的路径，但旧版界面以当前用户身份运行，读得到。

## 5. sing-box 的来源与合规

**来源。** 只用上游 [SagerNet/sing-box](https://github.com/SagerNet/sing-box) 发布页上的正式发布文件：Windows x64 的压缩包，文件名形如 `sing-box-<版本>-windows-amd64.zip`，版本限定 1.14.x（服务按 1.14 的格式生成配置）。发布版不自行编译，不修改；自己编译或修改过的核心怎么换上，见本节末尾“换用自己编译或修改过的 sing-box”。

**固定版本和校验值。** `third-party.lock.psd1` 写明版本、压缩包文件名、压缩包 SHA-256、压缩包内 `sing-box.exe` 的 SHA-256、发布标签、上游发布压缩包里 `LICENSE` 文件的 SHA-256、源码包文件名和 SHA-256。`build.ps1` 逐项核对：文件名不对、校验值不对、清单里还有 `REPLACE-` 占位值，都立即停止；还会执行一次 `sing-box.exe version`，输出的版本号与清单不同也停止（这是构建脚本唯一执行 sing-box 的地方，只执行 `version`）。

**核心的 SHA-256 编进服务程序。** `build.ps1` 第 4 步编译服务之前，把清单里的 `SingBox.ExeSha256`（第 2 步已核对它与压缩包里的 `sing-box.exe` 一致）转成小写，设进环境变量 `QZ_CORE_SHA256`；`crates/qz-service/build.rs` 在构建时读入它，服务启动时只认这个值，不再现算。这个变量只在那一次 `cargo build` 期间存在，结束后（成功或失败）恢复成原来的值，不影响后面编译界面的步骤。清单里还是 `REPLACE-` 占位值、或者不是 64 位十六进制时，`build.ps1` 明确报错停下：发布构建必须带这个值，既不传占位值，也不悄悄不设。不设这个变量的构建是开发构建，服务启动时现算核心的 SHA-256。

换版本时：

1. 在发布页找到该版本 Windows x64 压缩包旁显示的 sha256 摘要，下载后用 `Get-FileHash -Algorithm SHA256` 复核一致；条件允许时再用 `gh attestation verify` 核对上游的发布证明。
2. 解压，计算 `sing-box.exe` 的 SHA-256。
3. 在同一标签的源码上执行 `go mod vendor` 后打成源码包（做法见下文“完整对应源码包的做法”），把文件名和 SHA-256 填进清单的 `SourceArchive`、`SourceSha256`；取上游发布压缩包里的 `LICENSE`，计算 SHA-256，填进清单的 `LicenseSha256`（不要用同一标签下仓库根目录的 `LICENSE`：它是 LF 换行，压缩包里那份是 CRLF，校验值不同）。
4. 把以上值填进清单，提交清单。

**GPLv3 的义务怎么履行**（以下为工程上的做法，不是法律意见；正式发布前请有资质的人复核）：

- **附许可证**：安装目录 `licenses\` 下放 sing-box 上游的 `LICENSE`（版权与授权声明，`LICENSE-sing-box.txt`）和 GPL 第 3 版条款全文（`GPL-3.0.txt`，用自由软件基金会发布的纯文本，SHA-256 也固定在清单里）。上游仓库的 `LICENSE` 只是授权声明，不含条款全文，所以全文单独附带。
- **写明版本与来源**：`SING-BOX-NOTICE.txt`（由模板生成）写明版本、标签、发布文件名及两个校验值、与轻舟的关系。
- **提供对应源码**：按 GPLv3 第 6 条 d 项“在同一地点提供源码的同等获取途径”——每次发布时把同版本的源码包与安装包放在同一个发布页（`build.ps1` 会把源码包复制到 `out\dist`，并把发布页地址写进说明文件），保留期限不短于安装包本身，且至少三年。发布页上放的是带依赖的完整对应源码：在发布标签的源码上执行 `go mod vendor` 之后打的包（做法见下文），不只放上游发布页该标签的 “Source code (tar.gz)”——上游仓库不提交 `vendor` 目录（v1.14.2 标签下核对过），那个压缩包里只有 sing-box 自身的源码，没有它依赖的各个 Go 模块。正式构建必须提供 `-SingBoxSourceArchive` 和 `-ReleasePageUrl`，否则停止；只有 `-DevSnapshot` 可以省略，产物名带 `-dev-snapshot`，不得对外分发。
- **说明它是独立程序**：轻舟不链接、不修改 sing-box，只作为子进程启动、经标准输入传配置（`docs/设计说明.md` 第 2 节“架构”和 `prod.rs`）。说明文件里写明了这一点。
- **上游附加说明**：sing-box 的 `LICENSE`（v1.14.2 标签下核对过）在 GPL 授权声明之后有一句：“In addition, no derivative work may use the name or imply association with this application without prior consent.” 轻舟的产品名、图标、文案不得使用 “sing-box” 作名称或暗示上游背书；在说明和声明里写明“网络核心使用 sing-box”属于必要的出处说明。`SING-BOX-NOTICE.txt` 写明了轻舟不是 sing-box 的一部分、提到其名称只为注明出处。轻舟的产品名和文案不使用 sing-box 作名称、不暗示上游背书，轻舟与 sing-box 的作者没有关联（缺口 9）。
- **只随包分发程序本身**：上游 v1.14.2 的 `windows-amd64` 压缩包里有 `LICENSE`、`sing-box.exe` 和 `libcronet.dll`（上游构建流程 `.github/workflows/build.yml` 对 amd64 打开了 naive 构建）。`build.ps1` 只取 `sing-box.exe` 和 `LICENSE`，`libcronet.dll` 不随包；说明文件里写明了这一点。

**规则文件。** `geoip-cn.srs`、`geosite-cn.srs` 取自 SagerNet 的 sing-geoip 和 sing-geosite 仓库的 `rule-set` 分支——与服务在线更新规则用的来源相同（`crates/qz-net/src/rules.rs`）。两个仓库页面标明的许可证是 GPL-3.0-or-later（版权声明在各仓库 main 分支的 `LICENSE`；`rule-set` 分支每次更新只保留一个提交，旧提交号日后可能取不到，追溯以清单里的 SHA-256 为准）。清单里固定每个文件的提交号、SHA-256 和许可证，`build.ps1` 核对后连同 `RULES-NOTICE.txt` 一起打包。规则数据本身的上游来源（读两个仓库的 `main.go` 核对过）：

- `geoip-cn.srs`：sing-geoip 下载 Dreamacro/maxmind-geoip 发布的 `Country.mmdb`，该仓库每月用 MaxMind 的许可密钥取 GeoLite2 Country 数据库。GeoLite 数据按 MaxMind 的 GeoLite End User License Agreement 提供（受著作权保护的部分按 CC BY-SA 4.0），要求署名，示例措辞是 “This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com.”；该协议还要求新版发布后 30 天内停用并销毁旧版、向第三方披露须符合 CC 许可或经 MaxMind 书面同意。轻舟的做法：继续随包附带，保留 MaxMind 署名，随包那份只作初始副本，用的数据由服务从同一来源在线更新，每次发布取当时最新的文件（见下文“随包规则与在线更新”）。
- `geosite-cn.srs`：sing-geosite 用 v2fly/domain-list-community 发布的 `dlc.dat` 生成（`cn` 由 `geolocation-cn` 加各 `category-*-cn` 合并而成），该仓库按 MIT 许可证发布，要求随附版权声明和许可声明。

`RULES-NOTICE.template.txt` 已写入 MaxMind 的署名和 v2fly 的 MIT 许可全文。

**随包规则与在线更新**（`crates/qz-service/src/rules.rs`、`crates/qz-net/src/rules.rs`、`crates/qz-service/src/app.rs`、`crates/qz-service/src/config.rs`）：

- 服务用的是数据目录 `rules\` 下的副本。服务启动时，那里缺哪个文件、或哪个文件通不过格式检查，就从安装目录 `rules\` 的随包文件复制一份（第一次启动、文件损坏时）。
- 在线更新的来源是 sing-geoip、sing-geosite 仓库 `rule-set` 分支的同名文件（`raw.githubusercontent.com` 上的地址，写在 `qz-net` 的 `RULE_SET_SOURCES`），与随包文件同源。下载走所选线路，所以只在已连接、且最近一次出口核对通过时进行：服务每 10 分钟看一次，距上次成功更新满 24 小时就更新（用随包副本时视为从未更新，连接后的下一次检查就会更新）；失败后 6 小时内不再自动尝试。用户也可以在连接时手动更新。
- 每个下载的文件先过大小、格式检查，再用真实的 `sing-box check` 核对，通过后替换数据目录里的副本；任何一步失败都保留原文件。
- 安装目录里的随包文件不会被在线更新改写，也不会被删除：它是数据目录副本缺失或损坏时的后备，升级或重新安装时随新安装包换成新的。从没连接过的安装会一直用随包副本。

**每次发布时更新规则文件。** `build.ps1` 不下载规则文件，只核对 `-RulesDir` 目录里的两个文件与清单一致（SHA-256），所以由发布人在每次发布前：

1. 从两个仓库 `rule-set` 分支取当时最新的 `geoip-cn.srs`、`geosite-cn.srs`（与服务在线更新用的地址相同），放进准备传给 `-RulesDir` 的目录；
2. 记下取文件时该分支的提交号，用 `Get-FileHash -Algorithm SHA256` 计算两个文件的 SHA-256；
3. 把提交号、SHA-256 和许可证填进清单的 `Rules`，提交清单，再构建。

**Wintun**：sing-box 的 Windows 版内嵌了 Wintun 驱动（用于建 TUN 网卡）。对 1.14.2 的 `sing-box.exe` 做过字符串检查：程序里有 `golang.zx2c4.com/wintun`、`wintun.sys`、从内存加载 DLL 的 `memmod`，以及一段驱动安装信息文本，开头是 `SPDX-License-Identifier: GPL-2.0` 和 `Copyright (C) 2018-2021 WireGuard LLC`；上游 sing-tun 的 `internal/wintun` 以 `go:embed` 嵌入各架构的 `wintun.dll`。预编译的 `wintun.dll` 按 WireGuard LLC 的 Prebuilt Binaries License 分发：不得修改、不得去掉其中的版权与专有声明、不得用 WireGuard 和 Wintun 的名称为产品背书；再分发须经书面同意，例外是与“只通过其公开接口（wintun.h）使用它的软件”一同分发。该许可没有要求随附许可原文；sing-box 上游的发布压缩包里也没有关于 Wintun 的声明。轻舟原样分发 `sing-box.exe`，`SING-BOX-NOTICE.txt` 里单列了 Wintun 的出处、许可链接和名称说明。

### 完整对应源码包的做法

发布页上的 sing-box 源码包是发布标签的源码加上编译所需的全部依赖模块的源码。每换一次 sing-box 版本做一次（同一版本多次发布可以沿用同一个包和清单里的值）。1.14.2 的源码包就是按下面的步骤做出来的：

1. **取发布标签的源码**：`git -c core.autocrlf=false clone --depth 1 --branch <标签> https://github.com/SagerNet/sing-box sing-box-<版本>`。Windows 上的 Git 默认会把换行改成 CRLF，取出的源码就与标签内容不一致，所以要加 `-c core.autocrlf=false`。记下这个标签的提交号（`git rev-parse HEAD`），第 5 步要用。上游 `.gitmodules` 只列了其他平台的图形客户端，命令行程序用不到，子模块不用取。
2. **装上游发布流程固定的那个 Go 版本**：不是“满足最低版本”就行，而是上游 `.github/workflows/build.yml` 里写的 `go-version`（1.14.2 是 Go 1.26.8）。可以用 `go version -m sing-box.exe` 读出上游发布的程序里记录的 Go 版本来核对。
3. **核对源码与上游发布的程序对得上**（可选，但建议做）：Windows 发布版的实际构建命令在上游 `.github/workflows/build.yml` 的 `build_windows` 任务里，构建标签取自 `release/DEFAULT_BUILD_TAGS_WINDOWS`，链接参数取自 `release/LDFLAGS`，版本号直接写。不要照 `Makefile` 做：它默认用的是另一组构建标签，取版本号还要联网运行下载来的代码。在还没有 `vendor\` 的干净检出上按模块模式这样编译，得到的程序与上游发布的 `sing-box.exe` 逐字节相同（1.14.2 实际核对过，SHA-256 与清单的 `ExeSha256` 相同）。
4. **收集依赖并确认齐全**：在 `sing-box-<版本>` 目录里执行 `go mod vendor`。它按标签里的 `go.mod`、`go.sum` 下载并核对依赖，把编译用到的包的源码和各模块的许可证文件放进 `vendor\`，并生成 `vendor\modules.txt`。不要改动 `go.mod`、`go.sum` 和其他源码。然后设 `GOFLAGS=-mod=vendor`、`GOPROXY=off`，用第 3 步的命令再编一次：能在不下载任何模块的情况下编译成功，说明 `vendor\` 是完整的。这样编出的程序与上游的只在内嵌的构建信息上不同。编出的程序都不进安装包，编完删掉它们和其他编译产生的文件，保持目录只有源码。
5. **附一份说明文件**：在 `sing-box-<版本>` 顶层放一个文本文件，写明上游地址、标签、提交号、Go 版本、重建命令，以及“随安装包分发的是上游官方发布的二进制，未经修改”。
6. **打包**：在 `sing-box-<版本>` 的上一级目录执行 `tar -czf sing-box-<版本>-src-vendored.tar.gz --exclude=.git --uname= --gname= sing-box-<版本>`（Windows 10 起自带 `tar`）。`--exclude=.git` 去掉 Git 的数据；`--uname= --gname=` 清空包里记录的属主名，免得带上本机的用户名。在 Windows PowerShell 5.1 里要照这样写，写成 `--uname=""` 时空引号会被吞掉。
7. **体积**：`vendor\` 里约 1.7 GB 是一个依赖（cronet-go）自带的各平台预编译库，所以 1.14.2 的源码包约 454 MB。这是 `go mod vendor` 原样收集的结果，没有裁剪。
8. 用 `Get-FileHash -Algorithm SHA256` 计算这个包的 SHA-256，把文件名和校验值填进清单的 `SourceArchive`、`SourceSha256`。

`build.ps1` 对源码包只核对两点：文件名与清单的 `SourceArchive` 相同、SHA-256 与 `SourceSha256` 相同；核对通过后复制到 `out\dist`，写进 `SHA256SUMS.txt`，文件名和校验值写进 `SING-BOX-NOTICE.txt`。它不解开、不检查包的内容，包里是否带齐依赖由上面第 4 步保证。

### 换用自己编译或修改过的 sing-box

**为什么不能直接替换文件。** 发布构建的服务程序只认编进去的那一个核心：`build.ps1` 第 4 步把清单里的 `SingBox.ExeSha256` 设进 `QZ_CORE_SHA256`，`crates/qz-service/build.rs` 把它写成编译期常量，`prod.rs` 的 `release_core_digest` 读出它；`ProdRunner::new` 在服务启动时计算 `core\sing-box.exe` 的 SHA-256，与它不同，服务就不启动（`prod.rs` 里构造运行依赖时报 `CoreMismatch`，界面提示核心文件对不上、请重新运行安装程序修复）；之后每次启动核心、执行 `check` 和 `version` 时，都带着这个值（`CoreCommand.expected_sha256`）在锁住文件的情况下再核对一次。所以只换掉安装目录里的 `sing-box.exe`，服务连自己都不会运行起来，更不会启动它。这项检查是安全措施：服务以 SYSTEM 身份启动核心，校验值保证被启动的就是随这个版本编译时指定的那个文件。程序里没有跳过这项检查的开关或设置。

**办法：用自己的核心的校验值重新编译服务。** 轻舟按 Apache License 2.0 开源，任何人都可以这样做：

1. 编出自己的 `sing-box.exe`（Go 版本和构建命令见上一小节第 2、3 步）。服务按 1.14 的格式生成配置，核心应当是 1.14.x 或与之配置格式兼容的版本。
2. 计算它的 SHA-256：`(Get-FileHash -Algorithm SHA256 <路径>\sing-box.exe).Hash.ToLowerInvariant()`。
3. 二选一：
   - **重新打安装包**（要把它分发给别人时用这种）。把 `sing-box.exe` 和对应版本的 `LICENSE` 打成 zip，按本节“换版本时”把压缩包文件名和两个校验值、版本、标签、`LICENSE` 的校验值填进清单；源码包换成实际用来编译的完整源码（含你的修改和依赖，做法同上一小节）。`build.ps1` 会核对这些值，并要求 `sing-box version` 的输出第一行是 `sing-box version <清单里的版本>`（上游的发布构建经链接参数把版本号写进 `constant.Version`，见上游 `.github/workflows/build.yml` 的 `build_windows` 任务）。随包说明的模板 `third-party/SING-BOX-NOTICE.template.txt` 写的是“未经任何修改，原样取自上游的正式发布”，分发修改过的核心前要相应改写模板。然后按第 9 节构建，产物里的服务程序认的就是你的核心。
   - **只在自己的电脑上换**。在仓库根目录（这样 `.cargo/config.toml` 的静态链接设置才生效）执行：

     ```powershell
     $env:QZ_CORE_SHA256 = '<第 2 步得到的 64 位十六进制>'
     cargo build -p qz-service --profile service-release --target x86_64-pc-windows-msvc --locked
     Remove-Item Env:QZ_CORE_SHA256
     ```

     得到 `<target>\x86_64-pc-windows-msvc\service-release\QingzhouService.exe`。在界面里断开连接，然后在以管理员身份打开的终端（命令提示符或 PowerShell 均可）里执行 `sc.exe stop QingzhouSvc` 停止服务，在同一个终端里用它覆盖安装目录里的 `QingzhouService.exe`、用你的核心覆盖 `core\sing-box.exe`，再执行 `sc.exe start QingzhouSvc` 启动服务（在 PowerShell 里要写 `sc.exe`：不带 `.exe` 的 `sc` 是 `Set-Content` 的别名）。服务启动时会核对安装目录的所有者和权限（`crates/qz-service/src/install.rs`），所以文件要在管理员身份下放进去，不要为此放宽安装目录的权限。以后升级或重新安装轻舟，这两个文件会换回安装包里的。

不设 `QZ_CORE_SHA256` 编出的是开发构建：服务启动时记下当时找到的核心的 SHA-256，只防运行期间被替换，防不了启动前被替换，不要装在日常使用的电脑上。

## 6. 其他第三方组件的许可声明

`notices/generate-notices.ps1`（由 `build.ps1` 第 5 步调用）生成 `THIRD-PARTY-NOTICES.txt`：

- **Rust 依赖**：用 [cargo-about](https://github.com/EmbarkStudios/cargo-about) 分别处理界面（`app/src-tauri/Cargo.toml`）和服务（`crates/qz-service/Cargo.toml`）。`about.toml` 规定只看 `x86_64-pc-windows-msvc` 下实际参与编译的依赖，忽略构建期和测试依赖，不查外部数据库（结果可重复），忽略本项目自己的 crate（`publish = false`）；许可证白名单里没有 GPL/LGPL/AGPL，出现名单外的许可证就失败。`about.hbs` 把许可证按种类列出全文及适用的依赖包。
- **前端依赖**：`npm-licenses.mjs` 用 `app/node_modules` 里的 Vite 和 `app/vite.config.ts` 再构建一次，只额外打开 Vite 自带的 `build.license`，输出到 `packaging/out` 下，不碰 `app/dist`。它只列真正打进产物的包（目前是 `@tauri-apps/api`、`clsx`、`svelte`），开发工具不会被列入。

需要特别注意的：

- **密码学库**：服务经 qz-net 使用 rustls，加密后端是 aws-lc-rs（`aws-lc-sys` 0.48）；依赖树里也有 ring。`aws-lc-sys` 在 Windows x64 上编译汇编需要 **NASM**；没有 NASM 时只有设置 `AWS_LC_SYS_PREBUILT_NASM=1` 才会改用它仓库里自带的预编译目标文件，否则编译失败。`build.ps1` 默认要求 NASM，加 `-AllowPrebuiltNasm` 才允许后者（只对本次构建进程设置该变量）。两者都需要 MSVC C 编译器。`aws-lc-sys` 的许可证是组合表达式（ISC、Apache-2.0、MIT、BSD-3-Clause、MIT-0 等），都在白名单里。
- **C 运行库**：服务以 SYSTEM 身份开机启动，不能依赖机器上装了 VC++ 运行库。仓库根目录的 `.cargo/config.toml` 对 Windows MSVC 目标加 `-C target-feature=+crt-static`，服务静态链接整个 C 运行库；界面同样带这个设置，另由 `tauri-build` 默认的 static_vcruntime 改为静态链接 VC++ 运行库、动态链接 Windows 自带的通用 C 运行库（UCRT）；sing-box 是 Go 程序，不需要。所以安装包不带 VC++ 运行库（`bundleVCRuntime` 保持默认 false）。`build.ps1` 在设置了 `RUSTFLAGS` 或 `CARGO_ENCODED_RUSTFLAGS` 时停止（它们会整个顶替 `.cargo/config.toml` 的设置），编完服务后检查它不导入 `VCRUNTIME140*.dll`。
- **本项目自己的许可证是 Apache License 2.0**：全文在仓库根目录的 `LICENSE`，署名与第三方说明在 `NOTICE`；工作区根 `Cargo.toml` 的 `[workspace.package] license = "Apache-2.0"` 由各成员继承，`app/package.json` 也写了 `"license": "Apache-2.0"`。`build.ps1` 第 1 步核对 `LICENSE` 是 Apache-2.0 全文，第 6 步把两者转成 `licenses\LICENSE-qingzhou.txt`、`licenses\NOTICE-qingzhou.txt` 放进安装目录（第 2 节清单）。`tauri.conf.json` 设了 `bundle.license`（`Apache-2.0`）和 `bundle.copyright`（`Copyright © 2026 The Qingzhou Authors`）；**不设 `bundle.licenseFile`**：Apache-2.0 是授权许可，用户不需要“同意”才能安装和使用，安装程序多一页英文协议只增加打扰，许可证全文已经放在安装目录里。`about.toml` 里本项目自己的 crate 仍按 `publish = false` 不列入第三方声明（缺口 7，已完成）。
- **chnroutes2 数据**：`crates/qz-config/src/constants.rs` 的 `CN_EXTRA_CIDRS`（27 个阿里云大陆网段，测试 `crates/qz-config/tests/config_tests.rs` 的 `ALIBABA_MAINLAND` 另有一份）原样摘自 chnroutes2 的 `chnroutes.txt`（提交 33efceb4），编译进后台服务。该仓库的 `LICENSE` 文件是 CC BY-SA 4.0 国际版全文（版权行 “Copyright (C) 2021 Misaka Network, Inc.”），README 写的是 CC-BY-SA 并链接到 2.0 版页面，两者不一致，声明里按 `LICENSE` 文件写 4.0。CC BY-SA 4.0 第 3(a) 条要求：注明作者和版权声明、注明适用的许可并附许可全文或链接、提及免责条款、尽量给出原材料的链接、注明是否改动；第 3(b) 条的“相同方式共享”只针对改编作品。署名、许可链接、来源提交、未改动和免责说明写在 `THIRD-PARTY-NOTICES.header.txt` 的“独立分发的程序与数据”一节和仓库根目录的 `NOTICE` 里。这段网段保留，继续按 CC BY-SA 4.0 署名使用（缺口 10）。

## 7. 代码签名

**没有证书时**：安装包没有签名，用户双击后 SmartScreen 会显示“Windows 已保护你的电脑”，要点“更多信息 → 仍要运行”；随后的管理员权限确认框显示“未知发布者”（黄色）。浏览器下载时也可能提示“不常下载”。程序本身可以正常安装运行。

**有证书时**：用 `build.ps1 -SignScript <签名脚本>`。脚本接受一个参数（要签名的文件路径），里面调用 `signtool sign /fd sha256 /tr <时间戳服务> /td sha256 ...`（或云签名服务的命令行）。`build.ps1` 把它写进补充配置的 `bundle.windows.signCommand`，Tauri 在打包阶段（第 8 步）对每个要签的文件调用它。`tauri.conf.json` 里已设 `digestAlgorithm: sha256`。

要签的文件：

| 文件 | 由谁签 | 说明 |
|---|---|---|
| `Qingzhou.exe` | Tauri（主程序） | |
| `QingzhouService.exe` | Tauri（externalBin） | 以 SYSTEM 运行，必须签 |
| 安装程序 `*_x64-setup.exe` | Tauri | SmartScreen 和管理员确认框看的是它 |
| `uninstall.exe` | Tauri（读文档得知会签卸载程序，**未实际验证**） | 第一次有证书构建时用 `Get-AuthenticodeSignature` 核对 |
| `core\sing-box.exe` | **不签** | 保持与上游发布逐字节相同，用户可以按说明文件里的校验值核对；签名会改变文件和它的 SHA-256 |
| `qz-setup.ps1` | 可选 | 只在安装过程中以 `-ExecutionPolicy Bypass` 从临时目录运行，不落在安装目录 |

签名会改变 `QingzhouService.exe` 的字节，但服务只核对 `sing-box.exe` 的 SHA-256（与编进服务程序的值比，见第 5 节），不受影响。证书可选 OV 或 EV；目前两者在 SmartScreen 上都需要积累信誉，EV 不再有立即放行的优待。

## 8. WebView2 运行时

`tauri.conf.json` 设为 `webviewInstallMode: { type: "embedBootstrapper", silent: true }`：

- 系统已有 WebView2（Windows 11 全部自带；Windows 10 绝大多数已经通过系统更新装上）时什么也不做。
- 没有时运行内嵌的微软引导程序静默安装，引导程序再联网下载运行时。安装包增大约 1.8 MB。没有网络就装不上，界面无法启动，用户需联网后重新运行安装程序。

其他选项的代价（读 Tauri 文档得知）：

| 方式 | 包体积增加 | 是否需要联网 |
|---|---|---|
| `downloadBootstrapper`（Tauri 默认） | 约 0 | 安装时先下载引导程序，再下载运行时 |
| `embedBootstrapper`（本方案） | 约 1.8 MB | 下载运行时 |
| `offlineInstaller` | 约 127 MB | 不需要 |
| `fixedRuntime` | 约 180 MB | 不需要；但运行时随安装包固定，不再自动更新安全补丁 |
| `skip` | 0 | 由用户自己保证 |

如果要做给离线环境用的版本，用补充配置把 `webviewInstallMode` 换成 `offlineInstaller` 另出一个包，不建议作为默认。

## 9. 构建机要求与操作步骤

需要（版本以本仓库当前文件为准）：

| 工具 | 要求 | 来由 |
|---|---|---|
| Windows 10/11 x64，Windows PowerShell 5.1 | | 脚本只用 5.1 的语法 |
| Rust（MSVC 工具链，目标 `x86_64-pc-windows-msvc`） | ≥ 1.92 | 工作区根目录 `Cargo.toml` 的 `rust-version`（界面和 tauri 系依赖要求 1.92）。`build.ps1` 用 `cargo metadata` 读工作区各包的 `rust-version` 自动核对 |
| Visual Studio 2022 生成工具 | “使用 C++ 的桌面开发”（MSVC v143 + Windows SDK） | 链接，以及 ring、aws-lc-sys 的 C 代码；Windows SDK 里的 signtool 用于签名 |
| NASM | 建议装并加入 PATH | aws-lc-sys，见第 6 节；或用 `-AllowPrebuiltNasm` |
| Node.js 与 npm | Node 20.19 以上（Vite 8 的要求；24.18 实际用过） | 前端 |
| Tauri CLI | 与界面依赖的 `tauri` 主次版本相同，目前 2.13：`cargo install tauri-cli --version "~2.13" --locked` | `build.ps1` 核对 |
| cargo-about | `cargo install cargo-about --locked --features cli` | 第三方声明。0.9 起命令行程序要打开 `cli` 功能才会编出来，不加只编库、装不出 `cargo-about.exe` |
| NSIS | 不必手装：Tauri 第一次打包时自动下载 NSIS 和它自己的 NSIS 插件到用户缓存目录；离线构建机可设 `NSIS_PATH` 指向已有的 NSIS | |

操作：

```powershell
# 1. 准备好第三方文件（脚本不下载），填好 packaging\third-party.lock.psd1
# 2. 构建（在任意目录执行均可，脚本按自身位置找仓库根目录）
powershell -NoProfile -ExecutionPolicy Bypass -File <仓库根目录>\packaging\build.ps1 `
    -SingBoxArchive <路径>\sing-box-1.14.x-windows-amd64.zip `
    -RulesDir <放规则文件的目录> `
    -GplText <路径>\gpl-3.0.txt `
    -SingBoxSourceArchive <路径>\<源码包> `
    -ReleasePageUrl https://<发布页> `
    -NpmCi
# 可选：-SignScript <签名脚本>  -AllowPrebuiltNasm  -NoBundle  -DevSnapshot  -SingBoxLicenseFile <LICENSE>
```

产物在 `packaging\out\dist`：安装包、sing-box 源码包、`SHA256SUMS.txt`。发布时三者放在同一个发布页。

`build.ps1` 的步骤：1 预检（工具、版本号一致、清单填写）→ 2 核对 sing-box 与规则 → 3 编译前端 → 4 编译服务（`cargo build -p qz-service --profile service-release`，期间设 `QZ_CORE_SHA256`，见第 5 节）→ 5 生成声明 → 6 摆放安装目录布局（并检查摆放目录里只有清单内的文件，防止把线路、订阅等文件带进公开版）→ 7 `cargo tauri build --no-bundle` → 8 `cargo tauri bundle --bundles nsis`。任何一步失败立即停止。

编出的程序不带构建机的目录结构：Rust 会把源码路径（panic 位置等）编进程序，里面有仓库所在位置和 cargo 缓存目录（常在用户目录下，带用户名）。`build.ps1` 第 4 步在运行时取仓库根目录和 cargo 实际使用的 `CARGO_HOME`，在 `out\` 下生成临时的 cargo 配置文件，用 rustc 的 `--remap-path-prefix` 把仓库根目录、`registry\src`、`git\checkouts` 分别换成 `qingzhou`、`cargo-registry`、`cargo-git`，以 `--config` 传给编译服务和界面的 cargo（界面经 `cargo tauri build -- --config`）。cargo 把匹配的 `target.<三元组>.rustflags` 与 `target.<cfg>.rustflags` 连在一起，`.cargo/config.toml` 的 `+crt-static` 照样生效，也不需要设 `RUSTFLAGS`。这项映射只管 Rust 代码：服务里 `aws-lc-sys` 的 C 代码由 C 编译器编译，它写进程序的源文件路径（cargo 缓存目录下的长路径和 8.3 短路径）不受映射影响，会带上构建机 `CARGO_HOME` 的实际位置。`aws-lc-sys` 的构建脚本先把自己的源码目录解析成真实路径再取 8.3 短名，所以经目录联接（junction）指过去没有用（实测留下的仍是真实路径）。实测可行的办法：发布构建前新建一个位置中性、不经任何链接的普通目录作 cargo home，把原 cargo home 的 `registry\cache` 和 `registry\index` 复制进去，只对本次构建进程设 `CARGO_HOME` 指向它（并设 `CARGO_NET_OFFLINE=true`，cargo 从复制来的 `.crate` 文件离线解出源码，所有依赖会重编一次）；服务程序里留下的就只是这个中性目录的路径。

仓库根目录是一个 Cargo 工作区（界面壳和各 crate 都是成员），只有根目录一份 `Cargo.lock`，界面和服务共用一个编译输出目录。仓库结构调整时，只改 `build.ps1` 开头的 `$Layout`：前端目录、界面目录、工作区根的 `Cargo.toml` 和 `Cargo.lock`、界面和服务的包名、服务的 `[[bin]]` 名和编译配置名。产物位置由 `cargo metadata` 报告的 `target_directory` 推出（默认是仓库根目录的 `target`，设置了 `CARGO_TARGET_DIR` 就是它）：服务在 `<target>\x86_64-pc-windows-msvc\service-release\QingzhouService.exe`，安装包在 `<target>\x86_64-pc-windows-msvc\release\bundle\nsis\`。

服务和界面用不同的编译配置：`[profile.release]` 给界面用（体积优先；`cargo tauri build` 和 `cargo tauri bundle` 只认 `release`），服务用 `[profile.service-release]`（即 Cargo 默认的 release 设置，速度优先）。两者 panic 时都按 Cargo 默认展开——服务和界面链接的 crate 里有多处靠 `catch_unwind` 兜住 panic，所以 `--release` 编出的服务也是安全的；但服务的正式构建仍用 `--profile service-release`。

### 安装程序的命令行

Tauri NSIS 安装程序支持 `/S`（静默）、`/P`（只显示进度）、`/D=<目录>`（安装目录，必须是最后一个参数）；卸载程序支持 `/S`、`/DELETEAPPDATA`。静默时钩子里所有需要用户动手的情况（旧版在运行、服务停不下来等）一律中止并以非零退出码结束，不会强行继续。

### 命令行自检（"运行自检.cmd"）

"运行自检.cmd" 只需一行：`"%~dp0QingzhouService.exe" self-test`（报告另存到别处时加 `--out <文件>`）。它不需要后台服务在运行，也不需要管理员权限；只读检查安装目录、网络核心文件与版本、一份样例配置（只调用核心的 `check`，不启动核心、不建虚拟网卡、不改系统设置）、自带的国内网站名单、数据目录能否读取、另一个 sing-box、其他 VPN、后台服务是否已注册并在运行。报告打印在窗口里，并写到 `%LOCALAPPDATA%\轻舟\自检报告.txt`；退出码 0 表示没有失败项，1 表示有失败项，2 表示参数不对。建议 .cmd 末尾加 `pause`，免得窗口一闪而过。安装包里的 `运行自检.cmd` 就是这样写的（源文件 `installer/self-test.cmd`，见第 2 节“文件怎么进安装包”）。

## 10. 已知缺口

以下是现有代码里会让方案打折扣的地方及其状态。

1. **服务程序没有安装、卸载子命令——这一版有意不做。** `crates/qz-service/src/lib.rs` 的 `run_from_args` 只认 `--console`；`crates/qz-winsvc/src/host.rs` 的 `install_plan` / `install` / `uninstall` 写好了但没有调用方。这一版有意继续由 `qz-setup.ps1` 用 `New-Service`、`sc.exe` 和注册表代办，服务名、显示名、说明、恢复策略、预关机超时在脚本里重复了一份，改服务设置时两边要同步。以后若加子命令（例如 `install`、`uninstall`、`stop --wait <秒>`），把 `qz-setup.ps1` 的 `RegisterService` / `RemoveService` / `StopService` 换成调用子命令即可。
2. **`host::install` 只会新建；预关机超时改由注册表设置。** `install` 用 `create_service`，服务已存在（升级）时会失败，没有“更新已有服务配置”和“停止并等待进程退出”的函数——在缺口 1 维持现状期间不影响安装，因为它不被调用。预关机超时（`install_plan` 定为 15 秒）`sc.exe` 设不了，现在由 `RegisterService` 直接写服务注册表项的 `PreshutdownTimeout`（15000 毫秒），全新安装后一般要下次开机才生效（未实测，见第 3 节表格）。
3. **服务启动时核对自己安装目录的权限——已实现。** 服务以 SYSTEM 身份运行，信任“程序所在目录\core\sing-box.exe”；只靠启动时记下的 SHA-256，只能防止启动之后被替换，防不了启动之前。除了安装程序在复制文件前一步建出受保护的目录（`PrepareInstallDir`）、复制后只读核对（`VerifyInstallDir`），服务启动时和每次启动网络核心前也按第 2 节“安装目录文件清单”核对安装目录、各级上级目录和清单内文件的所有者和访问控制，以及清单外的可执行类条目（`prod.rs` 的 `INSTALL_MANIFEST` 与 `ProdInstall::verify`），不满足就拒绝启动网络核心并写事件记录。两份实现，改一边须同步另一边。
4. **界面启动时提示旧版在运行——已实现（界面壳）。** 服务只发现 `sing-box.exe`（`ProdForeign`），旧版界面在运行但未连接时察觉不到，这一项由界面壳补上：`app/src-tauri/src/legacy.rs` 查找其他路径下正在运行的 `Qingzhou.exe`（排除自己），结果经界面壳信息的 `legacy_running` 交给前端，由前端提示退出旧版并关闭它的开机自启；只提示，不结束进程。
5. **开机自启项是每个用户各写一份，卸载时只删得到已登录账户的。** `app/src-tauri/src/autostart.rs` 写当前用户的 `HKCU\...\Run\Qingzhou Shell`。卸载钩子删 `HKCU` 和 `HKEY_USERS` 下所有已加载的用户账户配置（本机和域账户 `S-1-5-21-…`、微软工作或学校账户 `S-1-12-1-…`）里的同名值（第 3 节“卸载的顺序”第 3 步）；卸载时没登录的账户，配置没有加载，删不到，会留下一个指向已删除程序的启动项。它无害：Windows 登录时找不到程序就跳过，可在任务管理器的“启动”里关掉或删掉。使用说明第 16 节写明了这一点。同理，命令行自检报告只删执行卸载的那个账户的。
6. **版本号还写在两处。** 界面、服务和各库都继承工作区根目录 `Cargo.toml` 的 `[workspace.package] version`；`tauri.conf.json` 的 `version` 仍单独写一份。`build.ps1` 用 `cargo metadata` 读出工作区各包的实际版本，与 `tauri.conf.json` 的核对，不一致就停。要做到只剩一处，可以让 `tauri.conf.json` 不写 `version`（Tauri 会改读界面的 Cargo.toml），届时把 `build.ps1` 里读 `tauri.conf.json` 版本的地方改为读界面包的版本。
7. **项目自身的许可证——已确定（Apache License 2.0）。** 见第 6 节末尾：`LICENSE`、`NOTICE` 在仓库根目录并随包放进 `licenses\`，`Cargo.toml` 与 `package.json` 写了 `license`，`tauri.conf.json` 设了 `bundle.license` 与 `bundle.copyright`，有意不设 `bundle.licenseFile`。版权人写作“The Qingzhou Authors”。
8. **根工作区与静态链接设置——已完成。** 界面和服务同在根工作区，共用一份 `Cargo.lock` 和一个编译输出目录；`-C target-feature=+crt-static` 写在仓库的 `.cargo/config.toml`（只对 Windows MSVC 目标），平时编出的服务与发布版一致，`build.ps1` 不再自己设置 `RUSTFLAGS`。注意 cargo 按当前目录找 `.cargo/config.toml`：从仓库外面只用 `--manifest-path` 编译时这项设置不生效（`build.ps1` 总是在仓库里执行 cargo）。
9. **sing-box 名称使用的附加说明——已确认。** 见第 5 节。轻舟的产品名和文案不使用 sing-box 作名称、不暗示上游背书，轻舟与 sing-box 的作者没有关联，不构成“使用其名称或暗示关联”。
10. **规则数据、Wintun 与 chnroutes2 的许可——已查明来源、补全声明，做法已定。** 来源和要求见第 5 节“规则文件”“Wintun”和第 6 节“chnroutes2 数据”，声明已补进 `RULES-NOTICE.template.txt`、`SING-BOX-NOTICE.template.txt`、`THIRD-PARTY-NOTICES.header.txt` 和 `NOTICE`。做法（工程上的安排，不是法律意见）：`geoip-cn.srs` 继续随包附带，保留 MaxMind 署名；随包那份只作初始副本，服务连接后从同一来源在线更新，每次发布取当时最新的规则文件并更新清单（第 5 节“随包规则与在线更新”“每次发布时更新规则文件”）。`CN_EXTRA_CIDRS` 保留，继续按 CC BY-SA 4.0 署名使用。
11. **钩子依赖 Tauri 模板的内部变量。** `$UpdateMode`、`$DeleteAppDataCheckboxState` 和钩子插入位置都不是 Tauri 承诺的稳定接口。升级 Tauri CLI 的次版本时，要读新模板核对第 1 节列出的几点，再改 `build.ps1` 里的版本核对。

## 11. 已知限制

- **安装和卸载依赖 Windows PowerShell。** 钩子的具体工作都由 `qz-setup.ps1` 完成。以下情况辅助脚本跑不起来：系统策略禁用了 `powershell.exe` 或禁止运行脚本（组策略里的执行策略优先于命令行的 `-ExecutionPolicy Bypass`）；应用程序控制（AppLocker、WDAC）使 PowerShell 处于受限语言模式（脚本自己检测到后返回 8）；安全软件拦截安装程序启动 PowerShell。这些情况下 nsExec 返回 `error`、`timeout`，或脚本返回 1、8 等约定之外的代码，**每个钩子都会提示可能原因并中止，不会跳过检查继续安装或卸载**。需要电脑管理员放行后重新运行。若在安装后段（文件已复制）中止，服务不会被注册；若在卸载后段中止，数据目录保留。
- **提权脚本不信任当前用户可控的环境。**
  - 辅助脚本解出到 Windows\Temp 下：`$WINDIR` 取自 `GetWindowsDirectory`，不读环境变量；`GetTempFileName` 原子地新建唯一文件，改名为 `.ps1`（改名不覆盖已有文件，目标名被占就中止）。依据：Windows\Temp 的默认权限让普通用户只能新建文件、不能列出目录内容；管理员新建的文件只继承 SYSTEM、Administrators（及 CREATOR OWNER，即创建者管理员组本身）的权限，其他普通用户不能读写。不用安装程序自己的插件目录（`$PLUGINSDIR`），因为它在运行安装程序那个用户的临时目录下，同一用户未提权的进程也能写。
  - 启动参数 `-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File`：`-NoProfile` 不加载任何用户配置；`-ExecutionPolicy Bypass` 只作用于本进程，优先级高于当前用户（HKCU）设置的执行策略，不受当前用户设置影响；组策略设定的执行策略优先级更高，禁止脚本时按上一条中止。
  - 脚本开头把本进程的模块搜索路径限定为 `$PSHOME\Modules`（PowerShell 引擎按自身位置得出，不读环境变量），关闭按需自动加载，四个用到的系统模块（Utility、Management、Security、CimCmdlets）按完整路径显式加载，避免用户模块目录里的同名模块被先找到。
  - `sc.exe` 的位置取自 `[Environment]::SystemDirectory`（`GetSystemDirectory`）；`ProgramData` 取自已知文件夹接口；`Add-Type` 编译期间把本进程的临时目录指向 Windows\Temp。钩子里的 `$WINDIR`、`$SYSDIR` 由 NSIS 从系统接口取得。脚本里不再有用环境变量定位系统程序或目录的地方。
  - **当前目录只用只有管理员和系统能写的目录。** 提权的辅助脚本和它启动的程序会在当前目录里找文件：`Add-Type` 调用的 C# 编译器按 `/r:System.dll` 找引用时先看当前目录，Windows 加载 DLL 也会查当前目录。所以钩子在每次调用辅助脚本之前把当前目录设到 `$WINDIR`；脚本自己在受限语言模式检查之后、做任何别的事之前，再把进程的当前目录和 PowerShell 的位置设到 .NET Framework 运行时目录（`RuntimeEnvironment.GetRuntimeDirectory()`，由运行时得出，不读环境变量），那里只有 SYSTEM、Administrators、TrustedInstaller 能写，里面的 `System.dll` 正是编译器该用的那一份。实际出过的问题：当前目录曾是 `$PLUGINSDIR`，里面有 NSIS 自己的 `System.dll`（32 位原生 DLL），编译器拿它当 .NET 的 `System.dll`，报“未能打开元数据文件”，`PrepareInstallDir` 以代码 9 失败。
  - 脚本出错（代码 9）时，在安装窗口的详情列表里写一行：异常类型全名、HResult、出错的脚本行号和消息；消息里的非 ASCII 字符写成 `\uXXXX`，输出仍只含 ASCII。钩子对代码 9 的提示写明是这一步的内部错误，并提示用户点“显示细节”查看。
  - 中途中止时 Windows\Temp 下可能留下解出的辅助脚本（只有管理员和系统能读写），无害。
- 自选安装目录的残余风险见第 3 节“残余风险与建议”。建议一律使用默认目录。
- 开机自启项只能清理卸载时已登录账户的（缺口 5）。

## 12. 尚未实际验证的部分

在真机上逐条检查的做法写在 `docs/发布前检查清单.md`（给不读代码的人用，每条写了准备、做法、应该看到什么、出问题时记下什么），发布前按它做一遍。

- NSIS 钩子已随打包实际编译过（Tauri 自取的 NSIS 3.13）。单独用同一个 makensis 编生成的 `installer.nsi`，只有一条来自 Tauri 自带简体中文语言文件的警告（6040，`choowHowToInstall` 未翻译），钩子本身没有警告。
- 安装包已在一台 Windows 11 真机上提权完整安装过一次：安装前后钩子的各个步骤（`CheckInstallDir`、`CheckConflicts`、`StopService`、`PrepareInstallDir`、`VerifyInstallDir`、`PrepareDataDir`、`RegisterService`、`StartService`）全部走完，后台服务注册并启动；界面能连上服务，能连接，分流生效；安装目录里的“运行自检.cmd”通过。`VerifyInstallDir` 通过，说明那次安装放下的文件与第 2 节的清单相符。上级目录预检与服务自查规则是否逐项一致，靠读 `installdir.rs` 对照，没有两边对同一批目录跑过比对。
- 自动构建（`.github/workflows/windows.yml`）在 GitHub 的 Windows Server 机器上静默走过：安装、命令行自检、覆盖安装、卸载（保留数据）、从 0.1.0 升级。合并到 main 后的那次构建就是正式构建，产物由 `.github/workflows/release.yml` 放到发布页：先写好 `docs/releases/<版本>.md`，等那次构建通过，再在 Actions 页面手工运行 release。源码包沿用同一 sing-box 版本第一次发布时的那一个，换 sing-box 版本时要改 `release.yml` 和 `.github/fetch-third-party.ps1` 里写的出处。
- **仍然没有在真机上走过的**：卸载（含删除数据）、升级（覆盖安装）、重启和睡眠唤醒后的表现、服务崩溃后的自动重启、多个 Windows 账户、Windows 10。
- `build.ps1`、`generate-notices.ps1` 已实际运行，开发快照（`-DevSnapshot`）和正式构建（带源码包和发布页地址）两支都运行过。
- cargo-about 0.9.3 在工作区下的调用方式实际运行过，两份清单核对过：界面的有 tauri、wry，没有 rustls、aws-lc-rs；服务的有 rustls、aws-lc-rs，没有 tauri、wry。
- 在真机上补做时建议按这个顺序核对：全新安装 → 界面能连上服务 → 覆盖安装同版本 → 升级到新版本（数据保留、服务配置更新）→ 旧版运行时安装（应提示、不结束进程）→ 卸载不删数据 → 卸载并删数据。每一步用 `sc qc QingzhouSvc`、`sc qfailure QingzhouSvc`、`sc qsidtype QingzhouSvc` 和 `icacls "<安装目录>"` 核对结果。
