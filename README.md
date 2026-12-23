# Qingzhou (轻舟)

[English](#english) | [简体中文](#简体中文)

## English

Qingzhou is a split-tunnelling proxy client for Windows. Overseas traffic leaves through a line you import yourself, mainland China sites and your local network stay direct, and Qingzhou keeps checking that overseas traffic really goes out through the line you picked. The network core is [sing-box](https://sing-box.sagernet.org/), run as a separate program.

The interface is in Simplified Chinese.

### What it is not

- **Qingzhou is only a client. It does not provide any line, server or account.** It ships with no lines: you import your own (share links, subscription addresses or configuration files) from a service you use or a server you run.
- It runs on **Windows 10 and Windows 11, 64-bit (x64) only.** There are no builds for other systems or architectures.

### Features

- **Split routing.** Overseas sites go through the selected line; mainland sites (by a bundled mainland site list) and the local network connect directly.
- **Importing lines.** Share links (`ss`, `trojan`, `vless`, `vmess`, `hysteria2`, `tuic`, `anytls`), files (OpenVPN `.ovpn`, WireGuard `.conf`, sing-box `.json`, Clash `.yaml`, exported subscription `.txt`) and `https://` subscription addresses, which are updated automatically (every 12 hours by default). Only the line parameters are taken; rules, DNS and routing settings that come with a subscription are dropped. A preview shows what will be imported, and lines that skip certificate checks need an extra confirmation.
- **Exit checks.** After connecting, and every 2 minutes while connected, Qingzhou checks that name lookups go through Qingzhou, what the overseas exit IP is, that browsing by domain name leaves through the same exit, that the exit IP is the one this line should have, and that mainland sites stay direct.
- **Three ways to judge a line's exit IP.** Remember the first exit IP seen (the default; a change is accepted and reported), a fixed list of addresses or ranges, or follow a domain name (for example a dynamic DNS name), plus a "the server is only a relay" option that flags traffic stopping at the relay.
- **Clear warnings.** If overseas sites may be using your real IP, or the exit is not the expected one, the main window, the tray icon and a small alert window all say so. If the network core exits unexpectedly, Qingzhou reconnects automatically and shows the countdown meanwhile.
- **Seamless line switching.** By default a new line is connected before old connections are closed, so switching does not fall back to your real IP; a restart-style switch can be chosen instead.
- **Per-program routing.** Programs (matched by file name) can be set to always connect directly, or to always use a given line; if that line is unusable, those programs are cut off rather than sent another way.
- **Runs as a background service.** Connecting, switching and checking are done by a Windows service, so closing or restarting the window does not drop the connection. On a computer with several Windows accounts, one account manages Qingzhou and can allow the others to control it.
- **Backup and restore.** Lines with their secrets, subscriptions, routing and settings can be exported to one file, optionally encrypted with a passphrase, and merged back on another computer.
- **Troubleshooting tools.** A self-test (in the window, and as a command-line script in the installation folder), an activity log, and a diagnostics bundle in which passwords, keys, server addresses and subscription addresses are replaced before export.
- **Mainland site list updates.** The bundled list is updated online once a day, only while connected and after the exit checks have passed.

The user guide ([`docs/使用说明.md`](docs/使用说明.md), in Chinese, also installed as `使用说明.txt`) describes every page and setting.

### Status

Version 0.2.0 is an early release. The code has automated tests, including comparisons against the previous implementation; they also run on Windows for every change, together with a silent installation, self-test, upgrade from 0.1.0 and uninstallation on a Windows Server build machine. On real hardware, the installer of version 0.1.0 has been run once, in full, on a Windows 11 computer: every installation step completed, the background service was registered and started, connecting worked with split routing in effect, and the command-line self-test in the installation folder passed.

OpenVPN and AnyTLS, new in 0.2.0, have been connected to test servers on Linux only; nobody has connected such a line from the interface on Windows yet.

Not yet tried on a real machine: uninstalling, upgrading (installing over an existing version), behaviour after a restart or after sleep, automatic restart of the service after a crash, several Windows accounts, and Windows 10. The remaining real-machine checks are listed in [`docs/发布前检查清单.md`](docs/发布前检查清单.md), and [`packaging/README.md`](packaging/README.md) section 12 describes what has been verified. Please report problems you find.

### Installation

1. Download the installer (`Qingzhou_<version>_x64-setup.exe`) from the Releases page of this repository. `SHA256SUMS.txt` on the same page lets you check the download.
2. Run it. The installer needs administrator rights: it installs for all users (by default under Program Files) and registers a background service, "轻舟后台服务", that starts with Windows.
3. The installer is not code-signed at present, so Windows SmartScreen may show "Windows protected your PC" (choose "More info", then "Run anyway"), and the administrator prompt shows "Unknown publisher".

If the WebView2 runtime is missing (rare on Windows 10, never on Windows 11), the installer downloads it, which needs an internet connection. Uninstalling keeps your lines and settings unless you choose to delete the data; export a backup first if you want to keep them.

### Quick start

1. Open Qingzhou. The home page says there are no lines yet; choose "导入线路" (Import lines).
2. Paste share links, pick a file, or enter a subscription address, then choose "识别" (Recognise).
3. Check the preview and choose "导入 N 条线路" (Import N lines).
4. On the home page, select a line and choose "连接" (Connect).
5. Wait for the line checks to pass. The status ring turns green, and the tray icon shows a check mark.

See the user guide ([`docs/使用说明.md`](docs/使用说明.md)) for exit-check modes, routing, backups and troubleshooting.

### Architecture

Qingzhou runs as three processes:

- **The interface** (Tauri v2 with a Svelte front end) runs as the signed-in user, without administrator rights. It only shows state and sends requests; it never sees the network configuration or any secret after import.
- **The background service** (Rust, a Windows service running as LocalSystem) is the only trust boundary. It keeps lines and secrets (encrypted with Windows DPAPI), builds and validates the sing-box configuration, runs the connection state machine and the exit checks, and writes the activity log. It talks to the interface over a local named pipe and treats everything it receives as untrusted input.
- **sing-box** runs as a child process of the service, started and stopped only by the service. Its configuration is passed through standard input and never written to disk.

The split keeps elevated code in one small place: the interface can be closed or crash without affecting the connection, and the network core stays an unmodified, separate program. The design notes ([`docs/设计说明.md`](docs/设计说明.md), in Chinese) cover the protocol, the crates and the security model in detail.

### Building from source

Requirements (see [`packaging/README.md`](packaging/README.md) section 9 for the exact versions):

- Windows 10/11 x64 with Windows PowerShell 5.1
- Rust 1.92 or later with the MSVC toolchain (target `x86_64-pc-windows-msvc`)
- Visual Studio 2022 Build Tools with "Desktop development with C++"
- NASM (recommended; needed by `aws-lc-sys`)
- Node.js 20.19 or later with npm
- Tauri CLI matching the `tauri` version used by the interface (currently 2.13), and `cargo-about` for the licence notices

Build and test the Rust workspace from the repository root:

```
cargo build --workspace --all-targets
cargo test --workspace
```

Check and test the front end in `app/`:

```
npm ci
npm run check
npm test
npm run build
```

The installer is built by `packaging/build.ps1`. It does not download anything: sing-box, the rule files and the GPL text must be prepared first and recorded in `packaging/third-party.lock.psd1`. The steps and parameters are in [`packaging/README.md`](packaging/README.md) section 9, and more build notes are in [`docs/设计说明.md`](docs/设计说明.md) section 7.

### Security

- Only the background service runs with elevated rights; the interface is treated as untrusted.
- The sing-box configuration is generated only inside the service, checked by its own validator and by `sing-box check`, and never written to disk. There is no way for the interface to submit or read a raw configuration.
- Imports keep only an allow-list of line parameters; fields that could redirect traffic or file access are refused.
- Secrets stay in the service, encrypted with DPAPI. Nothing the service sends to the interface contains a secret, and logs and diagnostics bundles are redacted. Subscription addresses must use `https://`.
- When a line is unusable, affected traffic is cut off instead of silently falling back to your real IP.

To report a security problem, use the Issues of this repository, or GitHub's private vulnerability reporting for this repository if you would rather not disclose it publicly.

### Third-party software and licences

Qingzhou is licensed under the [Apache License 2.0](LICENSE); see also [`NOTICE`](NOTICE).

- **sing-box** is distributed with the installer as a separate program under GPL-3.0-or-later. It runs unmodified in its own process and is not linked into Qingzhou; its licence does not extend to Qingzhou, and the Apache License does not apply to it. The corresponding source code is published on the Releases page next to each installer, and how to obtain it is also written in `licenses\SING-BOX-NOTICE.txt` in the installation folder. The Windows build of sing-box contains the Wintun driver of WireGuard LLC, distributed under the Wintun Prebuilt Binaries License. **This project is not affiliated with sing-box or its authors.**
- **Rule data.** The bundled `geoip-cn.srs` and `geosite-cn.srs` are under their own licences: `geoip-cn.srs` is generated from MaxMind GeoLite data (this product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com), and `geosite-cn.srs` from v2fly/domain-list-community (MIT License). A small list of mainland IP ranges compiled into the service is an unmodified excerpt of chnroutes2 (Copyright (C) 2021 Misaka Network, Inc.), licensed under CC BY-SA 4.0, not under the Apache License.
- The licences of the Rust and npm dependencies are collected into `THIRD-PARTY-NOTICES.txt` when the installer is built. All of these notices are in the `licenses` folder of the installation directory.

### Notice

You are responsible for complying with the laws where you are and with the terms of the network services you use.

The code of this project was written mainly with the help of an AI coding assistant (Claude).

---

## 简体中文

轻舟是 Windows 上的分流代理客户端：海外流量经你自己导入的线路出去，国内网站和局域网照常直连，并且一直替你核对海外流量是不是真的走了你选的那条线路。网络核心用 [sing-box](https://sing-box.sagernet.org/)，作为独立程序运行。

界面是简体中文的。

### 它不是什么

- **轻舟只是一个客户端，不提供任何线路、服务器或账号。** 安装包里不带线路，线路要你自己导入（分享链接、订阅地址或配置文件），来自你使用的服务，或者你自己搭的服务器。
- **只支持 Windows 10 和 Windows 11 的 64 位（x64）版本**，没有其他系统或架构的版本。

### 主要功能

- **分流。** 海外网站走选中的线路；国内网站（按自带的国内网站名单）和局域网直连。
- **导入线路。** 支持分享链接（`ss`、`trojan`、`vless`、`vmess`、`hysteria2`、`tuic`、`anytls`）、文件（OpenVPN 的 `.ovpn`、WireGuard 的 `.conf`、sing-box 的 `.json`、Clash 的 `.yaml`、订阅导出的 `.txt`）和 `https://` 订阅地址；订阅自动更新（默认每 12 小时一次）。只取线路参数，订阅自带的规则、DNS、路由设置一律不要。导入前有预览，要求跳过证书校验的线路需要再确认一次。
- **出口核对。** 连上后、以及连接期间每 2 分钟，检查一遍：查网址是否经过轻舟、海外出口 IP 是什么、按域名访问是否从同一个出口出去、出口 IP 是不是这条线路应有的、国内网站是否仍然直连。
- **三种核对出口 IP 的方式。** 自动记住第一次看到的出口 IP（默认；变了就自动接受并提示）、固定的地址或网段、跟随某个域名（比如动态域名）；另有“服务器只是中转”的选项，流量停在中转服务器时会报出来。
- **醒目的提醒。** 海外网站可能在用你的真实 IP、或者出口不是预期的那个时，主窗口、托盘图标和提醒小窗都会告诉你。网络核心意外退出时自动重连，期间显示倒计时。
- **无缝切换线路。** 默认先接通新线路、再关闭旧连接，切换时不会退回真实 IP；也可以改用断开再连的方式。
- **按程序分流。** 可以让某些程序（按文件名认）始终直连，或始终走指定的线路；指定的线路用不了时，这些程序会断网，不会改走别处。
- **后台服务常驻。** 连接、切换、核对都由 Windows 服务完成，关掉或重开窗口不会断开连接。一台电脑上有多个 Windows 账户时，由一个账户管理轻舟，可以允许其他账户控制。
- **备份与恢复。** 线路（连同密钥）、订阅、分流和设置可以导出成一个文件，可选用口令加密，在另一台电脑上并入恢复。
- **排查工具。** 自检（窗口里一份，安装目录里还有一个命令行脚本）、活动记录，以及诊断包：导出前会把密码、密钥、服务器地址和订阅地址换掉。
- **国内网站名单自动更新。** 自带的名单每天在线更新一次，只在已连接并通过出口核对时进行。

每个页面和设置的详细用法见[使用说明](docs/使用说明.md)（安装后也以 `使用说明.txt` 放在安装目录里）。

### 当前状态

0.2.0 是早期版本。代码有自动化测试，包括与上一代实现的对照；每次改动还会在 Windows 上跑这些测试，并在一台 Windows Server 构建机上静默安装、自检、从 0.1.0 升级、卸载。真机上，0.1.0 的安装包已在一台 Windows 11 电脑上完整安装过一次：安装的各个步骤全部走完，后台服务注册并启动，能连接、分流生效，安装目录里的命令行自检通过。

0.2.0 新加的 OpenVPN 和 AnyTLS 只在 Linux 上连通过测试服务器，还没有人在 Windows 上从界面连接过这两种线路。

还没有在真机上试过的：卸载、升级（覆盖安装）、重启和睡眠唤醒后的表现、服务崩溃后的自动重启、多个 Windows 账户、Windows 10。其余的真机检查列在[发布前检查清单](docs/发布前检查清单.md)里，已经验证到哪一步见 [`packaging/README.md`](packaging/README.md) 第 12 节。发现问题请反馈。

### 安装

1. 从本仓库的 Releases 页面下载安装包（`Qingzhou_<版本>_x64-setup.exe`）。同一页面上的 `SHA256SUMS.txt` 可以用来核对下载的文件。
2. 运行安装包。安装程序需要管理员权限：它为这台电脑上的所有用户安装（默认在 Program Files 下），并注册一个随 Windows 启动的后台服务“轻舟后台服务”。
3. 安装包目前没有代码签名，所以 Windows SmartScreen 可能会显示“Windows 已保护你的电脑”（点“更多信息”，再点“仍要运行”），管理员权限确认框里显示“未知发布者”。

电脑上没有 WebView2 运行时（Windows 10 上很少见，Windows 11 都自带）时，安装程序会联网下载它。卸载默认保留线路和设置，除非你选择删除数据；想保留的话，卸载前先导出一份备份。

### 快速上手

1. 打开轻舟。主页写着还没有线路，点“导入线路”。
2. 粘贴分享链接、选择文件或填订阅地址，点“识别”。
3. 看一下预览，点“导入 N 条线路”。
4. 在主页选中一条线路，点“连接”。
5. 等线路检查通过：状态圆环变绿，托盘图标出现对勾。

出口核对方式、分流、备份和排查方法见[使用说明](docs/使用说明.md)。

### 架构

轻舟由三个进程组成：

- **界面**（Tauri v2，前端用 Svelte）以当前登录的用户身份运行，不需要管理员权限。它只显示状态、发出请求；导入之后再也看不到网络配置和任何密钥。
- **后台服务**（Rust，以 LocalSystem 身份运行的 Windows 服务）是唯一的信任边界。它保存线路和密钥（用 Windows DPAPI 加密），生成并校验 sing-box 配置，运行连接状态机和出口核对，写活动记录。它经本机命名管道和界面通信，把收到的一切都当作不可信输入。
- **sing-box** 是服务的子进程，只由服务启动和停止。配置经标准输入传给它，不写到磁盘上。

这样分的好处是需要提权的代码只集中在一处：界面关掉或崩溃都不影响连接，网络核心也始终是一个未经修改的独立程序。协议、各 crate 的分工和安全模型的细节见[设计说明](docs/设计说明.md)。

### 从源码构建

需要的工具（确切版本见 [`packaging/README.md`](packaging/README.md) 第 9 节）：

- Windows 10/11 x64，Windows PowerShell 5.1
- Rust 1.92 或更高，MSVC 工具链（目标 `x86_64-pc-windows-msvc`）
- Visual Studio 2022 生成工具，选“使用 C++ 的桌面开发”
- NASM（建议安装；`aws-lc-sys` 要用）
- Node.js 20.19 或更高，以及 npm
- 与界面所用 `tauri` 版本一致的 Tauri CLI（目前是 2.13），以及生成许可声明用的 `cargo-about`

在仓库根目录编译和测试 Rust 工作区：

```
cargo build --workspace --all-targets
cargo test --workspace
```

在 `app/` 目录里检查和测试前端：

```
npm ci
npm run check
npm test
npm run build
```

安装包由 `packaging/build.ps1` 构建。它不下载任何东西：sing-box、规则文件和 GPL 全文要事先准备好，并记进 `packaging/third-party.lock.psd1`。步骤和参数见 [`packaging/README.md`](packaging/README.md) 第 9 节，更多构建说明见[设计说明](docs/设计说明.md)第 7 节。

### 安全

- 只有后台服务以提权身份运行；界面被当作不可信的一方。
- sing-box 配置只在服务内部生成，先经服务自己的校验器、再经 `sing-box check` 检查，不写到磁盘上。界面没有任何办法提交或读取原始配置。
- 导入只取白名单里的线路参数；可能把流量或文件访问引到别处的字段一律拒绝。
- 密钥只留在服务里，用 DPAPI 加密保存。服务发给界面的消息都不含密钥，日志和诊断包都先脱敏。订阅地址只接受 `https://`。
- 线路用不了时，相关流量直接断开，不会悄悄改用你的真实 IP。

报告安全问题：请通过本仓库的 Issues；不想公开的，可以用 GitHub 为本仓库提供的私密漏洞报告功能。

### 第三方软件与许可

轻舟按 [Apache License 2.0](LICENSE) 授权，另见 [`NOTICE`](NOTICE)。

- **sing-box** 作为独立程序随安装包分发，按 GPL-3.0-or-later 授权。它未经修改、在自己的进程里运行，没有链接进轻舟；它的许可证不延及轻舟，Apache License 也不适用于它。对应的源码与每个安装包一起放在 Releases 页面上，获取方式也写在安装目录的 `licenses\SING-BOX-NOTICE.txt` 里。sing-box 的 Windows 版内嵌 WireGuard LLC 的 Wintun 驱动，按 Wintun 预编译文件许可（Wintun Prebuilt Binaries License）分发。**本项目与 sing-box 及其作者没有关联。**
- **规则数据。** 随包的 `geoip-cn.srs`、`geosite-cn.srs` 各按其许可证提供：`geoip-cn.srs` 由 MaxMind 的 GeoLite 数据生成（This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com），`geosite-cn.srs` 由 v2fly/domain-list-community（MIT 许可证）生成。编译进后台服务的一小段国内 IP 网段原样摘自 chnroutes2（Copyright (C) 2021 Misaka Network, Inc.），按 CC BY-SA 4.0 提供，不按 Apache License 授权。
- Rust 和 npm 依赖的许可证在构建安装包时汇总成 `THIRD-PARTY-NOTICES.txt`。以上所有声明都在安装目录的 `licenses` 文件夹里。

### 使用须知

请遵守你所在地的法律，以及你所使用的网络服务的条款。

本项目的代码主要在 AI 编程助手（Claude）的协助下编写。
