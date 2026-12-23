#requires -Version 5.1
<#
.SYNOPSIS
  构建轻舟的 Windows 安装包（Tauri v2 + NSIS）。

.DESCRIPTION
  按顺序执行，任何一步失败立即停止：
    1. 检查工具链、版本号一致、第三方文件清单（third-party.lock.psd1）已填写、使用说明（docs\使用说明.md）存在且不含真实地址
    2. 核对 sing-box 压缩包和规则文件的 SHA-256，解压并核对 sing-box.exe，执行 sing-box version 确认版本
    3. 编译前端（npm run build）
    4. 编译后台服务（cargo build --profile service-release；静态链接 C 运行库由仓库的 .cargo\config.toml 设置）
    5. 生成第三方声明（notices\generate-notices.ps1）
    6. 按安装目录布局摆放文件（含使用说明、运行自检.cmd）到 packaging\out\stage，并生成给 Tauri 的补充配置
    7. 编译界面（cargo tauri build --no-bundle）
    8. 打包（cargo tauri bundle --bundles nsis），把安装包、校验值和 sing-box 源码包放到 packaging\out\dist

  脚本不下载 sing-box 和规则文件，它们由参数传入；构建工具自己拉取依赖（npm ci、cargo）不受此限。
  脚本不运行任何编译产物，也不运行安装包；对 sing-box 只执行 version。

.PARAMETER SingBoxArchive
  上游发布的 sing-box Windows x64 压缩包（文件名和 SHA-256 必须与 third-party.lock.psd1 一致）。

.PARAMETER RulesDir
  放着 geoip-cn.srs 和 geosite-cn.srs 的目录（SHA-256 必须与清单一致）。

.PARAMETER GplText
  GPL 第 3 版全文 gpl-3.0.txt（SHA-256 必须与清单一致），作为 sing-box 的许可证全文随包附带。

.PARAMETER SingBoxLicenseFile
  sing-box 的 LICENSE 文件，只在发布压缩包里不带 LICENSE 时使用，SHA-256 必须与清单的 LicenseSha256 一致
  （清单的值取自发布压缩包里那一份，CRLF 换行；仓库里的 LICENSE 是 LF 换行，校验值不同）。

.PARAMETER SingBoxSourceArchive
  同一版本 sing-box 的源码包（SHA-256 必须与清单一致），会复制到 out\dist，与安装包一起发布。正式构建必填。

.PARAMETER ReleasePageUrl
  安装包和源码包将要发布的页面地址，写进 SING-BOX-NOTICE.txt。正式构建必填。

.PARAMETER DevSnapshot
  开发用快照：允许不提供源码包和发布页地址。产物文件名带 -dev-snapshot，不得对外分发。

.PARAMETER NpmCi
  编译前端前先执行 npm ci（会从 npm 仓库拉取依赖）。

.PARAMETER AllowPrebuiltNasm
  构建机没有 NASM 时，允许 aws-lc-sys 使用它自带的预编译汇编目标文件（设置 AWS_LC_SYS_PREBUILT_NASM=1，只对本进程有效）。

.PARAMETER SignScript
  代码签名脚本（PowerShell），接受一个参数：要签名的文件路径。提供时 Tauri 用它签界面程序、服务程序和安装包。

.PARAMETER NoBundle
  只做到第 7 步（编译界面），不打包。
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $SingBoxArchive,
    [Parameter(Mandatory = $true)] [string] $RulesDir,
    [Parameter(Mandatory = $true)] [string] $GplText,
    [string] $SingBoxLicenseFile,
    [string] $SingBoxSourceArchive,
    [string] $ReleasePageUrl,
    [switch] $DevSnapshot,
    [switch] $NpmCi,
    [switch] $AllowPrebuiltNasm,
    [string] $SignScript,
    [switch] $NoBundle
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# ==== 仓库布局：结构调整后只改这里 =========================================================
# 路径都相对仓库根目录。仓库根目录是一个 Cargo 工作区，只有一份 Cargo.lock；
# 产物位置由 cargo metadata 报告的 target_directory 推出，不写死。
$Layout = @{
    AppDir            = 'app'                              # 前端（package.json 所在）
    TauriDir          = 'app\src-tauri'                    # 界面壳（tauri.conf.json、Cargo.toml 所在）
    WorkspaceManifest = 'Cargo.toml'                       # 工作区根（版本号、rust-version、release 配置都在这里）
    WorkspaceLock     = 'Cargo.lock'
    AppManifest       = 'app\src-tauri\Cargo.toml'         # 第三方声明按它列出界面的依赖
    ServiceManifest   = 'crates\qz-service\Cargo.toml'     # 第三方声明按它列出服务的依赖
    AppPackage        = 'qingzhou-app'                     # 界面的包名
    ServicePackage    = 'qz-service'                       # 服务的包名
    ServiceBin        = 'QingzhouService'                  # [[bin]] 名
    # 服务用的编译配置（工作区 Cargo.toml 里的 [profile.service-release]，即 Cargo 默认的 release 设置）。
    # release 按界面的需要做了体积优化，服务的正式构建不用它。产物在 <target>\<三元组>\service-release\。
    ServiceProfile    = 'service-release'
    TargetTriple      = 'x86_64-pc-windows-msvc'
    UserGuide         = 'docs\使用说明.md'                 # 给用户的使用说明（UTF-8），随包放在安装目录顶层
}
# 安装目录布局：与 crates\qz-service\src\prod.rs 的 InstallLayout 一致（core\sing-box.exe、rules\*.srs）。
$CoreSubdir     = 'core'
$RulesSubdir    = 'rules'
$LicensesSubdir = 'licenses'
$RuleFiles      = @('geoip-cn.srs', 'geosite-cn.srs')
# 使用说明在安装目录里的文件名（与 qz-setup.ps1 的 $ManifestFiles、prod.rs 的 INSTALL_MANIFEST 一致）。
$UserGuideName  = '使用说明.txt'   # 源文件是 docs\使用说明.md；装到用户电脑上用 .txt，记事本直接能打开
# 命令行自检的批处理（双击运行 QingzhouService.exe self-test）。源文件名用 ASCII，装到安装目录顶层时改用中文名。
# 与 qz-setup.ps1 的 $SelfTestCmd、prod.rs 的 INSTALL_MANIFEST 一致。
$SelfTestCmdSource = 'installer\self-test.cmd'   # 相对 packaging 目录
$SelfTestCmdName   = '运行自检.cmd'
# ===========================================================================================

$PackagingDir = $PSScriptRoot
$RepoRoot     = Split-Path -Parent $PackagingDir
$OutDir       = Join-Path $PackagingDir 'out'
$WorkDir      = Join-Path $OutDir 'work'
$StageDir     = Join-Path $OutDir 'stage'
$DistDir      = Join-Path $OutDir 'dist'
$OverlayFile  = Join-Path $OutDir 'tauri.packaging.conf.json'
$LockFile     = Join-Path $PackagingDir 'third-party.lock.psd1'

function Resolve-RepoPath([string] $Relative) { return (Join-Path $RepoRoot $Relative) }

function Write-Step([string] $Text) { Write-Host ''; Write-Host "==== $Text" -ForegroundColor Cyan }

function Stop-Build([string] $Text) { throw "构建停止：$Text" }

function Invoke-Native([string] $File, [string[]] $Arguments, [string] $WorkingDirectory) {
    Write-Host "> $File $($Arguments -join ' ')" -ForegroundColor DarkGray
    Push-Location -LiteralPath $WorkingDirectory
    try {
        & $File @Arguments
        if ($LASTEXITCODE -ne 0) { Stop-Build "命令失败（退出码 $LASTEXITCODE）：$File" }
    } finally {
        Pop-Location
    }
}

function Get-Sha256([string] $Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-Filled([string] $Value, [string] $What) {
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value.StartsWith('REPLACE-')) {
        Stop-Build "third-party.lock.psd1 里的 $What 还没有填写"
    }
}

function Assert-Sha256([string] $Path, [string] $Expected, [string] $What) {
    if ($Expected -notmatch '^[0-9a-f]{64}$') { Stop-Build "$What 的校验值格式不对（应为 64 位小写十六进制）" }
    $actual = Get-Sha256 $Path
    if ($actual -ne $Expected) {
        Stop-Build "$What 的 SHA-256 与清单不符：`n  清单 $Expected`n  实际 $actual`n  文件 $Path"
    }
    Write-Host "  SHA-256 一致：$What"
}

function Remove-UnderOut([string] $Path) {
    # 只清理 packaging\out 下面的目录，防止路径变量出错时误删别处。
    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetFullPath($OutDir).TrimEnd('\') + '\'
    if (-not $full.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) { Stop-Build "拒绝清理 out 目录之外的路径：$full" }
    if (Test-Path -LiteralPath $full) { Remove-Item -LiteralPath $full -Recurse -Force }
}

function Get-CargoMetadata([string] $Manifest) {
    # 只列工作区成员（--no-deps），不解析依赖，不联网。version、rust_version 已是继承 [workspace.package] 之后的值。
    $json = & cargo metadata --format-version 1 --no-deps --manifest-path $Manifest
    if ($LASTEXITCODE -ne 0) { Stop-Build "cargo metadata 失败：$Manifest" }
    return ($json | Out-String | ConvertFrom-Json)
}

function Get-WorkspacePackage($Metadata, [string] $Name) {
    $found = @($Metadata.packages | Where-Object { $_.name -eq $Name })
    if ($found.Count -ne 1) { Stop-Build "工作区里没有找到唯一的包 $Name（找到 $($found.Count) 个）" }
    return $found[0]
}

function Test-ImportsVcRuntime([string] $Exe) {
    # 动态链接 VC++ 运行库的程序在导入表里有 VCRUNTIME140*.dll 这个名字（ASCII）。
    $text = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($Exe))
    return ($text -match '(?i)vcruntime140[_a-z0-9]*\.dll')
}

function Get-RelativeForwardPath([string] $From, [string] $To) {
    $fromUri = New-Object System.Uri(([System.IO.Path]::GetFullPath($From).TrimEnd('\') + '\'))
    $toUri = New-Object System.Uri([System.IO.Path]::GetFullPath($To))
    return [System.Uri]::UnescapeDataString($fromUri.MakeRelativeUri($toUri).ToString())
}

$Utf8Bom = New-Object System.Text.UTF8Encoding($true)
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# ---- 1. 预检 -------------------------------------------------------------------------------
Write-Step '1/8 检查工具链、版本号和第三方文件清单'

foreach ($tool in @('cargo', 'rustc', 'node', 'npm.cmd')) {
    if ($null -eq (Get-Command $tool -ErrorAction SilentlyContinue)) { Stop-Build "没有找到 $tool" }
}

$workspaceManifest = Resolve-RepoPath $Layout.WorkspaceManifest
$workspaceLock = Resolve-RepoPath $Layout.WorkspaceLock
$appManifest = Resolve-RepoPath $Layout.AppManifest
$serviceManifest = Resolve-RepoPath $Layout.ServiceManifest
$cargoConfig = Resolve-RepoPath '.cargo\config.toml'
$tauriConf = Join-Path (Resolve-RepoPath $Layout.TauriDir) 'tauri.conf.json'
foreach ($p in @($workspaceManifest, $workspaceLock, $appManifest, $serviceManifest, $cargoConfig, $tauriConf)) {
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Stop-Build "找不到 $p" }
}

# 静态链接 C 运行库由 .cargo\config.toml 设置；RUSTFLAGS 或 CARGO_ENCODED_RUSTFLAGS 一旦设置就会整个顶替它。
foreach ($name in @('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS')) {
    if (-not [string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($name))) {
        Stop-Build "环境变量 $name 已设置，它会顶替 .cargo\config.toml 里静态链接 C 运行库的设置。请清除后再构建"
    }
}
if ([System.IO.File]::ReadAllText($cargoConfig) -notmatch 'target-feature=\+crt-static') { Stop-Build '.cargo\config.toml 里没有静态链接 C 运行库的设置' }

$metadata = Get-CargoMetadata $workspaceManifest
$appPackage = Get-WorkspacePackage $metadata $Layout.AppPackage
$servicePackage = Get-WorkspacePackage $metadata $Layout.ServicePackage

# Rust 版本：取工作区各包 rust-version 的最大值（各包继承工作区的 rust-version，个别包可以另写）。
$rustcText = (& rustc --version) | Out-String
if ($rustcText -notmatch 'rustc (\d+\.\d+\.\d+)') { Stop-Build "无法识别 rustc 版本：$rustcText" }
$rustc = [version]$Matches[1]
foreach ($pkg in $metadata.packages) {
    $need = $pkg.rust_version
    if ($need -and $rustc -lt [version]$need) { Stop-Build "$($pkg.name) 要求 Rust $need 以上，当前 $rustc" }
}
Write-Host "  rustc $rustc"

# Tauri CLI：主次版本要与界面依赖的 tauri crate 一致（安装钩子依赖模板里的变量名）。
# Windows PowerShell 5.1 在 $ErrorActionPreference = Stop 下把原生程序的 stderr 重定向当成错误，这里临时放宽。
$savedPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$cliText = (& cargo tauri --version 2>$null) | Out-String
$cliExit = $LASTEXITCODE
$ErrorActionPreference = $savedPreference
if ($cliExit -ne 0 -or $cliText -notmatch 'tauri-cli (\d+)\.(\d+)\.(\d+)') {
    Stop-Build '没有找到 Tauri CLI。请安装与界面依赖相同主次版本的 tauri-cli：cargo install tauri-cli --version "^2.13" --locked'
}
$cliMajorMinor = "$($Matches[1]).$($Matches[2])"
$lockText = [System.IO.File]::ReadAllText($workspaceLock)
if ($lockText -notmatch '(?m)^name = "tauri"\r?\nversion = "(\d+)\.(\d+)\.\d+"') { Stop-Build '无法从工作区的 Cargo.lock 读出 tauri 的版本' }
$crateMajorMinor = "$($Matches[1]).$($Matches[2])"
if ($cliMajorMinor -ne $crateMajorMinor) { Stop-Build "Tauri CLI 是 $cliMajorMinor，界面依赖的 tauri 是 $crateMajorMinor，请装相同主次版本的 CLI" }
Write-Host "  tauri-cli $cliMajorMinor"

# aws-lc-sys（服务的 TLS 依赖）在 Windows x64 上需要 NASM，或明确允许用它自带的预编译目标文件。
if ($null -eq (Get-Command 'nasm' -ErrorAction SilentlyContinue)) {
    if (-not $AllowPrebuiltNasm) { Stop-Build '没有找到 NASM。请安装 NASM 并加入 PATH，或加 -AllowPrebuiltNasm 使用 aws-lc-sys 自带的预编译汇编目标文件' }
    $env:AWS_LC_SYS_PREBUILT_NASM = '1'
    Write-Host '  未找到 NASM，按 -AllowPrebuiltNasm 使用 aws-lc-sys 的预编译汇编目标文件' -ForegroundColor Yellow
}

# 版本号写在两处：工作区 Cargo.toml 的 [workspace.package] version（界面、服务和各库继承）和 tauri.conf.json。
# 两者必须一致；这里按 cargo metadata 报告的各包实际版本核对，个别包另写了 version 也查得出来。
$confJson = [System.IO.File]::ReadAllText($tauriConf, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
$appVersion = $confJson.version
if ([string]::IsNullOrWhiteSpace($appVersion)) { Stop-Build 'tauri.conf.json 里没有 version' }
$versions = [ordered]@{ 'tauri.conf.json' = $appVersion }
foreach ($pkg in $metadata.packages) { $versions[$pkg.name] = $pkg.version }
if (@($versions.Values | Sort-Object -Unique).Count -ne 1) {
    Stop-Build ("版本号不一致：" + (($versions.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '，'))
}
Write-Host "  轻舟版本 $appVersion（界面 $($appPackage.version)，服务 $($servicePackage.version)）"

# 第三方文件清单。
$lock = Import-PowerShellDataFile -LiteralPath $LockFile
$sb = $lock.SingBox
foreach ($k in @('Version', 'Archive', 'ArchiveSha256', 'ExeSha256', 'Tag', 'LicenseSha256')) { Assert-Filled $sb[$k] "SingBox.$k" }
Assert-Filled $lock.GplText.Sha256 'GplText.Sha256'
if ($sb.Version -notmatch '^1\.14\.\d+$') { Stop-Build "sing-box 版本必须是 1.14.x，清单里是 $($sb.Version)" }
foreach ($r in $lock.Rules) { foreach ($k in @('File', 'Commit', 'Sha256', 'License')) { Assert-Filled $r[$k] "Rules[$($r.File)].$k" } }
$ruleNames = @($lock.Rules | ForEach-Object { $_.File } | Sort-Object)
if (($ruleNames -join ',') -ne (($RuleFiles | Sort-Object) -join ',')) { Stop-Build '清单里的规则文件与安装布局要求的不一致' }

if ($DevSnapshot) {
    Write-Host '  开发快照：不要求源码包和发布页地址，产物不得对外分发' -ForegroundColor Yellow
} else {
    foreach ($k in @('SourceArchive', 'SourceSha256')) { Assert-Filled $sb[$k] "SingBox.$k" }
    if (-not $SingBoxSourceArchive) { Stop-Build '正式构建必须用 -SingBoxSourceArchive 提供 sing-box 源码包（GPLv3 义务）' }
    if (-not $ReleasePageUrl -or $ReleasePageUrl -notmatch '^https://') { Stop-Build '正式构建必须用 -ReleasePageUrl 提供以 https:// 开头的发布页地址' }
}
if ($SignScript -and -not (Test-Path -LiteralPath $SignScript -PathType Leaf)) { Stop-Build "找不到签名脚本 $SignScript" }

# 使用说明随包发给所有用户。公开版不得带任何线路：说明里的 IPv4 地址只允许文档保留网段
# （192.0.2.0/24、198.51.100.0/24、203.0.113.0/24），也不得出现完整的分享链接。
$userGuide = Resolve-RepoPath $Layout.UserGuide
if (-not (Test-Path -LiteralPath $userGuide -PathType Leaf)) { Stop-Build "找不到使用说明 $userGuide" }
$userGuideText = [System.IO.File]::ReadAllText($userGuide, [System.Text.Encoding]::UTF8)
$guideIps = @([regex]::Matches($userGuideText, '(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])') | ForEach-Object { $_.Value } |
    Where-Object { $_ -notmatch '^(192\.0\.2|198\.51\.100|203\.0\.113)\.' } | Sort-Object -Unique)
if ($guideIps.Count -gt 0) { Stop-Build "使用说明里有文档保留网段以外的 IP 地址：$($guideIps -join ', ')" }
if ($userGuideText -match '(?i)\b(ss|ssr|vmess|vless|trojan|hysteria2|hy2|tuic|anytls|wireguard)://[^\s`]{6,}') { Stop-Build '使用说明里有完整的分享链接' }
Write-Host "  使用说明：$($Layout.UserGuide)"

# 命令行自检的批处理：cmd 按控制台代码页读批处理，只用 ASCII 才在任何代码页下都读得一样；换行必须是 CRLF。
$selfTestCmd = Join-Path $PackagingDir $SelfTestCmdSource
if (-not (Test-Path -LiteralPath $selfTestCmd -PathType Leaf)) { Stop-Build "找不到 $selfTestCmd" }
$selfTestBytes = [System.IO.File]::ReadAllBytes($selfTestCmd)
if (@($selfTestBytes | Where-Object { $_ -gt 127 }).Count -gt 0) { Stop-Build "$SelfTestCmdSource 里有非 ASCII 字符" }
$selfTestText = [System.Text.Encoding]::ASCII.GetString($selfTestBytes)
if ($selfTestText -match "(?<!`r)`n" -or $selfTestText -match "`r(?!`n)") { Stop-Build "$SelfTestCmdSource 的换行不全是 CRLF" }
if ($selfTestText -notmatch '(?m)^"%~dp0QingzhouService\.exe" self-test\r$') { Stop-Build "$SelfTestCmdSource 里没有调用 QingzhouService.exe self-test 的那一行" }

# 轻舟自己的许可证（Apache-2.0）与 NOTICE，放进安装目录 licenses\。LICENSE 必须是 Apache License 2.0 原文。
$ownLicense = Resolve-RepoPath 'LICENSE'
$ownNotice = Resolve-RepoPath 'NOTICE'
foreach ($p in @($ownLicense, $ownNotice)) { if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Stop-Build "找不到 $p" } }
$ownLicenseText = [System.IO.File]::ReadAllText($ownLicense, [System.Text.Encoding]::UTF8)
if ($ownLicenseText -notmatch 'Apache License\s+Version 2\.0, January 2004' -or $ownLicenseText -notmatch 'END OF TERMS AND CONDITIONS') { Stop-Build "$ownLicense 不是 Apache License 2.0 全文" }
$ownNoticeText = [System.IO.File]::ReadAllText($ownNotice, [System.Text.Encoding]::UTF8)

# ---- 2. 第三方文件 -------------------------------------------------------------------------
Write-Step '2/8 核对 sing-box 与规则文件'

Remove-UnderOut $WorkDir
New-Item -ItemType Directory -Path $WorkDir | Out-Null

if (-not (Test-Path -LiteralPath $SingBoxArchive -PathType Leaf)) { Stop-Build "找不到 $SingBoxArchive" }
if ((Split-Path -Leaf $SingBoxArchive) -ne $sb.Archive) { Stop-Build "sing-box 压缩包文件名应为 $($sb.Archive)" }
Assert-Sha256 $SingBoxArchive $sb.ArchiveSha256 $sb.Archive

$extract = Join-Path $WorkDir 'sing-box'
Expand-Archive -LiteralPath $SingBoxArchive -DestinationPath $extract
$exeFound = @(Get-ChildItem -LiteralPath $extract -Recurse -File -Filter 'sing-box.exe')
if ($exeFound.Count -ne 1) { Stop-Build "压缩包里应当恰好有一个 sing-box.exe，实际 $($exeFound.Count) 个" }
$singBoxExe = $exeFound[0].FullName
Assert-Sha256 $singBoxExe $sb.ExeSha256 'sing-box.exe'

# sing-box 自己的 LICENSE（授权声明及上游附加条款）：压缩包里有就用压缩包里的，否则用参数传入的。
$licenseFound = @(Get-ChildItem -LiteralPath $extract -Recurse -File | Where-Object { $_.Name -match '^LICENSE' })
if ($licenseFound.Count -gt 1) { Stop-Build "压缩包里有 $($licenseFound.Count) 个 LICENSE 文件，无法确定用哪个" }
if ($licenseFound.Count -eq 1) {
    $singBoxLicense = $licenseFound[0].FullName
} elseif ($SingBoxLicenseFile) {
    if (-not (Test-Path -LiteralPath $SingBoxLicenseFile -PathType Leaf)) { Stop-Build "找不到 $SingBoxLicenseFile" }
    $singBoxLicense = $SingBoxLicenseFile
} else {
    Stop-Build '压缩包里没有 LICENSE 文件，请用 -SingBoxLicenseFile 传入与清单 LicenseSha256 一致的 sing-box LICENSE（注意换行符）'
}
Assert-Sha256 $singBoxLicense $sb.LicenseSha256 'sing-box LICENSE'

# GPL 第 3 版全文。
if (-not (Test-Path -LiteralPath $GplText -PathType Leaf)) { Stop-Build "找不到 $GplText" }
Assert-Sha256 $GplText $lock.GplText.Sha256 $lock.GplText.File
$gplContent = [System.IO.File]::ReadAllText($GplText)
if ($gplContent -notmatch 'GNU GENERAL PUBLIC LICENSE' -or $gplContent -notmatch 'Version 3, 29 June 2007' -or $gplContent -notmatch 'END OF TERMS AND CONDITIONS') {
    Stop-Build "$GplText 不是 GPL 第 3 版全文"
}

# 只执行 version，不执行 run。
$verOut = (& $singBoxExe version) | Out-String
if ($LASTEXITCODE -ne 0) { Stop-Build 'sing-box version 执行失败' }
if ($verOut -notmatch ('(?m)^sing-box version ' + [regex]::Escape($sb.Version) + '\s*$')) {
    Stop-Build "sing-box version 报告的版本与清单（$($sb.Version)）不符：`n$verOut"
}
Write-Host "  sing-box $($sb.Version)"

if (-not (Test-Path -LiteralPath $RulesDir -PathType Container)) { Stop-Build "找不到规则目录 $RulesDir" }
foreach ($r in $lock.Rules) {
    $p = Join-Path $RulesDir $r.File
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Stop-Build "规则目录里缺少 $($r.File)" }
    Assert-Sha256 $p $r.Sha256 $r.File
}

if ($SingBoxSourceArchive) {
    Assert-Filled $sb.SourceSha256 'SingBox.SourceSha256'
    if ((Split-Path -Leaf $SingBoxSourceArchive) -ne $sb.SourceArchive) { Stop-Build "源码包文件名应为 $($sb.SourceArchive)" }
    Assert-Sha256 $SingBoxSourceArchive $sb.SourceSha256 $sb.SourceArchive
}

# ---- 3. 前端 -------------------------------------------------------------------------------
Write-Step '3/8 编译前端'
$appDir = Resolve-RepoPath $Layout.AppDir
if ($NpmCi) { Invoke-Native 'npm.cmd' @('ci') $appDir }
Invoke-Native 'npm.cmd' @('run', 'build') $appDir
if (-not (Test-Path -LiteralPath (Join-Path $appDir 'dist\index.html') -PathType Leaf)) { Stop-Build '前端产物里没有 dist\index.html' }

# ---- 4. 后台服务 ---------------------------------------------------------------------------
Write-Step '4/8 编译后台服务'
# 静态链接 C 运行库：服务以 SYSTEM 身份在开机时启动，不能指望机器上装了 VC++ 运行库。
# 设置在仓库的 .cargo\config.toml 里（cargo 按当前目录找它，所以在仓库根目录执行）；预检已确认没有 RUSTFLAGS 顶替它。
# （界面另由 tauri-build 静态链接 VC++ 运行库；sing-box 是 Go 程序，不依赖它。）
# 网络核心的期望 SHA-256 编进服务程序：crates\qz-service\build.rs 在构建时读环境变量 QZ_CORE_SHA256（64 位十六进制），
# 服务启动时只认这个值，不再现算。发布构建必须带它：值取自 third-party.lock.psd1 的 SingBox.ExeSha256（第 2 步已核对
# 它与压缩包里的 sing-box.exe 一致）。还是占位值或格式不对就停下，绝不把占位值传进去，也不悄悄不设。
# 只在这一次 cargo 调用期间设置，结束后（成功或失败）恢复原状，不影响后面编译界面的步骤和调用者的环境。
$coreSha = [string]$sb.ExeSha256
if ([string]::IsNullOrWhiteSpace($coreSha) -or $coreSha.StartsWith('REPLACE-')) { Stop-Build 'third-party.lock.psd1 里的 SingBox.ExeSha256 还是占位值，发布构建必须把网络核心的 SHA-256 编进服务程序' }
if ($coreSha -notmatch '^[0-9a-fA-F]{64}$') { Stop-Build "third-party.lock.psd1 里的 SingBox.ExeSha256 不是 64 位十六进制：$coreSha" }
# 编出的程序不带构建机的目录结构：panic 位置等编进程序的源码路径里，把仓库根目录和 cargo 缓存里的依赖源码目录
# 换成固定的短名字（rustc 的 --remap-path-prefix，后写的优先，所以 cargo 缓存写在仓库之后）。路径在这里现取，
# 不写进版本库；路径可能带空格，所以写成临时的 cargo 配置文件，用 --config 传给编译服务和界面的 cargo。
# cargo 把所有匹配的 target.<三元组>.rustflags 与 target.<cfg>.rustflags 连在一起，所以 .cargo\config.toml 的
# +crt-static 照样生效；这里不设 RUSTFLAGS，不触发上面的拒绝检查。CARGO_HOME 按 cargo 的规则取：设了环境变量用它，否则用户目录下的 .cargo。
$cargoHome = $env:CARGO_HOME
if ([string]::IsNullOrWhiteSpace($cargoHome)) { $cargoHome = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.cargo' }
$cargoHome = [System.IO.Path]::GetFullPath($cargoHome).TrimEnd('\')
$remaps = @(
    @([System.IO.Path]::GetFullPath($RepoRoot).TrimEnd('\'), 'qingzhou'),
    @((Join-Path $cargoHome 'registry\src'), 'cargo-registry'),
    @((Join-Path $cargoHome 'git\checkouts'), 'cargo-git')
)
function ConvertTo-TomlString([string] $Text) { return '"' + $Text.Replace('\', '\\').Replace('"', '\"') + '"' }
$remapFlags = @($remaps | ForEach-Object { (ConvertTo-TomlString '--remap-path-prefix'); (ConvertTo-TomlString "$($_[0])=$($_[1])") })
$remapConfig = Join-Path $OutDir 'cargo-remap-paths.toml'
[System.IO.File]::WriteAllText($remapConfig,
    ("[target.{0}]`r`nrustflags = [{1}]`r`n" -f $Layout.TargetTriple, ($remapFlags -join ', ')), $Utf8NoBom)
Write-Host "  源码路径映射：$remapConfig"

$savedCoreSha = [Environment]::GetEnvironmentVariable('QZ_CORE_SHA256', 'Process')
$env:QZ_CORE_SHA256 = $coreSha.ToLowerInvariant()
Write-Host "  编进服务程序的网络核心 SHA-256：$($env:QZ_CORE_SHA256)"
try {
    Invoke-Native 'cargo' @('build', '--profile', $Layout.ServiceProfile, '--locked', '--manifest-path', $workspaceManifest,
        '--package', $Layout.ServicePackage, '--bin', $Layout.ServiceBin, '--target', $Layout.TargetTriple,
        '--config', $remapConfig) $RepoRoot
} finally {
    [Environment]::SetEnvironmentVariable('QZ_CORE_SHA256', $savedCoreSha, 'Process')
}
$targetDir = $metadata.target_directory
$serviceExe = Join-Path $targetDir ("{0}\{1}\{2}.exe" -f $Layout.TargetTriple, $Layout.ServiceProfile, $Layout.ServiceBin)
if (-not (Test-Path -LiteralPath $serviceExe -PathType Leaf)) { Stop-Build "找不到服务程序 $serviceExe" }
if (Test-ImportsVcRuntime $serviceExe) { Stop-Build "服务程序仍然依赖 VC++ 运行库（导入了 VCRUNTIME140），静态链接没有生效：$serviceExe" }
Write-Host '  服务程序不依赖 VC++ 运行库'

# ---- 5. 第三方声明 -------------------------------------------------------------------------
Write-Step '5/8 生成第三方声明'
$noticesOut = Join-Path $WorkDir 'THIRD-PARTY-NOTICES.txt'
& (Join-Path $PackagingDir 'notices\generate-notices.ps1') -OutFile $noticesOut -AppVersion $appVersion `
    -SingBoxVersion $sb.Version -AppManifest $Layout.AppManifest -ServiceManifest $Layout.ServiceManifest -AppDir $Layout.AppDir

# ---- 6. 摆放安装目录布局 -------------------------------------------------------------------
Write-Step '6/8 按安装目录布局摆放文件'
Remove-UnderOut $StageDir
foreach ($d in @('bin', $CoreSubdir, $RulesSubdir, $LicensesSubdir)) {
    New-Item -ItemType Directory -Path (Join-Path $StageDir $d) | Out-Null
}

# 服务程序按 Tauri 的 externalBin 约定命名（<名字>-<目标三元组>.exe），安装后去掉后缀，与界面程序同目录。
$stagedService = Join-Path $StageDir ("bin\{0}-{1}.exe" -f $Layout.ServiceBin, $Layout.TargetTriple)
Copy-Item -LiteralPath $serviceExe -Destination $stagedService

$stagedCore = Join-Path $StageDir "$CoreSubdir\sing-box.exe"
Copy-Item -LiteralPath $singBoxExe -Destination $stagedCore
Assert-Sha256 $stagedCore $sb.ExeSha256 "$CoreSubdir\sing-box.exe"

foreach ($r in $lock.Rules) {
    Copy-Item -LiteralPath (Join-Path $RulesDir $r.File) -Destination (Join-Path $StageDir "$RulesSubdir\$($r.File)")
}

$licDir = Join-Path $StageDir $LicensesSubdir
Copy-Item -LiteralPath $singBoxLicense -Destination (Join-Path $licDir 'LICENSE-sing-box.txt')
Copy-Item -LiteralPath $GplText -Destination (Join-Path $licDir 'GPL-3.0.txt')
# 轻舟自己的许可证与声明：和生成的声明文件一样转成带 BOM 的 UTF-8、CRLF，记事本直接能打开。
[System.IO.File]::WriteAllText((Join-Path $licDir 'LICENSE-qingzhou.txt'), ($ownLicenseText -replace "`r?`n", "`r`n"), $Utf8Bom)
[System.IO.File]::WriteAllText((Join-Path $licDir 'NOTICE-qingzhou.txt'), ($ownNoticeText -replace "`r?`n", "`r`n"), $Utf8Bom)
Copy-Item -LiteralPath $noticesOut -Destination (Join-Path $licDir 'THIRD-PARTY-NOTICES.txt')

$release = $ReleasePageUrl
$sourceName = $sb.SourceArchive
$sourceSha = $sb.SourceSha256
if ($DevSnapshot -and -not $SingBoxSourceArchive) {
    $release = '（开发快照，不对外分发）'
    $sourceName = '（无）'
    $sourceSha = '（无）'
}
$sbNotice = [System.IO.File]::ReadAllText((Join-Path $PackagingDir 'third-party\SING-BOX-NOTICE.template.txt'), [System.Text.Encoding]::UTF8)
$sbValues = [ordered]@{
    '{{VERSION}}' = $sb.Version; '{{REPOSITORY}}' = $sb.Repository; '{{TAG}}' = $sb.Tag
    '{{ARCHIVE}}' = $sb.Archive; '{{ARCHIVE_SHA256}}' = $sb.ArchiveSha256; '{{EXE_SHA256}}' = $sb.ExeSha256
    '{{RELEASE_PAGE}}' = $release; '{{SOURCE_ARCHIVE}}' = $sourceName; '{{SOURCE_SHA256}}' = $sourceSha
}
foreach ($k in $sbValues.Keys) { $sbNotice = $sbNotice.Replace($k, [string]$sbValues[$k]) }
if ($sbNotice -match '\{\{[A-Z_0-9]+\}\}') { Stop-Build 'SING-BOX-NOTICE 模板里还有没替换的占位符' }
[System.IO.File]::WriteAllText((Join-Path $licDir 'SING-BOX-NOTICE.txt'), ($sbNotice -replace "`r?`n", "`r`n"), $Utf8Bom)

$rows = New-Object System.Text.StringBuilder
foreach ($r in $lock.Rules) {
    [void]$rows.AppendLine("  文件：      $($r.File)")
    [void]$rows.AppendLine("  来源仓库：  $($r.Repository)（$($r.Branch) 分支，提交 $($r.Commit)）")
    [void]$rows.AppendLine("  SHA-256：   $($r.Sha256)")
    [void]$rows.AppendLine("  许可证：    $($r.License)")
    [void]$rows.AppendLine('')
}
$rulesNotice = [System.IO.File]::ReadAllText((Join-Path $PackagingDir 'third-party\RULES-NOTICE.template.txt'), [System.Text.Encoding]::UTF8)
$rulesNotice = $rulesNotice.Replace('{{RULES_TABLE}}', $rows.ToString())
if ($rulesNotice -match '\{\{[A-Z_0-9]+\}\}') { Stop-Build 'RULES-NOTICE 模板里还有没替换的占位符' }
[System.IO.File]::WriteAllText((Join-Path $licDir 'RULES-NOTICE.txt'), ($rulesNotice -replace "`r?`n", "`r`n"), $Utf8Bom)

# 使用说明放在安装目录顶层，和许可声明一样转成带 BOM 的 UTF-8、CRLF，记事本直接能打开。
[System.IO.File]::WriteAllText((Join-Path $StageDir $UserGuideName), ($userGuideText -replace "`r?`n", "`r`n"), $Utf8Bom)

# 命令行自检的批处理原样放到安装目录顶层（第 1 步已核对它只含 ASCII、换行是 CRLF）。
[System.IO.File]::WriteAllBytes((Join-Path $StageDir $SelfTestCmdName), $selfTestBytes)

# 公开版不得带任何线路、订阅或账号：安装目录里只允许出现下面这些文件。
$allowed = @(
    ("bin\{0}-{1}.exe" -f $Layout.ServiceBin, $Layout.TargetTriple),
    "$CoreSubdir\sing-box.exe",
    "$LicensesSubdir\LICENSE-sing-box.txt", "$LicensesSubdir\GPL-3.0.txt", "$LicensesSubdir\SING-BOX-NOTICE.txt",
    "$LicensesSubdir\RULES-NOTICE.txt", "$LicensesSubdir\THIRD-PARTY-NOTICES.txt",
    "$LicensesSubdir\LICENSE-qingzhou.txt", "$LicensesSubdir\NOTICE-qingzhou.txt",
    $UserGuideName, $SelfTestCmdName
) + @($RuleFiles | ForEach-Object { "$RulesSubdir\$_" })
$stageRoot = [System.IO.Path]::GetFullPath($StageDir).TrimEnd('\') + '\'
$present = @(Get-ChildItem -LiteralPath $StageDir -Recurse -File | ForEach-Object { $_.FullName.Substring($stageRoot.Length) })
$extra = @($present | Where-Object { $allowed -notcontains $_ })
$missing = @($allowed | Where-Object { $present -notcontains $_ })
if ($extra.Count -gt 0) { Stop-Build "摆放目录里有清单外的文件：$($extra -join ', ')" }
if ($missing.Count -gt 0) { Stop-Build "摆放目录里缺少：$($missing -join ', ')" }

# 给 Tauri 的补充配置（以 --config 合并进 tauri.conf.json）。路径相对界面壳目录（Tauri CLI 在那里解析路径）。
# 这些路径只在打包时存在，所以不写进 tauri.conf.json，免得平时 cargo build 界面时因找不到文件而失败。
$tauriDir = Resolve-RepoPath $Layout.TauriDir
$rel = Get-RelativeForwardPath $tauriDir $StageDir
$resources = [ordered]@{}
$resources["$rel/$CoreSubdir/sing-box.exe"] = "$CoreSubdir/sing-box.exe"
foreach ($f in $RuleFiles) { $resources["$rel/$RulesSubdir/$f"] = "$RulesSubdir/$f" }
foreach ($f in @('LICENSE-sing-box.txt', 'GPL-3.0.txt', 'SING-BOX-NOTICE.txt', 'RULES-NOTICE.txt', 'THIRD-PARTY-NOTICES.txt', 'LICENSE-qingzhou.txt', 'NOTICE-qingzhou.txt')) {
    $resources["$rel/$LicensesSubdir/$f"] = "$LicensesSubdir/$f"
}
$resources["$rel/$UserGuideName"] = $UserGuideName
$resources["$rel/$SelfTestCmdName"] = $SelfTestCmdName
$windows = [ordered]@{}
if ($SignScript) {
    $windows['signCommand'] = [ordered]@{
        cmd  = 'powershell.exe'
        args = @('-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File',
            [System.IO.Path]::GetFullPath($SignScript), '%1')
    }
}
$overlay = [ordered]@{
    # 前端已在第 3 步编译，不让 Tauri 再跑一次。
    build  = [ordered]@{ beforeBuildCommand = $null }
    bundle = [ordered]@{
        externalBin = @("$rel/bin/$($Layout.ServiceBin)")
        resources   = $resources
        windows     = $windows
    }
}
[System.IO.File]::WriteAllText($OverlayFile, ($overlay | ConvertTo-Json -Depth 8), $Utf8NoBom)
Write-Host "  补充配置：$OverlayFile"

# ---- 7. 界面 -------------------------------------------------------------------------------
Write-Step '7/8 编译界面'
# "--" 之后的参数由 Tauri CLI 原样交给 cargo build：同一份源码路径映射（见第 4 步）。
Invoke-Native 'cargo' @('tauri', 'build', '--no-bundle', '--ci', '--target', $Layout.TargetTriple, '--config', $OverlayFile,
    '--', '--config', $remapConfig) $appDir

if ($NoBundle) {
    Write-Host ''
    Write-Host '按 -NoBundle 停在编译界面之后。' -ForegroundColor Green
    return
}

# ---- 8. 打包 -------------------------------------------------------------------------------
Write-Step '8/8 生成安装包'
Invoke-Native 'cargo' @('tauri', 'bundle', '--bundles', 'nsis', '--ci', '--target', $Layout.TargetTriple, '--config', $OverlayFile) $appDir

$nsisDir = Join-Path $targetDir ("{0}\release\bundle\nsis" -f $Layout.TargetTriple)
$installer = Get-ChildItem -LiteralPath $nsisDir -File -Filter "*_$($appVersion)_*-setup.exe" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
if ($null -eq $installer) { Stop-Build "在 $nsisDir 没有找到 $appVersion 的安装包" }

Remove-UnderOut $DistDir
New-Item -ItemType Directory -Path $DistDir | Out-Null
$suffix = ''
if ($DevSnapshot) { $suffix = '-dev-snapshot' }
$distInstaller = Join-Path $DistDir ("Qingzhou_{0}_x64-setup{1}.exe" -f $appVersion, $suffix)
Copy-Item -LiteralPath $installer.FullName -Destination $distInstaller
$sums = @("$(Get-Sha256 $distInstaller)  $(Split-Path -Leaf $distInstaller)")
if ($SingBoxSourceArchive) {
    $distSource = Join-Path $DistDir $sb.SourceArchive
    Copy-Item -LiteralPath $SingBoxSourceArchive -Destination $distSource
    $sums += "$(Get-Sha256 $distSource)  $($sb.SourceArchive)"
}
[System.IO.File]::WriteAllText((Join-Path $DistDir 'SHA256SUMS.txt'), (($sums -join "`n") + "`n"), $Utf8NoBom)

Write-Host ''
Write-Host "完成：$DistDir" -ForegroundColor Green
Get-ChildItem -LiteralPath $DistDir | ForEach-Object { Write-Host "  $($_.Name)" }
