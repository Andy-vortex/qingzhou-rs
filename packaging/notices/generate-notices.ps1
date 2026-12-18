#requires -Version 5.1
<#
.SYNOPSIS
  生成随安装包分发的 THIRD-PARTY-NOTICES.txt。

.DESCRIPTION
  * Rust 依赖：用 cargo-about 分别列出界面（app\src-tauri）和服务（crates\qz-service）实际编译进去的依赖及许可证全文，
    许可证白名单见同目录 about.toml，出现名单外的许可证就失败。
  * 前端依赖：用 npm-licenses.mjs 借界面前端自己的 Vite 打开 build.license 重新构建一次，得到打进产物的依赖清单。
  * 按 THIRD-PARTY-NOTICES.header.txt 的模板拼成一个文件。

  由 packaging\build.ps1 调用，也可以单独运行。任何一步失败都会停下并返回非零退出码。

.PARAMETER OutFile
  输出文件的路径。

.PARAMETER AppVersion
  写进标题的轻舟版本号。

.PARAMETER SingBoxVersion
  写进正文的 sing-box 版本号。

.PARAMETER AppManifest / ServiceManifest / AppDir
  相对仓库根目录的位置；仓库结构调整后改这里或由 build.ps1 传入。
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $OutFile,
    [Parameter(Mandatory = $true)] [string] $AppVersion,
    [Parameter(Mandatory = $true)] [string] $SingBoxVersion,
    [string] $AppManifest = 'app\src-tauri\Cargo.toml',
    [string] $ServiceManifest = 'crates\qz-service\Cargo.toml',
    [string] $AppDir = 'app'
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$NoticesDir = $PSScriptRoot
$RepoRoot = Split-Path -Parent (Split-Path -Parent $NoticesDir)
$WorkDir = Join-Path (Split-Path -Parent $NoticesDir) 'out\notices'

function Invoke-Native([string] $File, [string[]] $Arguments, [string] $WorkingDirectory) {
    Push-Location -LiteralPath $WorkingDirectory
    try {
        & $File @Arguments
        if ($LASTEXITCODE -ne 0) { throw "命令失败（退出码 $LASTEXITCODE）：$File $($Arguments -join ' ')" }
    } finally {
        Pop-Location
    }
}

function Get-RustNotices([string] $Manifest, [string] $Name) {
    # 仓库根目录是 Cargo 工作区。这里有意传成员自己的 Cargo.toml（界面或服务），并且不加 --workspace：
    # cargo-about 不加 --workspace 时只从 --manifest-path 指向的那个包出发列依赖（cargo metadata 的 resolve.root），
    # 界面和服务各得一份；加了 --workspace 或改传根目录的 Cargo.toml，就会把工作区所有成员的依赖混在一起。
    # cargo metadata 按整个工作区合并 feature，所以清单可能多列出只被别的成员打开的依赖（只多不少）。
    # 注意：这种调用方式在工作区下没有实际运行过（构建机上还没装 cargo-about），首次运行时要核对两份清单。
    $manifestPath = Join-Path $RepoRoot $Manifest
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw "找不到 $manifestPath" }
    $out = Join-Path $WorkDir "rust-$Name.txt"
    Invoke-Native 'cargo' @('about', 'generate', '--fail',
        '--manifest-path', $manifestPath,
        '-c', (Join-Path $NoticesDir 'about.toml'),
        '-o', $out,
        (Join-Path $NoticesDir 'about.hbs')) $RepoRoot
    if (-not (Test-Path -LiteralPath $out -PathType Leaf)) { throw "cargo-about 没有生成 $out" }
    return [System.IO.File]::ReadAllText($out, [System.Text.Encoding]::UTF8).Trim()
}

# 准备工作目录（只在 packaging\out\notices 下）。
if (Test-Path -LiteralPath $WorkDir) { Remove-Item -LiteralPath $WorkDir -Recurse -Force }
New-Item -ItemType Directory -Path $WorkDir | Out-Null

# cargo-about 必须已安装。
& cargo about --version | Out-Null
if ($LASTEXITCODE -ne 0) { throw '没有找到 cargo-about。请先安装：cargo install cargo-about --locked --features cli' }

Write-Host '== 列出界面程序的 Rust 依赖'
$rustApp = Get-RustNotices $AppManifest 'app'
Write-Host '== 列出后台服务的 Rust 依赖'
$rustService = Get-RustNotices $ServiceManifest 'service'

Write-Host '== 列出前端依赖'
$npmOut = Join-Path $WorkDir 'npm'
Invoke-Native 'node' @((Join-Path $NoticesDir 'npm-licenses.mjs'), (Join-Path $RepoRoot $AppDir), $npmOut) $RepoRoot
$npmFile = Join-Path $npmOut 'npm-licenses.md'
$npm = [System.IO.File]::ReadAllText($npmFile, [System.Text.Encoding]::UTF8).Trim()

$header = [System.IO.File]::ReadAllText((Join-Path $NoticesDir 'THIRD-PARTY-NOTICES.header.txt'), [System.Text.Encoding]::UTF8)
$expected = @('{{APP_VERSION}}', '{{NPM}}', '{{RUST_APP}}', '{{RUST_SERVICE}}', '{{SINGBOX_VERSION}}')
$found = @([regex]::Matches($header, '\{\{[A-Z_]+\}\}') | ForEach-Object { $_.Value } | Sort-Object -Unique)
if (($found -join ',') -ne ($expected -join ',')) { throw "声明模板的占位符与脚本不一致：$($found -join ', ')" }
$text = $header.Replace('{{APP_VERSION}}', $AppVersion)
$text = $text.Replace('{{SINGBOX_VERSION}}', $SingBoxVersion)
$text = $text.Replace('{{RUST_APP}}', $rustApp)
$text = $text.Replace('{{RUST_SERVICE}}', $rustService)
$text = $text.Replace('{{NPM}}', $npm)

$outDir = Split-Path -Parent $OutFile
if ($outDir -and -not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }
# 带 BOM 的 UTF-8，Windows 自带的记事本在任何版本上都能正确显示中文。
[System.IO.File]::WriteAllText($OutFile, ($text -replace "`r?`n", "`r`n"), (New-Object System.Text.UTF8Encoding($true)))
Write-Host "已生成 $OutFile"
