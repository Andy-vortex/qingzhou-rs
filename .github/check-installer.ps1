# Installs the package built by packaging\build.ps1 silently, checks the result, installs it again over itself and
# uninstalls it; then installs the previous release, upgrades it and uninstalls again.
# For throwaway CI machines only: it changes the machine it runs on.
# (Saved with a BOM: Windows PowerShell 5.1 needs it to read the Chinese folder name.)
param(
    [Parameter(Mandatory = $true)] [string] $OutDir,
    [Parameter(Mandatory = $true)] [string] $PreviousSetup
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$dist = Join-Path $PSScriptRoot '..\packaging\out\dist'
$setup = @(Get-ChildItem -LiteralPath $dist -Filter 'Qingzhou_*-setup*.exe')
if ($setup.Count -ne 1) { throw "expected one installer in $dist, found $($setup.Count)" }
$installDir = Join-Path $env:ProgramFiles '轻舟'
$dataDir = Join-Path $env:ProgramData 'QingzhouSvc'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

function Invoke-Setup([string] $What, [string] $Setup) {
    $p = Start-Process -FilePath $Setup -ArgumentList '/S' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "$What failed with exit code $($p.ExitCode)" }
    $service = Get-Service -Name QingzhouSvc
    if ($service.Status -ne 'Running') { throw "$What left the service $($service.Status)" }
    Write-Host "ok  $What"
}

function Get-ServiceHash {
    return (Get-FileHash -LiteralPath (Join-Path $installDir 'QingzhouService.exe') -Algorithm SHA256).Hash
}

function Invoke-Uninstall {
    # The uninstaller copies itself elsewhere and returns at once, so wait for its effect instead of its exit.
    Start-Process -FilePath (Join-Path $installDir 'uninstall.exe') -ArgumentList '/S' -Wait
    $deadline = (Get-Date).AddSeconds(120)
    while ((Test-Path -LiteralPath (Join-Path $installDir 'QingzhouService.exe')) -or
           (Get-Service -Name QingzhouSvc -ErrorAction SilentlyContinue)) {
        if ((Get-Date) -gt $deadline) { throw 'the uninstaller left the program or the service behind' }
        Start-Sleep -Seconds 1
    }
    if (-not (Test-Path -LiteralPath $dataDir)) { throw 'the uninstaller deleted the data directory without being asked' }
    Write-Host 'ok  uninstall, data kept'
}

Invoke-Setup 'install' $setup[0].FullName

$root = $installDir.TrimEnd('\') + '\'
$files = Get-ChildItem -LiteralPath $installDir -Recurse -File | ForEach-Object {
    "$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.FullName.Substring($root.Length))"
}
[System.IO.File]::WriteAllLines((Join-Path $OutDir 'installed-files.txt'), [string[]] $files)
$files | Write-Host

$report = Join-Path $OutDir 'self-test.txt'
$p = Start-Process -FilePath (Join-Path $installDir 'QingzhouService.exe') -ArgumentList 'self-test', '--out', "`"$report`"" `
    -Wait -PassThru -NoNewWindow
Get-Content -LiteralPath $report -Encoding UTF8 | Write-Host
if ($p.ExitCode -ne 0) { throw "self-test failed with exit code $($p.ExitCode)" }
Write-Host 'ok  self-test'

Invoke-Setup 'install over itself' $setup[0].FullName
Invoke-Uninstall

Invoke-Setup 'install the previous release over the kept data' $PreviousSetup
$before = Get-ServiceHash
$kept = @(Get-ChildItem -LiteralPath $dataDir -File | ForEach-Object { $_.Name })
Invoke-Setup 'upgrade the previous release' $setup[0].FullName
if ((Get-ServiceHash) -eq $before) { throw 'the upgrade did not replace the service' }
$after = @(Get-ChildItem -LiteralPath $dataDir -File | ForEach-Object { $_.Name })
$lost = @($kept | Where-Object { $after -notcontains $_ })
if ($lost.Count -gt 0) { throw "the upgrade lost data files: $($lost -join ', ')" }
Invoke-Uninstall
