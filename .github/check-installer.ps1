# Installs the snapshot built by packaging\build.ps1 silently, checks the result, installs it again over itself,
# and uninstalls it. For throwaway CI machines only: it changes the machine it runs on.
# (Saved with a BOM: Windows PowerShell 5.1 needs it to read the Chinese folder name.)
param([Parameter(Mandatory = $true)] [string] $OutDir)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$dist = Join-Path $PSScriptRoot '..\packaging\out\dist'
$setup = @(Get-ChildItem -LiteralPath $dist -Filter '*-setup-dev-snapshot.exe')
if ($setup.Count -ne 1) { throw "expected one installer in $dist, found $($setup.Count)" }
$installDir = Join-Path $env:ProgramFiles '轻舟'
$dataDir = Join-Path $env:ProgramData 'QingzhouSvc'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

function Invoke-Setup([string] $What) {
    $p = Start-Process -FilePath $setup[0].FullName -ArgumentList '/S' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "$What failed with exit code $($p.ExitCode)" }
    $service = Get-Service -Name QingzhouSvc
    if ($service.Status -ne 'Running') { throw "$What left the service $($service.Status)" }
    Write-Host "ok  $What"
}

Invoke-Setup 'install'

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

Invoke-Setup 'install over itself'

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
