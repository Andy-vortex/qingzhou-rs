# Downloads the third-party files named in packaging\third-party.lock.psd1 and checks every SHA-256.
# Used by the CI workflow only; packaging\build.ps1 itself never downloads them.
param([Parameter(Mandatory = $true)] [string] $OutDir)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$lock = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot '..\packaging\third-party.lock.psd1')
$sb = $lock.SingBox

function Get-Pinned([string] $Url, [string] $Path, [string] $Sha256) {
    Invoke-WebRequest -Uri $Url -OutFile $Path -MaximumRetryCount 3 -RetryIntervalSec 5
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($actual -ne $Sha256) { throw "SHA-256 mismatch for ${Url}: expected $Sha256, got $actual" }
    Write-Host "ok  $(Split-Path -Leaf $Path)"
}

New-Item -ItemType Directory -Force -Path $OutDir, "$OutDir\rules" | Out-Null
$archive = Join-Path $OutDir $sb.Archive
Get-Pinned "$($sb.Repository)/releases/download/$($sb.Tag)/$($sb.Archive)" $archive $sb.ArchiveSha256
Expand-Archive -LiteralPath $archive -DestinationPath "$OutDir\core"
Get-Pinned 'https://www.gnu.org/licenses/gpl-3.0.txt' "$OutDir\$($lock.GplText.File)" $lock.GplText.Sha256
foreach ($r in $lock.Rules) {
    $repo = $r.Repository -replace '^https://github\.com/', 'https://raw.githubusercontent.com/'
    Get-Pinned "$repo/$($r.Commit)/$($r.File)" "$OutDir\rules\$($r.File)" $r.Sha256
}
