# Downloads the third-party files named in packaging\third-party.lock.psd1 and checks every SHA-256.
# Used by the CI workflow only; packaging\build.ps1 itself never downloads them.
#   -Source     also the sing-box source package, needed for a release build
#   -Previous   also the previous release of Qingzhou, to test upgrading from it
param(
    [Parameter(Mandatory = $true)] [string] $OutDir,
    [switch] $Source,
    [switch] $Previous
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$lock = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot '..\packaging\third-party.lock.psd1')
$sb = $lock.SingBox

# Where the source package of this sing-box version was first published. The lock file has its SHA-256.
$releases = 'https://github.com/Andy-vortex/qingzhou-rs/releases/download'
$sourceRelease = 'v0.1.0'
$previousSetup = 'v0.1.0/Qingzhou_0.1.0_x64-setup.exe'
$previousSha256 = '5b352579514db5340b166cb20ff8f336fffc33dbdf9063b07df9597d92d134c6'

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
# Kept in the repository, so that a build does not depend on www.gnu.org being up.
$gpl = Join-Path $PSScriptRoot "..\packaging\third-party\$($lock.GplText.File)"
if ((Get-FileHash -LiteralPath $gpl -Algorithm SHA256).Hash -ne $lock.GplText.Sha256) { throw 'gpl-3.0.txt does not match the lock file' }
Copy-Item -LiteralPath $gpl -Destination $OutDir
foreach ($r in $lock.Rules) {
    $repo = $r.Repository -replace '^https://github\.com/', 'https://raw.githubusercontent.com/'
    Get-Pinned "$repo/$($r.Commit)/$($r.File)" "$OutDir\rules\$($r.File)" $r.Sha256
}
if ($Source) { Get-Pinned "$releases/$sourceRelease/$($sb.SourceArchive)" "$OutDir\$($sb.SourceArchive)" $sb.SourceSha256 }
if ($Previous) { Get-Pinned "$releases/$previousSetup" "$OutDir\previous-setup.exe" $previousSha256 }
