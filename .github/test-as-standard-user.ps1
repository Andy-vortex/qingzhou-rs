# Runs the tests of one crate under a new standard Windows account.
#
# CI jobs run as an elevated administrator, whose files and pipes are owned by the Administrators group. The
# permission tests of qz-winsvc play the part of an ordinary user, so there they would check the wrong thing.
# For throwaway CI machines only: it creates a local account.
param([Parameter(Mandatory = $true)] [string] $Package)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$crate = (Resolve-Path (Join-Path $PSScriptRoot "..\crates\$Package")).Path
$messages = cargo test -p $Package --locked --no-run --message-format=json
if ($LASTEXITCODE -ne 0) { throw 'the tests did not compile' }
$programs = @($messages | ConvertFrom-Json |
    Where-Object { $_.reason -eq 'compiler-artifact' -and $_.profile.test -and $_.executable } |
    ForEach-Object { $_.executable })
if ($programs.Count -eq 0) { throw "no test programs found for $Package" }

$name = 'qz-ci-user'
$password = ConvertTo-SecureString "Qz1!$([guid]::NewGuid())" -AsPlainText -Force
New-LocalUser -Name $name -Password $password | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
$credential = [pscredential]::new("$env:COMPUTERNAME\$name", $password)

# Start-Process hands on this process's variables, so the folders of the administrator's profile, which the new
# account may not write to, have to be replaced. The profile itself is created by the first -LoadUserProfile.
$userProfile = Join-Path (Split-Path -Parent $env:USERPROFILE) $name
$environment = @{
    CARGO_MANIFEST_DIR = $crate
    QZ_TEST_SINGBOX    = $env:QZ_TEST_SINGBOX
    USERNAME           = $name
    USERPROFILE        = $userProfile
    APPDATA            = "$userProfile\AppData\Roaming"
    LOCALAPPDATA       = "$userProfile\AppData\Local"
    TEMP               = "$userProfile\AppData\Local\Temp"
    TMP                = "$userProfile\AppData\Local\Temp"
}
$failed = @()
foreach ($program in $programs) {
    $leaf = Split-Path -Leaf $program
    Write-Host "==== $leaf"
    $out = Join-Path $env:RUNNER_TEMP "$leaf.out"
    $err = Join-Path $env:RUNNER_TEMP "$leaf.err"
    $p = Start-Process -FilePath $program -WorkingDirectory $crate -Credential $credential -LoadUserProfile `
        -Environment $environment -RedirectStandardOutput $out -RedirectStandardError $err -Wait -PassThru
    Get-Content -LiteralPath $out, $err -Encoding UTF8 | Write-Host
    if ($p.ExitCode -ne 0) { $failed += $leaf }
}
if ($failed.Count -gt 0) { throw "failed: $($failed -join ', ')" }
