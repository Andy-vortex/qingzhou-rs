<#
.SYNOPSIS
  轻舟安装程序的辅助脚本：由 hooks.nsh 在安装和卸载过程中调用，每次只做一件事，用退出码报告结果。

.DESCRIPTION
  安装程序把本文件解出到 Windows\Temp 下的一个新文件（见 hooks.nsh 的 QZ_PREPARE_HELPER），以 Windows 目录为当前目录，
  用 64 位 Windows PowerShell 以 -File 方式运行。脚本只认下面列出的 -Action，每个动作的退出码在 hooks.nsh 里有对应的提示。

  原则：
    * 绝不结束任何进程。发现旧版或界面在运行，只报告，由安装程序提示用户自己退出。
    * 只管理名为 QingzhouSvc 的服务，只删除 %ProgramData%\QingzhouSvc 这一个数据目录。
    * 输出只用 ASCII（安装程序的详情窗口按系统代码页解码，中文会乱码）；给用户看的中文提示在 hooks.nsh 里。

  动作与退出码：
    （任何动作）        8 本脚本无法在此环境运行（PowerShell 处于受限语言模式）
    CheckInstallDir     0 可用 | 2 目录里有不属于轻舟的文件 | 3 是磁盘根目录 | 4 是网络路径
                        | 5 某一级上级目录可被普通用户改名、删除或替换（规则同 crates\qz-winsvc\src\installdir.rs）| 9 出错
    CheckConflicts      0 无冲突 | 10 本程序的界面在运行 | 11 旧版或其他 sing-box 在运行 | 12 两者都有 | 9 出错
    StopService         0 已停止或未安装 | 20 服务没有在限定时间内停下 | 21 服务进程没有退出 | 22 网络核心没有退出 | 9 出错
    PrepareInstallDir   复制文件之前调用。0 沿用了轻舟上次的安装目录，或已一步建好受保护的新目录 | 2 已有目录不是轻舟的且非空
                        | 70 路径形态不对（文件、链接、根目录、网络路径） | 71 已有的空目录删不掉 | 72 一步创建失败（含被抢先建了同名目录）
                        | 73 新目录核对不是刚建的那个 | 9 出错
    VerifyInstallDir    复制文件之后调用，只核对不修正。0 通过 | 70 有所有者不可信或允许不可信账户写入的条目、或目录权限不受保护
                        | 74 有清单外的子目录或可执行类文件、或清单内文件缺失 | 9 出错
    PrepareDataDir      注册服务之前调用。0 数据目录可信或已一步建好 | 80 不可信的已有目录改名移开失败 | 81 创建或核对失败 | 9 出错
    RegisterService     0 已注册或已更新 | 30 旧服务记录仍在等待删除（需要重启） | 31 注册或配置失败 | 32 服务程序不存在 | 9 出错
    StartService        0 已启动且控制管道已就绪 | 40 没有在限定时间内就绪 | 9 出错
    RemoveService       0 已删除或本来就没有 | 50 已标记删除、尚未完全移除（重启后消失） | 20/21/22 见 StopService | 9 出错
    RemoveServiceData   0 已删除或本来就没有 | 60 服务仍存在，拒绝删除 | 61 数据目录是链接，拒绝删除 | 62 删除失败
                        | 63 数据目录不是只有管理员和系统能写，拒绝递归删除 | 9 出错
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('CheckInstallDir', 'CheckConflicts', 'StopService', 'PrepareInstallDir',
        'VerifyInstallDir', 'PrepareDataDir', 'RegisterService', 'StartService', 'RemoveService', 'RemoveServiceData')]
    [string] $Action,

    [Parameter(Mandatory = $true)]
    [string] $InstallDir
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# 不信任当前用户可控的环境：模块只从 Windows PowerShell 自带的目录加载。
# $PSHOME 由 PowerShell 引擎按自身位置得出，不读环境变量；本进程的 PSModulePath 只留这一处（只改本进程，不改系统设置），
# 关掉按需自动加载，用到的模块按完整路径显式加载。否则用户模块目录里的同名模块可能先被找到并以管理员身份执行。
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$PSModuleAutoLoadingPreference = 'None'
foreach ($m in @('Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Security', 'CimCmdlets')) {
    Import-Module -Name (Join-Path $PSHOME "Modules\$m\$m.psd1") -ErrorAction Stop
}

# 受限语言模式（例如应用程序控制策略下）不能使用本脚本需要的 .NET 类型，先报告 8，由安装程序中止。
# 这一段只用受限语言模式也允许的写法。
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Output 'qz-setup: PowerShell is not in FullLanguage mode'
    exit 8
}

# 当前目录：不沿用调用者给的，先设到 .NET Framework 运行时目录（本进程 mscorlib 所在目录，由运行时得出，不读环境变量）。
# 理由：Add-Type 调用的 C# 编译器按 /r:System.dll 找引用时先看当前目录，Windows 加载 DLL 也会查当前目录。
# 曾因当前目录是安装程序的插件目录（同一用户未提权的进程可写），编译器拿到 NSIS 自己的 System.dll（原生 DLL）而失败；
# 换成别人放进去的同名文件就会在管理员身份下被加载。运行时目录只有 SYSTEM、Administrators、TrustedInstaller 能写，
# 里面的 System.dll 正是编译器该用的那一份。进程的当前目录和 PowerShell 的位置两个都设（后者不会自动跟着变）。
$QzRuntimeDir = [System.Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()
[Environment]::CurrentDirectory = $QzRuntimeDir
Set-Location -LiteralPath $QzRuntimeDir

# ---- 与代码保持一致的常量 -------------------------------------------------------------------
# 服务名、显示名、说明：crates\qz-winsvc\src\host.rs（DEFAULT_SERVICE_NAME、InstallSpec::new）
# 控制管道：crates\qz-winsvc\src\host.rs（DEFAULT_PIPE_NAME）
# 数据目录：crates\qz-winsvc\src\datadir.rs（DATA_DIR_NAME）
# 程序文件名：crates\qz-config\src\constants.rs（UI_PROGRAM、SERVICE_PROGRAM、CORE_PROGRAM）
# 目录布局：crates\qz-service\src\prod.rs（CORE_DIR、RULES_DIR）
$ServiceName        = 'QingzhouSvc'
$ServiceDisplayName = '轻舟后台服务'
$ServiceDescription = '轻舟的后台服务：生成并校验网络配置、管理网络核心。'
$PipeLeaf           = 'Qingzhou.Svc.Control.v1'
# 预关机超时：crates\qz-winsvc\src\host.rs 的 install_plan（preshutdown_timeout = 15 秒）。
$PreshutdownTimeoutMs = 15000
$DataDirName        = 'QingzhouSvc'
$UiExe              = 'Qingzhou.exe'
$ServiceExe         = 'QingzhouService.exe'
$CoreExe            = 'sing-box.exe'
$CoreDir            = 'core'
$RulesDir           = 'rules'
# 给用户的使用说明（build.ps1 的 $UserGuideName）。
$UserGuide          = '使用说明.txt'
# 命令行自检的批处理（build.ps1 的 $SelfTestCmdName）。它是可执行类文件，必须列在清单里。
$SelfTestCmd        = '运行自检.cmd'
# 安装目录里允许出现的顶层条目（Tauri 安装程序写入的 uninstall.exe 也在内）。
$KnownTopLevel      = @($UiExe, $ServiceExe, 'uninstall.exe', $CoreDir, $RulesDir, 'licenses', $UserGuide, $SelfTestCmd)

# 访问控制里被视为"可信、可以有写权限"的账户：SYSTEM、Administrators、TrustedInstaller。
$TrustedSids = @(
    'S-1-5-18',
    'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
)
# 安装目录的访问控制：受保护（不继承上级），SYSTEM 和 Administrators 完全控制，
# Users、所有应用包、所有受限应用包只读和执行。与 Program Files 下的常规权限同等或更严。
$InstallDirSddl = 'D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;AC)(A;OICI;0x1200a9;;;S-1-15-2-2)'

function Write-Line([string] $Text) {
    # 只输出 ASCII，见文件开头说明。
    $ascii = -join ($Text.ToCharArray() | ForEach-Object { if ([int]$_ -lt 128) { $_ } else { '?' } })
    [Console]::Out.WriteLine("qz-setup: $ascii")
}

function Get-NormalizedDir([string] $Path) {
    $full = [System.IO.Path]::GetFullPath($Path.Trim().Trim('"'))
    if ($full.Length -gt 3) { $full = $full.TrimEnd('\') }
    return $full
}

function Test-UnderDir([string] $File, [string] $Dir) {
    if ([string]::IsNullOrEmpty($File) -or [string]::IsNullOrEmpty($Dir)) { return $false }
    $prefix = $Dir.TrimEnd('\') + '\'
    return $File.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-QzService {
    return Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
}

function Get-ServiceExePath($Service) {
    # PathName 形如 "C:\...\QingzhouService.exe"（带引号）或不带引号；不接受参数之外的东西。
    if ($null -eq $Service -or [string]::IsNullOrEmpty($Service.PathName)) { return $null }
    $p = $Service.PathName.Trim()
    if ($p.StartsWith('"')) {
        $end = $p.IndexOf('"', 1)
        if ($end -lt 1) { return $null }
        return $p.Substring(1, $end - 1)
    }
    $exeEnd = $p.IndexOf('.exe', [System.StringComparison]::OrdinalIgnoreCase)
    if ($exeEnd -lt 0) { return $p }
    return $p.Substring(0, $exeEnd + 4)
}

function Get-NamedProcesses([string[]] $Names) {
    $filter = ($Names | ForEach-Object { "Name='$_'" }) -join ' OR '
    return @(Get-CimInstance -ClassName Win32_Process -Filter $filter -ErrorAction Stop)
}

function Wait-Until([scriptblock] $Condition, [int] $Seconds) {
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        if (& $Condition) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return [bool](& $Condition)
}

function Invoke-Sc([string[]] $Arguments) {
    # 系统目录取自 GetSystemDirectory（[Environment]::SystemDirectory），不读 SystemRoot 等环境变量。
    $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    $output = & $sc @Arguments 2>&1
    $code = $LASTEXITCODE
    Write-Line ("sc " + ($Arguments -join ' ') + " -> $code")
    if ($code -ne 0) { foreach ($l in $output) { Write-Line ([string]$l) } }
    return $code
}

# ---- CheckInstallDir ----------------------------------------------------------------------
# 上级目录预检。必须与服务启动时的自查保持一致：crates\qz-winsvc\src\installdir.rs
# （模块文档的 Ancestors 一段、REPLACE_RIGHTS、check_object 的 Rule::Ancestor 与 Rule::VolumeRoot 分支）。改一边要同步另一边。
#
# 能删除或改名某一级上级目录的人，可以把整棵安装目录挪走、在原路径造一棵假的，服务注册的路径就指向假程序。
# 所以从安装目录的父目录一直到卷的根目录，每一级都要求：
#   * 存在，且不是目录链接（不跟随链接）；
#   * 所有者可信（SYSTEM、Administrators、TrustedInstaller）；
#   * 访问控制列表不是 NULL；
#   * 没有允许项把 REPLACE_RIGHTS 中的任何一项授予不可信账户。仅继承（inherit-only）的允许项不算（不作用于该目录本身），
#     拒绝项不算，CREATOR OWNER 不算。
#   * 卷的根目录上“删除”权限豁免（根目录不能被改名或删除）；其余各项照查。
# 只读：不修改任何上级目录的权限。
$RightDelete         = 0x00010000   # DELETE
$RightDeleteChild    = 0x00000040   # FILE_DELETE_CHILD
$RightWriteDac       = 0x00040000   # WRITE_DAC
$RightWriteOwner     = 0x00080000   # WRITE_OWNER
$RightGenericAll     = 0x10000000   # GENERIC_ALL
$RightMaximumAllowed = 0x02000000   # MAXIMUM_ALLOWED
$ReplaceRights = $RightDelete -bor $RightDeleteChild -bor $RightWriteDac -bor $RightWriteOwner -bor $RightGenericAll -bor $RightMaximumAllowed

function Get-AncestorProblems([string] $Path, [bool] $IsVolumeRoot) {
    $problems = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { $problems.Add('missing'); return $problems.ToArray() }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        # 链接本身就不通过；不去读它指向的目标。
        $problems.Add('reparse point')
        return $problems.ToArray()
    }
    try {
        $acl = Get-Acl -LiteralPath $Path
    } catch {
        $problems.Add('unreadable')
        return $problems.ToArray()
    }
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($TrustedSids -notcontains $owner) { $problems.Add("untrusted owner $owner") }
    if ($acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access) -match 'D:NO_ACCESS_CONTROL') {
        $problems.Add('null DACL')
        return $problems.ToArray()
    }
    $watched = $ReplaceRights
    if ($IsVolumeRoot) { $watched = $watched -band (-bnot $RightDelete) }
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        $rights = ([int]$rule.FileSystemRights) -band $watched
        if ($rights -eq 0) { continue }
        $sid = $rule.IdentityReference.Value
        if ($TrustedSids -contains $sid) { continue }
        if ($sid -eq 'S-1-3-0') { continue }
        $problems.Add(("{0} may replace (0x{1:x})" -f $sid, $rights))
    }
    return $problems.ToArray()
}

function Test-AncestorsSafe([string] $Dir) {
    $ok = $true
    $root = [System.IO.Path]::GetPathRoot($Dir)
    $current = [System.IO.Path]::GetDirectoryName($Dir.TrimEnd('\'))
    while (-not [string]::IsNullOrEmpty($current)) {
        $isRoot = ($current.TrimEnd('\') -ieq $root.TrimEnd('\'))
        $check = $current
        if ($isRoot) { $check = $root }
        foreach ($p in @(Get-AncestorProblems $check $isRoot)) {
            Write-Line ("ancestor " + $check + ": " + $p)
            $ok = $false
        }
        if ($isRoot) { break }
        $current = [System.IO.Path]::GetDirectoryName($current)
    }
    return $ok
}

function Invoke-CheckInstallDir([string] $Dir) {
    if ($Dir.StartsWith('\\')) { Write-Line 'install dir is a network path'; return 4 }
    $root = [System.IO.Path]::GetPathRoot($Dir)
    if ($Dir.TrimEnd('\') -ieq $root.TrimEnd('\')) { Write-Line 'install dir is a drive root'; return 3 }
    if (-not (Test-AncestorsSafe $Dir)) { return 5 }
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { return 0 }
    $unknown = @(Get-ChildItem -LiteralPath $Dir -Force | Where-Object { $KnownTopLevel -notcontains $_.Name })
    if ($unknown.Count -gt 0) {
        Write-Line ("install dir holds " + $unknown.Count + " unrelated entries")
        return 2
    }
    return 0
}

# ---- CheckConflicts -----------------------------------------------------------------------
function Invoke-CheckConflicts([string] $Dir) {
    $ownDirs = @($Dir)
    $svc = Get-QzService
    $svcExe = Get-ServiceExePath $svc
    if ($svcExe) { $ownDirs += (Split-Path -Parent $svcExe) }

    $ownUi = $false
    $foreign = $false
    foreach ($p in (Get-NamedProcesses @($UiExe, $ServiceExe, $CoreExe))) {
        $path = $p.ExecutablePath
        $mine = $false
        foreach ($d in $ownDirs) {
            if ((Test-UnderDir $path $d)) { $mine = $true }
        }
        if ($mine) {
            if ($p.Name -ieq $UiExe) {
                $ownUi = $true
                Write-Line ("own interface running, pid " + $p.ProcessId)
            }
            # 本程序自己的服务和它拉起的核心在这一步不算冲突：随后由 StopService 有序停止。
        } else {
            $foreign = $true
            Write-Line ("other " + $p.Name + " running, pid " + $p.ProcessId)
        }
    }
    if ($ownUi -and $foreign) { return 12 }
    if ($foreign) { return 11 }
    if ($ownUi) { return 10 }
    return 0
}

# ---- StopService --------------------------------------------------------------------------
function Invoke-StopService {
    $svc = Get-QzService
    if ($null -eq $svc) { Write-Line 'service not installed'; return 0 }
    $svcExe = Get-ServiceExePath $svc
    $svcPid = [int]$svc.ProcessId

    if ($svc.State -ne 'Stopped') {
        $controller = New-Object System.ServiceProcess.ServiceController($ServiceName)
        try {
            if ($controller.Status -ne [System.ServiceProcess.ServiceControllerStatus]::StopPending) {
                $controller.Stop()
            }
        } catch {
            Write-Line ("stop request failed: " + $_.Exception.Message)
        }
        try {
            # 服务停止时先有序断开（最长约 30 秒，见 crates\qz-service\src\lib.rs），这里多留余量。
            $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(90))
        } catch {
            Write-Line 'service did not reach Stopped in time'
            return 20
        }
    }

    if ($svcPid -gt 0) {
        $gone = Wait-Until { $null -eq (Get-Process -Id $svcPid -ErrorAction SilentlyContinue) } 30
        if (-not $gone) { Write-Line "service process $svcPid still running"; return 21 }
    }

    # 网络核心在服务的"随句柄关闭即结束"作业对象里，服务进程退出它就结束；这里只核对，不动手。
    if ($svcExe) {
        $coreDir = Join-Path (Split-Path -Parent $svcExe) $CoreDir
        $coreGone = Wait-Until {
            @(Get-NamedProcesses @($CoreExe) | Where-Object { Test-UnderDir $_.ExecutablePath $coreDir }).Count -eq 0
        } 15
        if (-not $coreGone) { Write-Line 'core process still running'; return 22 }
    }
    Write-Line 'service stopped'
    return 0
}

# ---- 安装目录：一步创建、只核对不修正、文件清单 ---------------------------------------------
#
# 为什么不“先建再改权限”：Windows 只在打开句柄时检查权限。若目录先按继承权限建出来（或由别人预先建好），
# 普通用户可以在那段时间打开一个带 WRITE_DAC / DELETE 的句柄并一直握着；之后再怎么收紧所有者和权限，
# 这个句柄的权限都不会被收回。所以安装目录只有两种来源：
#   * 本脚本用 CreateDirectoryW 带着收紧后的安全描述符一步建出（新目录从诞生起就只有管理员和系统能写，
#     不存在可以被别人先打开的宽松阶段）；
#   * 轻舟自己上次安装留下的目录（所有者可信、权限受保护且只有可信账户能写、内容都在清单内），原样沿用、不改。
# 其他已有目录：空的删掉后按上面一步重建；非空的拒绝。删不掉、重建失败、重建后核对不对，一律失败，由安装程序中止。
#
# 安装完成后的文件清单（与 packaging\README.md “安装目录文件清单”一节为同一规则；
# 后台服务启动时的自查是同一规则的另一份实现，改一边须同步另一边）。
$ManifestDirs  = @($CoreDir, $RulesDir, 'licenses')
$ManifestFiles = @(
    $UiExe,                                   # Tauri 模板：主程序
    $ServiceExe,                              # Tauri 模板：externalBin
    'uninstall.exe',                          # Tauri 模板：WriteUninstaller
    "$CoreDir\$CoreExe",                      # Tauri 模板：resources
    "$RulesDir\geoip-cn.srs",                 # Tauri 模板：resources
    "$RulesDir\geosite-cn.srs",               # Tauri 模板：resources
    'licenses\THIRD-PARTY-NOTICES.txt',       # Tauri 模板：resources
    'licenses\SING-BOX-NOTICE.txt',           # Tauri 模板：resources
    'licenses\LICENSE-sing-box.txt',          # Tauri 模板：resources
    'licenses\GPL-3.0.txt',                   # Tauri 模板：resources
    'licenses\RULES-NOTICE.txt',              # Tauri 模板：resources
    'licenses\LICENSE-qingzhou.txt',          # Tauri 模板：resources（轻舟自己的 Apache-2.0 许可证）
    'licenses\NOTICE-qingzhou.txt',           # Tauri 模板：resources（轻舟自己的 NOTICE）
    $UserGuide,                               # Tauri 模板：resources（使用说明.txt）
    $SelfTestCmd                              # Tauri 模板：resources（运行自检.cmd）
)
# 清单外出现即失败的“可执行类”扩展名：程序、库、驱动、脚本、快捷方式，以及能改变 DLL 加载的 .manifest / .config / .local。
$ExecutableExtensions = @(
    '.exe', '.dll', '.sys', '.drv', '.ocx', '.cpl', '.scr', '.com', '.efi', '.mui', '.winmd', '.node',
    '.msi', '.msp', '.mst', '.msix', '.appx',
    '.ps1', '.psm1', '.psd1', '.ps1xml', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta',
    '.lnk', '.pif', '.url', '.reg', '.inf', '.jar', '.manifest', '.config', '.local'
)

$WriteRights = [System.Security.AccessControl.FileSystemRights]::WriteData -bor
    [System.Security.AccessControl.FileSystemRights]::AppendData -bor
    [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
    [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
    [System.Security.AccessControl.FileSystemRights]::Delete -bor
    [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
    [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [System.Security.AccessControl.FileSystemRights]::TakeOwnership
# 通用权限位同样算写入类（.NET 的访问规则保留原始位）。
$WriteRightsRaw = ([int]$WriteRights) -bor $RightGenericAll -bor $RightMaximumAllowed -bor 0x40000000   # GENERIC_WRITE

function Test-OnlyTrustedCanWrite([string] $Path) {
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($TrustedSids -notcontains $owner) { Write-Line "untrusted owner on $Path"; return $false }
    if ($acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access) -match 'D:NO_ACCESS_CONTROL') {
        Write-Line "null DACL on $Path"
        return $false
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        # 仅继承的允许项也算：它决定以后在目录里新建的东西允许谁写。
        if ((([int]$rule.FileSystemRights) -band $WriteRightsRaw) -eq 0) { continue }
        $sid = $rule.IdentityReference.Value
        if ($TrustedSids -contains $sid) { continue }
        # CREATOR OWNER 只是模板，落到新建对象上时换成创建者本人，那时在该对象上照查。
        if ($sid -eq 'S-1-3-0') { continue }
        Write-Line "write access for $sid on $Path"
        return $false
    }
    return $true
}

function Test-IsReparse([string] $Path) {
    $i = Get-Item -LiteralPath $Path -Force
    return (($i.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Get-TreeNoFollow([string] $Root) {
    # 列出目录下所有文件和子目录，遇到目录链接只列出链接本身、不进入。
    # （Windows PowerShell 5.1 的 Get-ChildItem -Recurse 会进入目录链接。）
    $result = New-Object System.Collections.Generic.List[string]
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Root)
    while ($stack.Count -gt 0) {
        $d = $stack.Pop()
        foreach ($c in @(Get-ChildItem -LiteralPath $d -Force)) {
            $result.Add($c.FullName)
            if ($c.PSIsContainer -and (($c.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0)) {
                $stack.Push($c.FullName)
            }
        }
    }
    return $result.ToArray()
}

function Test-TreeTrusted([string] $Dir) {
    # 目录本身以及其下每个文件和子目录：不是链接，所有者可信，只有可信账户能写。只读。
    foreach ($p in @(@($Dir) + @(Get-TreeNoFollow $Dir))) {
        if (Test-IsReparse $p) { Write-Line "reparse point: $p"; return $false }
        if (-not (Test-OnlyTrustedCanWrite $p)) { return $false }
    }
    return $true
}

function Test-Manifest([string] $Dir, [bool] $RequireAll) {
    # 核对目录里只有清单内的东西。清单外的子目录、可执行类文件一律失败；清单外的其他文件只记录。
    # $RequireAll：安装完成后要求清单内文件齐全；判断“是不是我们上次安装留下的目录”时允许缺。
    $ok = $true
    $prefix = $Dir.TrimEnd('\') + '\'
    foreach ($p in @(Get-TreeNoFollow $Dir)) {
        $rel = $p.Substring($prefix.Length)
        $item = Get-Item -LiteralPath $p -Force
        if ($item.PSIsContainer) {
            if ($ManifestDirs -notcontains $rel) { Write-Line "unexpected directory: $rel"; $ok = $false }
            continue
        }
        if ($ManifestFiles -contains $rel) { continue }
        $ext = [System.IO.Path]::GetExtension($rel).ToLowerInvariant()
        if ($ExecutableExtensions -contains $ext -or [string]::IsNullOrEmpty($ext)) {
            Write-Line "unexpected executable-type file: $rel"
            $ok = $false
        } else {
            Write-Line "note: unexpected file: $rel"
        }
    }
    if ($RequireAll) {
        foreach ($f in $ManifestFiles) {
            if (-not (Test-Path -LiteralPath (Join-Path $Dir $f) -PathType Leaf)) { Write-Line "missing: $f"; $ok = $false }
        }
    }
    return $ok
}

function Test-OurInstallDir([string] $Dir) {
    # 轻舟上次安装留下的目录：不是链接；权限受保护（不继承上级）；整棵树所有者可信、只有可信账户能写；内容都在清单内。
    if (Test-IsReparse $Dir) { return $false }
    $acl = Get-Acl -LiteralPath $Dir
    if (-not $acl.AreAccessRulesProtected) { return $false }
    if (-not (Test-TreeTrusted $Dir)) { return $false }
    return (Test-Manifest $Dir $false)
}

function Initialize-Native {
    # CreateDirectoryW：目录已存在时返回失败（ERROR_ALREADY_EXISTS），不会像 .NET 的 CreateDirectory 那样默默沿用别人的目录。
    if ('QzSetup.Native' -as [type]) { return }
    # Add-Type 编译时会在临时目录写中间文件再读回。当前用户的临时目录同一用户的未提权进程也能写，
    # 所以编译期间把本进程的临时目录指向 Windows\Temp：那里新建的文件只有管理员和系统可写，普通用户也列不出目录内容。
    # Windows 目录取自 GetWindowsDirectory，不读环境变量。
    $savedTmp = $env:TMP
    $savedTemp = $env:TEMP
    $winTemp = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) 'Temp'
    $env:TMP = $winTemp
    $env:TEMP = $winTemp
    try {
        Add-QzNativeType
    } finally {
        $env:TMP = $savedTmp
        $env:TEMP = $savedTemp
    }
}

function Add-QzNativeType {
    Add-Type -Namespace QzSetup -Name Native -MemberDefinition @'
[StructLayout(LayoutKind.Sequential)]
public struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr sd, IntPtr size);
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool CreateDirectoryW(string path, ref SECURITY_ATTRIBUTES sa);
[DllImport("kernel32.dll")]
public static extern IntPtr LocalFree(IntPtr mem);
public static int CreateSecured(string path, string sddl) {
    IntPtr sd;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, IntPtr.Zero)) { return Marshal.GetLastWin32Error(); }
    try {
        SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
        sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = 0;
        if (!CreateDirectoryW(path, ref sa)) { return Marshal.GetLastWin32Error(); }
        return 0;
    } finally {
        LocalFree(sd);
    }
}
'@
}

function New-SecuredDirectory([string] $Path, [string] $Sddl) {
    # 一步创建：目录诞生时就带着 $Sddl 指定的所有者和受保护的权限。返回 Win32 错误码，0 为成功。
    Initialize-Native
    return [QzSetup.Native]::CreateSecured($Path, $Sddl)
}

function Test-FreshInstallDir([string] $Dir) {
    # 核对刚建的目录确实是我们建的那个：不是链接、所有者是 Administrators、权限受保护、只有可信账户能写、空。
    if (Test-IsReparse $Dir) { return $false }
    $acl = Get-Acl -LiteralPath $Dir
    if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544') { Write-Line 'fresh dir: owner is not Administrators'; return $false }
    if (-not $acl.AreAccessRulesProtected) { Write-Line 'fresh dir: DACL not protected'; return $false }
    if (-not (Test-OnlyTrustedCanWrite $Dir)) { return $false }
    if (@(Get-ChildItem -LiteralPath $Dir -Force).Count -gt 0) { Write-Line 'fresh dir: not empty'; return $false }
    return $true
}

function Test-InstallDirShape([string] $Dir) {
    if ($Dir.StartsWith('\\')) { Write-Line 'install dir is a network path'; return $false }
    if ($Dir.TrimEnd('\') -ieq ([System.IO.Path]::GetPathRoot($Dir)).TrimEnd('\')) { Write-Line 'install dir is a drive root'; return $false }
    return $true
}

function Invoke-PrepareInstallDir([string] $Dir) {
    # 复制文件之前调用。调用前安装程序已把自己的输出目录（即当前目录）移出 $INSTDIR，免得自己占着它删不掉。
    if (-not (Test-InstallDirShape $Dir)) { return 70 }
    $sddl = 'O:BA' + $InstallDirSddl

    if (Test-Path -LiteralPath $Dir) {
        if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { Write-Line 'install path is a file'; return 70 }
        if (Test-IsReparse $Dir) { Write-Line 'install dir is a reparse point'; return 70 }
        if (Test-OurInstallDir $Dir) {
            Write-Line 'install dir is a previous installation; kept unchanged'
            return 0
        }
        if (@(Get-ChildItem -LiteralPath $Dir -Force).Count -gt 0) {
            Write-Line 'install dir is not a previous installation and not empty'
            return 2
        }
        # 空的、不是我们建的目录（包括安装程序 SetOutPath 刚按继承权限建出的、别人预先建的）：删掉重建。
        # 删除时若有别人握着不允许共享删除的句柄会失败；允许共享删除时旧目录随句柄关闭才真正消失，名字释放与否取决于系统，
        # 释放不了时下面的创建会失败。两种情况都中止，不沿用。
        try {
            [System.IO.Directory]::Delete($Dir, $false)
        } catch {
            Write-Line ("removing the existing empty dir failed: " + $_.Exception.Message)
            return 71
        }
    }

    $err = New-SecuredDirectory $Dir $sddl
    if ($err -ne 0) {
        # 183 = ERROR_ALREADY_EXISTS：删除和创建之间有人抢先建了同名目录。
        Write-Line "creating the install dir failed: win32 error $err"
        return 72
    }
    if (-not (Test-FreshInstallDir $Dir)) { return 73 }
    Write-Line 'install dir created with a protected ACL'
    return 0
}

function Invoke-VerifyInstallDir([string] $Dir) {
    # 复制文件之后调用。只核对，不修正任何所有者或权限：
    # 提权的安装程序自己放下的文件，所有者本来就是 Administrators，权限从受保护的安装目录继承；
    # 出现所有者不可信或允许不可信账户写入的条目，说明有不该有的东西，算失败。
    if (-not (Test-InstallDirShape $Dir)) { return 70 }
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { return 70 }
    if (Test-IsReparse $Dir) { Write-Line 'install dir is a reparse point'; return 70 }
    $acl = Get-Acl -LiteralPath $Dir
    if (-not $acl.AreAccessRulesProtected) { Write-Line 'install dir DACL not protected'; return 70 }
    if (-not (Test-TreeTrusted $Dir)) { return 70 }
    if (-not (Test-Manifest $Dir $true)) { return 74 }
    Write-Line 'install dir verified'
    return 0
}

# ---- PrepareDataDir -----------------------------------------------------------------------
# 后台服务的数据目录 %ProgramData%\QingzhouSvc。服务启动时（crates\qz-winsvc\src\datadir.rs 的 ensure_secure_dir）
# 只接受所有者为 SYSTEM 或 Administrators 的已有目录，否则拒绝使用；普通用户若抢先建了这个目录，服务就永远起不来。
# 所以注册服务之前由安装程序处理：
#   * 不存在：按服务的权限（DATA_DIR_SDDL）一步建好；
#   * 存在、不是链接、所有者可信：沿用（服务启动时会自己重新套上受保护的权限）；
#   * 其他（所有者不可信或是链接）：改名移开（名字带时间，留给管理员查看，不删除）后一步重建。
# 与 datadir.rs 的 SERVICE_DIR_SDDL 和 default_trusted_owners 保持一致。
$DataDirSddl = 'O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$DataDirTrustedOwners = @('S-1-5-18', 'S-1-5-32-544')

function Get-DataDirPath {
    # 取 ProgramData 走系统的已知文件夹接口（读注册表配置），不读环境变量。
    $programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
    if ([string]::IsNullOrEmpty($programData)) { throw 'ProgramData not found' }
    return (Join-Path $programData $DataDirName)
}

function Invoke-PrepareDataDir {
    $data = Get-DataDirPath
    if (Test-Path -LiteralPath $data) {
        $item = Get-Item -LiteralPath $data -Force
        $isReparse = (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
        $trusted = $false
        if (-not $isReparse -and $item.PSIsContainer) {
            $owner = (Get-Acl -LiteralPath $data).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            $trusted = ($DataDirTrustedOwners -contains $owner)
        }
        if ($trusted) { Write-Line 'data dir exists with a trusted owner; kept'; return 0 }
        $aside = $data + '.untrusted-' + [DateTime]::Now.ToString('yyyyMMdd-HHmmss')
        try {
            # 改名只动这一项本身（是链接时移的是链接，不是它指向的目标）。
            [System.IO.Directory]::Move($data, $aside)
        } catch {
            Write-Line ("moving the untrusted data dir aside failed: " + $_.Exception.Message)
            return 80
        }
        Write-Line ("untrusted data dir moved aside to " + (Split-Path -Leaf $aside))
    }
    $err = New-SecuredDirectory $data $DataDirSddl
    if ($err -ne 0) { Write-Line "creating the data dir failed: win32 error $err"; return 81 }
    $acl = Get-Acl -LiteralPath $data
    if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or -not $acl.AreAccessRulesProtected) {
        Write-Line 'fresh data dir is not the one just created'
        return 81
    }
    Write-Line 'data dir created with a protected ACL'
    return 0
}

# ---- RegisterService ----------------------------------------------------------------------
function Set-ServiceOptions {
    # 与 crates\qz-winsvc\src\host.rs 的 install_plan 一致：
    #   LocalSystem、独立进程、自动启动（不延迟）、无依赖项；
    #   失败后 5 秒、10 秒、30 秒重启，一天后清零计数；以错误码退出也算失败；SID 类型 unrestricted。
    # install_plan 里的预关机超时（15 秒）sc.exe 无法设置，在下面直接写服务注册表项的 PreshutdownTimeout。
    $steps = New-Object System.Collections.Generic.List[object]
    $steps.Add([string[]]@('config', $ServiceName, 'type=', 'own', 'start=', 'auto', 'error=', 'normal', 'obj=', 'LocalSystem', 'depend=', '/', 'DisplayName=', $ServiceDisplayName))
    $steps.Add([string[]]@('description', $ServiceName, $ServiceDescription))
    $steps.Add([string[]]@('failure', $ServiceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/10000/restart/30000'))
    $steps.Add([string[]]@('failureflag', $ServiceName, '1'))
    $steps.Add([string[]]@('sidtype', $ServiceName, 'unrestricted'))
    foreach ($s in $steps) {
        $code = Invoke-Sc -Arguments $s
        if ($code -eq 1072) { return 30 }
        if ($code -ne 0) { return 31 }
    }
    # 预关机超时：与 install_plan 的 preshutdown_timeout 一致，单位毫秒，DWORD。
    # 只写本服务自己的注册表项。服务控制管理器在内存里缓存服务配置，直接写注册表的值一般在下次开机后生效。
    try {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
        New-ItemProperty -LiteralPath $key -Name 'PreshutdownTimeout' -PropertyType DWord -Value $PreshutdownTimeoutMs -Force | Out-Null
        $written = (Get-ItemProperty -LiteralPath $key -Name 'PreshutdownTimeout').PreshutdownTimeout
        if ($written -ne $PreshutdownTimeoutMs) { Write-Line 'PreshutdownTimeout not written'; return 31 }
        Write-Line "PreshutdownTimeout set to $PreshutdownTimeoutMs ms"
    } catch {
        Write-Line ("writing PreshutdownTimeout failed: " + $_.Exception.Message)
        return 31
    }
    return 0
}

function Invoke-RegisterService([string] $Dir) {
    $exe = Join-Path $Dir $ServiceExe
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { Write-Line 'service program missing'; return 32 }
    $quoted = '"' + $exe + '"'

    # 上一次卸载删掉的服务记录可能还在等待删除（例如有程序打开着它），最多等 30 秒。
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while ($true) {
        $svc = Get-QzService
        try {
            if ($null -eq $svc) {
                New-Service -Name $ServiceName -BinaryPathName $quoted -DisplayName $ServiceDisplayName `
                    -Description $ServiceDescription -StartupType Automatic | Out-Null
                Write-Line 'service created'
            } else {
                $current = Get-ServiceExePath $svc
                if ($current -ne $exe) {
                    $r = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = $quoted }
                    if ($r.ReturnValue -ne 0) {
                        Write-Line ("changing the program path failed: " + $r.ReturnValue)
                        return 31
                    }
                    Write-Line 'service program path updated'
                }
            }
            return (Set-ServiceOptions)
        } catch {
            $native = $null
            $e = $_.Exception
            while ($null -ne $e) {
                if ($e -is [System.ComponentModel.Win32Exception]) { $native = $e.NativeErrorCode }
                $e = $e.InnerException
            }
            $marked = ($native -eq 1072) -or ($_.Exception.Message -match '1072')
            if ($marked -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Seconds 1; continue }
            Write-Line ("registering failed: " + $_.Exception.Message)
            if ($marked) { return 30 }
            return 31
        }
    }
}

# ---- StartService -------------------------------------------------------------------------
function Test-PipeReady {
    try {
        return @([System.IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -like "*\$PipeLeaf" }).Count -gt 0
    } catch {
        return $false
    }
}

function Invoke-StartService {
    if ($null -eq (Get-QzService)) { Write-Line 'service not installed'; return 40 }
    try {
        Start-Service -Name $ServiceName
    } catch {
        Write-Line ("start failed: " + $_.Exception.Message)
    }
    # 服务先报告"正在运行"，再准备数据目录、核对核心、打开控制管道；以管道出现为就绪。
    $ready = Wait-Until { ((Get-Service -Name $ServiceName).Status -eq 'Running') -and (Test-PipeReady) } 30
    if (-not $ready) { Write-Line 'service not ready in time'; return 40 }
    Write-Line 'service running'
    return 0
}

# ---- RemoveService ------------------------------------------------------------------------
function Invoke-RemoveService {
    if ($null -eq (Get-QzService)) { return 0 }
    $stop = Invoke-StopService
    if ($stop -ne 0) { return $stop }
    $code = Invoke-Sc -Arguments @('delete', $ServiceName)
    if ($code -ne 0 -and $code -ne 1072 -and $code -ne 1060) { return 9 }
    $gone = Wait-Until { $null -eq (Get-QzService) } 20
    if (-not $gone) { Write-Line 'service marked for deletion'; return 50 }
    Write-Line 'service removed'
    return 0
}

# ---- RemoveServiceData --------------------------------------------------------------------
function Remove-TreeNoFollow([string] $Path) {
    # 不跟随目录链接：遇到链接只删链接本身。Windows PowerShell 5.1 的 Remove-Item -Recurse 会跟进链接。
    # 判断与删除之间有时间差；只在调用方已核对“只有管理员和系统能写”的目录上使用（见 Invoke-RemoveServiceData）。
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            [System.IO.Directory]::Delete($item.FullName, $false)
            return
        }
        foreach ($child in @(Get-ChildItem -LiteralPath $item.FullName -Force)) {
            Remove-TreeNoFollow $child.FullName
        }
        [System.IO.Directory]::Delete($item.FullName, $false)
    } else {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) {
            $item.Attributes = $item.Attributes -band (-bnot [System.IO.FileAttributes]::ReadOnly)
        }
        [System.IO.File]::Delete($item.FullName)
    }
}

function Invoke-RemoveServiceData {
    if ($null -ne (Get-QzService)) { Write-Line 'service still registered; data kept'; return 60 }
    $data = Get-DataDirPath
    if (-not (Test-Path -LiteralPath $data)) { Write-Line 'no data dir'; return 0 }
    $item = Get-Item -LiteralPath $data -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Write-Line 'data dir is a reparse point; not touched'
        return 61
    }
    # Remove-TreeNoFollow 在“判断是不是链接”和“进入枚举、删除”之间有时间差。它的前提是：
    # 数据目录只有 SYSTEM 和管理员能写（服务以受保护的权限建它，见 datadir.rs），普通用户无法在里面放链接或在这段时间换掉条目。
    # 这里先核对这个前提：数据目录本身所有者可信、权限受保护、不允许其他账户写；不满足就不递归删除。
    $acl = Get-Acl -LiteralPath $data
    if (-not $acl.AreAccessRulesProtected -or -not (Test-OnlyTrustedCanWrite $data)) {
        Write-Line 'data dir is not admin-only; not removed'
        return 63
    }
    try {
        Remove-TreeNoFollow $data
    } catch {
        Write-Line ("removing data failed: " + $_.Exception.Message)
        return 62
    }
    Write-Line 'data dir removed'
    return 0
}

# ---- 入口 ---------------------------------------------------------------------------------
$code = 9
try {
    Add-Type -AssemblyName System.ServiceProcess
    $dir = Get-NormalizedDir $InstallDir
    switch ($Action) {
        'CheckInstallDir'   { $code = Invoke-CheckInstallDir $dir }
        'CheckConflicts'    { $code = Invoke-CheckConflicts $dir }
        'StopService'       { $code = Invoke-StopService }
        'PrepareInstallDir' { $code = Invoke-PrepareInstallDir $dir }
        'VerifyInstallDir'  { $code = Invoke-VerifyInstallDir $dir }
        'PrepareDataDir'    { $code = Invoke-PrepareDataDir }
        'RegisterService'   { $code = Invoke-RegisterService $dir }
        'StartService'      { $code = Invoke-StartService }
        'RemoveService'     { $code = Invoke-RemoveService }
        'RemoveServiceData' { $code = Invoke-RemoveServiceData }
    }
} catch {
    # 出错详情写进安装程序的详情列表：异常类型、HResult、出错的脚本行号和消息。
    # 消息常是中文（系统语言），按 Write-Line 的做法会全变成 "?"，所以非 ASCII 字符写成 \uXXXX，输出仍只含 ASCII。
    $ex = $_.Exception
    $msg = -join (($ex.Message -replace '\r?\n', ' | ').ToCharArray() | ForEach-Object { if ([int]$_ -lt 128) { [string]$_ } else { '\u{0:X4}' -f [int]$_ } })
    Write-Line ("$Action failed: " + $ex.GetType().FullName + ', HResult 0x' + $ex.HResult.ToString('X8') +
        ', script line ' + $_.InvocationInfo.ScriptLineNumber + ': ' + $msg)
    $code = 9
}
exit $code
