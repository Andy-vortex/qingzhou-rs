; 轻舟安装钩子（Tauri v2 NSIS 安装程序的 installerHooks）
;
; 由 app\src-tauri\tauri.conf.json 的 bundle > windows > nsis > installerHooks 引用。
; Tauri 的安装模板在以下位置插入这里定义的宏：
;   NSIS_HOOK_PREINSTALL    复制文件之前（此时 SetOutPath $INSTDIR 已执行，模板自带的“程序在运行”检查还没执行）
;   NSIS_HOOK_POSTINSTALL   文件、注册表、快捷方式都已写好之后
;   NSIS_HOOK_PREUNINSTALL  删除任何文件之前（模板自带的“程序在运行”检查还没执行）
;   NSIS_HOOK_POSTUNINSTALL 文件、注册表、快捷方式都已删除之后
;
; 具体工作交给同目录的 qz-setup.ps1（编译时嵌入安装程序，运行时解出到 Windows\Temp 下，见 QZ_PREPARE_HELPER），
; 本文件只负责按退出码给用户提示、决定重试还是中止。退出码的含义见 qz-setup.ps1 开头。
;
; 原则：
;   * 绝不替用户结束进程。旧版或本程序的界面在运行时，提示用户自己退出，然后“重试”或“取消”。
;   * 静默安装（/S）时所有提示按默认答案处理：需要用户动手的情况一律中止，不强行继续。
;   * 卸载时默认保留数据目录；只有用户在卸载界面勾选了删除应用数据、并再次确认后才删除。
;
; 依赖模板里的两个变量（Tauri 2.x 的 installer.nsi 定义）：
;   $UpdateMode                  以 /UPDATE 运行时为 1（升级过程中由新安装程序调用旧卸载程序）
;   $DeleteAppDataCheckboxState  卸载界面“删除应用数据”勾选或命令行带 /DELETEAPPDATA 时为 1
; 升级 Tauri CLI 时要核对这两个变量仍然存在（见 packaging\README.md）。
;
; 本文件须以带 BOM 的 UTF-8 保存，否则 makensis 会按系统代码页读入中文。

!ifndef QZ_HOOKS_INCLUDED
!define QZ_HOOKS_INCLUDED

!include "LogicLib.nsh"

!define QZ_HELPER_SOURCE "${__FILEDIR__}\qz-setup.ps1"
; 与 crates\qz-winsvc\src\host.rs 的 DEFAULT_SERVICE_NAME 一致，仅用于提示文字。
!define QZ_SERVICE_NAME "QingzhouSvc"
; 与 app\src-tauri\src\autostart.rs 的 VALUE_NAME 一致。
!define QZ_AUTOSTART_VALUE "Qingzhou Shell"
; 辅助脚本返回 9（脚本内部出错）时附在提示末尾。出错详情由脚本写进安装窗口的详情列表（以 qz-setup 开头的行）。
!define QZ_DETAILS_HINT "$\r$\n$\r$\n关掉这个提示后，可以在窗口里点“显示细节”查看原因（以 qz-setup 开头的几行）；反馈问题时请一并附上。"

Var QzPowerShell
Var QzHelper
Var QzRet
Var QzMsg
Var QzIdx
Var QzKey

; 解出辅助脚本，选定 64 位 Windows PowerShell。同一进程里只解出一次。
;
; 解出到哪里：不用 $PLUGINSDIR。它建在运行安装程序那个用户的临时目录下，同一用户未提权的进程也能写，
; 可能在“解出”和“以管理员身份执行”之间把脚本换掉。改用 Windows\Temp（$WINDIR 取自 GetWindowsDirectory，不读环境变量）：
;   * 普通用户在那里只能新建、不能列出目录内容，看不到我们的文件名；
;   * 管理员新建的文件只继承 SYSTEM、Administrators（及 CREATOR OWNER，即管理员组本身）的权限，普通用户不能读写；
;   * GetTempFileName 原子地新建一个唯一文件，改名加上 .ps1（PowerShell 的 -File 要求这个扩展名）；
;     Rename 不覆盖已有文件，目标名若被人抢先占用就失败并中止，不会去用别人的文件。
; 启动 PowerShell 的参数：-NoProfile 不加载任何用户配置；-ExecutionPolicy Bypass 只作用于本进程，
; 优先级高于当前用户（HKCU）设置的执行策略，所以不受当前用户设置影响；组策略设定的执行策略优先级更高，
; 若它禁止脚本，脚本根本不会执行，由 QZ_HELPER 按“辅助脚本没能运行”中止。
; 64 位：32 位安装程序经 Sysnative 访问 64 位 System32；64 位系统上只有 64 位进程能读到 64 位进程的完整路径。
!macro QZ_PREPARE_HELPER
  ${If} $QzHelper == ""
    ClearErrors
    GetTempFileName $QzMsg "$WINDIR\Temp"
    ${If} ${Errors}
    ${OrIf} $QzMsg == ""
      MessageBox MB_OK|MB_ICONSTOP "安装程序无法在 Windows 临时目录里建立辅助脚本，已中止。" /SD IDOK
      Abort
    ${EndIf}
    ClearErrors
    Rename "$QzMsg" "$QzMsg.ps1"
    ${If} ${Errors}
      Delete "$QzMsg"
      MessageBox MB_OK|MB_ICONSTOP "安装程序无法在 Windows 临时目录里建立辅助脚本（目标文件名已被占用），已中止。" /SD IDOK
      Abort
    ${EndIf}
    StrCpy $QzHelper "$QzMsg.ps1"
    File "/oname=$QzHelper" "${QZ_HELPER_SOURCE}"
  ${EndIf}
  StrCpy $QzPowerShell "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  ${IfNot} ${FileExists} "$QzPowerShell"
    StrCpy $QzPowerShell "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
  ${EndIf}
!macroend

; 用完删掉辅助脚本。中途中止时可能留在 Windows\Temp 里，那里只有管理员和系统能读写，无害。
!macro QZ_REMOVE_HELPER
  ${If} $QzHelper != ""
    Delete "$QzHelper"
    StrCpy $QzHelper ""
  ${EndIf}
!macroend

; 运行一个动作，退出码放进 $QzRet。
; 目录参数末尾加 "\." ：避免 $INSTDIR 以反斜杠结尾时把结束引号转义掉；脚本里会规范化。
;
; 辅助脚本没能正常运行时一律中止，不往下走：
;   * nsExec 返回 "error"（没能启动 powershell.exe）或 "timeout"；
;   * 8：脚本发现 PowerShell 处于受限语言模式；
;   * 其他不在 qz-setup.ps1 约定范围内的代码（例如 1：系统策略禁止运行脚本，脚本根本没执行）。
; 约定范围内的代码由各钩子自己处理。
!macro QZ_HELPER ACTION
  DetailPrint "轻舟：${ACTION}"
  nsExec::ExecToLog '"$QzPowerShell" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$QzHelper" -Action ${ACTION} -InstallDir "$INSTDIR\."'
  Pop $QzRet
  ${Switch} $QzRet
    ${Case} "0"
    ${Case} "2"
    ${Case} "3"
    ${Case} "4"
    ${Case} "5"
    ${Case} "9"
    ${Case} "10"
    ${Case} "11"
    ${Case} "12"
    ${Case} "20"
    ${Case} "21"
    ${Case} "22"
    ${Case} "30"
    ${Case} "31"
    ${Case} "32"
    ${Case} "40"
    ${Case} "50"
    ${Case} "60"
    ${Case} "61"
    ${Case} "62"
    ${Case} "63"
    ${Case} "70"
    ${Case} "71"
    ${Case} "72"
    ${Case} "73"
    ${Case} "74"
    ${Case} "80"
    ${Case} "81"
      ${Break}
    ${Default}
      MessageBox MB_OK|MB_ICONSTOP "轻舟的安装程序无法运行它的辅助脚本（步骤 ${ACTION}，代码 $QzRet），已中止。$\r$\n$\r$\n可能的原因：系统策略禁用了 Windows PowerShell 或禁止运行脚本；PowerShell 处于受限语言模式（例如启用了应用程序控制）；安全软件拦截了安装程序启动 PowerShell。$\r$\n$\r$\n请让电脑管理员放行后重新运行。" /SD IDOK
      Abort
  ${EndSwitch}
!macroend

; ---------------------------------------------------------------------------------------------
; 安装前：核对位置 → 等用户退出旧版和本程序界面 → 停止已安装的后台服务（升级时）
;         → 准备安装目录（沿用我们自己的旧目录，或一步建出受保护的新目录）→ 把输出目录设回安装目录
; ---------------------------------------------------------------------------------------------
!macro NSIS_HOOK_PREINSTALL
  !insertmacro QZ_PREPARE_HELPER

  ; 0. 模板刚执行过 SetOutPath $INSTDIR：安装程序的当前目录正指着安装目录，会占着它，删不掉。
  ;    先把输出目录（即当前目录，nsExec 启动的 PowerShell 也继承它）移到 Windows 目录；
  ;    第 4 步之后再设回 $INSTDIR，模板随后按 $OUTDIR 复制主程序。
  ;    当前目录必须是只有管理员和系统能写的目录：提权的辅助脚本和它启动的编译器会在当前目录里找文件
  ;    （曾因当前目录是 $PLUGINSDIR，C# 编译器把 NSIS 自己的 System.dll 当成 .NET 的 System.dll 而失败）。
  ;    不用 $PLUGINSDIR：它在运行安装程序那个用户的临时目录下，同一用户未提权的进程也能写。
  ;    $WINDIR 取自 GetWindowsDirectory，一定存在（SetOutPath 不会新建目录），不受 32 位文件系统重定向影响，
  ;    里面没有名为 System.dll 的文件。
  SetOutPath "$WINDIR"

  ; 1. 安装位置：不接受磁盘根目录和网络路径；每一级上级目录都不能被普通用户改名、删除或替换
  ;    （与服务启动时的自查规则相同，只检查不修改）；已有目录里只允许出现轻舟自己的文件名。
  !insertmacro QZ_HELPER CheckInstallDir
  ${If} $QzRet != "0"
    ${If} $QzRet == "2"
      StrCpy $QzMsg "所选的安装目录里已经有其他文件：$\r$\n$INSTDIR$\r$\n$\r$\n轻舟的后台服务以系统身份运行，只能装到空目录或默认目录。$\r$\n请重新运行安装程序，选择默认目录或一个空目录。"
    ${ElseIf} $QzRet == "3"
      StrCpy $QzMsg "不能直接安装到磁盘根目录（$INSTDIR）。$\r$\n请重新运行安装程序，选择默认目录或一个空目录。"
    ${ElseIf} $QzRet == "4"
      StrCpy $QzMsg "不能安装到网络位置（$INSTDIR）。$\r$\n请重新运行安装程序，选择本机上的目录。"
    ${ElseIf} $QzRet == "5"
      StrCpy $QzMsg "不能安装到这个位置：$\r$\n$INSTDIR$\r$\n$\r$\n它的上级文件夹可以被普通用户改名、删除或替换。轻舟的后台服务以系统身份运行，装在这里，别人就可能把整个安装目录换成假的程序，所以后台服务会拒绝在这里工作。$\r$\n$\r$\n请重新运行安装程序，使用默认目录；或者直接在盘符根下新建一个文件夹（例如 D:\轻舟）来安装。"
    ${ElseIf} $QzRet == "9"
      StrCpy $QzMsg "安装程序在检查安装位置时出了内部错误（代码 9），安装已取消，没有安装任何东西。${QZ_DETAILS_HINT}"
    ${Else}
      StrCpy $QzMsg "无法检查安装目录（代码 $QzRet）。安装已取消。"
    ${EndIf}
    MessageBox MB_OK|MB_ICONSTOP "$QzMsg" /SD IDOK
    Abort
  ${EndIf}

  ; 2. 旧版与界面：两个程序不能同时接管网络。只提示，由用户自己退出后点“重试”。
  ${Do}
    !insertmacro QZ_HELPER CheckConflicts
    ${If} $QzRet == "0"
      ${Break}
    ${ElseIf} $QzRet == "10"
      StrCpy $QzMsg "轻舟正在运行。$\r$\n$\r$\n请在任务栏通知区域的轻舟图标上点右键，选择“退出”，然后点“重试”。"
    ${ElseIf} $QzRet == "11"
      StrCpy $QzMsg "检测到旧版轻舟或其他 sing-box 程序正在运行。$\r$\n$\r$\n新版与旧版不能同时接管网络。请先在旧版里断开连接并退出（如果它设置了开机自动启动，也请在旧版里关掉），然后点“重试”。$\r$\n$\r$\n安装程序不会替你结束任何程序。"
    ${ElseIf} $QzRet == "12"
      StrCpy $QzMsg "轻舟和旧版轻舟（或其他 sing-box 程序）都在运行。$\r$\n$\r$\n请先在旧版里断开连接并退出，再从任务栏通知区域退出轻舟，然后点“重试”。$\r$\n$\r$\n安装程序不会替你结束任何程序。"
    ${ElseIf} $QzRet == "9"
      StrCpy $QzMsg "安装程序在检查正在运行的程序时出了内部错误（代码 9），还没有安装任何东西。$\r$\n$\r$\n可以点“重试”再试一次；或点“取消”放弃安装。${QZ_DETAILS_HINT}"
    ${Else}
      StrCpy $QzMsg "无法检查正在运行的程序（代码 $QzRet）。$\r$\n$\r$\n请确认旧版轻舟已经退出，然后点“重试”；或点“取消”放弃安装。"
    ${EndIf}
    ${If} ${Cmd} `MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "$QzMsg" /SD IDCANCEL IDRETRY`
      ${Continue}
    ${EndIf}
    Abort
  ${Loop}

  ; 3. 升级：先停止已安装的后台服务，等服务进程和它拉起的网络核心都退出，再替换文件。
  ;    服务停止时会有序断开连接；停不下来就不替换文件，绝不结束进程。
  ${Do}
    !insertmacro QZ_HELPER StopService
    ${If} $QzRet == "0"
      ${Break}
    ${EndIf}
    ${If} $QzRet == "9"
      StrCpy $QzMsg "安装程序在停止轻舟后台服务（${QZ_SERVICE_NAME}）时出了内部错误（代码 9），还没有替换任何文件。$\r$\n$\r$\n可以点“重试”再试一次；或点“取消”放弃安装。${QZ_DETAILS_HINT}"
    ${Else}
      StrCpy $QzMsg "无法停止轻舟后台服务（${QZ_SERVICE_NAME}，代码 $QzRet）。$\r$\n$\r$\n可以稍等片刻后点“重试”。如果一直停不下来，请点“取消”，重启电脑后再运行安装程序。"
    ${EndIf}
    ${If} ${Cmd} `MessageBox MB_RETRYCANCEL|MB_ICONSTOP "$QzMsg" /SD IDCANCEL IDRETRY`
      ${Continue}
    ${EndIf}
    Abort
  ${Loop}

  ; 4. 准备安装目录，紧挨着复制文件做（放在等用户退出旧版之后，免得用户取消时白建目录）：
  ;    * 轻舟上次安装留下的目录（所有者可信、权限受保护、内容都在清单内）原样沿用；
  ;    * 其他空目录（包括模板 SetOutPath 刚按继承权限建出的）删掉，再带着收紧后的安全描述符一步建出——
  ;      新目录从诞生起就只有 SYSTEM 和管理员能写，没有可以被别人先打开句柄的宽松阶段；
  ;    * 非空且不是我们的目录拒绝；删不掉、建不出、建出后核对不是刚建的那个，一律中止。
  !insertmacro QZ_HELPER PrepareInstallDir
  ${If} $QzRet != "0"
    ${If} $QzRet == "2"
      StrCpy $QzMsg "所选的安装目录不是轻舟以前安装的目录，而且里面已经有文件：$\r$\n$INSTDIR$\r$\n$\r$\n为安全起见只能装到空目录或默认目录。请重新运行安装程序，选择默认目录。"
    ${ElseIf} $QzRet == "71"
      StrCpy $QzMsg "无法删除已有的空安装目录，可能有程序正打开着它：$\r$\n$INSTDIR$\r$\n$\r$\n为安全起见，安装程序只使用自己新建的目录。请关闭打开着这个文件夹的窗口或程序（必要时重启电脑）后重新运行安装程序，或改用默认目录。"
    ${ElseIf} $QzRet == "72"
      StrCpy $QzMsg "无法新建安装目录（代码 $QzRet），可能在安装过程中有程序抢先建了同名文件夹：$\r$\n$INSTDIR$\r$\n$\r$\n为安全起见安装已取消。请重启电脑后重新运行安装程序，或改用默认目录。"
    ${ElseIf} $QzRet == "73"
      StrCpy $QzMsg "新建的安装目录核对不通过（所有者或权限不对）：$\r$\n$INSTDIR$\r$\n$\r$\n为安全起见安装已取消。请改用默认目录重新安装。"
    ${ElseIf} $QzRet == "70"
      StrCpy $QzMsg "不能使用这个安装位置（代码 70）：$\r$\n$INSTDIR$\r$\n$\r$\n它是一个文件、链接、磁盘根目录或网络位置。为安全起见安装已取消。请重新运行安装程序，选择默认目录或一个新的空文件夹。"
    ${ElseIf} $QzRet == "9"
      StrCpy $QzMsg "安装程序在准备安装目录时出了内部错误（代码 9），安装已取消，没有安装任何东西。$\r$\n$\r$\n这一般不是所选目录造成的，换用其他目录通常也不能解决。${QZ_DETAILS_HINT}"
    ${Else}
      StrCpy $QzMsg "无法准备安装目录（代码 $QzRet）：$\r$\n$INSTDIR$\r$\n$\r$\n为安全起见安装已取消，没有安装任何东西。${QZ_DETAILS_HINT}"
    ${EndIf}
    MessageBox MB_OK|MB_ICONSTOP "$QzMsg" /SD IDOK
    Abort
  ${EndIf}

  ; 5. 输出目录设回安装目录（目录已存在，SetOutPath 只设当前目录、不再新建），模板接着复制文件。
  SetOutPath "$INSTDIR"
!macroend

; ---------------------------------------------------------------------------------------------
; 安装后：只读核对安装目录 → 准备数据目录 → 注册（或更新）后台服务 → 启动并等它就绪
; ---------------------------------------------------------------------------------------------
!macro NSIS_HOOK_POSTINSTALL
  !insertmacro QZ_PREPARE_HELPER

  ; 0. 辅助脚本运行期间，当前目录设在只有管理员和系统能写的 Windows 目录（理由见安装前第 0 步）。
  ;    此时安装目录还没核对过，不拿它当当前目录。本段末尾设回 $INSTDIR（模板此前的输出目录）。
  SetOutPath "$WINDIR"

  ; 1. 只核对、不修正：目录权限受保护；每个条目所有者可信、不允许其他账户写入；
  ;    只有清单内的文件，清单外的子目录或可执行类文件算失败。核对不过就不注册服务。
  !insertmacro QZ_HELPER VerifyInstallDir
  ${If} $QzRet != "0"
    ${If} $QzRet == "74"
      StrCpy $QzMsg "安装目录里出现了安装程序没有放下的程序文件或文件夹，或缺少应有的文件（代码 $QzRet）。$\r$\n$\r$\n为安全起见，没有注册轻舟后台服务。请卸载后用默认目录重新安装。"
    ${ElseIf} $QzRet == "9"
      StrCpy $QzMsg "安装程序在核对安装目录时出了内部错误（代码 9）。文件已复制，但没有注册轻舟后台服务，轻舟还不能使用。${QZ_DETAILS_HINT}"
    ${Else}
      StrCpy $QzMsg "无法确认安装目录只允许管理员修改（代码 $QzRet）。$\r$\n$\r$\n为安全起见，没有注册轻舟后台服务。请卸载后用默认目录重新安装。"
    ${EndIf}
    MessageBox MB_OK|MB_ICONSTOP "$QzMsg" /SD IDOK
    Abort
  ${EndIf}

  ; 2. 数据目录 %ProgramData%\QingzhouSvc：不存在就一步建好；被别人抢先建了就改名移开（保留给管理员查看）后重建。
  !insertmacro QZ_HELPER PrepareDataDir
  ${If} $QzRet != "0"
    ${If} $QzRet == "9"
      StrCpy $QzMsg "安装程序在准备轻舟后台服务的数据目录时出了内部错误（代码 9）。文件已复制，但没有注册轻舟后台服务，轻舟还不能使用。${QZ_DETAILS_HINT}"
    ${Else}
      StrCpy $QzMsg "无法准备轻舟后台服务的数据目录（代码 $QzRet）。$\r$\n$\r$\nProgramData 下的 QingzhouSvc 文件夹可能被其他程序占用。请重启电脑后重新运行安装程序。"
    ${EndIf}
    MessageBox MB_OK|MB_ICONSTOP "$QzMsg" /SD IDOK
    Abort
  ${EndIf}

  ; 3. 注册或更新服务（LocalSystem、自动启动、失败后自动重启）。
  ${Do}
    !insertmacro QZ_HELPER RegisterService
    ${If} $QzRet == "0"
      ${Break}
    ${ElseIf} $QzRet == "30"
      MessageBox MB_OK|MB_ICONSTOP "上一次卸载留下的后台服务记录还没有被系统删除。$\r$\n$\r$\n请关闭“服务”管理窗口等工具后重启电脑，再运行安装程序。" /SD IDOK
      Abort
    ${EndIf}
    StrCpy $QzMsg "注册轻舟后台服务失败（代码 $QzRet）。$\r$\n$\r$\n点“重试”再试一次，或点“取消”放弃。${QZ_DETAILS_HINT}"
    ${If} ${Cmd} `MessageBox MB_RETRYCANCEL|MB_ICONSTOP "$QzMsg" /SD IDCANCEL IDRETRY`
      ${Continue}
    ${EndIf}
    Abort
  ${Loop}

  ; 4. 启动。没能就绪不算安装失败：文件和服务都已就位，服务配置了失败后自动重启，开机时也会自动启动。
  ;    （辅助脚本根本没能运行的情况已在 QZ_HELPER 里中止，不会走到这里的警告。）
  !insertmacro QZ_HELPER StartService
  ${If} $QzRet != "0"
    MessageBox MB_OK|MB_ICONEXCLAMATION "安装已完成，但轻舟后台服务没有在 30 秒内就绪（代码 $QzRet）。$\r$\n$\r$\n可以重启电脑后再打开轻舟；如果仍然连不上后台服务，请在轻舟里导出诊断包反馈。" /SD IDOK
  ${EndIf}

  !insertmacro QZ_REMOVE_HELPER
  ; 输出目录设回安装目录（模板在本钩子之前一直用它），之后模板的收尾步骤与进入本钩子前相同。
  SetOutPath "$INSTDIR"
!macroend

; ---------------------------------------------------------------------------------------------
; 卸载前：等用户退出界面 → 停止服务；不是升级时再删除服务
; ---------------------------------------------------------------------------------------------
!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro QZ_PREPARE_HELPER

  ; 0. 卸载程序的当前目录不由我们决定（可能是用户临时目录下 NSIS 复制出的卸载程序所在目录，或安装目录本身），
  ;    辅助脚本运行前一律设到只有管理员和系统能写的 Windows 目录（理由见安装前第 0 步）。
  ;    模板的卸载段随后只用完整路径删除文件，不依赖输出目录；当前目录不在安装目录里，删除安装目录时也不会被自己占着。
  SetOutPath "$WINDIR"

  ; 1. 本程序的界面要先退出（模板自带的检查会提出“结束进程”，这里先请用户自己退出）。
  ;    模板自带的检查用系统的重启管理器登记完整路径 $INSTDIR\Qingzhou.exe，只认从安装目录运行的那一个，
  ;    不会把其他目录里同名的旧版当成本程序，所以旧版是否在运行不影响卸载新版，这里不拦。
  ;    （依据：Tauri 打包器 2.11.1 的 installer.nsi 以 "$INSTDIR\${MAINBINARYNAME}.exe" 调用 CheckIfAppIsRunning，
  ;      includes\process.nsh 里该宏用 RestartManager_RegisterFile 登记这个路径后调用 RmGetList / RmShutdown，
  ;      没有按进程名查找。升级 Tauri CLI 时要重新核对。）
  ${Do}
    !insertmacro QZ_HELPER CheckConflicts
    ${If} $QzRet == "10"
    ${OrIf} $QzRet == "12"
      StrCpy $QzMsg "轻舟正在运行。$\r$\n$\r$\n请在任务栏通知区域的轻舟图标上点右键，选择“退出”，然后点“重试”。"
    ${ElseIf} $QzRet == "9"
      StrCpy $QzMsg "卸载程序在检查轻舟是否在运行时出了内部错误（代码 9），还没有删除任何东西。$\r$\n$\r$\n可以点“重试”再试一次；或点“取消”放弃卸载。${QZ_DETAILS_HINT}"
    ${Else}
      ${Break}
    ${EndIf}
    ${If} ${Cmd} `MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "$QzMsg" /SD IDCANCEL IDRETRY`
      ${Continue}
    ${EndIf}
    Abort
  ${Loop}

  ; 2. 升级（/UPDATE）时只停止服务，由新版安装程序更新服务配置后再启动；
  ;    真正卸载时停止并删除服务。删除后服务记录可能要等占用它的程序关闭才消失（代码 50），不影响卸载。
  ${Do}
    ${If} $UpdateMode = 1
      !insertmacro QZ_HELPER StopService
    ${Else}
      !insertmacro QZ_HELPER RemoveService
    ${EndIf}
    ${If} $QzRet == "0"
    ${OrIf} $QzRet == "50"
      ${Break}
    ${EndIf}
    ${If} $QzRet == "9"
      StrCpy $QzMsg "卸载程序在停止或删除轻舟后台服务（${QZ_SERVICE_NAME}）时出了内部错误（代码 9），还没有删除任何文件。$\r$\n$\r$\n可以点“重试”再试一次；或点“取消”放弃卸载。${QZ_DETAILS_HINT}"
    ${Else}
      StrCpy $QzMsg "无法停止轻舟后台服务（${QZ_SERVICE_NAME}，代码 $QzRet）。$\r$\n$\r$\n可以稍等片刻后点“重试”。如果一直停不下来，请点“取消”，重启电脑后再卸载。"
    ${EndIf}
    ${If} ${Cmd} `MessageBox MB_RETRYCANCEL|MB_ICONSTOP "$QzMsg" /SD IDCANCEL IDRETRY`
      ${Continue}
    ${EndIf}
    Abort
  ${Loop}
!macroend

; ---------------------------------------------------------------------------------------------
; 卸载后：去掉已登录账户的开机自启项；删掉执行卸载的账户的命令行自检报告；用户要求时删除后台服务的数据目录
; ---------------------------------------------------------------------------------------------
!macro NSIS_HOOK_POSTUNINSTALL
  ; 卸载前第 0 步已把当前目录设到 Windows 目录；模板的卸载段中间不改它。这里再设一次，不依赖那一点。
  SetOutPath "$WINDIR"
  ${If} $UpdateMode <> 1
    ; 1. 开机自启项：界面写在各自账户 HKCU\...\Run 下（值名 ${QZ_AUTOSTART_VALUE}，与旧版用的名字不同）。
    ;    卸载程序以管理员身份运行，HKCU 是这个管理员账户的；普通用户输入别的管理员凭据卸载时，他自己的项不在这里。
    ;    所以再遍历 HKEY_USERS 下所有已加载的用户配置（已登录的账户），逐个删掉同名项。
    ;    没登录的账户的配置没有加载，删不到（packaging\README 缺口 5）；留下的项指向已删除的程序，无害，
    ;    可在任务管理器的“启动”里关掉。
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "${QZ_AUTOSTART_VALUE}"
    StrCpy $QzIdx 0
    ${Do}
      ClearErrors
      EnumRegKey $QzKey HKU "" $QzIdx
      ${If} ${Errors}
      ${OrIf} $QzKey == ""
        ${Break}
      ${EndIf}
      IntOp $QzIdx $QzIdx + 1
      ; 只处理用户账户的配置：本机和域账户（S-1-5-21-…）、微软工作或学校账户（Entra ID，S-1-12-1-…）。
      ; 两个前缀都是 9 个字符。跳过同名的 …_Classes、.DEFAULT 和系统账户（S-1-5-18/19/20）。
      StrCpy $QzMsg $QzKey 9
      ${If} $QzMsg == "S-1-5-21-"
      ${OrIf} $QzMsg == "S-1-12-1-"
        StrCpy $QzMsg $QzKey "" -8
        ${If} $QzMsg != "_Classes"
          DeleteRegValue HKU "$QzKey\Software\Microsoft\Windows\CurrentVersion\Run" "${QZ_AUTOSTART_VALUE}"
        ${EndIf}
      ${EndIf}
    ${Loop}

    ; 2. 命令行自检的报告：QingzhouService.exe self-test 写在运行它的账户的 %LOCALAPPDATA%\轻舟\自检报告.txt
    ;    （crates\qz-service\src\console.rs）。只删执行卸载的这个账户的这一个文件；文件夹空了才删（RMDir 不带 /r）。
    ;    全机安装时 Shell 变量上下文是 all，那时 $LOCALAPPDATA 指向全机目录，所以临时切到 current，删完切回 all。
    ;    其他账户的报告会留下（说明书第 16 节写明）。
    SetShellVarContext current
    Delete "$LOCALAPPDATA\轻舟\自检报告.txt"
    RMDir "$LOCALAPPDATA\轻舟"
    SetShellVarContext all

    ; 默认保留 %ProgramData%\QingzhouSvc（线路、密钥、日志）。只有勾选了“删除应用数据”并再次确认才删除。
    ${If} $DeleteAppDataCheckboxState = 1
      ${If} ${Cmd} `MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "还要删除轻舟后台服务的数据吗？$\r$\n$\r$\n这包括导入的线路和密钥、分流设置、事件记录和日志，删除后无法恢复。$\r$\n$\r$\n选“否”则保留，以后重新安装可以继续使用。" /SD IDYES IDYES`
        !insertmacro QZ_HELPER RemoveServiceData
        ${If} $QzRet != "0"
          MessageBox MB_OK|MB_ICONEXCLAMATION "没能删除轻舟后台服务的数据（代码 $QzRet）。$\r$\n$\r$\n数据仍在 ProgramData 下的 QingzhouSvc 文件夹里，可以重启电脑后由管理员手动删除。" /SD IDOK
        ${EndIf}
      ${EndIf}
    ${EndIf}
  ${EndIf}

  !insertmacro QZ_REMOVE_HELPER
!macroend

!endif ; QZ_HOOKS_INCLUDED
