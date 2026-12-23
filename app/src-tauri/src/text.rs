//! Every user-facing string the shell itself shows (tray, tooltips, shell toasts). Page text
//! lives in the frontend; alert and failure texts come from the service unchanged.

pub const APP_NAME: &str = "轻舟";

// Tray menu.
pub const MENU_CONNECT: &str = "连接网络";
pub const MENU_CANCEL: &str = "取消连接";
pub const MENU_DISCONNECT: &str = "断开";
pub const MENU_STOPPING: &str = "正在断开…";
// Why a line in the tray submenu is greyed out.
pub const LINE_UNUSABLE: &str = "不可用";
pub const LINE_MISSING_SECRET: &str = "不可用 · 缺少密码";
pub const LINE_MISSING_LOGIN: &str = "不可用 · 还没填账号密码";
pub const LINE_INVALID_PARAMETERS: &str = "不可用 · 参数已失效";
pub const MENU_LINES: &str = "线路";
pub const MENU_LINES_EMPTY: &str = "还没有线路";
pub const MENU_MANAGE_LINES: &str = "管理线路…";
pub const MENU_VERIFY: &str = "重新核对出口 IP";
pub const MENU_OPEN: &str = "打开主窗口";
pub const MENU_QUIT: &str = "退出";
/// Second status row: followed by the local time of the last check.
pub const SUBLINE_LAST_CHECK: &str = "上次核对 ";
/// Second status row: followed by how long the connection has been up.
pub const SUBLINE_CONNECTED_FOR: &str = "已连接 ";
/// Tooltip's second line, after the number of programs.
pub const TOOLTIP_DIRECT_PROGRAMS: &str = " 个程序直连（真实 IP）";

// One-line status: tray menu header and tooltip.
pub const STATUS_IDLE: &str = "未连接";
pub const STATUS_STARTING: &str = "正在连接";
pub const STATUS_SWITCHING: &str = "正在切换线路";
pub const STATUS_RESTARTING: &str = "正在重连";
pub const STATUS_STOPPING: &str = "正在断开";
pub const STATUS_CONNECTED: &str = "已连接";
pub const STATUS_WARNING: &str = "需留意";
pub const STATUS_DANGER: &str = "危险";
/// After "危险 · ": what kind. The same words as the main window's danger titles (the
/// frontend's `copy.ts`, `status.restartTitle` / `failedDangerTitle` / `dangerTitles` /
/// `dangerGeneric`); change both together.
pub const DANGER_RESTARTING: &str = "连接意外中断";
pub const DANGER_RESTART_FAILED: &str = "自动重连失败";
pub const DANGER_EXIT_LEAK: &str = "海外网站正在用你的真实 IP";
pub const DANGER_EXIT_UNREACHABLE: &str = "这条线路打不开海外网站";
pub const DANGER_EXIT_MISMATCH: &str = "出口 IP 不是所选线路的";
pub const DANGER_DOMAIN_EXIT_MISMATCH: &str = "部分网站没有走所选线路";
pub const DANGER_EXIT_VIA_RELAY: &str = "流量停在了中转服务器";
pub const DANGER_GENERIC: &str = "线路检查发现危险问题";
pub const STATUS_FAILED: &str = "连接失败";
pub const STATUS_SERVICE_STARTING: &str = "正在连接后台服务";
pub const STATUS_SERVICE_DOWN: &str = "后台服务未运行";
pub const STATUS_SERVICE_INCOMPATIBLE: &str = "后台服务版本不匹配";

// Shell toasts.
pub const TOAST_TRAY_TITLE: &str = "轻舟在托盘里继续运行";
pub const TOAST_TRAY_MESSAGE: &str = "单击图标打开，右键可换线路或退出";
pub const TOAST_OPEN: &str = "打开轻舟";
pub const TOAST_RECONNECT_NOW: &str = "立即重连";

// Start-up failure dialog.
pub const STARTUP_FAILED_TITLE: &str = "轻舟没能启动";
/// Followed by the log file's path.
pub const STARTUP_FAILED_LOG: &str = "详细原因已写入日志：";
/// Followed by the line's short name from the service, in Chinese curly quotes.
pub const TOAST_SWITCH_TO: &str = "切换到";

// Shell-side failures of tray actions (service failures show the service's own message).
pub const ERR_SERVICE_UNAVAILABLE: &str = "后台服务未运行，操作没有执行。";
pub const ERR_INCOMPATIBLE: &str = "后台服务版本不匹配，请重新安装轻舟。";
pub const ERR_TIMEOUT: &str = "后台服务没有及时响应，请稍后再试。";
pub const ERR_INVALID: &str = "这个操作无法执行。";

// Open-file dialog for adding a program to the routing lists.
pub const PICK_PROGRAM_TITLE: &str = "选择程序";
pub const PICK_PROGRAM_FILTER: &str = "程序 (*.exe)";

// Backups (the shell saves exported ones and reads the one the user picks).
pub const PICK_BACKUP_TITLE: &str = "选择备份文件";
pub const PICK_BACKUP_FILTER: &str = "轻舟备份 (*.qzbackup;*.json)";
pub const PICK_ALL_FILES: &str = "所有文件";
pub const BACKUP_UNREADABLE: &str = "读不了这个文件，请确认它还在、没有被别的程序占用。";
/// The service's wording for the same case.
pub const BACKUP_TOO_LARGE: &str = "备份文件太大，不是轻舟做的备份。";
pub const BACKUP_NOT_TEXT: &str = "这个文件不是文本，不是轻舟做的备份。";
pub const BACKUP_TRANSFER_FAILED: &str = "备份没有完整取回，请重新导出。";
pub const BACKUP_SAVE_FAILED: &str = "备份没能存到下载文件夹。";
/// Turning start at sign-in on or off failed.
pub const AUTOSTART_FAILED: &str = "没能修改开机启动设置，请稍后再试。";

/// An ordinary launch while Qingzhou runs as administrator in this session (title: APP_NAME).
pub const ELEVATED_ALREADY_OPEN: &str = "轻舟已经以管理员身份打开了。请在任务栏或通知区域找到它；用完管理功能后退出它，再正常打开轻舟。";
/// An elevated launch could not get the ordinary interface to close (title: APP_NAME).
pub const HAND_OVER_FAILED: &str = "原来的轻舟界面没有及时关闭。请先在通知区域的轻舟图标上点右键选择“退出”，再以管理员身份打开一次。";
/// Start at sign-in while running as another administrator account.
pub const AUTOSTART_OTHER_ACCOUNT: &str =
    "现在是以另一个管理员账户的身份打开的，这里改不了你自己账户的开机启动。";
