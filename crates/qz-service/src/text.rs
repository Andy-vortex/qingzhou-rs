//! User-facing sentences written by the service itself (the engine writes its own in
//! `qz_engine::text`). Simplified Chinese, plain wording.

/// Event: the service started.
pub const SERVICE_STARTED: &str = "后台服务已启动";
/// Event: the previous run ended unexpectedly.
pub const UNCLEAN_EXIT: &str = "后台服务上次没有正常退出，已清理遗留的临时文件";
/// Event: the previous run was connected when it ended unexpectedly; reconnecting.
pub const RESTORING: &str = "后台服务意外重启前处于连接状态，正在自动恢复连接";
/// Alert title for [`RESTORING`].
pub const RESTORING_TITLE: &str = "正在恢复连接";
/// Alert message for [`RESTORING`].
pub const RESTORING_MESSAGE: &str =
    "后台服务意外重启，连接曾中断。正在用原来的线路重新连接，恢复前流量可能直接走本机网络。";
/// Error: a line in use cannot be deleted.
pub const LINE_IN_USE: &str = "这条线路正在使用，请先断开或切换到其他线路再删除。";
/// Error: a subscription whose line is in use cannot be removed.
pub const SUBSCRIPTION_IN_USE: &str = "这个订阅里有线路正在使用，请先断开或切换到其他线路再删除。";
/// Error: the line cannot be used.
pub const LINE_UNUSABLE: &str = "这条线路缺少密钥或参数无效，请重新导入后再用。";
/// Error: the chosen line asks for a user name and password that are not filled in.
pub const LINE_NEEDS_LOGIN: &str =
    "这条线路还没有填账号密码，请先在“线路”页打开它的参数，填好后再用。";

/// Why a stored line cannot be used.
pub fn line_unusable(status: &qz_store::LineStatus) -> &'static str {
    match status {
        qz_store::LineStatus::MissingLogin => LINE_NEEDS_LOGIN,
        _ => LINE_UNUSABLE,
    }
}

/// Event: the server ended an OpenVPN line for good; the core does not try again by itself.
pub fn openvpn_ended(line: &str, login_refused: bool) -> String {
    if login_refused {
        format!("OpenVPN 线路“{line}”登录失败，服务器没有接受账号密码（或证书）。请核对后重新连接")
    } else {
        format!("OpenVPN 线路“{line}”已停止，不会自动重试，需要重新连接。详情见核心日志")
    }
}

/// Error: a preview entry cannot be imported.
pub const ENTRY_NOT_IMPORTABLE: &str = "这一条导入不了。";
/// Import failure: certificate check off and not confirmed.
pub const INSECURE_NOT_ALLOWED: &str = "这条线路不校验服务器证书，要逐条确认后才能导入。";
/// Import failure: line limit.
pub const TOO_MANY_LINES: &str = "线路已经到了 500 条的上限，这一条没有导入。";
/// Error: too many requests at once on one connection.
pub const TOO_MANY_REQUESTS: &str = "请求太频繁，请稍候再试。";
/// Error: a request arrived before the handshake.
pub const HANDSHAKE_FIRST: &str = "请先完成握手。";
/// Error: the subscription has no saved address.
pub const SUBSCRIPTION_NO_URL: &str = "这个订阅的地址缺失，请重新添加订阅。";
/// Error: could not resolve a line's server.
pub const RESOLVE_FAILED: &str = "无法解析线路服务器的域名";
/// Subscription detail: nothing importable.
pub const NOTHING_IN_SUBSCRIPTION: &str = "订阅内容里没有可用的线路";
/// Error: disconnecting took too long.
pub const STOP_TIMEOUT: &str = "断开连接超时，请查看状态。";

/// Event: lines imported.
pub fn lines_imported(added: usize, updated: usize) -> String {
    if updated == 0 {
        format!("导入了 {added} 条线路")
    } else {
        format!("导入了 {added} 条线路，更新了 {updated} 条")
    }
}

/// Event: a line renamed.
pub fn line_renamed(name: &str) -> String {
    format!("线路已改名为“{name}”")
}

/// Event: lines deleted.
pub fn lines_deleted(count: usize) -> String {
    format!("删除了 {count} 条线路")
}

/// Event: lines reordered.
pub const LINES_REORDERED: &str = "调整了线路顺序";

/// Event: a line's check setting changed.
pub fn verification_changed(name: &str) -> String {
    format!("线路“{name}”的出口 IP 核对方式已更改")
}

/// Event: a subscription was removed.
pub fn subscription_removed(name: &str) -> String {
    format!("已删除订阅“{name}”及其线路")
}

/// Event: a subscription was updated.
pub fn subscription_updated(name: &str, added: usize, updated: usize, removed: usize) -> String {
    format!("订阅“{name}”已更新：新增 {added} 条，更新 {updated} 条，移除 {removed} 条")
}

/// Event: a subscription update failed.
pub fn subscription_failed(name: &str, detail: &str) -> String {
    format!("订阅“{name}”更新失败：{detail}")
}

/// Event: routing changed.
pub const ROUTING_CHANGED: &str = "分流设置已更改，下次连接时生效";
/// Event: preferences changed.
pub const PREFERENCES_CHANGED: &str = "偏好设置已更改";
/// Event: troubleshooting mode on.
pub const TROUBLESHOOT_ON: &str = "已开启排查模式，完整的连接日志会保留一段时间";
/// Event: troubleshooting mode off.
pub const TROUBLESHOOT_OFF: &str = "已关闭排查模式";

/// Event: a program cut off because its chosen line is not available.
pub fn program_blocked(program: &str, line: &str, reason: &str) -> String {
    format!("程序 {program} 指定的线路“{line}”不可用（{reason}），该程序已断网")
}

/// Event: some line servers were not resolved in time and are left out this time.
pub fn resolve_timed_out(count: usize) -> String {
    format!("有 {count} 条线路的服务器地址没能及时解析，这次连接没有装入它们")
}

/// Event: the machine restarted since the service last ran connected.
pub const REBOOTED_NOT_RESTORED: &str =
    "电脑重启过，不自动恢复上次的连接；是否自动连接由界面的“启动后自动连接”决定";
/// Event and alert: the service keeps exiting unexpectedly.
pub const RESTART_LOOP: &str =
    "后台服务反复异常退出，连接没有恢复。请手动连接，或导出诊断包后反馈问题。";
/// Alert title for [`RESTART_LOOP`].
pub const RESTART_LOOP_TITLE: &str = "连接没有恢复";
/// Event: flushing the DNS cache failed.
pub const FLUSH_DNS_FAILED: &str = "刷新系统 DNS 缓存失败，不影响连接";

/// Event: some server names did not resolve and their last known address was used.
pub fn resolve_fell_back(count: usize) -> String {
    format!("有 {count} 条线路的服务器域名这次没能解析，用了上次解析到的地址")
}

/// Error: rule sets are only updated once the exit was confirmed.
pub const RULES_NEED_CHECKED_EXIT: &str = "出口 IP 核对通过后才能更新国内网站名单。";

/// Error: a diagnostics package is being prepared already.
pub const EXPORT_BUSY: &str = "正在准备另一个诊断包，请稍候再试。";

/// Event: shared control turned on.
pub const SHARED_CONTROL_ON: &str = "已允许这台电脑上的其他账户控制轻舟";
/// Event: shared control turned off.
pub const SHARED_CONTROL_OFF: &str = "已不再允许其他账户控制轻舟";

/// A resolved name gave only addresses that may not be used.
pub const NO_USABLE_ADDRESS: &str = "解析到的地址都不能用作线路服务器";

/// Error: the line's server name cannot be resolved.
pub fn resolve_failed_line(line: &str, why: &str) -> String {
    format!("线路“{line}”的服务器域名解析不了（{why}），这次无法使用这条线路")
}

/// Error: the line's server name was not answered in time (and there is no earlier address).
pub fn resolve_not_in_time(line: &str) -> String {
    format!("线路“{line}”的服务器域名这次没来得及解析，也没有上次的地址可用，请稍后再连接")
}

/// Error: taking over needs an elevated interface.
pub const TAKE_OVER_NEEDS_ADMIN: &str = "只有以管理员身份运行的轻舟界面才能接管管理。";

/// Event: an administrator took over managing Qingzhou.
pub const MANAGER_TAKEN_OVER: &str = "已由当前 Windows 账户接管轻舟的管理";

/// Where a refused program runs.
pub const PLACE_WINDOWS: &str = "Windows 目录";
/// Where a refused program runs.
pub const PLACE_NETWORK: &str = "网络位置";
/// Where a program runs, unknown.
pub const PLACE_UNKNOWN: &str = "未知位置";

/// Error: a program typed by hand runs from a protected place.
pub fn program_refused(name: &str, place: &str) -> String {
    format!("“{name}”正在从{place}运行，这类程序可能替别的程序联网，不能加入分流名单。")
}

/// Event: a listed name was changed to the running spelling.
pub fn program_case_corrected(old: &str, new: &str) -> String {
    format!("已把“{old}”改成“{new}”，与正在运行的程序一致")
}

/// One skipped program.
pub fn program_skipped_item(name: &str, place: &str) -> String {
    format!("“{name}”正在从{place}运行")
}

/// Alert title: programs left out of this connection's routing.
pub const PROGRAMS_SKIPPED_TITLE: &str = "部分程序这次不按分流设置走";

/// Alert and event: programs left out of this connection's routing.
pub fn programs_skipped(list: &str) -> String {
    format!("{list}，这次连接不按分流名单处理它们，它们的流量照常经过线路。")
}

/// Error: a replacement secret is not acceptable.
pub const SECRET_INVALID: &str = "新的密钥或密码不能为空，也不能含控制字符。";

/// Event: parameters of a line were changed. While a connection runs or is being set up, the
/// running configuration keeps the old parameters: every configuration built afterwards (a new
/// connection, an automatic reconnect, a restart switch) has the new ones.
pub fn params_changed(line: &str, connection_active: bool) -> String {
    if connection_active {
        format!("已修改线路“{line}”的参数，下次连接或重新连接时生效")
    } else {
        format!("已修改线路“{line}”的参数")
    }
}

/// Error: the changed line equals another one.
pub fn params_duplicate(other: &str) -> String {
    format!("改动后与线路“{other}”相同，没有保存。")
}

/// Error: the changed server name does not resolve.
pub fn params_unresolvable(why: &str) -> String {
    format!("新的服务器域名解析不了（{why}），没有保存。")
}

/// Error: the core refused the changed line.
/// (The core's own output goes into the error's technical detail.)
pub const PARAMS_CORE_REFUSED: &str = "网络核心不接受改动后的线路，没有保存。";
/// Error: the changed line could not be turned into a configuration (detail: why).
pub const PARAMS_NOT_BUILDABLE: &str = "改动后的线路生成不了连接配置，没有保存。";
/// Error: a parameter is not right (when the check gives no sentence of its own).
pub const PARAMS_INVALID: &str = "参数写得不对，没有保存。";
/// Error: what a line holds can no longer be read.
pub const STORED_UNREADABLE: &str = "这条线路保存的内容读不出来，请删掉后重新导入。";
/// Error: the secrets of a line cannot be read.
pub const SECRETS_UNREADABLE: &str = "这条线路的密钥读不出来（密钥库损坏或解不开），请重新导入。";

/// Self-test: the core file changed since the service started.
pub const CORE_CHANGED: &str = "网络核心文件与后台服务启动时记下的不一致。";
/// The core file is not the one this version was released with.
pub const CORE_NOT_RELEASED: &str =
    "网络核心文件和这个版本发布时的不一样，可能被替换过，请重新安装轻舟。";
/// The core file is missing or cannot be read (the reason follows in brackets).
pub const CORE_UNREADABLE: &str = "找不到网络核心文件，或者读不了它，请重新安装轻舟";

/// Self-test texts.
pub const SELF_TEST_BUSY: &str = "自检正在进行，请等它完成。";
/// Self-test texts.
pub const SELF_TEST_TIMED_OUT: &str = "自检没有在限定时间内完成。";
/// Self-test texts.
pub const SELF_TEST_STEP_TIMED_OUT: &str = "这一项没有在限定时间内完成。";
/// Self-test texts.
pub const SELF_TEST_INSTALL_OK: &str = "安装位置只有管理员能修改，安装的文件齐全。";
/// Self-test texts.
pub const SELF_TEST_CORE_FILE_OK: &str = "网络核心文件与后台服务启动时记下的一致。";
/// The core file matches the value recorded when this version was built.
pub const SELF_TEST_CORE_FILE_RELEASED: &str = "网络核心文件和这个版本发布时的一致。";
/// Self-test texts.
pub const SELF_TEST_CORE_FILE_BAD: &str = "网络核心文件不见了或被改动过。";
/// Self-test texts.
pub const SELF_TEST_UNSAFE_SKIP: &str = "安装位置不安全，这一项不运行网络核心。";
/// Self-test texts.
pub const SELF_TEST_VERSION_BAD: &str = "网络核心报不出版本。";
/// Self-test texts.
pub fn self_test_version(version: &str) -> String {
    format!("网络核心能正常报出版本：{version}")
}
/// Self-test texts.
pub const SELF_TEST_NO_LINE: &str = "还没有可用的线路，跳过配置检查。";
/// Self-test texts.
pub const SELF_TEST_CONFIG_BUILD_BAD: &str = "用当前线路和分流设置生成配置失败。";
/// Self-test texts.
pub const SELF_TEST_CONFIG_BAD: &str = "网络核心不接受用当前线路和分流设置生成的配置。";
/// Self-test texts.
pub const SELF_TEST_CHECK_LAX: &str = "网络核心没有拒绝一份故意写错的配置，它的检查结果不可信。";
/// Self-test texts.
pub fn self_test_config_built(lines: usize) -> String {
    format!("配置里装入了 {lines} 条线路。")
}
/// A line's name as written into a self-test sentence: one line, at most 24 characters.
fn self_test_line(name: &str) -> String {
    let one: String = name.chars().filter(|c| !c.is_control()).collect();
    let one = one.trim();
    if one.chars().count() > 24 {
        format!("“{}…”", one.chars().take(23).collect::<String>())
    } else {
        format!("“{one}”")
    }
}
/// The mode, as the settings name it.
pub fn self_test_mode(hot: bool) -> &'static str {
    if hot { "无缝切换" } else { "重启切换" }
}
/// Self-test texts: one line in one mode passed the core's check.
pub fn self_test_config_line_ok(name: &str, hot: bool) -> String {
    format!(
        "线路{}（{}）的配置通过了网络核心的检查。",
        self_test_line(name),
        self_test_mode(hot)
    )
}
/// Self-test texts: one line in one mode could not be built.
pub fn self_test_config_line_unbuilt(name: &str, hot: bool) -> String {
    format!(
        "线路{}（{}）的配置生成不出来。",
        self_test_line(name),
        self_test_mode(hot)
    )
}
/// Self-test texts: one line in one mode was refused by the core.
pub fn self_test_config_line_bad(name: &str, hot: bool) -> String {
    format!(
        "线路{}（{}）的配置没有通过网络核心的检查。",
        self_test_line(name),
        self_test_mode(hot)
    )
}
/// Self-test texts: one line in one mode was not checked in time.
pub fn self_test_config_line_late(name: &str, hot: bool) -> String {
    format!(
        "线路{}（{}）没来得及检查，配置检查的时间用完了。",
        self_test_line(name),
        self_test_mode(hot)
    )
}
/// Self-test texts: lines beyond the limit.
pub fn self_test_config_more(count: usize, limit: usize) -> String {
    format!("还有 {count} 条线路没有检查，每次自检最多检查 {limit} 条。")
}
/// Self-test texts.
pub const SELF_TEST_TAMPER_OK: &str = "网络核心文件对不上时，后台服务会拒绝启动它。";
/// Self-test texts.
pub const SELF_TEST_TAMPER_BAD: &str = "网络核心文件对不上时，后台服务没有拒绝启动它。";
/// Self-test texts.
pub const SELF_TEST_TAMPER_CONNECTED: &str = "正在连接或已连接，这一项留到断开后再查。";
/// The core ran although its file did not have the expected content (a detail).
pub const TAMPER_NOT_REFUSED: &str = "内容对不上的网络核心文件也被启动了";
/// Self-test texts.
pub fn self_test_crash_ok(code: Option<i32>) -> String {
    match code {
        Some(code) => format!("网络核心意外退出时，后台服务能及时发现（退出码 {code}）。"),
        None => "网络核心意外退出时，后台服务能及时发现。".to_owned(),
    }
}
/// Self-test texts.
pub const SELF_TEST_CRASH_BAD: &str = "网络核心意外退出时，后台服务没有及时发现。";

/// Self-test texts.
pub const SELF_TEST_RULES_OK: &str = "国内网站名单的两个文件都在，格式正确。";
/// Self-test texts.
pub const SELF_TEST_RULES_BAD: &str = "国内网站名单的文件缺失或损坏。";
/// Self-test texts.
pub fn self_test_rule_set_bad(name: &str) -> String {
    format!("{name} 格式不对。")
}
/// Self-test texts.
pub fn self_test_rule_set_missing(name: &str) -> String {
    format!("{name} 不存在或读不出。")
}
/// Self-test texts.
pub const SELF_TEST_DATA_OK: &str = "数据目录可以写入，数据文件都读得出。";
/// Self-test texts.
pub const SELF_TEST_DATA_BAD: &str = "数据目录有问题。";
/// Self-test texts.
pub const SELF_TEST_DATA_READ_ONLY: &str = "数据目录无法写入。";
/// Self-test texts.
pub fn self_test_unreadable(name: &str) -> String {
    format!("{name} 读不出或已损坏。")
}
/// Self-test texts.
pub const SELF_TEST_FOREIGN: &str = "另有一个网络核心（sing-box）正在运行，连接时会冲突。";
/// Self-test texts.
pub const SELF_TEST_NO_FOREIGN: &str = "没有发现其他网络核心在运行。";
/// Self-test texts.
pub const SELF_TEST_VPN: &str = "另一个 VPN 正在接管网络，连接前需要先关掉它。";
/// Self-test texts.
pub const SELF_TEST_NO_VPN: &str = "没有发现其他 VPN 接管网络。";
/// Self-test texts.
pub const SELF_TEST_VPN_UNKNOWN: &str = "无法判断是否有其他 VPN 在运行。";
/// Self-test texts.
pub const SELF_TEST_NO_MANAGER: &str = "还没有账户管理轻舟，第一个设置轻舟的账户将成为管理者。";
/// Self-test texts.
pub const SELF_TEST_MANAGED: &str = "轻舟由一个 Windows 账户管理，其他账户只能查看连接状态。";
/// Self-test texts.
pub const SELF_TEST_MANAGED_SHARED: &str =
    "轻舟由一个 Windows 账户管理，并允许这台电脑上的其他账户控制。";

/// A generated configuration failed the safety check (an internal error; details in the event
/// data).
pub const CONFIG_REJECTED: &str =
    "生成的连接配置没有通过安全检查，这次没有使用它。详情已写入诊断信息。";

/// Error: the rule sets are being updated already.
pub const RULES_BUSY: &str = "国内网站名单正在更新，请稍候。";

/// Event: whether another VPN is active could not be told; connecting goes on.
pub const VPN_UNKNOWN: &str = "无法判断是否有其他 VPN 在运行，照常连接";
/// Event: whether another sing-box runs could not be told; connecting goes on.
pub const FOREIGN_UNKNOWN: &str = "无法判断是否另有网络核心在运行，照常连接";
/// Self-test texts.
pub const SELF_TEST_FOREIGN_UNKNOWN: &str = "无法判断是否另有网络核心在运行。";

/// Why a program's line cannot be used: the line was deleted.
pub const LINE_DELETED_REASON: &str = "线路已删除";
/// Why a program's line cannot be used: its server name does not resolve.
pub const SERVER_UNRESOLVABLE: &str = "服务器域名解析不了";
/// Why a program's line cannot be used: its server name was not resolved in time.
pub const SERVER_NOT_IN_TIME: &str = "服务器域名这次没来得及解析";
/// Alert title: programs cut off.
pub const PROGRAMS_BLOCKED_TITLE: &str = "有程序暂时不能联网";

/// Alert: programs whose line cannot be used are cut off.
pub fn programs_blocked(items: &[(String, String, String)]) -> String {
    match items {
        [(program, line, reason)] => {
            format!("“{program}”指定走的线路“{line}”现在用不了（{reason}），这个程序暂时不能联网。")
        }
        _ => {
            let list: Vec<String> = items
                .iter()
                .map(|(program, line, reason)| format!("“{program}”（线路“{line}”：{reason}）"))
                .collect();
            format!(
                "这些程序指定走的线路现在用不了，暂时不能联网：{}。",
                list.join("、")
            )
        }
    }
}

/// Line text: a version this program cannot read.
pub fn lines_text_version(version: u64) -> String {
    format!("这份轻舟线路文本是第 {version} 版，这个版本的轻舟只能读第 1 版。")
}
/// Line text: no version.
pub const LINES_TEXT_NO_VERSION: &str = "轻舟线路文本缺少版本号（version）。";
/// Line text: no lines.
pub const LINES_TEXT_NO_LINES: &str = "轻舟线路文本缺少线路列表（lines）。";
/// Line text: an entry is not an object.
pub const LINES_TEXT_NOT_OBJECT: &str = "这一条不是一个对象。";
/// Line text: more than one source given.
pub fn lines_text_several_sources(given: &[&str]) -> String {
    format!(
        "link、outbound、config 只能写一个，这一条写了 {}。",
        given.join(" 和 ")
    )
}
/// Line text: no source given.
pub const LINES_TEXT_NO_SOURCE: &str = "缺少 link、outbound 或 config。";
/// Line text: the source holds no line.
pub fn lines_text_nothing(field: &str) -> String {
    format!("{field} 里没有可导入的线路。")
}
/// Line text: the source holds more than one line.
pub fn lines_text_one_only(field: &str) -> String {
    format!("{field} 里只能有一条线路，这里读出了不止一条。")
}
/// Line text: grace minutes without a followed domain.
pub const LINES_TEXT_GRACE_ALONE: &str =
    "grace_minutes 只能和“跟随域名”的核对方式（follow_domain）一起用。";
/// Line text: a known field with an unacceptable value.
pub fn lines_text_field(field: &str) -> String {
    format!("设置 {field} 的值不对，这一条没有导入。")
}

/// Self-test texts.
pub const SELF_TEST_PROGRAMS: &str = "已列出检测到的向日葵和直连名单里的程序。";
/// Self-test texts.
pub fn self_test_awesun(names: &str) -> String {
    format!("向日葵：{names}")
}
/// Self-test texts.
pub const SELF_TEST_NO_AWESUN: &str = "向日葵：没有检测到";
/// Self-test texts.
pub const SELF_TEST_AWESUN_UNKNOWN: &str = "向日葵：无法判断";
/// Self-test texts.
pub fn self_test_direct(names: &str) -> String {
    format!("直连程序：{names}")
}
/// Self-test texts.
pub const SELF_TEST_NO_DIRECT: &str = "直连程序：（无）";
/// Self-test texts.
pub const SELF_TEST_TRIAL_CONNECTED: &str =
    "正在连接或已连接，试运行网络核心会打断连接，这一项跳过。";
/// Self-test texts.
pub const SELF_TEST_TRIAL_OK: &str =
    "网络核心试运行两轮都正常：控制接口能通、能切换、能关闭连接、能正常停止。";
/// Self-test texts.
pub const SELF_TEST_TRIAL_BAD: &str = "网络核心试运行出了问题。";
/// Self-test texts.
pub fn self_test_trial_round(round: u32, detail: &str) -> String {
    format!("第 {round} 轮：{detail}")
}
/// Self-test texts.
pub const SELF_TEST_TRIAL_STOPPED: &str = "正常停止";
/// Self-test texts.
pub const SELF_TEST_TRIAL_KILLED: &str = "没有响应停止请求，已强制结束";
/// Self-test texts.
pub const SELF_TEST_TRIAL_NO_CONTROLLER: &str = "控制接口没有响应";
/// Self-test texts.
pub const SELF_TEST_TRIAL_WRONG_SECRET: &str = "控制接口接受了错误的密钥";
/// Self-test texts.
pub const SELF_TEST_TRIAL_NO_CONNECTION: &str = "控制接口没有列出试运行的连接";
/// Self-test texts.
pub const SELF_TEST_TRIAL_NOT_SWITCHED: &str = "选择器没有切换";
/// Self-test texts.
pub const SELF_TEST_TRIAL_NOT_CLOSED: &str = "关闭连接失败";
/// Self-test texts.
pub const SELF_TEST_NET_OK: &str = "几个 HTTPS 检测都连通了。";
/// Self-test texts.
pub const SELF_TEST_NET_PARTIAL: &str = "有 HTTPS 检测没有连通，可能只是当前网络的原因，仅供参考。";
/// Self-test texts.
pub const SELF_TEST_NET_UNKNOWN: &str = "无法进行连通性检测。";
/// Self-test texts.
pub fn self_test_probe_ok(url: &str, ip: Option<&str>) -> String {
    match ip {
        Some(ip) => format!("{url}：已连通，出口 IP {ip}"),
        None => format!("{url}：已连通"),
    }
}
/// Self-test texts.
pub fn self_test_probe_failed(url: &str, why: &str) -> String {
    format!("{url}：没有连通（{why}）")
}
/// Self-test texts.
pub fn self_test_dns_ok(name: &str, addresses: &str) -> String {
    format!("系统解析 {name}：{addresses}")
}
/// Self-test texts.
pub fn self_test_dns_failed(name: &str, why: &str, ms: u128) -> String {
    format!("系统解析 {name}：失败（{why}，{ms} 毫秒）")
}

/// Console self-test texts.
pub const CONSOLE_USAGE: &str = "用法：QingzhouService.exe self-test [--out <报告文件>]";
/// Console self-test texts.
pub const CONSOLE_CANNOT_TELL: &str = "无法判断。";
/// Console self-test texts.
pub const CONSOLE_CORE_FILE_RELEASED: &str = "网络核心文件存在，和这一版轻舟自带的一致。";
/// Console self-test texts.
pub const CONSOLE_CORE_FILE_UNPINNED: &str = "网络核心文件存在；这是开发构建，没有可比对的校验值。";
/// Console self-test texts.
pub const CONSOLE_SAMPLE_OK: &str = "一份样例配置通过了网络核心的检查，写错的配置被拒绝。";
/// Console self-test texts.
pub const CONSOLE_DATA_UNKNOWN: &str = "找不到数据目录的位置，这一项跳过。";
/// Console self-test texts.
pub const CONSOLE_DATA_READABLE: &str = "数据目录可以读取。";
/// Console self-test texts.
pub const CONSOLE_DATA_MISSING: &str = "还没有数据目录（后台服务还没运行过），这一项跳过。";
/// Console self-test texts.
pub const CONSOLE_DATA_ADMIN: &str = "读取数据目录需要管理员权限，这一项跳过。";
/// Console self-test texts.
pub fn console_service_running(pid: u32) -> String {
    format!("后台服务已注册，正在运行（进程 {pid}）。")
}
/// Console self-test texts.
pub const CONSOLE_SERVICE_STOPPED: &str = "后台服务已注册，但没有运行。";
/// Console self-test texts.
pub const CONSOLE_SERVICE_UNKNOWN: &str = "查不到后台服务（可能没有注册）。";
/// Console self-test texts.
pub fn console_report_title(at: &str) -> String {
    format!("轻舟自检报告（命令行） {at}")
}
/// Console self-test texts.
pub const CONSOLE_ALL_PASSED: &str = "结果：没有失败项";
/// Console self-test texts.
pub fn console_failures(count: usize) -> String {
    format!("结果：{count} 项失败")
}
/// Console self-test texts.
pub fn console_written(path: &str) -> String {
    format!("报告已写入：{path}")
}
/// Console self-test texts.
pub fn console_not_written(why: &str) -> String {
    format!("报告没能写入文件：{why}")
}

/// Error: the self-test's trial run holds the core.
pub const TRIAL_BUSY: &str = "正在自检，网络核心暂时被占用，请稍候再连接。";

/// Error: restoring is only possible while not connected.
pub const RESTORE_WHILE_CONNECTED: &str = "请先断开连接，再恢复备份。";
/// Error: a connection was asked for while a restore is written.
pub const RESTORE_BUSY: &str = "正在恢复备份，请稍候再连接。";
/// Error: the lines or settings changed between preview and confirmation.
pub const RESTORE_CHANGED: &str = "线路或设置在预览之后有变化，请重新选择备份文件再看一次。";
/// Restore note: not written because an earlier step failed.
pub const RESTORE_NOT_REACHED: &str = "前面一步没有完成，这一项没有写入。";
/// Restore note: a step failed (injected in tests).
pub const RESTORE_SAVE_FAILED: &str = "保存时出错";

/// Restore note: a step failed.
pub fn restore_step_failed(reason: &str) -> String {
    format!("没有写入：{reason}。之后的各项都没有写入。")
}

/// Backup note: line without its secrets.
pub const BACKUP_NOTE_MISSING_SECRETS: &str = "这条线路的密钥在这台电脑上读不出来，没有放进备份。";
/// Backup note: line that would not read back.
pub const BACKUP_NOTE_UNREADABLE: &str = "这条线路的参数没法写成能读回的样子，没有放进备份。";
/// Backup note: line that reads back slightly differently.
pub const BACKUP_NOTE_INEXACT: &str = "这条线路放进了备份，但恢复后会有细微差别。";
/// Backup note: subscription without address.
pub const BACKUP_NOTE_NO_URL: &str =
    "这个订阅没有地址，没有放进备份；它的线路按手动添加的线路放进去了。";
/// Backup note: program whose line was left out.
pub const BACKUP_NOTE_PROGRAM_LEFT_OUT: &str = "它指定的线路没有放进备份，这一项也略去了。";
/// Backup note: selected line left out.
pub const BACKUP_NOTE_SELECTION_LEFT_OUT: &str = "所选线路没有放进备份，备份里不记所选线路。";

/// Activity: a backup was exported (no period: activity entries).
pub fn backup_exported(lines: usize, encrypted: bool) -> String {
    format!(
        "导出了备份（{lines} 条线路，{}）",
        if encrypted { "已加密" } else { "未加密" }
    )
}

/// Activity: a backup was restored.
pub fn backup_restored(
    added: usize,
    updated: usize,
    subscriptions: usize,
    routing: bool,
    settings: usize,
    failed: usize,
) -> String {
    let mut parts = vec![format!("新增 {added} 条线路，更新 {updated} 条")];
    if subscriptions > 0 {
        parts.push(format!("新增 {subscriptions} 个订阅"));
    }
    if routing {
        parts.push("分流设置".to_owned());
    }
    if settings > 0 {
        parts.push(format!("{settings} 项设置"));
    }
    let mut text = format!("从备份恢复了：{}", parts.join("，"));
    if failed > 0 {
        text.push_str(&format!("；有 {failed} 项没有完成"));
    }
    text
}

/// Restore preview: more lines with notices than are listed.
pub fn restore_more_notices(lines: usize) -> String {
    format!("还有 {lines} 条线路有类似情况。")
}

/// Kept alert after a restore was cut short: title.
pub const RESTORE_INTERRUPTED_TITLE: &str = "上次从备份恢复被中断了";
/// Restore parts, as on the interface.
pub const RESTORE_PART_SELECTION: &str = "所选线路";
/// Restore part: routing.
pub const RESTORE_PART_ROUTING: &str = "分流";
/// Restore part: settings.
pub const RESTORE_PART_SETTINGS: &str = "设置";

/// Restore part: lines, with their count.
pub fn restore_part_lines(n: u32) -> String {
    format!("线路 {n} 条")
}

/// Restore part: subscriptions, with their count.
pub fn restore_part_subscriptions(n: u32) -> String {
    format!("订阅 {n} 个")
}

/// Kept alert and activity after a restore was cut short.
pub fn restore_interrupted(done: &[String], missing: &[String]) -> String {
    let again = "可以重新选择备份文件再恢复一次，已经写入的线路不会重复。";
    match (done.is_empty(), missing.is_empty()) {
        (false, true) => format!(
            "已经写入：{}；只是没来得及收尾。可以到线路页和分流页核对一下。",
            done.join("、")
        ),
        (true, true) => format!("不清楚写到了哪一步。{again}"),
        (true, false) => format!(
            "还没有写入任何内容；没有写入：{}。{again}",
            missing.join("、")
        ),
        (false, false) => format!(
            "已经写入：{}；没有写入：{}。{again}",
            done.join("、"),
            missing.join("、")
        ),
    }
}

/// Event log only: the restore progress marker could not be written.
pub fn restore_marker_failed(reason: &str) -> String {
    format!("恢复进度标记没能写入（{reason}），恢复照常进行")
}
