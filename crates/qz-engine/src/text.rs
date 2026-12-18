//! Every user-facing sentence of the engine, in one place for proofreading.
//!
//! The wording follows the 2.0.4 desktop client. Sentences that used to name one particular exit or place now speak of
//! "线路" (line) in general.

/// A line name as it is quoted inside a sentence: in Chinese curly quotes ("切换到“Line A”…").
/// (The name is historical: it used to add spaces around Latin names instead.)
pub fn spaced(name: &str) -> String {
    format!("“{name}”")
}

/// First two octets followed by `.x.x`.
pub fn mask_ip(ip: &str) -> String {
    let head: Vec<&str> = ip.split('.').take(2).collect();
    format!("{}.x.x", head.join("."))
}

/// Joins addresses the way the client lists them.
pub fn join_ips(ips: &[String]) -> String {
    ips.join("、")
}

// ------------------------------------------------------------------ exit check findings

/// `DNS_BYPASS`.
pub const DNS_BYPASS: &str = "系统 DNS 没有经过轻舟，可能被其他软件接管，域名分流可能失效。";
/// `DNS_PROBE_FAILED`.
pub const DNS_PROBE_FAILED: &str = "暂时无法检测系统 DNS，稍后自动复查。";
/// Prefix of `EXIT_PROBE_FAILED`.
pub const EXIT_PROBE_FAILED_PREFIX: &str = "暂时无法检测出口 IP：";
/// Reason given when a probe answered without a usable address.
pub const NO_VALID_IP: &str = "检测服务没有返回有效 IP";
/// `CHINA_UNREACHABLE`.
pub const CHINA_UNREACHABLE: &str = "国内网站暂时打不开。";
/// `SPLIT_BROKEN`.
pub const SPLIT_BROKEN: &str = "国内网站没有走直连，正在经线路访问。";

/// `EXIT_PROBE_FAILED`.
pub fn exit_probe_failed(reason: &str) -> String {
    format!("{EXIT_PROBE_FAILED_PREFIX}{reason}")
}

/// `DOMAIN_PROBE_FAILED`.
pub fn domain_probe_failed(reason: &str) -> String {
    format!("按域名检测出口 IP 失败：{reason}")
}

/// `DOMAIN_EXIT_MISMATCH`.
pub fn domain_exit_mismatch(domain_ip: &str, exit_ip: &str) -> String {
    format!("按域名访问时出口 IP 是 {domain_ip}，与 {exit_ip} 不同，部分网站可能没有走所选线路。")
}

/// `EXIT_LEAK`.
pub fn exit_leak(ip: &str) -> String {
    format!("海外网站正在用本地真实 IP（{ip}）访问！")
}

/// `EXIT_MISMATCH`: the exit is another line's fixed IP.
pub fn exit_is_other_line(ip: &str) -> String {
    format!("出口 IP 是另一条线路的（{ip}），切换没有生效。")
}

/// `EXIT_VIA_RELAY`.
pub fn exit_via_relay(ip: &str) -> String {
    format!("出口 IP 落在了中转服务器上（{ip}），不是线路的落地 IP。")
}

/// `EXIT_OK`.
pub fn exit_ok(ip: &str) -> String {
    format!("出口 IP 已核对：{ip}")
}

/// `EXIT_MISMATCH` in fixed-IP mode.
pub fn fixed_mismatch(ip: &str, expected: &[String]) -> String {
    format!("出口 IP {ip} 与固定 IP {} 不一致。", join_ips(expected))
}

/// `COLOCATED`: the exit network is the local network.
pub fn colocated(ip: &str) -> String {
    format!("你正在线路出口 IP 所在的网络内，出口 IP 与本地 IP 相同（{ip}）。")
}

/// `EXIT_OK` in follow-domain mode.
pub fn exit_ok_domain(ip: &str) -> String {
    format!("出口 IP 已核对：{ip}（跟随域名）")
}

/// `DDNS_UNVERIFIED`, exit equal to the last confirmed address.
pub fn domain_unverified_same(ip: &str) -> String {
    format!("暂时查不到所跟随域名的解析结果，出口 IP {ip} 与上次确认的 IP 相同。")
}

/// `DDNS_UNVERIFIED`.
pub fn domain_unverified(ip: &str) -> String {
    format!("暂时查不到所跟随域名的解析结果，无法确认出口 IP {ip}。")
}

/// `DDNS_CHANGING`.
pub fn domain_changing(ip: &str, resolved: &[String]) -> String {
    format!(
        "出口 IP {ip} 与所跟随域名的解析结果（{}）暂不一致，可能对方刚换了 IP，稍后自动复查。",
        join_ips(resolved)
    )
}

/// `EXIT_MISMATCH` in follow-domain mode after the grace period.
pub fn domain_mismatch(ip: &str, resolved: &[String]) -> String {
    format!(
        "出口 IP {ip} 与所跟随域名的解析结果（{}）持续不一致。",
        join_ips(resolved)
    )
}

/// `EXIT_LEARNED`: learn mode recorded the exit this round.
pub fn exit_learned(ip: &str) -> String {
    format!("出口 IP 已核对：{ip}（已记为这条线路的出口 IP）")
}

/// `EXIT_IP_CHANGED`.
pub fn exit_ip_changed(previous: &str, ip: &str) -> String {
    format!("出口 IP 变了：{previous} → {ip}。不少线路的出口 IP 本来就会变化，这不算故障。")
}

/// `EXIT_UNVERIFIED`, nothing recorded yet.
pub fn exit_unverified(ip: &str) -> String {
    format!("暂时查不到本机真实 IP，无法确认出口 IP {ip}。")
}

/// `EXIT_UNVERIFIED`, differing from the recorded exit.
pub fn exit_unverified_changed(ip: &str, previous: &str) -> String {
    format!("暂时查不到本机真实 IP，出口 IP {ip} 与上次记录的 {previous} 不同，暂时无法确认。")
}

/// `EXIT_UNREACHABLE` (added by the session).
pub fn exit_unreachable(line_name: &str, minutes: u64) -> String {
    format!(
        "{}已连续 {minutes} 分钟无法访问海外，可以尝试切换到另一条线路。",
        spaced(line_name).trim_start()
    )
}

// ------------------------------------------------------------------ session

/// Message of a new session.
pub const IDLE_HINT: &str = "点击连接，启用国内外自动分流。";
/// Stopping.
pub const STOPPING: &str = "正在断开并恢复普通网络…";
/// Connecting refused: another sing-box holds the network.
pub const FOREIGN_CORE: &str = "检测到另一个 sing-box 正在运行，请先关闭它再连接。";
/// Connecting refused: another VPN holds the network.
pub const OTHER_VPN: &str = "检测到其他 VPN 正在接管网络，请先关闭它再连接。";
/// No line chosen at all.
pub const NO_LINE_CHOSEN: &str = "还没有选择线路，请先在“线路”页导入并选择线路。";
/// Running, first verification pending.
pub const CONNECTED_VERIFYING: &str = "已连接，正在核对出口 IP…";
/// Network change.
pub const NETWORK_CHANGED: &str = "网络发生变化，正在重新核对出口 IP…";
/// Event message of a network change.
pub const NETWORK_CHANGED_EVENT: &str = "网络发生变化，重新核对出口 IP";
/// Configuration check timed out.
pub const CHECK_TIMEOUT: &str = "配置检查超时，请重试。";
/// Core did not become ready in time.
pub const READY_TIMEOUT: &str = "连接启动超时，原因见事件记录。";
/// Core exited during start.
pub const CORE_EXITED_ON_START: &str = "连接刚建立就中断了";
/// Core exited while running.
pub const CORE_EXITED: &str = "连接已中断";
/// Reason passed to the restart schedule on a crash.
pub const CORE_EXITED_UNEXPECTEDLY: &str = "连接意外中断";
/// Restart budget exhausted after crashes.
pub const RESTARTS_EXHAUSTED: &str =
    "连接多次意外中断，已停止自动重连。海外网站正在用真实 IP，请检查后手动重试。";
/// Disconnected.
pub const STOPPED: &str = "已断开，正在使用普通网络。";
/// Disconnected after a forced kill.
pub const STOPPED_FORCED: &str = "连接未能正常关闭，已强制结束，正在使用普通网络。";
/// Event: disconnected.
pub const STOPPED_EVENT: &str = "已断开";
/// Event: forced kill.
pub const STOPPED_FORCED_EVENT: &str = "连接没有响应，已强制关闭";
/// Event: manual reconnect.
pub const RECONNECT_EVENT: &str = "手动重新连接";
/// Reason used when a verification round runs past its safety limit.
pub const VERIFY_TIMEOUT: &str = "核对超时";
/// Reason used when the hot switch steps run out of time.
pub const SWITCH_TIMEOUT: &str = "切换超时";
/// Reason used when the controller answers with something unexpected.
pub const CONTROLLER_UNEXPECTED: &str = "控制接口返回了意外的结果";
/// Suffix of the core-exit event.
pub const REAL_IP_SUFFIX: &str = "；海外网站正在用真实 IP";
/// Fallback explanation when nothing is known.
pub const CORE_FAILED_UNKNOWN: &str = "连接没能建立，原因已写入事件记录。";
/// Event: the chosen line was cleared.
pub const SELECTION_CLEARED_EVENT: &str = "已清除所选线路";
/// Event: the switch target is not in the running configuration, so the switch restarts the core.
pub const SWITCH_NOT_LOADED_EVENT: &str = "目标线路不在当前配置中，改用重启切换";
/// The core kept running although it had to be stopped to switch line or reconnect.
pub const RESTART_STOP_FAILED: &str = "原来的连接未能关闭，无法重新连接。请先断开，再重新连接。";

/// The chosen line lacks parameters or secrets.
pub fn line_incomplete(name: &str) -> String {
    format!("“{name}”尚未配置完整，请先在“线路”页补全。")
}

/// Starting.
pub fn connecting(name: &str) -> String {
    format!("正在连接{}并核对出口 IP，可随时取消。", spaced(name))
}

/// Restarting automatically.
pub fn auto_reconnecting(name: &str) -> String {
    format!("正在自动重连{}…", spaced(name))
}

/// Manual reconnect.
pub fn reconnecting(name: &str) -> String {
    format!("正在重新连接{}…", spaced(name))
}

/// Event: line chosen.
pub fn line_chosen_event(name: &str) -> String {
    format!("选择线路：“{name}”")
}

/// Event: core started.
pub fn core_started_event(name: &str, hot: bool) -> String {
    format!(
        "已连接：“{name}”（{}）",
        if hot { "热切换" } else { "单线路" }
    )
}

/// Event: start failed.
pub fn start_failed_event(explained: &str) -> String {
    format!("连接失败：{explained}")
}

/// Reason passed to the restart schedule when an automatic restart failed.
pub fn restart_failed(explained: &str) -> String {
    format!("重连失败：{explained}")
}

/// Switching, first message.
pub fn switching(name: &str) -> String {
    format!("正在切换到{}…", spaced(name))
}

/// Hot switch in progress.
pub fn switching_hot(name: &str) -> String {
    format!(
        "正在切换到{}…新线路接通后再关闭旧连接，期间不会用真实 IP。",
        spaced(name)
    )
}

/// Restart switch in progress.
pub fn switching_restart(name: &str) -> String {
    format!(
        "正在重新连接以切换到{}，约 2–5 秒可能用真实 IP。",
        spaced(name)
    )
}

/// Event: hot switch done.
pub fn switched_hot_event(from: &str, to: &str, closed: u32) -> String {
    format!("已热切换：“{from}” → “{to}”，关闭旧连接 {closed} 条")
}

/// Event: restart switch.
pub fn switched_restart_event(from: &str, to: &str) -> String {
    format!("重启切换：“{from}” → “{to}”")
}

/// Event: hot switch failed.
pub fn switch_fallback_event(reason: &str) -> String {
    format!("热切换失败，改用重启切换：{reason}")
}

/// Hot switch done, verifying.
pub fn switched(name: &str, closed: u32) -> String {
    format!(
        "已切换到{}，关闭旧连接 {closed} 条，正在核对出口 IP…",
        spaced(name)
    )
}

/// The selector reads back another member.
pub fn selector_still_on(member: &str) -> String {
    format!("选择器仍在 {member}")
}

/// Event: self-heal re-selected the line.
pub fn self_heal_event(name: &str, closed: u32) -> String {
    format!(
        "出口 IP 与所选线路不一致，已重新选择{}并关闭旧连接 {closed} 条",
        spaced(name)
    )
}

/// Event: self-heal failed.
pub fn self_heal_failed_event(reason: &str) -> String {
    format!("重新选择线路失败：{reason}")
}

/// Core exit explanation: what happened, exit code, cause.
pub fn core_exit_explained(what: &str, exit_code: Option<i32>, cause: Option<&str>) -> String {
    let code = exit_code
        .map(|c| format!("（退出码 {c}）"))
        .unwrap_or_default();
    let cause = cause.map(|c| format!("：{c}")).unwrap_or_default();
    format!("{what}{code}{cause}")
}

/// Restart scheduled.
pub fn restart_scheduled(reason: &str, seconds: u64, name: &str) -> String {
    format!(
        "{reason}，海外网站正在用真实 IP。{seconds} 秒后自动重连{}…",
        spaced(name)
    )
}

/// Verified headline.
pub fn verified_headline(name: &str, ip: &str, china_reachable: bool) -> String {
    format!(
        "{}出口 IP 已核对：{ip}。国内网站直连{}。",
        spaced(name).trim_start(),
        if china_reachable {
            "正常"
        } else {
            "暂未确认"
        }
    )
}

/// Event: verified.
pub fn verified_event(ip: &str, name: &str) -> String {
    format!("出口 IP 已核对：{ip}（“{name}”）")
}

/// Event: state change.
pub fn state_event(stage: &str, message: &str) -> String {
    format!("{stage}：{message}")
}

/// Event: alert.
pub fn alert_event(title: &str, message: &str) -> String {
    format!("{title}：{message}")
}

// ------------------------------------------------------------------ alerts

/// Alert title of a danger finding.
pub fn alert_title(code: &str) -> &'static str {
    match code {
        "EXIT_LEAK" => "海外网站正在用你的真实 IP",
        "EXIT_MISMATCH" => "出口 IP 不是所选线路的",
        "EXIT_VIA_RELAY" => "流量停在了中转服务器",
        "DOMAIN_EXIT_MISMATCH" => "部分网站没有走所选线路",
        "EXIT_UNREACHABLE" => "这条线路打不开海外网站",
        _ => "连接异常",
    }
}

/// `EXIT_NOT_CONFIGURED` title.
pub const ALERT_NOT_CONFIGURED_TITLE: &str = "线路尚未配置";

/// `EXIT_NOT_CONFIGURED` message.
pub fn alert_not_configured(name: &str) -> String {
    format!("“{name}”还没有填写服务器信息或密码，请先在“线路”页补全。")
}

/// `CORE_EXITED` title.
pub const ALERT_CORE_EXITED_TITLE: &str = "连接意外中断";

/// `CORE_EXITED` message.
pub fn alert_core_exited(name: &str) -> String {
    format!(
        "海外网站正在用真实 IP，正在自动重连{}。",
        spaced(name).trim_end()
    )
}

/// `CORE_RESTART_EXHAUSTED` after failed restarts: title.
pub const ALERT_RESTART_FAILED_TITLE: &str = "自动重连失败";
/// `CORE_RESTART_EXHAUSTED` after failed restarts: message.
pub const ALERT_RESTART_FAILED: &str = "海外网站正在用真实 IP，请检查网络后手动重试。";
/// `CORE_RESTART_EXHAUSTED` after repeated crashes: title.
pub const ALERT_CRASHES_TITLE: &str = "自动重连失败";
/// `CORE_RESTART_EXHAUSTED` after repeated crashes: message.
pub const ALERT_CRASHES: &str = "已停止自动重连，海外网站正在用真实 IP。";
/// `RECOVERED` title.
pub const ALERT_RECOVERED_TITLE: &str = "出口 IP 已恢复正常";
/// `EXIT_IP_CHANGED` title.
pub const ALERT_IP_CHANGED_TITLE: &str = "出口 IP 变了";

// ------------------------------------------------------------------ failure explanations

/// Short Chinese explanation of a core or system error, without hiding the cause.
pub fn explain_failure(raw: &str) -> String {
    let text = raw.trim();
    if text.is_empty() {
        return CORE_FAILED_UNKNOWN.to_owned();
    }
    let lower = text.to_lowercase();
    if lower.contains("access is denied") || text.contains("拒绝访问") {
        return "后台服务权限不足，无法接管网络。请重新安装轻舟后再试。".to_owned();
    }
    if lower.contains("address already in use")
        || lower.contains("only one usage of each socket address")
    {
        return "端口已被占用，请先关闭其他代理或分流程序。".to_owned();
    }
    if lower.contains("wintun") || lower.contains("create tun") || lower.contains("configure tun") {
        return "虚拟网卡启动失败，可能有其他 VPN 正在占用，或需要重启电脑。".to_owned();
    }
    if lower.contains("certificate")
        && (lower.contains("pin") || lower.contains("public key") || lower.contains("verify"))
    {
        return "线路服务器证书与固定的指纹不一致，已拒绝连接。服务器可能换了证书，或连接被劫持。"
            .to_owned();
    }
    if lower.contains("authentication failed")
        || lower.contains("auth failed")
        || (lower.contains("status code 404") && lower.contains("hysteria"))
    {
        return "线路服务器拒绝了密码，请检查这条线路的密码。".to_owned();
    }
    if lower.contains("decode config")
        || lower.contains("unknown field")
        || lower.contains("parse config")
    {
        return format!("连接配置无法识别：{}", last_line(text));
    }
    if lower.contains("i/o timeout") || lower.contains("deadline exceeded") {
        return format!("连接超时：{}", last_line(text));
    }
    last_line(text)
}

/// The last non-empty line, trimmed, without the core's log prefix (zone, date, time, level, connection tag), cut to
/// 160 UTF-16 code units.
fn last_line(text: &str) -> String {
    let last = text
        .split(['\r', '\n'])
        .rfind(|l| !l.is_empty())
        .unwrap_or(text)
        .trim();
    let message = strip_log_prefix(last);
    let mut units = 0;
    let mut cut = String::new();
    for c in message.chars() {
        units += c.len_utf16();
        if units > 160 {
            cut.push('…');
            return cut;
        }
        cut.push(c);
    }
    cut
}

const LOG_LEVELS: [&str; 7] = ["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL", "PANIC"];

/// The message part of a sing-box log line: drops an optional `+0800 `, `2026-10-06 `, `12:00:00 `, then the level with
/// an optional `[0000]`, then an optional `[id duration]` tag. A line without a level is only trimmed.
pub fn strip_log_prefix(line: &str) -> &str {
    fn digits(s: &str, n: usize) -> Option<&str> {
        let head = s.get(..n)?;
        head.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.get(n..))
            .flatten()
    }
    fn lit<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
        s.strip_prefix(prefix)
    }
    let mut rest = line;
    if let Some(r) = lit(rest, "+")
        .or_else(|| lit(rest, "-"))
        .and_then(|r| digits(r, 4))
        .and_then(|r| lit(r, " "))
    {
        rest = r;
    }
    if let Some(r) = digits(rest, 4)
        .and_then(|r| lit(r, "-"))
        .and_then(|r| digits(r, 2))
        .and_then(|r| lit(r, "-"))
        .and_then(|r| digits(r, 2))
        .and_then(|r| lit(r, " "))
    {
        rest = r;
    }
    if let Some(r) = digits(rest, 2)
        .and_then(|r| lit(r, ":"))
        .and_then(|r| digits(r, 2))
        .and_then(|r| lit(r, ":"))
        .and_then(|r| digits(r, 2))
        .and_then(|r| lit(r, " "))
    {
        rest = r;
    }
    let Some(r) = LOG_LEVELS.iter().find_map(|level| rest.strip_prefix(level)) else {
        return line.trim();
    };
    rest = r;
    if let Some(inner) = rest.strip_prefix('[') {
        let n = inner.bytes().take_while(u8::is_ascii_digit).count();
        if n > 0
            && let Some(r) = inner.get(n..).and_then(|r| r.strip_prefix(']'))
        {
            rest = r;
        }
    }
    rest = rest.trim_start();
    if let Some(inner) = rest.strip_prefix('[')
        && let Some(end) = inner.find(']')
    {
        rest = inner.get(end + 1..).unwrap_or("").trim_start();
    }
    rest.trim_start()
}

// ------------------------------------------------------------------ presentation

/// Hero and tray strings.
pub mod view {
    /// Caution shown while traffic may use the real IP.
    pub const CAUTION: &str = "恢复前请暂停登录、支付等操作。";
    /// Idle chip/title.
    pub const NOT_CONNECTED: &str = "未连接";
    /// Another sing-box runs: chip.
    pub const FOREIGN_CHIP: &str = "已有分流";
    /// Another sing-box runs: title.
    pub const FOREIGN_TITLE: &str = "已有其他分流在运行";
    /// Another sing-box runs: message.
    pub const FOREIGN_MESSAGE: &str =
        "检测到另一个 sing-box 正在运行，请先关闭它（例如旧版轻舟或命令行窗口）。";
    /// Idle without a usable line.
    pub const IDLE_UNCONFIGURED: &str = "海外网站不经过轻舟。请先在“线路”页导入线路。";
    /// Chip while connecting.
    pub const CONNECTING_CHIP: &str = "连接中";
    /// Chip while switching.
    pub const SWITCHING_CHIP: &str = "切换中";
    /// Hot switch message.
    pub const SWITCHING_HOT_MESSAGE: &str =
        "新线路接通后再关闭旧连接；期间海外网站暂停，不会用真实 IP。";
    /// Restart switch message.
    pub const SWITCHING_RESTART_MESSAGE: &str = "正在重新连接，约 2–5 秒可能用真实 IP。";
    /// Chip after a core exit.
    pub const RESTARTING_CHIP: &str = "危险 · 真实 IP 外露";
    /// Title after a core exit.
    pub const RESTARTING_TITLE: &str = "连接已中断";
    /// Stopping chip/title.
    pub const STOPPING: &str = "正在断开";
    /// Danger chip.
    pub const DANGER: &str = "危险";
    /// Failed (not a leak) chip.
    pub const UNFINISHED_CHIP: &str = "未完成";
    /// Failed restart title.
    pub const RESTART_FAILED_TITLE: &str = "自动重连失败";
    /// Failed connect title.
    pub const CONNECT_UNFINISHED: &str = "连接未完成";
    /// Running, verification pending.
    pub const VERIFYING_CHIP: &str = "核对中";
    /// Running with warnings.
    pub const ATTENTION_CHIP: &str = "需要留意";
    /// Running, verified.
    pub const PASSED_CHIP: &str = "核对通过";
    /// Running, verified, colocated.
    pub const PASSED_COLOCATED_CHIP: &str = "核对通过 · 在出口 IP 所在网络内";
    /// Stat labels.
    pub const STAT_LINE: &str = "线路";
    /// Stat label.
    pub const STAT_EXIT_IP: &str = "当前出口 IP";
    /// Stat label.
    pub const STAT_DURATION: &str = "连接时长";
    /// Stat label.
    pub const STAT_CLOSED: &str = "已关闭旧连接";
    /// Stat label.
    pub const STAT_MODE: &str = "切换方式";
    /// Stat value.
    pub const VERIFYING_VALUE: &str = "核对中…";
    /// Mode names.
    pub const MODE_HOT: &str = "热切换";
    /// Mode names.
    pub const MODE_SINGLE: &str = "重启切换";
    /// Empty value.
    pub const DASH: &str = "—";

    /// Idle with a usable chosen line.
    pub fn idle_ready(spaced_name: &str) -> String {
        format!("海外网站不经过轻舟。连接后走{}。", spaced_name.trim_end())
    }

    /// Connecting title.
    pub fn connecting_title(spaced_name: &str) -> String {
        format!("正在连接{}…", spaced_name.trim_end())
    }

    /// Switching title.
    pub fn switching_title(spaced_name: &str) -> String {
        format!("正在切换到{}…", spaced_name.trim_end())
    }

    /// Restarting without a countdown.
    pub fn restarting_now(spaced_name: &str) -> String {
        format!(
            "海外网站正在用你的真实 IP 访问，正在重连{}…",
            spaced_name.trim_end()
        )
    }

    /// Restarting with a countdown.
    pub fn restarting_in(seconds: i64, spaced_name: &str) -> String {
        format!(
            "海外网站正在用你的真实 IP 访问，{seconds} 秒后自动重连{}。",
            spaced_name.trim_end()
        )
    }

    /// Exit time and attempt.
    pub fn danger_meta(clock: &str, attempt: u32) -> String {
        format!("{clock} 退出 · 第 {attempt} 次")
    }

    /// Connected title.
    pub fn connected_title(name: &str) -> String {
        format!("已连接 · {name}")
    }

    /// Verified message.
    pub fn verified_message(spaced_name: &str) -> String {
        format!(
            "海外网站走{}；国内网站与局域网直连。",
            spaced_name.trim_end()
        )
    }

    /// Closed connections stat.
    pub fn closed_count(closed: u32) -> String {
        format!("{closed} 条")
    }

    /// Danger title by finding code.
    pub fn danger_title(code: Option<&str>) -> &'static str {
        match code {
            Some("EXIT_LEAK") => "海外网站正在用你的真实 IP",
            Some("EXIT_UNREACHABLE") => "这条线路打不开海外网站",
            Some("EXIT_VIA_RELAY") => "流量停在了中转服务器",
            Some("DOMAIN_EXIT_MISMATCH") => "部分网站没有走所选线路",
            _ => "出口 IP 不是所选线路的",
        }
    }

    /// Footer while switching.
    pub const FOOTER_SWITCHING: &str = "切换完成后自动核对 · 约 5 秒";
    /// Footer after a core exit without a result.
    pub const FOOTER_RESTARTING: &str = "连接恢复后立即复查";
    /// Footer while waiting for the first result.
    pub const FOOTER_VERIFYING: &str = "正在核对…";
    /// Footer when not connected.
    pub const FOOTER_IDLE: &str = "连接后自动核对 · 每 2 分钟复查";

    /// Footer after a core exit.
    pub fn footer_restarting(clock: &str) -> String {
        format!("上次核对 {clock} · 连接恢复后立即复查")
    }

    /// Footer while running.
    pub fn footer_running(clock: &str, passed: bool) -> String {
        format!(
            "上次核对 {clock} · {}",
            if passed {
                "每 2 分钟自动复查"
            } else {
                "稍后自动复查"
            }
        )
    }

    /// Footnote titles and texts.
    pub const NOTE_RESTART_TITLE: &str = "自动重连沿用当前线路";
    /// Footnote text.
    pub const NOTE_RESTART_NO_OTHER: &str = "也可以先断开，稍后再试。";
    /// Footnote title.
    pub const NOTE_HOT_SWITCHING_TITLE: &str = "切换期间不会用真实 IP";
    /// Footnote text.
    pub const NOTE_HOT_SWITCHING: &str = "新线路就绪前，海外网站暂停。";
    /// Footnote title.
    pub const NOTE_RESTART_SWITCHING_TITLE: &str = "重启切换中";
    /// Footnote text.
    pub const NOTE_RESTART_SWITCHING: &str = "重新连接期间，约 2–5 秒可能用真实 IP。";
    /// Footnote title.
    pub const NOTE_NO_LINES_TITLE: &str = "还没有可用的线路";
    /// Footnote text.
    pub const NOTE_NO_LINES: &str = "在“线路”页导入后即可选择。";
    /// Footnote title.
    pub const NOTE_CHOSEN_INCOMPLETE_TITLE: &str = "所选线路尚未配置完整";
    /// Footnote text.
    pub const NOTE_CHOSEN_INCOMPLETE: &str = "在“线路”页补全后即可连接。";
    /// Footnote title.
    pub const NOTE_MODE_CHANGED_TITLE: &str = "切换方式已更改";
    /// Footnote text.
    pub const NOTE_MODE_CHANGED: &str = "重新连接后生效。";
    /// Footnote title.
    pub const NOTE_SINGLE_TITLE: &str = "重启切换";
    /// Footnote text.
    pub const NOTE_SINGLE: &str = "切换时会重新连接，期间约 2–5 秒可能用真实 IP。";
    /// Footnote title.
    pub const NOTE_HOT_TITLE: &str = "热切换 · 不经过真实 IP";
    /// Footnote text.
    pub const NOTE_HOT: &str = "先接通新线路，再断开旧连接。";

    /// Footnote text after a core exit when another line is usable.
    pub fn note_restart_other(spaced_name: &str) -> String {
        format!("也可立即改用{}。", spaced_name.trim_end())
    }

    /// Navigation tags.
    pub const NAV_CONNECTED: &str = "已连接";
    /// Navigation tag.
    pub const NAV_ATTENTION: &str = "留意";
    /// Navigation tag.
    pub const NAV_STOPPING: &str = "断开中";

    /// Danger strip after a core exit.
    pub const STRIP_RESTARTING: &str = "连接意外中断 · 海外网站正在用真实 IP";
    /// Danger strip after failed restarts.
    pub const STRIP_RESTART_FAILED: &str = "自动重连失败 · 海外网站正在用真实 IP";

    /// Danger strip of a verification finding.
    pub fn strip_finding(title: &str) -> String {
        format!("{title} · 请回到连接页处理")
    }

    /// Tray status when verified.
    pub fn tray_connected(name: &str, ip: &str) -> String {
        format!("已连接 · {name} · {ip}")
    }

    /// Tray status in danger.
    pub fn tray_danger(title: &str) -> String {
        format!("危险 · {title}")
    }

    /// Tray sub line with a result.
    pub fn tray_sub_verified(clock: &str, duration: &str) -> String {
        format!("上次核对 {clock} · 连接时长 {duration}")
    }

    /// Tray sub line without a result.
    pub fn tray_sub(duration: &str) -> String {
        format!("连接时长 {duration}")
    }

    /// Tooltip line about direct programs.
    pub fn tray_direct_programs(count: u32) -> String {
        format!("\n{count} 个程序直连（真实 IP）")
    }

    /// Tooltip prefix.
    pub fn tray_tooltip(status: &str) -> String {
        format!("轻舟 · {status}")
    }

    /// Tray menu entries.
    pub const TRAY_CONNECT: &str = "连接网络";
    /// Tray menu entry.
    pub const TRAY_CANCEL: &str = "取消连接";
    /// Tray menu entry.
    pub const TRAY_STOPPING: &str = "正在断开…";
    /// Tray menu entry.
    pub const TRAY_DISCONNECT: &str = "断开连接";
    /// Tray line value when unconfigured.
    pub const TRAY_UNCONFIGURED: &str = "未配置";
}

/// Line cards.
pub mod card {
    /// Descriptor of an incomplete line.
    pub const INCOMPLETE: &str = "尚未填写完整";
    /// Expected label when unconfigured.
    pub const UNCONFIGURED_LABEL: &str = "未配置";
    /// Expected value when unconfigured.
    pub const UNCONFIGURED_VALUE: &str = "去补全";
    /// Expected label, fixed IP.
    pub const FIXED_LABEL: &str = "固定 IP";
    /// Expected label, follow domain.
    pub const DOMAIN_LABEL: &str = "跟随域名";
    /// Expected label, learn.
    pub const LEARN_LABEL: &str = "已见过的出口 IP";
    /// Follow domain without a confirmed address.
    pub const DOMAIN_PENDING: &str = "待确认";
    /// Learn without a recorded address.
    pub const LEARN_PENDING: &str = "待记录";
    /// Tags.
    pub const TAG_OLD: &str = "旧线路";
    /// Tag.
    pub const TAG_SWITCHING: &str = "切换中";
    /// Tag.
    pub const TAG_RECONNECTING: &str = "正在重连";
    /// Tag.
    pub const TAG_CURRENT: &str = "当前";
    /// Tag.
    pub const TAG_WILL_USE: &str = "将使用";

    /// Countdown tag.
    pub fn tag_reconnect_in(seconds: i64) -> String {
        format!("{seconds} 秒后重连")
    }

    /// Default descriptor of a complete line.
    pub fn default_descriptor(label: &str) -> String {
        format!("核对方式：{label}")
    }
}

/// Verification checklist.
pub mod checks {
    /// Row title.
    pub const DNS: &str = "系统 DNS 经过轻舟";
    /// Row title.
    pub const EXIT: &str = "出口 IP";
    /// Row title.
    pub const DOMAIN: &str = "按域名访问（chatgpt.com）出口 IP 一致";
    /// Row title.
    pub const CHINA: &str = "国内网站直连";
    /// Row title, follow domain.
    pub const EXPECTED_DOMAIN: &str = "与域名解析结果一致";
    /// Row title, learn.
    pub const EXPECTED_LEARN: &str = "与已见过的出口 IP一致";

    /// Row title, fixed IP.
    pub fn expected_fixed(name: &str) -> String {
        format!("与“{name}”一致")
    }

    /// Details.
    pub const DIRECT_UNAFFECTED: &str = "直连不受影响";
    /// Detail.
    pub const REAL_IP_OUT: &str = "海外网站正在用真实 IP";
    /// Detail.
    pub const CORE_NOT_RUNNING: &str = "连接未建立";
    /// Detail.
    pub const VERIFYING: &str = "核对中…";
    /// Detail.
    pub const WAITING: &str = "等待";
    /// Detail.
    pub const DNS_OK: &str = "已接管";
    /// Detail.
    pub const DNS_TAKEN: &str = "可能被其他软件接管";
    /// Detail.
    pub const UNABLE: &str = "暂时无法检测";
    /// Detail.
    pub const SAME: &str = "一致";
    /// Detail.
    pub const DOMAIN_CHANGING: &str = "域名指向的 IP 可能刚变化";
    /// Detail.
    pub const DOMAIN_UNVERIFIED: &str = "暂时查不到域名解析";
    /// Detail.
    pub const EXIT_UNVERIFIED: &str = "暂时无法确认";
    /// Detail.
    pub const LEARNED: &str = "已记录";
    /// Detail.
    pub const SPLIT_BROKEN: &str = "国内网站经线路访问";
    /// Detail.
    pub const CHINA_DOWN: &str = "暂时打不开";
    /// Detail.
    pub const REACHABLE: &str = "可访问";
    /// Expected value of learn mode without a record.
    pub const LEARN_EXPECTED_NONE: &str = "所选线路的出口 IP";

    /// Leak detail.
    pub fn real_ip(masked: &str) -> String {
        format!("{masked} 为真实 IP")
    }

    /// Domain mismatch detail.
    pub fn domain_differs(ip: &str) -> String {
        format!("不一致：{ip}")
    }

    /// Expected detail.
    pub fn should_be(value: &str) -> String {
        format!("应为 {value}")
    }

    /// Changed exit detail.
    pub fn changed_to(ip: &str) -> String {
        format!("已变为 {ip}")
    }

    /// Local IP detail.
    pub fn local_ip(masked: &str) -> String {
        format!("本地 IP {masked}")
    }

    /// Summary tags.
    pub const NOT_STARTED: &str = "未开始";

    /// Summary while running.
    pub fn summary_running(pass: usize, total: usize) -> String {
        format!("核对中 {pass} / {total}")
    }

    /// Summary with failures.
    pub fn summary_failed(count: usize) -> String {
        format!("{count} 项异常")
    }

    /// Summary with warnings.
    pub fn summary_warned(count: usize) -> String {
        format!("{count} 项需留意")
    }

    /// Summary passed.
    pub fn summary_passed(pass: usize, total: usize) -> String {
        format!("{pass} / {total} 通过")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spacing_follows_latin_edges() {
        assert_eq!(spaced("Line A"), "“Line A”");
        assert_eq!(spaced("线路 B"), "“线路 B”");
    }

    #[test]
    fn masking_keeps_two_octets() {
        assert_eq!(mask_ip("198.51.100.7"), "198.51.x.x");
    }

    #[test]
    fn log_prefix_is_dropped() {
        assert_eq!(
            strip_log_prefix(
                "+0800 2026-10-06 00:40:01 FATAL[0000] start service: configure tun interface: x"
            ),
            "start service: configure tun interface: x"
        );
        assert_eq!(
            strip_log_prefix("FATAL decode config at stdin: y"),
            "decode config at stdin: y"
        );
        assert_eq!(
            strip_log_prefix("INFO[0001] [123 5ms] inbound/tun: z"),
            "inbound/tun: z"
        );
        assert_eq!(strip_log_prefix("ERROR [unclosed tag"), "[unclosed tag");
        assert_eq!(strip_log_prefix("  plain text  "), "plain text");
        assert_eq!(
            strip_log_prefix("12:00:00 warn lower case"),
            "12:00:00 warn lower case"
        );
    }

    #[test]
    fn failure_explanations() {
        assert_eq!(explain_failure(""), CORE_FAILED_UNKNOWN);
        assert!(
            explain_failure("FATAL decode config at stdin: unknown field \"bogus\"")
                .starts_with("连接配置无法识别：")
        );
        assert_eq!(
            explain_failure("line one\nAccess is denied.\n"),
            "后台服务权限不足，无法接管网络。请重新安装轻舟后再试。"
        );
        assert_eq!(explain_failure("first\n\n  last  \n"), "last");
        let long = "x".repeat(200);
        assert_eq!(explain_failure(&long).chars().count(), 161);
    }
}
