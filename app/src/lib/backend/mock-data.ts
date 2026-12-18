/**
 * Sample data for the mock backend, in protocol shape. Neutral names and documentation-only
 * addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) only.
 */
import type {
  ActivityEntry,
  ActivityKind,
  AppInfo,
  CoreLogLine,
  Level,
  LineList,
  LineSummary,
  PreferencesView,
  Routing,
  StatusSnapshot,
} from '@proto';

export const SAMPLE_SUBSCRIPTION = 'sub-1';
export const SAMPLE_EXIT_IP = '203.0.113.24';
export const SAMPLE_EXIT_IP_NEW = '203.0.113.88';
/** The machine's real address as the service sends it: already masked. */
export const SAMPLE_REAL_IP_MASKED = '198.51.x.x';
export const SAMPLE_OTHER_IP = '198.51.100.7';

function line(partial: Partial<LineSummary> & Pick<LineSummary, 'id' | 'name' | 'kind' | 'server'>): LineSummary {
  return {
    transport: null,
    source: { type: 'subscription', subscription_id: SAMPLE_SUBSCRIPTION },
    pinned: false,
    usable: true,
    unusable_reason: null,
    has_secret: true,
    insecure_tls: false,
    verification: { mode: { type: 'learn' }, via_relay: false, remembered_exit: null, remembered_at: null },
    last_check: null,
    ...partial,
  };
}

export function sampleLines(now: number): LineList {
  return {
    revision: 7,
    selected: 'l-tokyo-1',
    subscriptions: [
      {
        id: SAMPLE_SUBSCRIPTION,
        name: '示例订阅',
        host: 'sub.example.com',
        line_count: 4,
        updated_at: now - 3 * 3600_000,
        updating: false,
        last_error: null,
      },
    ],
    lines: [
      line({ id: 'l-tokyo-1', name: '东京 01', kind: 'hysteria2', server: '203.0.113.10:443', pinned: true,
        verification: { mode: { type: 'learn' }, via_relay: false, remembered_exit: SAMPLE_EXIT_IP, remembered_at: now - 86_400_000 },
        last_check: { at: now - 2 * 60_000, verdict: 'ok', worst: null, exit_ip: SAMPLE_EXIT_IP } }),
      line({ id: 'l-tokyo-2', name: '东京 02', kind: 'trojan', server: '203.0.113.11:443', pinned: true }),
      line({ id: 'l-sg-1', name: '新加坡 01', kind: 'vless', transport: 'reality', server: '203.0.113.12:443',
        verification: { mode: { type: 'follow_domain', domain: 'home.example.com', grace_minutes: 10 }, via_relay: false, remembered_exit: '198.51.100.40', remembered_at: now - 3 * 86_400_000 },
        last_check: { at: now - 3 * 86_400_000, verdict: 'warning', worst: 'ddns_changing', exit_ip: '198.51.100.40' } }),
      line({ id: 'l-hk-3', name: '香港 03', kind: 'tuic', server: '203.0.113.13:443', insecure_tls: true, source: { type: 'manual' } }),
      line({
        id: 'l-a',
        name: '线路 A',
        kind: 'shadowsocks',
        server: '198.51.100.20:8388',
        source: { type: 'manual' },
        pinned: true,
        verification: { mode: { type: 'fixed', exits: ['198.51.100.20'] }, via_relay: false, remembered_exit: null, remembered_at: null },
      }),
      line({
        id: 'l-b',
        name: '线路 B',
        kind: 'wireguard',
        server: '198.51.100.21:51820',
        source: { type: 'manual' },
        usable: false,
        unusable_reason: 'missing_secret',
        has_secret: false,
      }),
      line({ id: 'l-wg', name: '家用 WG', kind: 'wireguard', server: '198.51.100.30:51820', source: { type: 'manual' } }),
    ],
  };
}

export function emptyLines(): LineList {
  return { revision: 1, selected: null, lines: [], subscriptions: [] };
}

export function idleStatus(selected: string | null, now: number): StatusSnapshot {
  return {
    stage: 'idle',
    health: 'gray',
    selected_line: selected,
    active_line: null,
    previous_line: null,
    connected_since: null,
    checking: false,
    switch_mode: 'seamless',
    loaded_switch_mode: null,
    switching_seamless: false,
    last_switch_closed: null,
    verification: null,
    restart: null,
    line_retry: null,
    failure: null,
    failure_detail: null,
    foreign_core: false,
    direct_program_count: 1,
    notices: [],
    updated_at: now,
  };
}

export function sampleRouting(): Routing {
  return {
    revision: 3,
    direct_programs: ['example-remote.exe'],
    program_lines: [{ program: 'example-game.exe', line_id: 'l-tokyo-1' }],
    unchecked_programs: [],
    // No program is cut off by an unusable line in this sample.
    program_line_states: [],
  };
}

export const SAMPLE_RUNNING_PROGRAMS = [
  'example-browser.exe',
  'example-editor.exe',
  'example-game.exe',
  'example-meeting.exe',
  'example-remote.exe',
  'example-sync.exe',
];

export function samplePreferences(): PreferencesView {
  return {
    revision: 5,
    preferences: {
      theme: 'system',
      close_to_tray: true,
      launch_at_login: false,
      connect_on_launch: false,
      switch_mode: 'seamless',
      hide_after_connect: false,
    },
    troubleshoot_until: null,
  };
}

export function sampleAppInfo(now: number): AppInfo {
  return { service_version: '0.1.0', sing_box_version: '1.14.2', rules_updated_at: now - 20 * 3600_000 };
}

/** Activity entries as the service writes them: newest last here, sequence numbers increasing. */
export function sampleActivity(now: number): ActivityEntry[] {
  const rows: Array<[number, ActivityKind, Level, string]> = [
    [26 * 60, 'app_started', 'info', '后台服务已启动'],
    [26 * 60 - 1, 'connected', 'ok', '已连接“线路 A”'],
    [25 * 60, 'disconnected', 'info', '已断开'],
    [180, 'subscription_updated', 'info', '订阅“示例订阅”已更新：新增 0 条，更新 4 条，移除 0 条'],
    [95, 'connected', 'ok', '已连接“东京 01”'],
    [94, 'check_passed', 'ok', `线路检查全部正常，出口 IP ${SAMPLE_EXIT_IP}`],
    [60, 'line_switched', 'info', '已热切换：“东京 01” → “东京 02”，关闭旧连接 12 条'],
    [58, 'check_warning', 'warn', '线路检查：网址解析可能被别的软件绕开了'],
    [40, 'line_switched', 'info', '已热切换：“东京 02” → “东京 01”，关闭旧连接 8 条'],
    [31, 'core_stopped', 'danger', '连接意外中断'],
    [30, 'reconnected', 'ok', '已重新连接“东京 01”'],
    [12, 'ports_exhausted', 'warn', '系统的 TCP 端口用完了，占用最多的是 example-sync.exe'],
    [2, 'check_passed', 'ok', `线路检查全部正常，出口 IP ${SAMPLE_EXIT_IP}`],
  ];
  return rows.map(([minutesAgo, kind, level, message], i) => ({ seq: i + 1, at: now - minutesAgo * 60_000, kind, level, message }));
}

type Conn = Pick<NonNullable<CoreLogLine['connection']>, 'route' | 'target' | 'reason' | 'error'> & { useLine: boolean };

const CONNECTIONS: Conn[] = [
  { route: 'line', target: 'www.example.com:443', reason: '海外网站', error: null, useLine: true },
  { route: 'direct', target: 'news.example.cn:443', reason: '国内网站', error: null, useLine: false },
  { route: 'line', target: '198.51.100.23:443', reason: '其他海外地址', error: null, useLine: true },
  { route: 'direct', target: '192.0.2.15:445', reason: '局域网', error: null, useLine: false },
  { route: 'direct', target: 'remote.example.net:443', reason: '直连程序', error: null, useLine: false },
  { route: 'line', target: 'api.example.org:443', reason: '海外网站', error: null, useLine: true },
  { route: 'direct', target: '203.0.113.60:443', reason: '国内 IP', error: null, useLine: false },
  { route: 'error', target: 'cdn.example.io:443', reason: '海外网站', error: '连接超时', useLine: true },
  { route: 'line', target: 'game.example.com:27015', reason: '指定线路的程序', error: null, useLine: true },
  { route: 'direct', target: 'video.example.cn:443', reason: '国内网站', error: null, useLine: false },
];

export function coreLogLine(seq: number, at: number, lineId: string | null): CoreLogLine {
  if (seq % 11 === 0) {
    return { seq, at, level: 'info', text: 'router: updated default interface', connection: null };
  }
  const c = CONNECTIONS[seq % CONNECTIONS.length]!;
  return {
    seq,
    at,
    level: c.route === 'error' ? 'error' : 'info',
    text: `${c.route} ${c.target}`,
    connection: { route: c.route, line_id: c.useLine ? lineId : null, target: c.target, reason: c.reason, error: c.error },
  };
}

export function sampleCoreLog(now: number, lineId: string | null): CoreLogLine[] {
  return Array.from({ length: 24 }, (_, i) => coreLogLine(i + 1, now - (24 - i) * 7_000, lineId));
}

/** Text that recognizes into importable entries only. */
export const SAMPLE_IMPORT_CLEAN = [
  'trojan://secret@203.0.113.30:443?sni=example.com#%E5%A4%A7%E9%98%AA%2001',
  'hysteria2://secret@203.0.113.31:443?sni=example.com#%E5%A4%A7%E9%98%AA%2002',
  'ss://YWVzLTI1Ni1nY206c2VjcmV0@198.51.100.30:8388#%E4%BC%A6%E6%95%A6%2001',
].join('\n');

/** Qingzhou's own line text: lines with their settings (exit IP check, relay, star). */
export const SAMPLE_IMPORT_OWN = JSON.stringify({
  format: 'qingzhou-lines',
  version: 1,
  lines: [
    {
      link: 'trojan://secret@203.0.113.33:443?sni=example.com#x',
      name: '家里中转',
      verification: { type: 'follow_domain', domain: 'home.example.net' },
      grace_minutes: 15,
      via_relay: true,
      pinned: true,
    },
    { link: 'ss://YWVzLTI1Ni1nY206c2VjcmV0@198.51.100.33:8388#y', name: '办公', verification: { type: 'fixed', exits: ['198.51.100.7', '203.0.113.0/24'] } },
    { link: 'hysteria2://secret@203.0.113.34:443?sni=example.com#z', name: '备用' },
  ],
});

/** Lines rejected for different reasons, each with the service's own sentence. */
export const SAMPLE_IMPORT_REJECTS = [
  'trojan://secret@203.0.113.37:443?sni=example.com#%E5%A4%A7%E9%98%AA%2004',
  'ssr://c2VydmVy#%E6%97%A7%E7%BA%BF%E8%B7%AF',
  'trojan://secret@127.0.0.1:443#%E6%9C%AC%E6%9C%BA',
  'vless://00000000-0000-4000-8000-000000000000@203.0.113.38:443?security=none#%E6%98%8E%E6%96%87',
  'foo://example',
  'qingzhou-sample-unrecognised',
].join('\n');

/** A line whose fingerprint and ALPN the service replaces (two separate notes). */
export const SAMPLE_IMPORT_REPLACED = 'trojan://secret@203.0.113.36:443?sni=example.com&fp=netscape&alpn=spdy%2Fx#%E5%A4%A7%E9%98%AA%2003';

/** Text that mixes importable, warned and rejected entries. */
export const SAMPLE_IMPORT_MIXED = [
  'trojan://secret@203.0.113.32:443?sni=example.com#%E9%A6%96%E5%B0%94%2001',
  'vless://uuid@203.0.113.33:443?security=reality#%E9%A6%96%E5%B0%94%2002',
  'hysteria2://secret@203.0.113.34:443?insecure=1#%E9%A6%96%E5%B0%94%2003',
  'ssr://dW5zdXBwb3J0ZWQ#%E6%97%A7%E7%BA%BF%E8%B7%AF',
  'trojan://secret@localhost:443#%E6%9C%AC%E6%9C%BA%E6%B5%8B%E8%AF%95',
  // One entry far longer than any real link: skipped as too large.
  `vless://${'a'.repeat(5000)}@203.0.113.35:443#%E8%BF%87%E5%A4%A7%E7%9A%84%E4%B8%80%E6%9D%A1`,
].join('\n');
