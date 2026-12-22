/**
 * Sample answers for line parameters, secret fingerprints, routing suggestions and the self-test,
 * shaped like the service's. Text here stands for what the service writes.
 */
import type { LineParam, LineParamKey, LineParams, LineSummary, SecretSlotName, SecretSlotState, SelfTestCheck, SelfTestItem, SelfTestReport } from '@proto';

/** Parameters and secret slots each protocol has in the samples. */
const KEYS: Record<string, { keys: LineParamKey[]; secrets: SecretSlotName[] }> = {
  shadowsocks: { keys: ['server', 'port', 'method'], secrets: ['password'] },
  shadowtls: { keys: ['server', 'port', 'method', 'handshake_server', 'fingerprint'], secrets: ['password', 'shadowtls_password'] },
  trojan: { keys: ['server', 'port', 'server_name', 'alpn', 'fingerprint', 'cert_check', 'cert_pins', 'path', 'host_header'], secrets: ['password'] },
  anytls: { keys: ['server', 'port', 'server_name', 'alpn', 'fingerprint', 'cert_check', 'cert_pins'], secrets: ['password'] },
  vless: { keys: ['server', 'port', 'server_name', 'fingerprint', 'reality_public_key', 'reality_short_id', 'service_name'], secrets: ['uuid'] },
  vmess: { keys: ['server', 'port', 'server_name', 'cert_check', 'path', 'host_header'], secrets: ['uuid'] },
  hysteria2: { keys: ['server', 'port', 'server_name', 'cert_check', 'port_hopping', 'hop_interval', 'obfs'], secrets: ['password', 'obfs_password'] },
  tuic: { keys: ['server', 'port', 'server_name', 'alpn', 'cert_check'], secrets: ['uuid', 'password'] },
  wireguard: { keys: ['server', 'port', 'peer_public_key', 'local_address', 'mtu', 'keepalive'], secrets: ['private_key', 'pre_shared_key'] },
  openvpn: { keys: ['server', 'port', 'username', 'server_name'], secrets: ['password', 'client_key', 'control_key'] },
};

const SAMPLE_VALUES: Partial<Record<LineParamKey, string>> = {
  method: '2022-blake3-aes-128-gcm',
  alpn: 'h2, http/1.1',
  fingerprint: 'chrome',
  cert_pins: '',
  reality_public_key: 'example-reality-public-key',
  reality_short_id: '0123abcd',
  path: '',
  host_header: '',
  service_name: '',
  port_hopping: '',
  hop_interval: '',
  obfs: '',
  handshake_server: 'www.example.com',
  peer_public_key: 'example-peer-public-key',
  local_address: '10.0.0.2/32',
  mtu: '1408',
  keepalive: '25',
  username: '',
};

export const SUBSCRIPTION_LOCKED = '这条线路来自订阅，参数以订阅为准；要改请在订阅里改。';

/** The parameters of a sample line, as `get_line_params` answers. */
export function sampleLineParams(line: LineSummary): LineParams {
  const spec = KEYS[line.kind] ?? { keys: ['server', 'port'], secrets: ['password'] };
  const at = line.server.lastIndexOf(':');
  const host = at > 0 ? line.server.slice(0, at) : line.server;
  const port = at > 0 ? line.server.slice(at + 1) : '443';
  const params: LineParam[] = spec.keys.map((key) => ({
    key,
    value:
      key === 'server'
        ? host
        : key === 'port'
          ? port
          : key === 'server_name'
            ? 'www.example.com'
            : key === 'cert_check'
              ? line.insecure_tls
                ? 'insecure'
                : 'system'
              : (SAMPLE_VALUES[key] ?? ''),
  }));
  const waiting = line.unusable_reason === 'missing_login';
  const secrets: SecretSlotState[] = spec.secrets.map((slot) => ({
    slot,
    set: line.has_secret && !(waiting && slot === 'password') && slot !== 'pre_shared_key' && slot !== 'obfs_password',
  }));
  const editable = line.source.type === 'manual';
  return { line_id: line.id, protocol: line.kind, editable, locked_reason: editable ? null : SUBSCRIPTION_LOCKED, params, secrets };
}

/** Eight lowercase hex digits derived from the text (a stand-in for the SHA-256 prefix). */
export function sampleFingerprint(text: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, '0');
}

/** A stand-in WireGuard public key: 43 base64 characters and "=". */
export function samplePublicKey(seed: string): string {
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let out = '';
  let h = Number.parseInt(sampleFingerprint(seed), 16);
  for (let i = 0; i < 43; i++) {
    h = Math.imul(h ^ (h >>> 13), 0x5bd1e995) >>> 0;
    out += abc[h % 64];
  }
  return `${out}=`;
}

/**
 * The self-test report the samples give, in the service's own words (crates/qz-service/src/text.rs,
 * the SELF_TEST texts). Passing: everything passes and the VPN check cannot decide (skipped).
 * `failing` adds a changed core file, another core and another VPN.
 */
export function sampleSelfTest(startedAt: number, finishedAt: number, failing: boolean, connected = false): SelfTestReport {
  type Bare = Omit<SelfTestItem, 'name'>;
  const items: Bare[] = [
    { check: 'install_dir', outcome: 'passed', summary: '安装位置只有管理员能修改，安装的文件齐全。', details: [] },
    failing
      ? { check: 'core_file', outcome: 'failed', summary: '网络核心文件不见了或被改动过。', details: [] }
      : { check: 'core_file', outcome: 'passed', summary: '网络核心文件与后台服务启动时记下的一致。', details: [] },
    { check: 'core_version', outcome: 'passed', summary: '网络核心能正常报出版本：1.14.2', details: [] },
    // One configuration check per line and mode: one line here, sixteen when failing (two refused).
    ...configChecks(failing ? 16 : 1, failing),
    connected
      ? { check: 'core_tamper', outcome: 'skipped', summary: '正在连接或已连接，这一项留到断开后再查。', details: [] }
      : { check: 'core_tamper', outcome: 'passed', summary: '网络核心文件对不上时，后台服务会拒绝启动它。', details: [] },
    connected
      ? { check: 'core_trial_run', outcome: 'skipped', summary: '正在连接或已连接，试运行网络核心会打断连接，这一项跳过。', details: [] }
      : {
          check: 'core_trial_run',
          outcome: 'passed',
          summary: '网络核心试运行两轮都正常：控制接口能通、能切换、能关闭连接、能正常停止。',
          details: ['第 1 轮：正常停止', '第 2 轮：正常停止'],
        },
    { check: 'rule_sets', outcome: 'passed', summary: '国内网站名单的两个文件都在，格式正确。', details: [] },
    { check: 'data_dir', outcome: 'passed', summary: '数据目录可以写入，数据文件都读得出。', details: [] },
    failing
      ? { check: 'foreign_core', outcome: 'failed', summary: '另有一个网络核心（sing-box）正在运行，连接时会冲突。', details: [] }
      : { check: 'foreign_core', outcome: 'passed', summary: '没有发现其他网络核心在运行。', details: [] },
    failing
      ? // The detail is the adapter's name, as the service reports it.
        { check: 'other_vpn', outcome: 'failed', summary: '另一个 VPN 正在接管网络，连接前需要先关掉它。', details: ['Example VPN Adapter'] }
      : { check: 'other_vpn', outcome: 'skipped', summary: '无法判断是否有其他 VPN 在运行。', details: [] },
    failing
      ? // Only for reference: an unreachable probe makes this item skipped, never failed.
        { check: 'connectivity', outcome: 'skipped', summary: '有 HTTPS 检测没有连通，可能只是当前网络的原因，仅供参考。', details: ['https://www.example.org/：没有连通（连接超时）'] }
      : { check: 'connectivity', outcome: 'passed', summary: '几个 HTTPS 检测都连通了。', details: ['https://www.example.com/：已连通'] },
    { check: 'access', outcome: 'passed', summary: '轻舟由一个 Windows 账户管理，其他账户只能查看连接状态。', details: [] },
  ];
  items.push({ check: 'programs', outcome: 'passed', summary: '已列出检测到的向日葵和直连名单里的程序。', details: ['向日葵：没有检测到', '直连程序：example-remote.exe'] });
  items.push({ check: 'core_crash', outcome: 'passed', summary: '网络核心意外退出时，后台服务能及时发现。', details: [] });
  const all: Bare[] = items;
  // Every item carries the service's display name (SelfTestCheck::name in crates/qz-proto).
  const named: SelfTestItem[] = all.map((i) => ({ ...i, name: SAMPLE_CHECK_NAMES[i.check] }));
  const report: SelfTestReport = { started_at: startedAt, finished_at: finishedAt, items: named, passed: named.every((i) => i.outcome !== 'failed') };
  // A newer service also says which system it ran on and who ran it.
  return failing ? { ...report, os_version: 'Windows 10.0.26100', run_as: 'service' } : report;
}

/** The service's names for the checks, as SelfTestCheck::name in crates/qz-proto/src/selftest.rs. */
export const SAMPLE_CHECK_NAMES: Record<SelfTestCheck, string> = {
  install_dir: '安装目录',
  core_file: '核心文件',
  core_tamper: '核心文件防替换',
  core_version: '核心版本',
  config: '配置检查',
  rule_sets: '国内网站名单',
  data_dir: '数据目录',
  foreign_core: '其他代理核心',
  other_vpn: '其他 VPN',
  access: '管理权限',
  programs: '直连程序',
  core_trial_run: '核心试运行',
  core_crash: '核心意外退出识别',
  connectivity: '网络连通',
  service: '后台服务',
};

/**
 * Configuration checks, one per line and mode, in the service's words (self_test_config_line_ok /
 * _bad in crates/qz-service/src/text.rs; the modes as self_test_mode names them).
 */
function configChecks(lines: number, failing: boolean): Array<Omit<SelfTestItem, 'name'>> {
  const out: Array<Omit<SelfTestItem, 'name'>> = [];
  for (let n = 1; n <= lines; n++) {
    for (const mode of ['无缝切换', '重启切换']) {
      const bad = failing && ((n === 5 && mode === '重启切换') || (n === 12 && mode === '无缝切换'));
      out.push({
        check: 'config',
        outcome: bad ? 'failed' : 'passed',
        summary: bad ? `线路“示例线路 ${n}”（${mode}）的配置没有通过网络核心的检查。` : `线路“示例线路 ${n}”（${mode}）的配置通过了网络核心的检查。`,
        details: [],
      });
    }
  }
  return out;
}

/** Programs the samples suggest adding to the direct list (neutral names). */
export const SAMPLE_ASSIST_PROGRAMS = ['example-assist.exe', 'example-assist-service.exe'];
/** All of that software's programs (some may not be installed or running). */
export const SAMPLE_ASSIST_CATALOG = [...SAMPLE_ASSIST_PROGRAMS, 'example-assist-host.exe'];
