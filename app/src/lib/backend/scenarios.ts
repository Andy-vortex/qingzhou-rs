/**
 * Named states the mock backend can jump to, in protocol shape. Used by the development state
 * panel, by URL parameters (?state=…) for screenshots, and by tests.
 */
import type { AccessInfo, Finding, FindingCode, LineList, StatusSnapshot, Verdict, Verification } from '@proto';
import type { LinkState, ServiceProbe } from './types';
import {
  SAMPLE_EXIT_IP,
  SAMPLE_EXIT_IP_NEW,
  SAMPLE_OTHER_IP,
  SAMPLE_REAL_IP_MASKED,
  emptyLines,
  idleStatus,
  sampleLines,
} from './mock-data';
import type { ScenarioId } from './scenario-ids';
export { SCENARIO_IDS, SCENARIO_LABELS, SCENARIO_PAGE, isScenarioId, type ScenarioId } from './scenario-ids';

/** Mock behaviours a scenario switches on. */
export interface MockFlags {
  timeout?: boolean;
  routingConflict?: boolean;
  legacyRunning?: boolean;
  /** The interface runs as administrator (qz_shell_info). */
  elevated?: boolean;
  /** Opened with another administrator account's credentials (shell info other_account). */
  otherAccount?: boolean;
  /** The shell reports the main window hidden in the tray at start-up (qz_shell_info.window_visible). */
  windowHidden?: boolean;
  /** The shell refuses to change "start at sign-in" (save_failed with its sentence). */
  autostartRefused?: boolean;
  /** Changing "start at sign-in" reads back the old value (something else keeps it). */
  autostartStuck?: boolean;
  /** One of Sunflower's programs is already on the direct list (nothing detected). */
  assistPartlyListed?: boolean;
  /** get_routing_suggestions offers the remote-assistance programs. */
  suggestAssist?: boolean;
  /** Some routing names have an unchecked location. */
  uncheckedPrograms?: boolean;
  /** The self-test finds problems. */
  selfTestFails?: boolean;
  /** A program is told to use a line that cannot be used (PROGRAM_BLOCKED). */
  programBlocked?: boolean;
  /** The shell cannot find the user guide. */
  guideMissing?: boolean;
  /** The backup file the dialog returns has no passphrase. */
  plainBackup?: boolean;
  /** After start-up the service re-sends a kept alert: a restore was interrupted. */
  restoreInterrupted?: 'partial' | 'none' | 'tail' | 'unknown';
  /** Confirming a restore: lines or settings changed after the preview (conflict). */
  restoreConflict?: boolean;
  /** Changing a line's parameters is refused by the core (message plus technical detail). */
  paramsRefusedByCore?: boolean;
  /** A line's fingerprint is a name the service does not know (older data). */
  oddFingerprint?: boolean;
  /** Confirming a restore: a write fails part-way. */
  restorePartial?: boolean;
}

export interface ScenarioState {
  status: StatusSnapshot;
  lines: LineList;
  /** Link between shell and service; `ready` unless the scenario is about the link. */
  link: LinkState;
  /** Mock behaviours a scenario switches on. */
  flags: MockFlags;
  /** This account's access; full unless the scenario is about a guest account. */
  access: AccessInfo;
  /** What qz_service_probe reports (the service as Windows sees it). */
  probe: ServiceProbe;
}

const ACTIVE = 'l-tokyo-1';
/** The service installed, starting with Windows, running, its pipe there. */
const RUNNING: ServiceProbe = { installed: true, state: 'running', start_type: 'auto', pipe: true };

/** Another Windows account manages Qingzhou on this computer. */
const GUEST: AccessInfo = { level: 'guest', managed: true, shared_control: false };
const OTHER = 'l-tokyo-2';

const RANK: Record<Verdict, number> = { ok: 0, info: 1, warning: 2, danger: 3 };

function findings(...pairs: Array<[FindingCode, Verdict]>): Finding[] {
  return pairs.map(([code, verdict]) => ({ code, verdict }));
}

function verification(now: number, patch: Partial<Verification>): Verification {
  const v: Verification = {
    line_id: ACTIVE,
    checked_at: now - 40_000,
    overall: 'ok',
    exit_ip: SAMPLE_EXIT_IP,
    domain_exit_ip: null,
    real_ip_masked: SAMPLE_REAL_IP_MASKED,
    expected_ips: [SAMPLE_EXIT_IP],
    dns_through_tunnel: true,
    china_reachable: true,
    findings: findings(['exit_ok', 'ok']),
    ...patch,
  };
  // Overall is the highest verdict among the findings, as the service computes it.
  const top = v.findings.reduce<Verdict>((acc, f) => (RANK[f.verdict] > RANK[acc] ? f.verdict : acc), 'ok');
  return { ...v, overall: top };
}

export function buildScenario(id: ScenarioId, now: number): ScenarioState {
  const lines = sampleLines(now);
  const base = idleStatus(ACTIVE, now);
  const connectedSince = now - (1 * 3600 + 23 * 60 + 45) * 1000;
  const connected = (patch: Partial<StatusSnapshot> = {}): StatusSnapshot => ({
    ...base,
    stage: 'connected',
    health: 'green',
    active_line: ACTIVE,
    connected_since: connectedSince,
    loaded_switch_mode: 'seamless',
    verification: verification(now, {}),
    ...patch,
  });
  const ok = (status: StatusSnapshot, extra: Partial<ScenarioState> = {}): ScenarioState => ({
    status,
    lines,
    link: 'ready',
    flags: {},
    access: { level: 'full', managed: true, shared_control: false },
    probe: RUNNING,
    ...extra,
  });

  switch (id) {
    case 'empty':
      return ok(idleStatus(null, now), { lines: emptyLines() });
    case 'idle':
    case 'import-preview':
    case 'import-own':
    case 'import-replaced':
    case 'import-rejects':
    case 'import-success':
    case 'import-partial':
    case 'many-lines':
      if (id === 'many-lines') {
        const kinds = ['trojan', 'vless', 'hysteria2', 'shadowsocks'] as const;
        for (let i = 1; i <= 16; i++) {
          const first = lines.lines[1]!;
          lines.lines.push({
            ...first,
            id: `l-x-${i}`,
            name: `示例 ${String(i).padStart(2, '0')}`,
            kind: kinds[i % kinds.length]!,
            server: `203.0.113.${100 + i}:443`,
            pinned: false,
          });
        }
        lines.subscriptions[0]!.line_count += 16;
      }
      return ok(base);
    case 'sub-error': {
      // The service's reason as it now comes: a whole sentence with a full stop.
      lines.subscriptions[0]!.last_error = { code: 'http_status', at: now - 600_000, detail: '订阅服务器返回状态码 503。' };
      return ok(base);
    }
    case 'routing-conflict':
      return ok(connected(), { flags: { routingConflict: true } });
    case 'legacy-running':
      return ok(base, { flags: { legacyRunning: true } });
    case 'request-timeout':
      return ok(base, { flags: { timeout: true } });
    case 'service-down':
      return ok(base, { link: 'unavailable', probe: { ...RUNNING, state: 'stopped', pipe: false } });
    case 'service-stopped-core-missing':
      return ok(base, { link: 'unavailable', probe: { ...RUNNING, state: 'stopped', pipe: false, start_failure: 'core_missing' } });
    case 'service-stopped-core-mismatch':
      return ok(base, { link: 'unavailable', probe: { ...RUNNING, state: 'stopped', pipe: false, start_failure: 'core_mismatch' } });
    case 'service-stopped-install-access':
      return ok(base, { link: 'unavailable', probe: { ...RUNNING, state: 'stopped', pipe: false, start_failure: 'install_dir_unsafe' } });
    case 'service-stopped-data-dir':
      return ok(base, { link: 'unavailable', probe: { ...RUNNING, state: 'stopped', pipe: false, start_failure: 'data_dir_unusable' } });
    case 'service-stopped-data-unreadable':
      return ok(base, { link: 'unavailable', probe: { ...RUNNING, state: 'stopped', pipe: false, start_failure: 'data_unreadable' } });
    case 'service-stopped-other':
      return ok(base, { link: 'unavailable', probe: { ...RUNNING, state: 'stopped', pipe: false, start_failure: 'other' } });
    case 'service-not-installed':
      return ok(base, { link: 'unavailable', probe: { installed: false, state: 'unknown', start_type: 'unknown', pipe: false } });
    case 'service-disabled':
      return ok(base, { link: 'unavailable', probe: { installed: true, state: 'stopped', start_type: 'disabled', pipe: false } });
    case 'service-starting':
      return ok(base, { link: 'unavailable', probe: { ...RUNNING, state: 'start_pending', pipe: false } });
    case 'service-stopping':
      return ok(base, { link: 'unavailable', probe: { ...RUNNING, state: 'stop_pending', pipe: false } });
    case 'service-paused':
      return ok(base, { link: 'unavailable', probe: { ...RUNNING, state: 'paused', pipe: false } });
    case 'service-no-answer':
      return ok(base, { link: 'unavailable', probe: { ...RUNNING, pipe: false } });
    case 'service-incompatible':
      return ok(base, { link: 'incompatible' });
    case 'guest-idle':
      return ok(base, { access: GUEST });
    case 'guest-connected':
      return ok(connected(), { access: GUEST });
    case 'guest-elevated':
      return ok(connected(), { access: GUEST, flags: { elevated: true } });
    case 'guide':
    case 'backup-export':
    case 'backup-exported':
    case 'restore-passphrase':
    case 'restore-wrong':
    case 'restore-preview':
    case 'restore-done':
      return ok(base);
    case 'restore-interrupted':
      return ok(base, { flags: { restoreInterrupted: 'partial' } });
    case 'restore-interrupted-none':
      return ok(base, { flags: { restoreInterrupted: 'none' } });
    case 'restore-interrupted-tail':
      return ok(base, { flags: { restoreInterrupted: 'tail' } });
    case 'restore-interrupted-unknown':
      return ok(base, { flags: { restoreInterrupted: 'unknown' } });
    case 'restore-partial':
      return ok(base, { flags: { restorePartial: true } });
    case 'restore-conflict':
      return ok(base, { flags: { restoreConflict: true } });
    case 'restore-connected':
      return ok(connected());
    case 'guide-missing':
      return ok(base, { flags: { guideMissing: true } });
    case 'routing-blocked':
      return ok(connected(), { flags: { programBlocked: true } });
    case 'routing-suggestions':
      return ok(connected(), { flags: { suggestAssist: true, uncheckedPrograms: true } });
    case 'self-test':
      return ok(base);
    case 'self-test-connected':
      return ok(connected());
    case 'self-test-failing':
      return ok(base, { flags: { selfTestFails: true } });
    case 'params-fingerprint':
    case 'params-reality':
      // Made manual here so their parameters can be changed in the preview.
      return ok(base, {
        lines: { ...lines, lines: lines.lines.map((l) => (l.id === 'l-tokyo-2' || l.id === 'l-sg-1' ? { ...l, source: { type: 'manual' } } : l)) },
        flags: id === 'params-fingerprint' ? { oddFingerprint: true } : {},
      });
    case 'params-openvpn': {
      const wg = lines.lines.find((l) => l.id === 'l-wg')!;
      return ok(base, {
        lines: {
          ...lines,
          lines: [...lines.lines, { ...wg, id: 'l-ovpn', name: '公司 VPN', kind: 'openvpn', server: '198.51.100.31:1194', usable: false, unusable_reason: 'missing_login' }],
        },
      });
    }
    case 'params-refused':
      return ok(base, { flags: { paramsRefusedByCore: true } });
    case 'params-subscription':
    case 'params-insecure':
    case 'params-wireguard':
    case 'params-manual':
      return ok(base);
    case 'idle-foreign':
      return ok({ ...base, foreign_core: true });
    case 'idle-foreign-path':
      return ok({
        ...base,
        foreign_core: true,
        foreign_core_process: { pid: 4812, path: 'C:\\Program Files\\Example Proxy Client\\resources\\bin\\core\\sing-box.exe' },
      });
    case 'autostart-other-account':
      return ok(base, { flags: { elevated: true, otherAccount: true } });
    case 'autostart-refused':
      return ok(base, { flags: { autostartRefused: true } });
    case 'autostart-stuck':
      return ok(base, { flags: { autostartStuck: true } });
    case 'routing-awesun':
      return ok(connected(), { flags: { assistPartlyListed: true } });
    case 'starting':
      return ok({ ...base, stage: 'starting', health: 'yellow', active_line: ACTIVE });
    case 'checking':
      return ok(connected({ health: 'yellow', verification: null, checking: true, connected_since: now - 4000 }));
    case 'switched':
      // Right after a seamless switch: the new line carries traffic, the check has not finished.
      return ok(connected({ health: 'yellow', verification: null, checking: true, last_switch_closed: 12 }));
    case 'connected':
      return ok(connected());
    case 'switch-mode-pending':
      // The preference was changed to restart while the core still runs in seamless mode.
      return ok(connected({ switch_mode: 'restart', loaded_switch_mode: 'seamless' }));
    case 'switching':
    case 'switching-restart':
      return ok(
        connected({
          stage: 'switching',
          health: 'yellow',
          selected_line: OTHER,
          previous_line: ACTIVE,
          switch_mode: id === 'switching' ? 'seamless' : 'restart',
          switching_seamless: id === 'switching',
          verification: null,
        }),
      );
    case 'warn-dns':
      return ok(
        connected({
          health: 'yellow',
          verification: verification(now, { dns_through_tunnel: false, findings: findings(['exit_ok', 'ok'], ['dns_bypass', 'warning']) }),
        }),
      );
    case 'warn-dns-unknown':
      return ok(
        connected({
          health: 'yellow',
          verification: verification(now, { dns_through_tunnel: null, findings: findings(['exit_ok', 'ok'], ['dns_probe_failed', 'warning']) }),
        }),
      );
    case 'exit-changed':
      return ok(
        connected({
          verification: verification(now, {
            exit_ip: SAMPLE_EXIT_IP_NEW,
            expected_ips: [SAMPLE_EXIT_IP],
            findings: findings(['exit_ip_changed', 'info']),
          }),
        }),
      );
    case 'warn-line-down':
      return ok(connected({ health: 'yellow', verification: null, line_retry: { attempt: 2, next_at: now + 5000 } }));
    case 'warn-ports':
      return ok(
        connected({
          notices: [{ id: 1, at: now - 60_000, notice: { kind: 'ports_exhausted', protocol: 'tcp', top_program: 'example-sync.exe' } }],
        }),
      );
    case 'danger-restarting':
    case 'danger-reconnecting':
      return ok(
        connected({
          stage: 'restarting',
          health: 'red',
          verification: null,
          restart: { core_stopped_at: now - 3000, reconnect_at: id === 'danger-restarting' ? now + 7000 : null, attempt: 1 },
        }),
      );
    case 'danger-leak':
      return ok(
        connected({
          health: 'red',
          verification: verification(now, { exit_ip: SAMPLE_REAL_IP_MASKED, findings: findings(['exit_leak', 'danger']) }),
        }),
      );
    case 'danger-unreachable':
      return ok(
        connected({
          health: 'red',
          verification: verification(now, { exit_ip: null, findings: findings(['exit_unreachable', 'danger']) }),
          line_retry: { attempt: 7, next_at: now + 20_000 },
        }),
      );
    case 'danger-relay':
      return ok(
        connected({
          health: 'red',
          verification: verification(now, { exit_ip: SAMPLE_OTHER_IP, findings: findings(['exit_via_relay', 'danger']) }),
        }),
      );
    case 'failed':
      return ok({ ...base, stage: 'failed', health: 'yellow', failure: 'core_failed' });
    case 'failed-other-vpn':
      return ok({ ...base, stage: 'failed', health: 'yellow', failure: 'other_vpn' });
    case 'failed-config':
      return ok({ ...base, stage: 'failed', health: 'yellow', failure: 'config_rejected', failure_detail: 'route rule 3: unknown field' });
    case 'failed-danger':
    case 'failed-danger-settings':
      return ok({
        ...base,
        stage: 'failed',
        health: 'red',
        failure: 'restart_failed',
        active_line: ACTIVE,
        restart: { core_stopped_at: now - 45_000, reconnect_at: null, attempt: 3 },
      });
    case 'stopping':
      return ok(connected({ stage: 'stopping', health: 'yellow' }));
  }
}
