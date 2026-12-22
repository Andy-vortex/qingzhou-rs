/**
 * A small, forgiving recognizer used only by the mock backend, so the import flow can be
 * exercised in a browser. It is not the real parser (that lives in the background service)
 * and does not read every field; it only finds name, protocol, server and obvious problems.
 * Output is in protocol shape (`PreviewEntry`), minus `duplicate_of`, which the mock fills in.
 */
import type { LineVerifyMode } from '@proto';
import type { ImportFormat, ImportRejection, LineKind, PreviewEntry, RejectReason } from '@proto';
import { MAX_PREVIEW_ENTRIES } from '@proto';

const SCHEMES: Record<string, LineKind> = {
  ss: 'shadowsocks',
  trojan: 'trojan',
  anytls: 'anytls',
  vless: 'vless',
  vmess: 'vmess',
  hysteria2: 'hysteria2',
  hy2: 'hysteria2',
  tuic: 'tuic',
  wireguard: 'wireguard',
  wg: 'wireguard',
  shadowtls: 'shadowtls',
};

const UNSUPPORTED = new Set(['ssr', 'naive+https', 'naive+quic', 'socks', 'socks5', 'http', 'https', 'hysteria', 'snell']);

/**
 * The service's own sentences for rejections (crates/qz-node/src: links.rs, address.rs,
 * import/*.rs; tests/import-texts.test.ts finds each one there). One typical sentence per code;
 * callers pass a more specific one when they have it.
 */
export const REJECT_TEXTS = {
  notLink: '这一行不是分享链接。',
  unrecognised:
    '认不出这是什么内容。能导入的有：分享链接、base64 订阅内容、sing-box 配置 JSON、SIP008 JSON、Clash/Mihomo YAML、WireGuard 配置文件、OpenVPN 配置文件（.ovpn）。',
  notText: '内容不是 UTF-8 文本（可能是二进制文件或别的编码）。',
  subscription: '这是订阅地址，请在“订阅”里添加，轻舟会下载里面的内容再导入。',
  badServer: '链接的服务器部分写得不对。',
  ssr: '轻舟不支持 ShadowsocksR（ssr://），网络核心没有这个协议。',
  hysteria1: '轻舟不支持 Hysteria v1，请改用 Hysteria2。',
  unknownScheme: (scheme: string) => `轻舟不认识“${scheme}://”这种链接。`,
  kcp: '轻舟不支持传输方式“kcp”，可以用的有 tcp、ws、grpc、httpupgrade、h2。',
  plainVless: '这条 VLESS 线路既没有 TLS 也没有 REALITY，连接不加密（VLESS 本身不加密），轻舟不支持。',
  noServer: '没有写服务器地址。',
  badPort: '端口要是 1 到 65535 之间的整数。',
  loopback: '服务器地址指向本机（回环地址），不能用',
  private: '服务器是局域网私有地址',
  duplicate: (n: number) => `和第 ${n} 条是同一条线路（协议、服务器、端口、传输设置和凭据都相同），跳过了。`,
  tooLong: '链接太长了，最长 16 KB。',
  insecure:
    '这条线路要求不校验服务器证书。不校验证书时，中间人可以冒充服务器、读取和篡改流量，所以默认不导入；确认可信后，可以在导入时选择允许。',
  tooMany: (n: number) => `线路超过 ${n} 条，后面的没有导入。`,
} as const;

const MESSAGES: Record<RejectReason, string> = {
  unknown_format: REJECT_TEXTS.notLink,
  not_text: REJECT_TEXTS.notText,
  subscription_address: REJECT_TEXTS.subscription,
  malformed: REJECT_TEXTS.badServer,
  unsupported_protocol: REJECT_TEXTS.unknownScheme('foo'),
  unsupported_feature: REJECT_TEXTS.kcp,
  missing_field: REJECT_TEXTS.noServer,
  invalid_field: REJECT_TEXTS.badPort,
  server_rejected: REJECT_TEXTS.private,
  duplicate: REJECT_TEXTS.duplicate(1),
  too_large: REJECT_TEXTS.tooLong,
  insecure_not_allowed: REJECT_TEXTS.insecure,
  too_many: REJECT_TEXTS.tooMany(1000),
};

export function rejection(reason: RejectReason, message?: string): ImportRejection {
  return { reason, message: message ?? MESSAGES[reason] };
}

export interface Recognized {
  entries: PreviewEntry[];
  truncated: boolean;
  format: ImportFormat | null;
  base64_wrapped: boolean;
  /** The whole input was a subscription address. */
  subscriptionUrl: string | null;
}

function decodeBase64(text: string): string | null {
  const clean = text.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (clean.length < 16 || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) return null;
  try {
    const bin = atob(clean.padEnd(clean.length + ((4 - (clean.length % 4)) % 4), '='));
    const bytes = Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** Strip control and bidi characters and cap the length. */
export function cleanName(raw: string): string {
  const stripped = Array.from(raw)
    .filter((ch) => {
      const code = ch.codePointAt(0) ?? 0;
      if (code < 0x20 || code === 0x7f) return false;
      if (code >= 0x202a && code <= 0x202e) return false;
      if (code >= 0x2066 && code <= 0x2069) return false;
      return true;
    })
    .join('')
    .trim();
  return stripped.length > 48 ? stripped.slice(0, 48) : stripped;
}

/** Loopback, private, link-local, multicast and reserved servers are refused. */
export function serverRefused(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase();
  if (h === 'localhost' || h.endsWith('.local') || h === '::1') return true;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  return (
    a === 127 ||
    a === 10 ||
    (a === 192 && b === 168) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 169 && b === 254) ||
    a === 0 ||
    a >= 224 ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

function hostPortOf(rest: string): { host: string; display: string } | null {
  const noFrag = rest.split('#')[0] ?? '';
  const noQuery = noFrag.split('?')[0] ?? '';
  const afterAt = noQuery.includes('@') ? noQuery.slice(noQuery.lastIndexOf('@') + 1) : noQuery;
  const hostPort = afterAt.split('/')[0] ?? '';
  if (!hostPort) return null;
  const host = hostPort.startsWith('[')
    ? hostPort.slice(0, hostPort.indexOf(']') + 1)
    : hostPort.includes(':')
      ? hostPort.slice(0, hostPort.lastIndexOf(':'))
      : hostPort;
  return host ? { host, display: hostPort } : null;
}

function entry(index: number, partial: Partial<PreviewEntry>): PreviewEntry {
  return {
    // Settings come only with Qingzhou's own line text, which the samples do not use.
    settings: null,
    index,
    name: null,
    kind: null,
    detected: null,
    server: null,
    insecure_tls: false,
    duplicate_of: null,
    warnings: [],
    rejection: null,
    ...partial,
  };
}

/** A single entry longer than this is skipped as too large. */
export const MAX_ENTRY_CHARS = 4096;

function recognizeLink(text: string, index: number): PreviewEntry {
  if (text.length > MAX_ENTRY_CHARS) return entry(index, { detected: /^([a-z0-9+.-]+):\/\//i.exec(text)?.[1]?.toLowerCase() ?? null, rejection: rejection('too_large') });
  const m = /^([a-z0-9+.-]+):\/\/(.*)$/i.exec(text.trim());
  // A sample line that stands for "nothing recognisable" (the service's longest such sentence).
  if (!m) return entry(index, { rejection: rejection('unknown_format', text.trim() === 'qingzhou-sample-unrecognised' ? REJECT_TEXTS.unrecognised : undefined) });
  const scheme = (m[1] ?? '').toLowerCase();
  const rest = m[2] ?? '';
  const hash = rest.includes('#') ? safeDecode(rest.slice(rest.indexOf('#') + 1)) : '';
  const kind = SCHEMES[scheme];
  const name = cleanName(hash) || null;

  if (!kind) {
    if (scheme === 'http' || scheme === 'https') return entry(index, { name, detected: scheme, rejection: rejection('subscription_address') });
    const said = scheme === 'ssr' ? REJECT_TEXTS.ssr : scheme === 'hysteria' ? REJECT_TEXTS.hysteria1 : REJECT_TEXTS.unknownScheme(scheme);
    return entry(index, { name, detected: scheme, rejection: rejection(UNSUPPORTED.has(scheme) ? 'unsupported_protocol' : 'unknown_format', said) });
  }

  let label = name;
  let server: { host: string; display: string } | null = null;
  if (kind === 'vmess') {
    const json = decodeBase64(rest.split('#')[0] ?? '');
    if (json) {
      try {
        const obj = JSON.parse(json) as { ps?: unknown; add?: unknown; port?: unknown };
        if (typeof obj.ps === 'string') label = cleanName(obj.ps) || null;
        if (typeof obj.add === 'string') server = { host: obj.add, display: `${obj.add}:${String(obj.port ?? '')}` };
      } catch {
        server = null;
      }
    }
  } else {
    server = hostPortOf(rest);
  }

  if (!server) return entry(index, { name: label, kind, detected: scheme, rejection: rejection('missing_field') });
  if (serverRefused(server.host)) {
    const loop = /^(127\.|localhost$|\[?::1\]?$)/i.test(server.host);
    return entry(index, { name: label, kind, detected: scheme, server: server.display, rejection: rejection('server_rejected', loop ? `${REJECT_TEXTS.loopback}。` : `${REJECT_TEXTS.private}。`) });
  }
  if (kind === 'vless' && !/[?&]security=(tls|reality)\b/i.test(rest) && /[?&]security=none\b/i.test(rest)) {
    return entry(index, { name: label, kind, detected: scheme, server: server.display, rejection: rejection('unsupported_feature', REJECT_TEXTS.plainVless) });
  }
  const insecure = /[?&](insecure|allowInsecure|allow_insecure|skip-cert-verify)=(1|true)\b/i.test(rest);
  // Values the service replaces, each with its own sentence (crates/qz-node/src/import/build.rs).
  const replaced: Array<{ code: 'value_replaced'; note: string }> = [];
  const fp = /[?&]fp=([^&#]+)/i.exec(rest)?.[1];
  if (fp && !KNOWN_FINGERPRINTS.has(fp.toLowerCase())) replaced.push({ code: 'value_replaced', note: `这条线路写的浏览器指纹“${safeDecode(fp)}”轻舟不认识，改用了 chrome。` });
  const alpn = /[?&]alpn=([^&#]+)/i.exec(rest)?.[1];
  if (alpn && !/^(h2|h3|http\/1\.1)(%2C(h2|h3|http\/1\.1))*$/i.test(alpn)) replaced.push({ code: 'value_replaced', note: 'ALPN 里有写错或多出来的，只留了能用的。' });
  return entry(index, {
    name: label,
    kind,
    detected: scheme,
    server: server.display,
    insecure_tls: insecure,
    warnings: [
      ...(insecure ? [{ code: 'insecure_tls' as const, note: null }] : []),
      ...(label ? [] : [{ code: 'name_generated' as const, note: null }]),
      ...replaced,
    ],
  });
}

const KNOWN_FINGERPRINTS = new Set(['chrome', 'firefox', 'safari', 'edge', 'ios', 'android', 'random', 'randomized', '360', 'qq']);

function recognizeWireGuardConf(text: string, fileName: string | null): PreviewEntry {
  const endpoint = /^\s*Endpoint\s*=\s*(.+)$/im.exec(text)?.[1]?.trim() ?? null;
  const hasKey = /^\s*PrivateKey\s*=/im.test(text);
  const name = fileName ? cleanName(fileName.replace(/\.[^.]+$/, '')) || null : null;
  if (!endpoint || !hasKey) return entry(0, { name, kind: 'wireguard', detected: 'conf', rejection: rejection('missing_field') });
  const host = endpoint.includes(']') ? endpoint.slice(0, endpoint.indexOf(']') + 1) : (endpoint.split(':')[0] ?? '');
  return serverRefused(host)
    ? entry(0, { name, kind: 'wireguard', detected: 'conf', server: endpoint, rejection: rejection('server_rejected') })
    : entry(0, { name, kind: 'wireguard', detected: 'conf', server: endpoint });
}

function recognizeOpenVpnConf(text: string, fileName: string | null): PreviewEntry {
  const remote = /^\s*remote\s+(\S+)(?:\s+(\d+))?/im.exec(text);
  const name = fileName ? cleanName(fileName.replace(/\.[^.]+$/, '')) || null : null;
  if (!remote?.[1]) return entry(0, { name, kind: 'openvpn', detected: 'ovpn', rejection: rejection('missing_field') });
  const server = `${remote[1]}:${remote[2] ?? '1194'}`;
  if (serverRefused(remote[1])) return entry(0, { name, kind: 'openvpn', detected: 'ovpn', server, rejection: rejection('server_rejected') });
  // A bare `auth-user-pass` asks for a login the file does not hold.
  const asks = /^\s*auth-user-pass\s*$/im.test(text) && !/<auth-user-pass>/i.test(text);
  return entry(0, { name, kind: 'openvpn', detected: 'ovpn', server, warnings: asks ? [{ code: 'login_missing', note: null }] : [] });
}

function recognizeSingBoxJson(text: string): Recognized {
  try {
    const obj = JSON.parse(text) as { outbounds?: unknown; endpoints?: unknown };
    const items = [
      ...(Array.isArray(obj.outbounds) ? obj.outbounds : []),
      ...(Array.isArray(obj.endpoints) ? obj.endpoints : []),
    ] as Array<{ type?: unknown; tag?: unknown; server?: unknown; server_port?: unknown }>;
    const known = new Set<string>(Object.values(SCHEMES));
    const skip = new Set(['direct', 'block', 'dns', 'selector', 'urltest']);
    const entries: PreviewEntry[] = [];
    items.forEach((o, i) => {
      const type = typeof o.type === 'string' ? o.type : '';
      if (skip.has(type)) return;
      const name = cleanName(typeof o.tag === 'string' ? o.tag : '') || null;
      if (!known.has(type)) {
        entries.push(entry(i, { name, detected: type || null, rejection: rejection('unsupported_protocol') }));
        return;
      }
      const host = typeof o.server === 'string' ? o.server : null;
      const display = host ? `${host}:${String(o.server_port ?? '')}` : null;
      const kind = type as LineKind;
      if (!host && type !== 'wireguard') entries.push(entry(i, { name, kind, detected: type, rejection: rejection('missing_field') }));
      else if (host && serverRefused(host)) entries.push(entry(i, { name, kind, detected: type, server: display, rejection: rejection('server_rejected') }));
      else entries.push(entry(i, { name, kind, detected: type, server: display }));
    });
    return { entries, truncated: false, format: 'sing_box_json', base64_wrapped: false, subscriptionUrl: null };
  } catch {
    return { entries: [entry(0, { detected: 'json', rejection: rejection('malformed') })], truncated: false, format: null, base64_wrapped: false, subscriptionUrl: null };
  }
}

export function recognize(text: string, fileName: string | null = null, wrapped = false): Recognized {
  const trimmed = text.trim();
  const none: Recognized = { entries: [], truncated: false, format: null, base64_wrapped: wrapped, subscriptionUrl: null };
  if (!trimmed) return none;

  if (/^https?:\/\/\S+$/i.test(trimmed)) return { ...none, subscriptionUrl: trimmed };
  if (/^\s*\[Interface\]/im.test(trimmed)) {
    return { ...none, entries: [recognizeWireGuardConf(trimmed, fileName)], format: 'wireguard_conf' };
  }
  if (/^\s*client\s*$/im.test(trimmed) && /^\s*remote\s+\S/im.test(trimmed)) {
    return { ...none, entries: [recognizeOpenVpnConf(trimmed, fileName)], format: 'openvpn_conf' };
  }
  if (!trimmed.includes('://')) {
    const decoded = decodeBase64(trimmed);
    if (decoded && decoded.includes('://')) return recognize(decoded, fileName, true);
  }
  if (trimmed.startsWith('{')) return recognizeSingBoxJson(trimmed);

  const lines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#'));
  const truncated = lines.length > MAX_PREVIEW_ENTRIES;
  const entries = lines.slice(0, MAX_PREVIEW_ENTRIES).map((l, i) => recognizeLink(l, i));
  const any = entries.some((e) => e.kind !== null);
  return { entries, truncated, format: any ? 'share_links' : null, base64_wrapped: wrapped, subscriptionUrl: null };
}

/**
 * Qingzhou's own line text: `{"format":"qingzhou-lines","version":1,"lines":[{link, name?,
 * verification?, grace_minutes?, via_relay?, pinned?}]}`. Each line's link is read as a share
 * link; the settings ride along (shown in the preview, applied on confirm). Null for other text.
 */
export function recognizeOwnLines(text: string): Recognized | null {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return null;
  }
  const d = doc as { format?: unknown; lines?: unknown };
  if (!d || d.format !== 'qingzhou-lines' || !Array.isArray(d.lines)) return null;
  const entries: PreviewEntry[] = [];
  d.lines.forEach((raw: unknown, index: number) => {
    const l = (raw ?? {}) as Record<string, unknown>;
    const one = typeof l['link'] === 'string' ? recognize(l['link']).entries[0] : undefined;
    const base = one ?? entry(index, { rejection: rejection('unknown_format') });
    const v = (l['verification'] ?? null) as LineVerifyMode | null;
    const grace = typeof l['grace_minutes'] === 'number' ? l['grace_minutes'] : undefined;
    const verification = v && v.type === 'follow_domain' && grace !== undefined ? { ...v, grace_minutes: grace } : (v ?? null);
    entries.push({
      ...base,
      index,
      name: typeof l['name'] === 'string' ? l['name'] : base.name,
      settings: {
        verification,
        via_relay: typeof l['via_relay'] === 'boolean' ? l['via_relay'] : null,
        pinned: typeof l['pinned'] === 'boolean' ? l['pinned'] : null,
      },
    });
  });
  return { entries, truncated: false, format: 'qingzhou_lines', base64_wrapped: false, subscriptionUrl: null };
}
