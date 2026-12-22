import { describe, expect, it } from 'vitest';
import type { ImportPreview } from '@proto';
import { sampleLines } from '../src/lib/backend/mock-data';
import { cleanName, recognize, serverRefused } from '../src/lib/backend/mock-import';
import { buildConfirmation, effectiveIndices, initialSelection, presentPreview, presentResult } from '../src/lib/present/import';
import { errorText } from '../src/lib/present/errors';
import { copy } from '../src/lib/copy';
import { BackendError, serviceError } from '../src/lib/backend/backend';

const preview: ImportPreview = {
  preview_id: 'p1',
  expires_at: 0,
  source: 'subscription',
  format: 'share_links',
  base64_wrapped: true,
  group_name: 'sub.example.com',
  truncated: false,
  entries: [
    { index: 0, name: '首尔 01', kind: 'trojan', detected: 'trojan', server: '203.0.113.1:443', insecure_tls: false, duplicate_of: null, warnings: [], rejection: null, settings: null },
    {
      index: 1,
      name: '首尔 03',
      kind: 'hysteria2',
      detected: 'hysteria2',
      server: '203.0.113.2:443',
      insecure_tls: true,
      duplicate_of: null,
      warnings: [{ code: 'insecure_tls', note: null }, { code: 'dropped_field', note: '轻舟用不上“obfs”这一项，没有带进来。' }],
      rejection: null,
      settings: null,
    },
    { index: 2, name: null, kind: 'vless', detected: 'vless', server: '203.0.113.3:443', insecure_tls: false, duplicate_of: 'l-1', warnings: [], rejection: null, settings: null },
    { index: 3, name: '旧线路', kind: null, detected: 'ssr', server: null, insecure_tls: false, duplicate_of: null, warnings: [], rejection: { reason: 'unsupported_protocol', message: '轻舟不支持 ShadowsocksR（ssr://），网络核心没有这个协议。' }, settings: null },
  ],
};

describe('import preview presentation', () => {
  it('splits importable and rejected entries, with badges from codes', () => {
    const v = presentPreview(preview);
    expect(v.summary).toBe('可以导入 3 条，1 条导入不了');
    expect(v.format).toBe('识别为分享链接');
    expect(v.ready.map((c) => c.detail)).toEqual(['Trojan · 203.0.113.1:443', 'Hysteria2 · 203.0.113.2:443', 'VLESS · 203.0.113.3:443']);
    expect(v.ready[1]).toMatchObject({ badges: ['未校验证书', '轻舟用不上“obfs”这一项，没有带进来。'], needsConfirm: true });
    expect(v.ready[2]).toMatchObject({ name: '未命名', badges: ['将更新已有线路'] });
    // What was recognised, then the service's own sentence as the reason.
    expect(v.rejected[0]).toMatchObject({ detail: 'ssr', reason: '轻舟不支持 ShadowsocksR（ssr://），网络核心没有这个协议。' });
    expect(v.askGroupName).toBe(true);
  });

  it('keeps all importable entries but needs an explicit confirmation for insecure ones', () => {
    const sel = initialSelection(preview);
    expect([...sel.accept]).toEqual([0, 1, 2]);
    expect(effectiveIndices(preview, sel)).toEqual([0, 2]);
    sel.confirmed.add(1);
    const c = buildConfirmation(preview, sel, '  ');
    expect(c).toEqual({ preview_id: 'p1', accept: [0, 1, 2], allow_insecure: [1], group_name: 'sub.example.com' });
    expect(c.allow_insecure.every((i) => c.accept.includes(i))).toBe(true);
  });

  it('presents full, partial and failed results from id arrays', () => {
    expect(presentResult({ added: ['a', 'b'], updated: ['c'], unchanged: 0, failed: [], subscription_id: null })).toMatchObject({
      title: '已导入 3 条线路',
      tone: 'ok',
      updated: '其中 1 条是已有线路，已更新参数。',
    });
    const partial = presentResult({
      added: ['a'],
      updated: [],
      unchanged: 2,
      failed: [{ index: 4, name: null, rejection: { reason: 'insecure_not_allowed', message: 'x' } }],
      subscription_id: null,
    });
    expect(partial.title).toBe('已导入 3 条，1 条没导入');
    expect(partial.unchanged).toBe('2 条和已有线路完全一样，没有变化。');
    // Ours for this code (it goes with the allow tick), not the service's.
    expect(partial.failed).toEqual([{ name: '未命名', reason: copy.importer.reasons.insecure_not_allowed }]);
    expect(presentResult({ added: [], updated: [], unchanged: 0, failed: [], subscription_id: null })).toMatchObject({
      title: '没有导入任何线路',
      tone: 'danger',
    });
  });

  it('explains preview errors by protocol code', () => {
    expect(errorText(serviceError('fetch_failed'))).toContain('订阅地址打不开');
    expect(errorText(serviceError('unsafe_url'))).toContain('https://');
    expect(errorText(serviceError('not_connected'))).toBe('连接后才能进行这项操作。');
    expect(errorText(new BackendError({ source: 'shell', code: 'timeout' }))).toBe('后台服务这次没有及时回应，请再试一次。');
  });
});

describe('mock recognizer', () => {
  it('recognizes share links into protocol entries', () => {
    const r = recognize(
      [
        'ss://YWVzLTI1Ni1nY206c2VjcmV0@203.0.113.1:8388#A',
        'vmess://' + btoa(JSON.stringify({ ps: 'VM', add: '203.0.113.2', port: 443 })),
        'tuic://u:p@203.0.113.3:443#T',
        'anytls://p@203.0.113.4:443#Any',
        'snell://p@203.0.113.5:443#Sn',
      ].join('\n'),
    );
    expect(r.entries.map((e) => [e.index, e.name, e.kind, e.rejection?.reason ?? null])).toEqual([
      [0, 'A', 'shadowsocks', null],
      [1, 'VM', 'vmess', null],
      [2, 'T', 'tuic', null],
      [3, 'Any', 'anytls', null],
      [4, 'Sn', null, 'unsupported_protocol'],
    ]);
  });

  it('decodes base64 bodies and detects subscription URLs', () => {
    const r = recognize(btoa('trojan://x@203.0.113.5:443#B64'));
    expect(r.entries[0]?.name).toBe('B64');
    expect(r.base64_wrapped).toBe(true);
    expect(recognize('https://sub.example.com/abc').subscriptionUrl).toBe('https://sub.example.com/abc');
  });

  it('refuses local and reserved servers', () => {
    expect(serverRefused('127.0.0.1')).toBe(true);
    expect(serverRefused('localhost')).toBe(true);
    expect(serverRefused('224.0.0.1')).toBe(true);
    expect(serverRefused('203.0.113.9')).toBe(false);
  });

  it('strips control and bidi characters from names', () => {
    expect(cleanName('‮abc\u0007 ')).toBe('abc');
    expect(cleanName('x'.repeat(80))).toHaveLength(48);
  });

  it('reads sing-box JSON and WireGuard files', () => {
    const r = recognize(
      JSON.stringify({
        outbounds: [
          { type: 'direct', tag: 'direct' },
          { type: 'trojan', tag: 'J1', server: '203.0.113.7', server_port: 443 },
          { type: 'naive', tag: 'N', server: '203.0.113.8' },
        ],
      }),
    );
    expect(r.format).toBe('sing_box_json');
    expect(r.entries.map((e) => [e.name, e.rejection?.reason ?? null])).toEqual([
      ['J1', null],
      ['N', 'unsupported_protocol'],
    ]);
    const wg = recognize('[Interface]\nPrivateKey = x\n[Peer]\nEndpoint = 203.0.113.50:51820\n', '家用.conf');
    expect(wg.entries[0]).toMatchObject({ kind: 'wireguard', name: '家用', rejection: null });
    expect(wg.format).toBe('wireguard_conf');
  });

  it('reads an OpenVPN file and says when its login is still to be filled in', () => {
    const file = 'client\ndev tun\nremote 203.0.113.60 1194\nauth-user-pass\n';
    const r = recognize(file, '公司.ovpn');
    expect(r.format).toBe('openvpn_conf');
    expect(r.entries[0]).toMatchObject({ kind: 'openvpn', name: '公司', server: '203.0.113.60:1194', rejection: null });
    expect(r.entries[0]?.warnings.map((w) => w.code)).toEqual(['login_missing']);
    expect(recognize(file.replace('auth-user-pass\n', '')).entries[0]?.warnings).toEqual([]);
  });

  it('tells after the import where to fill in the login', () => {
    const line = sampleLines(0).lines.find((l) => l.id === 'l-wg')!;
    const result = { added: ['l-wg'], updated: [], unchanged: 0, failed: [], subscription_id: null };
    expect(presentResult(result, [line]).next).toBe(copy.importer.resultNext);
    expect(presentResult(result, [{ ...line, usable: false, unusable_reason: 'missing_login' }]).next).toBe(copy.importer.resultNeedsLogin);
  });
});
