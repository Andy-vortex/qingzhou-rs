/**
 * Text the browser preview of the alert bubble shows in place of what the service and the shell
 * write on a real machine. Word for word the same as their sources (tests/preview-texts.test.ts
 * reads crates/qz-engine/src/text.rs and app/src-tauri/src/text.rs to check).
 */
export const previewTexts = {
  /** Service: ALERT_RECOVERED_TITLE. */
  recoveredTitle: '出口 IP 已恢复正常',
  /** Service: verified_headline (the recovery alert carries the check's headline). */
  recoveredText: (line: string, ip: string) => `“${line}”出口 IP 已核对：${ip}。国内网站直连正常。`,
  /** Shell: TOAST_TRAY_TITLE / TOAST_TRAY_MESSAGE. */
  trayTitle: '轻舟在托盘里继续运行',
  trayText: '单击图标打开，右键可换线路或退出',
  /** Shell danger bubble buttons: TOAST_RECONNECT_NOW, TOAST_SWITCH_TO + the line in quotes, TOAST_OPEN. */
  reconnectNow: '立即重连',
  switchTo: (line: string) => `切换到“${line}”`,
  open: '打开轻舟',
} as const;
