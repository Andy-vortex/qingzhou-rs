/**
 * Line icons on a 20×20 grid. Stroke width is applied by Icon.svelte and does not scale with size.
 * `fill: true` marks shapes drawn as solid fills (dots).
 */
export interface IconDef {
  d: string;
  fill?: boolean;
  /** Asymmetric shapes (play, arrows) get a 1px optical shift to the right. */
  asymmetric?: boolean;
}

export const icons = {
  logo: { d: 'M3 12.5h14l-2.2 3.5H5.2Z M10 3.5v9 M10 4.5l4.5 6.5H10' },
  home: { d: 'M3.5 9 10 3.5 16.5 9 M5 7.8v8.7h10V7.8 M8.5 16.5v-4.5h3v4.5' },
  lines: {
    d: 'M3.5 5.5a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M12.5 14.5a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M7.5 5.5h5a2.5 2.5 0 0 1 0 5h-5a2.5 2.5 0 0 0 0 5h5',
  },
  routing: { d: 'M3.5 10h5l3-4.5h5 M8.5 10l3 4.5h5 M14.5 3.5l2 2-2 2 M14.5 12.5l2 2-2 2' },
  activity: { d: 'M2.5 10h3.5l2-5 4 10 2-5h3.5' },
  settings: { d: 'M3.5 6h8 M14.5 6h2 M3.5 14h2 M8.5 14h8 M13 4.5v3 M7 12.5v3' },
  power: { d: 'M10 3v6.5 M6.2 5.7a6 6 0 1 0 7.6 0' },
  swap: { d: 'M4 7.5h11.5 M12.5 4.5l3 3-3 3 M16 12.5H4.5 M7.5 9.5l-3 3 3 3', asymmetric: true },
  check: { d: 'M4.5 10.5l3.5 3.5 7.5-8' },
  alert: { d: 'M10 3.5 17 16H3Z M10 8.5v3.5 M10 14.3v.1' },
  info: { d: 'M3 10a7 7 0 1 0 14 0a7 7 0 1 0 -14 0 M10 9v4.5 M10 6.4v.1' },
  close: { d: 'M5.5 5.5l9 9 M14.5 5.5l-9 9' },
  plus: { d: 'M10 4.5v11 M4.5 10h11' },
  more: {
    d: 'M6.25 10a1.25 1.25 0 1 1 -2.5 0a1.25 1.25 0 1 1 2.5 0Z M11.25 10a1.25 1.25 0 1 1 -2.5 0a1.25 1.25 0 1 1 2.5 0Z M16.25 10a1.25 1.25 0 1 1 -2.5 0a1.25 1.25 0 1 1 2.5 0Z',
    fill: true,
  },
  star: { d: 'M10 3.2l2.1 4.3 4.7.7-3.4 3.3.8 4.7-4.2-2.2-4.2 2.2.8-4.7-3.4-3.3 4.7-.7Z' },
  starFilled: { d: 'M10 3.2l2.1 4.3 4.7.7-3.4 3.3.8 4.7-4.2-2.2-4.2 2.2.8-4.7-3.4-3.3 4.7-.7Z', fill: true },
  chevronDown: { d: 'M6 8l4 4 4-4' },
  chevronRight: { d: 'M8 6l4 4-4 4', asymmetric: true },
  back: { d: 'M15.5 10h-11 M8.5 6l-4 4 4 4', asymmetric: true },
  search: { d: 'M4 9a5 5 0 1 0 10 0a5 5 0 1 0 -10 0 M12.7 12.7l3.8 3.8' },
  file: { d: 'M5.5 3h6l3.5 3.5V17h-9.5Z M11.5 3v3.5H15' },
  link: {
    d: 'M8.5 11.5l3-3 M7 9.5 5.5 11a2.5 2.5 0 0 0 3.5 3.5l1.5-1.5 M13 10.5 14.5 9A2.5 2.5 0 0 0 11 5.5L9.5 7',
  },
  paste: { d: 'M7 4.5H5.5v12h9v-12H13 M7.5 3.5h5v2.5h-5Z' },
  refresh: { d: 'M15.5 9.5a5.5 5.5 0 1 1 -1.6-3.9 M14.2 3v3h-3' },
  trash: { d: 'M4 6h12 M8 6V4h4v2 M5.5 6l.8 10.5h7.4L14.5 6' },
  edit: { d: 'M12.5 4.5l3 3L8 15H5v-3Z' },
  download: { d: 'M10 3.5v9 M6.5 9l3.5 3.5L13.5 9 M4 16h12' },
  pause: { d: 'M7.5 5v10 M12.5 5v10' },
  play: { d: 'M7 4.5v11l8.5-5.5Z', asymmetric: true },
  arrowUp: { d: 'M10 15.5v-11 M6 8.5l4-4 4 4' },
  arrowDown: { d: 'M10 4.5v11 M6 11.5l4 4 4-4' },
  shield: { d: 'M10 3l6 2.5v4c0 3.6-2.5 6.3-6 7.5-3.5-1.2-6-3.9-6-7.5v-4Z' },
  folder: { d: 'M3 5.5h5l1.5 1.5H17v8.5H3Z' },
  minimize: { d: 'M5 10h10' },
  maximize: { d: 'M5.5 5.5h9v9h-9Z' },
  restore: { d: 'M7.5 7.5h7v7h-7Z M5.5 12.5v-7h7' },
  dot: { d: 'M12 10a2 2 0 1 1 -4 0a2 2 0 1 1 4 0Z', fill: true },
} satisfies Record<string, IconDef>;

export type IconName = keyof typeof icons;
