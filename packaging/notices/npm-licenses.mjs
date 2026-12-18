// 生成界面前端依赖的许可证清单。
//
// 用界面前端自己安装的 Vite（app\node_modules\vite）和它自己的配置文件（app\vite.config.ts）
// 再构建一次，只额外打开 Vite 自带的 build.license 选项，并把产物写到指定的临时目录，不碰 app\dist。
// 得到的 npm-licenses.md 列出真正打进前端产物的每个依赖的名称、版本、许可证和许可证全文
// （开发依赖里只有被打进产物的部分会出现，例如 Svelte 的运行时）。
//
// 用法：node npm-licenses.mjs <app 目录> <输出目录>
import path from 'node:path';
import { existsSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const [appDir, outDir] = process.argv.slice(2);
if (!appDir || !outDir) {
  console.error('usage: node npm-licenses.mjs <app dir> <out dir>');
  process.exit(2);
}
const root = path.resolve(appDir);
const out = path.resolve(outDir);
const viteEntry = path.join(root, 'node_modules', 'vite', 'dist', 'node', 'index.js');
if (!existsSync(viteEntry)) {
  console.error(`vite not found under ${root}; run npm ci in the app directory first`);
  process.exit(2);
}

const vite = await import(pathToFileURL(viteEntry).href);
await vite.build({
  root,
  configFile: path.join(root, 'vite.config.ts'),
  logLevel: 'warn',
  build: {
    outDir: out,
    emptyOutDir: true,
    license: { fileName: 'npm-licenses.md' },
  },
});

const result = path.join(out, 'npm-licenses.md');
if (!existsSync(result)) {
  console.error('vite did not write npm-licenses.md');
  process.exit(1);
}
console.log(result);
