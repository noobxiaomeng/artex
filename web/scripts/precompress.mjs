// 构建之后，给静态导出目录（web/out）里的文本类文件生成预压缩变体：<文件名>.br 与 <文件名>.gz，和原文件放在一起。
// 二进制里的静态服务（server/staticfs.go）按 Accept-Encoding 直接发变体：外网链路慢，brotli 比 nginx 现压的 gzip
// 小一截，也省掉每次请求的压缩。`npm run build:static` 之后由 npm 自动跑（postbuild:static）。
// 用法：node scripts/precompress.mjs [输出目录]
import { promises as fs } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, gzipSync, constants as zlibConstants } from "node:zlib";

const outDir = path.resolve(process.argv[2] ?? path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "out"));
// 只压文本类：图片、字体本身就是压缩格式，再压只会变大。
const COMPRESSIBLE = new Set([".html", ".js", ".mjs", ".css", ".json", ".txt", ".svg", ".xml", ".webmanifest", ".map"]);

async function collect(dir) {
  const files = [];
  for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collect(full)));
    } else if (COMPRESSIBLE.has(path.extname(entry.name))) {
      files.push(full);
    }
  }
  return files;
}

// 变体不比原文件小就不留，并清掉可能残留的同名旧文件。
async function keepOrRemove(file, data, originalSize) {
  if (data.length >= originalSize) {
    await fs.rm(file, { force: true });
    return 0;
  }
  await fs.writeFile(file, data);
  return data.length;
}

const files = await collect(outDir);
let originalBytes = 0;
let gzipBytes = 0;
let brotliBytes = 0;
for (const file of files) {
  const data = await fs.readFile(file);
  const brotli = brotliCompressSync(data, {
    params: {
      [zlibConstants.BROTLI_PARAM_QUALITY]: 11,
      [zlibConstants.BROTLI_PARAM_LGWIN]: 24,
      [zlibConstants.BROTLI_PARAM_SIZE_HINT]: data.length,
    },
  });
  const gzip = gzipSync(data, { level: 9 });
  brotliBytes += await keepOrRemove(`${file}.br`, brotli, data.length);
  gzipBytes += await keepOrRemove(`${file}.gz`, gzip, data.length);
  originalBytes += data.length;
}

const kb = (bytes) => `${(bytes / 1024).toFixed(0)} KB`;
console.log(
  `precompress: ${files.length} files, original ${kb(originalBytes)}, gzip ${kb(gzipBytes)}, brotli ${kb(brotliBytes)} -> ${outDir}`,
);
