// `npm run build:static` 的跨平台入口。
//
// 原来 package.json 里写的是 `NEXT_EXPORT=1 next build`——那是 POSIX shell 的前缀赋值写法。Windows 上 npm 用
// cmd.exe 跑 script，前缀被当成命令名（'NEXT_EXPORT' 不是内部或外部命令），前端构建以退出码 1 失败，
// install.sh「本地运行」与 update.sh「本地更新」在 set -e 下整条中断。
// 这里由 Node 自己设好 NEXT_EXPORT 再起 next，Windows / Linux / macOS 行为一致，也不需要引入 cross-env。
// 用法：node scripts/build-static.mjs [传给 next build 的额外参数]
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

/** 静态导出的构建命令：用当前 Node 起 next 的 CLI，环境里带 NEXT_EXPORT=1（不依赖 shell 的前缀写法）。 */
export function staticBuildInvocation(args = [], env = process.env) {
  const require = createRequire(import.meta.url);
  let nextBin;
  try {
    nextBin = require.resolve("next/dist/bin/next");
  } catch {
    nextBin = path.join(root, "node_modules", "next", "dist", "bin", "next");
  }
  return {
    command: process.execPath,
    args: [nextBin, "build", ...args],
    env: { ...env, NEXT_EXPORT: "1" },
  };
}

// 只有被直接执行时才真的构建；被测试 import 时只拿到上面的纯函数。
const invokedDirectly =
  process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  const { command, args, env } = staticBuildInvocation(process.argv.slice(2));
  const result = spawnSync(command, args, { cwd: root, stdio: "inherit", env });
  process.exit(result.status ?? 1);
}
