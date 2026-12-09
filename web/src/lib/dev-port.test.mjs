import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

// 开发服务器端口的单一事实来源（x-api-contract-k6 / x-config-k6 回归）：
// dev.sh 与 README 都宣称前端在 :5173，但 web/package.json 的 dev 脚本曾是裸 `next dev`
// （Next 默认 3000），照文档访问 5173 连不上。这里钉住三处口径一致，且端口真的被钉住。
const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../../..");

const read = (rel) => readFileSync(path.join(repoRoot, rel), "utf8");

test("dev 脚本真的把前端钉在 5173", () => {
  const pkg = JSON.parse(read("web/package.json"));
  const dev = String(pkg.scripts?.dev ?? "");
  assert.match(dev, /next dev/, `dev 脚本应是 next dev：${dev}`);
  assert.match(
    dev,
    /(-p\s+5173|--port[ =]5173|PORT=5173)/,
    `dev 脚本必须显式指定 5173（否则 Next 默认 3000，与文档不符）：${dev}`,
  );
});

test("dev.sh 与 README 宣称的端口与 dev 脚本一致", () => {
  const pkg = JSON.parse(read("web/package.json"));
  const dev = String(pkg.scripts?.dev ?? "");
  const port = /(-p\s+|--port[ =]|PORT=)(\d{4,5})/.exec(dev)?.[2];
  assert.ok(port, `dev 脚本里读不到端口：${dev}`);

  const devSh = read("dev.sh");
  // 头注释与末尾提示两处都写着前端端口，改一处漏一处就会误导。
  const devShPorts = [...devSh.matchAll(/前端[^\n]*?:(\d{4,5})/g)].map((m) => m[1]);
  assert.ok(devShPorts.length >= 2, `dev.sh 应有两处声明前端端口：${devShPorts}`);
  for (const p of devShPorts) {
    assert.equal(p, port, `dev.sh 声明的前端端口 ${p} 与 dev 脚本的 ${port} 不一致`);
  }
  assert.match(devSh, new RegExp(`localhost:${port}`), `dev.sh 的提示里应给出 localhost:${port}`);

  const readme = read("README.md");
  assert.match(readme, new RegExp(`:${port}\\b`), `README 的本地运行说明应写 :${port}`);
});

test("dev.sh 不再留着 Vite 的历史残留", () => {
  assert.doesNotMatch(read("dev.sh"), /Vite/, "dev.sh 里不该再出现 Vite（本项目是 Next.js）");
});
