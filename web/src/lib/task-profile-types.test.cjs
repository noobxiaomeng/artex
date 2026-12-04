const assert = require("node:assert/strict");
const path = require("node:path");
const test = require("node:test");
const ts = require("typescript");

const src = path.join(__dirname, ".."); // web/src
const web = path.join(src, ".."); // web

// 契约字面量：这 5 个根文件里没有任何产品代码引用四个新字段与两个新接口，
// 只把根文件交给 tsc 的话，把 stance 写成 stanc、把 profile_version 写成 number
// 都报 0 条诊断（遗留 #65 实测）。所以补一份只存在于内存里的契约文件：
// 既钉字段名（Pick 的 keyof 约束），也钉精确类型（Equal 双向匹配）。
const CONTRACT = path.join(src, "lib", "__contract__.ts");
const CONTRACT_TEXT = [
  'import { effectiveProfile, profileLabel, stanceLabel } from "./task-profile";',
  'import { api } from "./api";',
  'import type { ProfileSwitchOk, Task, TaskProfile } from "@/lib/types";',
  "",
  'export const t: Pick<Task, "company_ids" | "profile" | "stance" | "profile_version" | "scope_frozen_at"> = {',
  "  company_ids: null,",
  '  profile: "src",',
  '  stance: "no_refusal",',
  '  profile_version: "2026-11-25.1",',
  '  scope_frozen_at: "2026-11-25T10:00:00+08:00",',
  "};",
  // 后端 server/dto.go:75 对 nil 切片照发 "company_ids": null（没有 omitempty），
  // 所以 number[] 之外必须允许 null；数组形态仍合法。
  'export const tArr: Pick<Task, "company_ids"> = { company_ids: [1, 2] };',
  'export const p: TaskProfile = { key: "src", name: "SRC 模式", summary: "低危默认不登记", version: "v" };',
  "export const ok: ProfileSwitchOk = {",
  "  ok: true,",
  "  changed: true,",
  '  from: { profile: "general", version: "v1" },',
  '  to: { profile: "src", version: "v2" },',
  '  stance: "standard",',
  '  effects: { immediate: ["a"], next_run: ["b"] },',
  "};",
  "",
  "// 18 号的实际调用形态：task 可空、stance 可缺省（strict 下不得报 TS2345/TS18047）。",
  'export const ep = [effectiveProfile({}), effectiveProfile(t), profileLabel(""), stanceLabel(t.stance ?? "")];',
  "",
  // 后端 stance 可省略（server/task_profile.go:49 Stance string），预览探针必须能不带 stance 调
  // （证据步骤 16 的请求体只有 {"profile":"redteam"} 也走通 400 need_confirm）。
  'export async function callOmitStance() { return api.setTaskProfile("t-1", { profile: "redteam", confirm: false }); }',
  // 旧接口 PUT /mode 的 200 回包带 profile（server/server.go:1922）。
  'export async function callSetTaskMode() { const r = await api.setTaskMode("t-1", "src"); const p: string = r.profile; return p; }',
  "",
  "type Equal<X, Y> = (<T>() => T extends X ? 1 : 2) extends <T>() => T extends Y ? 1 : 2 ? true : false;",
  "type Here<T extends true> = T;",
  'type Pk = "profile" | "stance" | "profile_version" | "scope_frozen_at";',
  "export type _FieldsExact = Here<Equal<Task[Pk], string | undefined>>;",
  'export type _SfExact = Here<Equal<Task["scope_frozen_at"], string | undefined>>;',
  'export type _CompanyIdsExact = Here<Equal<Task["company_ids"], number[] | null | undefined>>;',
  "export type _SetTaskModeRet = Here<Equal<Awaited<ReturnType<typeof api.setTaskMode>>, { ok: boolean; mode: string; profile: string }>>;",
  "export type _CatalogExact = Here<Equal<TaskProfile, { key: string; name: string; summary: string; version: string }>>;",
  // changed:true 那一支带可选的 repaired：同档但快照读不出时后端不换档、只重建快照并打上这个标记
  // （server/task_profile.go confirmTaskProfile）；真换档与旧后端都不带。
  "export type _SwitchExact = Here<",
  "  Equal<",
  "    ProfileSwitchOk,",
  "    { ok: boolean; changed: true; from: { profile: string; version: string }; to: { profile: string; version: string }; stance?: string; effects: { immediate: string[]; next_run: string[] }; repaired?: boolean } |",
  "      { ok: boolean; changed: false; profile: string; stance?: string }",
  "  >",
  ">;",
  "",
].join("\n");

function diagnostics() {
  const options = {
    target: ts.ScriptTarget.ES2022,
    lib: ["lib.esnext.d.ts", "lib.dom.d.ts", "lib.dom.iterable.d.ts"],
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    strict: true,
    noEmit: true,
    skipLibCheck: true,
    esModuleInterop: true,
    resolveJsonModule: true,
    isolatedModules: true,
    allowJs: true,
    jsx: ts.JsxEmit.ReactJSX,
    baseUrl: src,
    paths: { "@/*": ["./*"] },
    types: ["node"],
    typeRoots: [path.join(web, "node_modules", "@types")],
  };
  const roots = [
    path.join(src, "lib/api.ts"),
    path.join(src, "lib/types.ts"),
    path.join(src, "lib/task-profile.ts"),
    // 两个 mock 里的 Task 字面量必须一起查：Task 字段一旦改成必选，它们会静默失配，
    // 而 biome 与 node --test 都发现不了（只有 next build 会，但那条被禁止）。
    path.join(src, "lib/mock/data.ts"),
    path.join(src, "lib/mock/handler.ts"),
    CONTRACT,
  ];
  // 虚拟文件：只在 CompilerHost 里注入，不落盘（落盘会变成一个新的源文件，
  // 可能给 biome 集合添一条，进而把 Step 4 (c) 判红）。
  const host = ts.createCompilerHost(options, true);
  const getSourceFile = host.getSourceFile.bind(host);
  const fileExists = host.fileExists.bind(host);
  const readFile = host.readFile.bind(host);
  const isContract = (name) => path.normalize(name) === path.normalize(CONTRACT);
  host.getSourceFile = (name, lang, onErr, create) =>
    isContract(name) ? ts.createSourceFile(name, CONTRACT_TEXT, lang, true) : getSourceFile(name, lang, onErr, create);
  host.fileExists = (name) => isContract(name) || fileExists(name);
  host.readFile = (name) => (isContract(name) ? CONTRACT_TEXT : readFile(name));

  const program = ts.createProgram(roots, options, host);
  return ts.getPreEmitDiagnostics(program).map((d) => {
    const at = d.file
      ? `${path.relative(src, d.file.fileName).split(path.sep).join("/")}:${d.file.getLineAndCharacterOfPosition(d.start).line + 1}`
      : "";
    return `${at} ${ts.flattenDiagnosticMessageText(d.messageText, " ")}`.trim();
  });
}

test("接口层与 Task 契约零类型错误（含契约字面量与两个 mock 的 Task 字面量）", () => {
  assert.deepEqual(diagnostics(), []);
});
