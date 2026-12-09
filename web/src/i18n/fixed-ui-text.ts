import catalog from "./screen-catalog.json";
import type { UITranslate } from "./use-ui-translation";

// Translate only product-authored messages at explicit UI boundaries. Never run
// this over reports, prompts, request bodies, user names or arbitrary AI output.
const fixedKeys = new Map(Object.entries(catalog).map(([key, pair]) => [pair[0], key]));
const localFixed: Record<string, string> = {
  粘贴导入: "fixed.pasteImport",
  留档记录: "fixed.records",
  留档到: "fixed.recordTo",
};

export function translateFixedUIText(text: string, ui: UITranslate): string {
  const key = fixedKeys.get(text) ?? localFixed[text];
  if (key) return ui(key);
  const limit = /^最多 (\d+) 个字符$/.exec(text);
  if (limit) return ui("screen.scopeCharacterLimit", { count: Number(limit[1]) });
  const loaded = /^已载入 (\d+) 字$/.exec(text);
  if (loaded) return ui("fixed.loadedCharacters", { count: Number(loaded[1]) });
  const taskPrefix = "任务 #";
  if (text.startsWith(taskPrefix)) return ui("fixed.taskNumber", { id: text.slice(taskPrefix.length) });
  return text;
}

export function repeaterGroupLabel(group: { id: string; name: string }, ui: UITranslate): string {
  return group.id === "default" && group.name === "默认" ? translateFixedUIText(group.name, ui) : group.name;
}
