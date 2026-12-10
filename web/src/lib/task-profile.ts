// 多场景档位的前端纯函数层：卡片文案、标签、徽标、口径文案与换档弹窗模型。
// 无 React、无网络；文案与后端 taskprofile/*.yaml 的 name 逐字对齐（设计 §10.6 / §10.7）。
// 叫法（2026-12-02 定）：「模式」只指作战模式，选档位的地方叫「档位」，档位的名字不带「模式」二字——
// 后端写的换档告知用的是 yaml 里的 name，这里的卡片名要与它一字不差。

import type { UITranslate } from "@/i18n/use-ui-translation";
import type { ProfileSwitchOk, Task } from "@/lib/types";

export type ProfileKey = "general" | "src" | "redteam";

export interface ProfileCard {
  key: ProfileKey;
  name: string;
  summary: string;
  lines: readonly string[];
}

export interface SwitchDialogModel {
  title: string;
  changes: string[];
  timing: string;
  audit: string;
}

// PROFILE_CARDS 的 name 与 taskprofile/general.yaml、src.yaml、redteam.yaml 的 name 逐字一致；
// lines 取自设计 §10.6 的三档对照表。「只取证、不深入」一行对应 rules.evidence_only（只有 src.yaml 启用），
// 与后端 db/intercept_defaults_v7.go 的七条规则一致。
// clown-src 一行对应各 yaml 的 disabled_skills：通用档 2026-12-10 起放开（老大定：能力边界全部放开），
// SRC 档可见，红队档禁——取代设计 §10.6 里「通用档技能 = 现有可见集全量」那一条（2026-12-04 曾改成通用档禁）。
// 通用档另外两行对应它的 poc.visible_categories（含 exploit）与 approval（1 秒 / allow）。
const EVIDENCE_ONLY_LINE = "只取证、不深入：SQL 注入取数、读文件内容、非白名单命令一律拦下，只留指纹与身份探测";

export const PROFILE_CARDS: readonly ProfileCard[] = [
  {
    key: "general",
    name: "通用",
    summary: "现行标准渗透：全部等级登记并出报告",
    lines: [
      "全部等级登记",
      "范围外地址只记录不拦",
      "带 SRC 挖掘打法库（clown-src）",
      "利用类 PoC 可见",
      "任务里的审批 1 秒自动放行（写 PoC 库除外）",
    ],
  },
  {
    key: "src",
    name: "SRC",
    summary: "平台提交导向：低危默认不登记；范围外拒绝",
    lines: [
      "低危默认不登记、不出报告",
      "拿范围外地址当目标，由「记录」改为「拒绝」",
      "提示词追加 SRC 纪律",
      "带 SRC 挖掘打法库（clown-src）",
      EVIDENCE_ONLY_LINE,
    ],
  },
  {
    key: "redteam",
    name: "红队（内网）",
    summary: "内网条令：范围外出界走审批；目标侧破坏走审批",
    lines: ["范围外地址进待授权，批准后才进范围", "目标侧破坏性操作走审批", "提示词追加红队条令"],
  },
];

const CARD_BY_KEY = new Map<string, ProfileCard>(PROFILE_CARDS.map((card) => [card.key, card]));

// profileLabel 空串=未挂档位，按通用档显示；未知 key 原样返回，方便界面暴露脏数据。
// PROFILE_CARDS keeps canonical Chinese names for backend/YAML parity; ui only
// translates the display boundary.
export function profileLabel(key: string, ui?: UITranslate): string {
  const normalized = key || "general";
  if (!CARD_BY_KEY.has(normalized)) return normalized;
  if (!ui) return CARD_BY_KEY.get(normalized)?.name ?? normalized;
  return ui(`fixed.profile.${normalized}`);
}

// profileBadge 列表徽标：只有 src 与 redteam 出字，general 与未挂档位不出徽标。
export function profileBadge(key: string): { text: string; tone: "src" | "redteam" | "" } {
  if (key === "src") return { text: "SRC", tone: "src" };
  if (key === "redteam") return { text: "红队", tone: "redteam" };
  return { text: "", tone: "" };
}

// effectiveProfile 老任务没有 profile 字段，按 mode 回退，徽标才不丢。
export function effectiveProfile(task: Pick<Task, "profile" | "mode">): string {
  if (task.profile) return task.profile;
  return task.mode === "src" ? "src" : "general";
}

// stanceLabel 与 db/task_profile.go 的两个常量（standard / no_refusal）对齐。
export function stanceLabel(stance: string, ui?: UITranslate): string {
  const key = stance === "no_refusal" ? "noRefusal" : "standard";
  return ui ? ui(`fixed.stance.${key}`) : stance === "no_refusal" ? "不拒答" : "标准";
}

// switchDialogModel 生成换档确认弹窗的三段文案（设计 §10.7）：会变 / 生效 / 留痕。
export function switchDialogModel(
  from: { profile: string; version: string },
  to: { key: string; name: string },
): SwitchDialogModel {
  const toCard = CARD_BY_KEY.get(to.key);
  const lines = toCard?.lines ?? [`切换到「${to.name}」`];
  return {
    title: `把这个任务从「${profileLabel(from.profile)}」换成「${to.name}」？`,
    changes: lines.map((line) => `按新档：${line}`),
    timing: "规则类立即生效；提示词、工具、技能、MCP 从下一次运行起",
    audit: `原档位的定义版本 ${from.version || "（无快照）"} 记入审计，可查`,
  };
}

// canConfirmSwitch 控制换档确认按钮是否可点：必须先勾选「我已了解生效时点」。
export function canConfirmSwitch(checked: boolean): boolean {
  return checked === true;
}

// profileSnapshotBroken 挂了档位却拿不到定义版本：后端解不出快照时 profile_version 为空
// （db.ProfileVersionFromSnapshot 的口径）。这种任务启动会被拦；同档再确认一次即重建快照。
// 老任务没有 profile，不算坏。
export function profileSnapshotBroken(task: Pick<Task, "profile" | "profile_version">): boolean {
  return Boolean(task.profile) && !task.profile_version;
}

// probeNeededForSwitch 换档弹窗要不要为当前选择发预览：目标与当前不同才发。唯一的例外是快照
// 读不出时同档也要发——这时同档确认不是「已在该档」，而是按当前档重建快照，预览会把这一点
// 列进「会变」。口径留空按标准算。
export function probeNeededForSwitch(
  current: { profile: string; stance: string },
  target: { profile: string; stance: string },
  snapshotBroken: boolean,
): boolean {
  const sameTarget =
    current.profile === target.profile && (current.stance || "standard") === (target.stance || "standard");
  return !sameTarget || snapshotBroken;
}

// switchRepairModel 同档修复快照时弹窗的三段文案：档位没变，所以「生效」只讲能不能重新启动。
// 「会变」在拿到后端预览后会被预览的 diffs 覆盖。
export function switchRepairModel(to: { key: string; name: string }): SwitchDialogModel {
  return {
    title: `按当前档位「${to.name}」重建这个任务的档位快照？`,
    changes: ["当前档位快照读不出，任务无法启动；确认后按当前档位重建快照（档位与口径不变）"],
    timing: "重建后即可重新启动任务；档位、口径与规则都不变",
    audit: "重建快照一事记入审计，可查",
  };
}

// switchDoneMessage 确认成功后的提示：修复快照与真正换档说法不同（修复时规则什么都没换）。
export function switchDoneMessage(ok: Extract<ProfileSwitchOk, { changed: true }>): string {
  if (ok.repaired) return "档位快照已重建，档位与口径未变，可以重新启动任务";
  return "已换档，规则类立即生效，提示词/工具/技能从下一次运行起";
}

// profileGateHint 任务页档位条下方的提示。快照读不出：说明怎么重建。因档位被拦下（paused_by_profile_gate）：
// 多半是红队档还没登记测试范围，引导去登记，不再一律说成「快照读不到」；具体原因以任务活动里
// 后端写的那条「未启动」说明为准。没有要提示的情况返回 null。
export function profileGateHint(
  task: Pick<Task, "profile" | "profile_version" | "paused" | "pause_reason">,
): string | null {
  const parkedByGate = task.paused === true && task.pause_reason === "paused_by_profile_gate";
  if (profileSnapshotBroken(task)) {
    return parkedByGate
      ? "档位快照读不出，任务不会启动：点「换档」，保持当前档位并确认即可重建快照，然后点「继续」"
      : "档位快照读不出，任务不会启动：点「换档」，保持当前档位并确认即可重建快照";
  }
  if (parkedByGate) {
    return "本任务因档位要求未启动：红队档需要先登记测试范围（域名 / IP / 网段），登记后点「继续」；其它原因见任务活动里的「未启动」说明";
  }
  return null;
}
