"use client";

import * as React from "react";

import {
  BoxIcon,
  CoinsIcon,
  CpuIcon,
  FlaskConicalIcon,
  HourglassIcon,
  RadioTowerIcon,
  SearchIcon,
  SettingsIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SlidersHorizontalIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldContent, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { localizedError } from "@/i18n/errors";
import { matchesSettingsQuery } from "@/i18n/settings-search";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import type { UITranslate } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import {
  BUDGET_MAX_CALLS,
  budgetCallsFromInput,
  budgetLimit,
  budgetTokensFromWan,
  budgetTokenText,
  budgetWanFromTokens,
} from "@/lib/budget";
import { EVIDENCE_VERIFY_MODES, evidenceVerifyLabel, evidenceVerifyMode } from "@/lib/evidence-verify";
import { idleStopMinutes, idleStopRounds, idleStopRoundsFromInput, idleStopSecondsFromMinutes } from "@/lib/idle-stop";
import type { EgressReport, EvidenceVerifyMode, LLMProfile, ProxyPoolEntry, Settings, WorkerPool } from "@/lib/types";
import { cn } from "@/lib/utils";
import { rollbackSetting } from "@/lib/visibility-toggle";

import { useEgressIp } from "../../_components/egress-ip-banner";
import { IntelligenceCard } from "./_components/agent-behavior-cards";
import { BackupCard } from "./_components/backup-card";
import { BasicAuthCard } from "./_components/basic-auth-card";
import { ChatPreferencesCard } from "./_components/chat-preferences-card";
import { McpServerCard } from "./_components/mcp-server-card";
import { PythonInterpreterCard, WebSearchCard, WorkersCard } from "./_components/runtime-tools-cards";
import { SandboxCard } from "./_components/sandbox-card";
import { BrowserSecurityCard, TrafficRecordingCard } from "./_components/traffic-security-cards";
import { UpdateCard } from "./_components/update-card";
import { VulnIntelCard } from "./_components/vulnintel-card";

// 预算网关的 token 输入框下面给人核对的一行：填得对就写出换算结果（100000 → 即 10 亿 token），0 写「不限」。
function budgetWanHint(input: string, ui: UITranslate): string {
  const tokens = budgetTokensFromWan(input);
  if (tokens === null) {
    return "";
  }
  return tokens === 0 ? ui("fixed.unlimited") : ui("fixed.tokenEquivalent", { count: budgetTokenText(tokens) });
}

type CategoryId = "maintenance" | "security" | "runtime" | "traffic" | "agent" | "preferences" | "network";

const VALID_CATEGORIES: readonly CategoryId[] = [
  "maintenance",
  "security",
  "runtime",
  "traffic",
  "agent",
  "preferences",
  "network",
];

function isCategoryId(value: string): value is CategoryId {
  return (VALID_CATEGORIES as readonly string[]).includes(value);
}

interface SettingsFormState {
  credentialAgent: boolean;
  credentialBinding: boolean;
  intelligenceEnabled: boolean;
  taskAutoTitleEnabled: boolean;
  chatAutoTitleEnabled: boolean;
  trafficCapture: boolean;
  browserScreenshot: boolean;
  browserScreenshotTimestamp: boolean;
  opsecEnabled: boolean;
  agentTrafficBinding: boolean;
  webSearch: boolean;
  backend: string;
  braveKeySet: boolean;
  tavilyKeySet: boolean;
  deepSeekKeySet: boolean;
  webSearchProxy: string;
  globalProxySummary: string;
  proxyPoolCount: number;
  pyInterp: string;
  workers: string;
  workerPools: WorkerPool[];
  injectPlanner: boolean;
  injectWorker: boolean;
  noaCompaction: boolean;
}

const DEFAULT_SETTINGS_STATE: SettingsFormState = {
  credentialAgent: false,
  credentialBinding: false,
  intelligenceEnabled: true,
  taskAutoTitleEnabled: false,
  chatAutoTitleEnabled: false,
  trafficCapture: false,
  browserScreenshot: true,
  browserScreenshotTimestamp: true,
  opsecEnabled: false,
  agentTrafficBinding: true,
  webSearch: false,
  backend: "ddgs",
  braveKeySet: false,
  tavilyKeySet: false,
  deepSeekKeySet: false,
  webSearchProxy: "",
  globalProxySummary: "",
  proxyPoolCount: 0,
  pyInterp: "",
  workers: "3",
  workerPools: [],
  injectPlanner: true,
  injectWorker: true,
  noaCompaction: false,
};

function mapSettingsToState(s: Settings): SettingsFormState {
  return {
    credentialAgent: !!s.credential_agent_enabled,
    credentialBinding: !!s.credential_traffic_binding,
    intelligenceEnabled: s.task_intelligence_enabled !== false,
    taskAutoTitleEnabled: !!s.task_auto_title_enabled,
    chatAutoTitleEnabled: !!s.chat_auto_title_enabled,
    trafficCapture: !!s.traffic_capture,
    browserScreenshot: s.browser_screenshot_enabled !== false,
    browserScreenshotTimestamp: s.browser_screenshot_timestamp_enabled !== false,
    opsecEnabled: !!s.opsec_enabled,
    agentTrafficBinding: s.agent_traffic_binding !== false,
    webSearch: !!s.web_search_enabled,
    backend: s.web_search_backend || "ddgs",
    braveKeySet: !!s.brave_key_set,
    tavilyKeySet: !!s.tavily_key_set,
    deepSeekKeySet: !!s.deepseek_search_key_set,
    webSearchProxy: s.web_search_proxy ?? "",
    globalProxySummary: s.global_proxy ?? "",
    proxyPoolCount: (s.proxy_pool ?? []).length,
    pyInterp: s.python_interpreter ?? "",
    workers: String(s.workers ?? 3),
    workerPools: Array.isArray(s.worker_pools) ? s.worker_pools : [],
    injectPlanner: s.constraints_inject_planner !== false,
    injectWorker: s.constraints_inject_worker !== false,
    noaCompaction: !!s.noa_compaction,
  };
}

export default function SystemSettingsPage() {
  const { t, liveT, i18n } = useLiveTranslation();
  const ui: UITranslate = React.useCallback((key, values) => String(t(key, values ?? {})), [t]);
  const [state, setState] = React.useState<SettingsFormState>(DEFAULT_SETTINGS_STATE);
  const [llmProfiles, setLlmProfiles] = React.useState<LLMProfile[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [settingsLoaded, setSettingsLoaded] = React.useState(false);
  const [settingQuery, setSettingQuery] = React.useState("");
  const [activeCategory, setActiveCategory] = React.useState<CategoryId>("maintenance");

  const [evidenceVerify, setEvidenceVerify] = React.useState<EvidenceVerifyMode>("warn");
  // 空转止损的两个数字：输入框里是字符串（允许用户先清空再填），保存时才换算并校验。
  const [idleStopRoundsInput, setIdleStopRoundsInput] = React.useState("");
  const [idleStopMinutesInput, setIdleStopMinutesInput] = React.useState("");
  // 预算网关的四个数字：token 两项在输入框里以「万」为单位；同样是字符串，保存时才换算并校验。
  const [budgetInputs, setBudgetInputs] = React.useState({
    taskTokens: "",
    taskCalls: "",
    intentTokens: "",
    intentCalls: "",
  });
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [deepSeekKeySet, setDeepSeekKeySet] = React.useState(false);
  const [deepSeekKeyInput, setDeepSeekKeyInput] = React.useState("");
  const [proxyInput, setProxyInput] = React.useState("");
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [proxyPool, setProxyPool] = React.useState<ProxyPoolEntry[]>([]);
  const [proxyPoolActiveId, setProxyPoolActiveId] = React.useState("");
  const [proxyPoolText, setProxyPoolText] = React.useState("");
  const [proxyPoolTimed, setProxyPoolTimed] = React.useState(false);
  const [proxyPoolInterval, setProxyPoolInterval] = React.useState("30");
  const [proxyPoolFailure, setProxyPoolFailure] = React.useState(false);
  const [proxyPoolStrategy, setProxyPoolStrategy] = React.useState<"sequential" | "random">("sequential");
  const [proxyPoolThreshold, setProxyPoolThreshold] = React.useState("3");
  const [proxyPoolCooldown, setProxyPoolCooldown] = React.useState("60");
  const [proxyPoolHealthInterval, setProxyPoolHealthInterval] = React.useState("30");
  const [proxyPoolLogs, setProxyPoolLogs] = React.useState<
    Array<{ at: string; from: string; to: string; reason: string }>
  >([]);
  const [proxyReconnectMax, setProxyReconnectMax] = React.useState("5");
  const [proxyReconnectInterval, setProxyReconnectInterval] = React.useState("30");
  const [savingEgressVisibility, setSavingEgressVisibility] = React.useState(false);
  // 出口探测：测一次真实请求，拿到"直连 / 经全局代理"两条出口 IP。
  const [egressTesting, setEgressTesting] = React.useState(false);
  const [egressReport, setEgressReport] = React.useState<EgressReport | null>(null);
  // 请求序号：改了输入/保存/切捕获之后，在途请求回来时序号已经变了，直接丢弃。
  // 不这么做会出现"结果刚被清空，又被上一次的响应填回来"。
  const egressSeq = React.useRef(0);
  // 清空结果并作废在途请求。
  const clearEgressReport = () => {
    egressSeq.current += 1;
    setEgressReport(null);
    setEgressTesting(false);
  };
  // 探测地址：留空用公网回显；隔离网填内网回显服务。
  const [egressProbeUrl, setEgressProbeUrl] = React.useState("");
  const [savingEgressProbeUrl, setSavingEgressProbeUrl] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  // 四个本地开关（约束注入 planner/worker、自动标题 task/chat）与 noa 压缩各自在飞：
  // 回包只写本字段、失败按函数式回滚，避免整份回包把另一个开关退回旧值。
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  const [taskAutoTitleEnabled, setTaskAutoTitleEnabled] = React.useState(false);
  const [chatAutoTitleEnabled, setChatAutoTitleEnabled] = React.useState(false);
  const {
    enabled: showEgressIp,
    isLoading: egressProbeLoading,
    setEnabled: toggleEgressVisibility,
    probeEgress,
  } = useEgressIp();

  const apply = React.useCallback((s: Settings) => {
    setState(mapSettingsToState(s));
    setEvidenceVerify(evidenceVerifyMode(s.evidence_verify));
    setIdleStopRoundsInput(String(idleStopRounds(s.idle_stop_rounds)));
    setIdleStopMinutesInput(String(idleStopMinutes(s.idle_stop_seconds)));
    setBudgetInputs({
      taskTokens: String(budgetWanFromTokens(s.task_budget_tokens)),
      taskCalls: String(budgetLimit(s.task_budget_calls, BUDGET_MAX_CALLS)),
      intentTokens: String(budgetWanFromTokens(s.intent_budget_tokens)),
      intentCalls: String(budgetLimit(s.intent_budget_calls, BUDGET_MAX_CALLS)),
    });
    setGlobalProxyInput(s.global_proxy ?? "");
    setProxyPool(s.proxy_pool ?? []);
    setProxyPoolActiveId(s.proxy_pool_active_id ?? "");
    setProxyPoolTimed(!!s.proxy_rotate_timed_enabled);
    setProxyPoolInterval(String(s.proxy_rotate_interval_seconds ?? 30));
    setProxyPoolFailure(!!s.proxy_rotate_on_failure);
    setProxyPoolStrategy(s.proxy_rotate_strategy === "random" ? "random" : "sequential");
    setProxyPoolThreshold(String(s.proxy_health_fail_threshold ?? 3));
    setProxyPoolCooldown(String(s.proxy_health_cooldown_seconds ?? 60));
    setProxyPoolHealthInterval(String(s.proxy_health_check_interval_seconds ?? 30));
    setProxyPoolLogs(s.proxy_pool_switch_log ?? []);
    setProxyReconnectMax(String(s.proxy_reconnect_max_attempts ?? 5));
    setProxyReconnectInterval(String(s.proxy_reconnect_interval_seconds ?? 30));
    setEgressProbeUrl(s.egress_probe_url ?? "");
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
    setTaskAutoTitleEnabled(!!s.task_auto_title_enabled);
    setChatAutoTitleEnabled(!!s.chat_auto_title_enabled);
  }, []);

  // Restore active tab from URL hash on mount (client-only to keep SSR deterministic).
  React.useEffect(() => {
    const hash = window.location.hash.replace(/^#/, "");
    if (isCategoryId(hash)) {
      setActiveCategory(hash);
    }
  }, []);

  const selectCategory = React.useCallback((id: CategoryId) => {
    setActiveCategory(id);
    setSettingQuery("");
    if (typeof window !== "undefined") {
      window.history.replaceState(null, "", `#${id}`);
    }
  }, []);

  // 没检索词时按当前分类显示；有检索词时按卡片自己的关键词判（与 items 的 keywords 同口径）。
  const isSettingVisible = (category: CategoryId, keywords: string) => {
    const query = settingQuery.trim().toLowerCase();
    if (query) return keywords.toLowerCase().includes(query);
    return activeCategory === category;
  };

  React.useEffect(() => {
    api
      .settings()
      .then((s) => {
        apply(s);
        setSettingsLoaded(true);
        void api
          .proxyPool()
          .then((pool) => {
            setProxyPool(pool.entries);
            setProxyPoolActiveId(pool.active_id);
            setProxyPoolLogs(pool.switch_log);
          })
          .catch(() => undefined);
      })
      .catch(() => {
        setSettingsLoaded(false);
        toast.error(liveT("settings.workerConfigLocked"));
      })
      .finally(() => setLoaded(true));
  }, [apply, liveT]);

  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setLlmProfiles)
      .catch(() => setLlmProfiles([]));
  }, []);

  const categories = [
    {
      id: "maintenance" as const,
      label: t("settings.category.maintenance"),
      hint: t("settings.category.maintenanceHint"),
      icon: SettingsIcon,
    },
    {
      id: "security" as const,
      label: t("settings.category.security"),
      hint: t("settings.category.securityHint"),
      icon: ShieldCheckIcon,
    },
    {
      id: "runtime" as const,
      label: t("settings.category.runtime"),
      hint: t("settings.category.runtimeHint"),
      icon: BoxIcon,
    },
    {
      id: "traffic" as const,
      label: t("settings.category.traffic"),
      hint: t("settings.category.trafficHint"),
      icon: RadioTowerIcon,
    },
    {
      id: "agent" as const,
      label: t("settings.category.agent"),
      hint: t("settings.category.agentHint"),
      icon: CpuIcon,
    },
    {
      id: "network" as const,
      label: t("settings.category.network"),
      hint: t("settings.category.networkHint"),
      icon: SearchIcon,
    },
    {
      id: "preferences" as const,
      label: t("settings.category.preferences"),
      hint: t("settings.category.preferencesHint"),
      icon: SlidersHorizontalIcon,
    },
  ];

  const items: Array<{
    id: string;
    category: CategoryId;
    keywordKeys: string[];
    keywords?: string[];
    render: () => React.ReactNode;
  }> = [
    {
      id: "update",
      category: "maintenance",
      keywordKeys: ["settings.keywords.update"],
      render: () => <UpdateCard />,
    },
    {
      id: "backup",
      category: "maintenance",
      keywordKeys: ["settings.keywords.backup"],
      render: () => <BackupCard />,
    },
    {
      id: "vulnIntel",
      category: "network",
      keywordKeys: ["settings.keywords.vulnIntel"],
      render: () => (isSettingVisible("network", t("settings.keywords.vulnIntel")) ? <VulnIntelCard /> : null),
    },
    {
      id: "basicAuth",
      category: "security",
      keywordKeys: ["settings.keywords.basicAuth"],
      render: () => <BasicAuthCard />,
    },
    {
      id: "mcpServer",
      category: "security",
      keywordKeys: ["settings.keywords.mcpServer"],
      render: () => <McpServerCard />,
    },
    {
      id: "sandbox",
      category: "runtime",
      keywordKeys: ["settings.keywords.sandbox"],
      render: () => <SandboxCard />,
    },
    {
      id: "workers",
      category: "runtime",
      keywordKeys: ["settings.keywords.workers"],
      render: () => (
        <WorkersCard
          loaded={loaded}
          settingsLoaded={settingsLoaded}
          initialWorkers={state.workers}
          initialWorkerPools={state.workerPools}
          llmProfiles={llmProfiles}
          onSettingsUpdated={apply}
        />
      ),
    },
    {
      id: "python",
      category: "runtime",
      keywordKeys: ["settings.keywords.python"],
      render: () => (
        <PythonInterpreterCard loaded={loaded} initialInterpreter={state.pyInterp} onSettingsUpdated={apply} />
      ),
    },
    {
      id: "trafficRecording",
      category: "traffic",
      keywordKeys: ["settings.keywords.trafficCapture", "settings.keywords.trafficBinding"],
      render: () => (
        <TrafficRecordingCard
          loaded={loaded}
          trafficCapture={state.trafficCapture}
          agentTrafficBinding={state.agentTrafficBinding}
          onSettingsUpdated={apply}
        />
      ),
    },
    {
      id: "browserSecurity",
      category: "traffic",
      keywordKeys: ["settings.keywords.browserSecurity"],
      render: () => (
        <BrowserSecurityCard
          loaded={loaded}
          browserScreenshot={state.browserScreenshot}
          browserScreenshotTimestamp={state.browserScreenshotTimestamp}
          opsecEnabled={state.opsecEnabled}
          onSettingsUpdated={apply}
        />
      ),
    },
    {
      id: "globalProxy",
      category: "traffic",
      keywordKeys: ["settings.keywords.globalProxy"],
      render: () => (
        <Card className="">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("settings.globalProxy")}
            </CardTitle>
            <CardDescription>{t("settings.globalProxyHelp")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-5">
            <section className="space-y-2">
              <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
                {t("settings.proxyAddress")}
              </Label>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  id="global-proxy"
                  className="min-w-0 flex-1"
                  autoComplete="off"
                  placeholder={t("settings.globalProxyPlaceholder")}
                  value={globalProxyInput}
                  disabled={!loaded || savingGlobalProxy}
                  onChange={(e) => {
                    setGlobalProxyInput(e.target.value);
                    // 旧结果对应的是上一次的地址，留着会让人以为新值已经测过。
                    clearEgressReport();
                  }}
                />
                <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                  {t("settings.save")}
                </Button>
                {/* 测表单里当前的值，不要求先保存。 */}
                <Button type="button" variant="outline" onClick={testEgress} disabled={!loaded || egressTesting}>
                  {t(egressTesting ? "settings.testing" : "settings.testProxy")}
                </Button>
              </div>
              <p className="text-muted-foreground text-xs">
                {t(globalProxyInput.trim() ? "settings.proxyConfigured" : "settings.proxyUnconfigured")}
              </p>
              <details className="text-xs">
                <summary className="text-muted-foreground cursor-pointer select-none">{t("settings.howProxyWorks")}</summary>
                <p className="text-muted-foreground mt-2 max-w-4xl leading-relaxed">{t("settings.howProxyWorksHelp")}</p>
              </details>
            </section>
            <details className="text-xs">
              <summary className="text-muted-foreground cursor-pointer select-none">{t("settings.reconnection")}</summary>
              <div className="mt-3 space-y-3 rounded-md border p-3 sm:p-4">
                <p className="text-muted-foreground">{t("settings.reconnectionHelp")}</p>
                <div className="grid grid-cols-1 items-end gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]">
                  <div className="space-y-1.5">
                    <Label htmlFor="proxy-reconnect-max">{t("settings.reconnectAttempts")}</Label>
                    <Input
                      id="proxy-reconnect-max"
                      type="number"
                      min={1}
                      value={proxyReconnectMax}
                      onChange={(e) => setProxyReconnectMax(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="proxy-reconnect-interval">{t("settings.reconnectInterval")}</Label>
                    <Input
                      id="proxy-reconnect-interval"
                      type="number"
                      min={1}
                      value={proxyReconnectInterval}
                      onChange={(e) => setProxyReconnectInterval(e.target.value)}
                    />
                  </div>
                  <Button type="button" variant="outline" className="w-full sm:w-auto" onClick={saveProxyReconnect}>
                    {t("settings.savePolicy")}
                  </Button>
                </div>
              </div>
            </details>
            <div className="flex items-center justify-between gap-4 rounded-md border px-3 py-2">
              <div className="min-w-0">
                <Label htmlFor="show-egress-ip" className="text-sm font-normal">
                  {t("settings.showEgress")}
                </Label>
                <p className="text-muted-foreground text-xs">{t("settings.showEgressHelp")}</p>
              </div>
              <Switch
                id="show-egress-ip"
                checked={showEgressIp}
                disabled={!settingsLoaded || savingEgressVisibility || egressProbeLoading}
                onCheckedChange={(checked) => void toggleEgressVisibility(checked)}
              />
            </div>
            {/* 紧贴结果区：用户看两行时正好需要它。细节放文档。 */}
            <details className="text-xs">
              <summary className="text-muted-foreground cursor-pointer select-none">{t("settings.egressTestDetails")}</summary>
              <p className="text-muted-foreground mt-2 leading-relaxed">{t("settings.egressTestHelp")}</p>
            </details>
            {/* 内网里公网回显不可达，两行都会失败——不是代理坏了。 */}
            <details className="text-xs">
              <summary className="text-muted-foreground cursor-pointer select-none">{t("settings.customProbe")}</summary>
              <div className="mt-2 flex flex-col gap-2">
                <Label htmlFor="egress-probe-url">{t("settings.probeUrl")}</Label>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Input
                    id="egress-probe-url"
                    autoComplete="off"
                    placeholder={t("settings.probePlaceholder")}
                    value={egressProbeUrl}
                    disabled={!settingsLoaded || savingEgressProbeUrl}
                    onChange={(e) => {
                      setEgressProbeUrl(e.target.value);
                      clearEgressReport();
                    }}
                  />
                  <Button
                    type="button"
                    variant="outline"
                    disabled={!settingsLoaded || savingEgressProbeUrl}
                    onClick={() => void saveEgressProbeUrl()}
                  >
                    {t(savingEgressProbeUrl ? "settings.saving" : "settings.saveProbe")}
                  </Button>
                </div>
                <span className="text-muted-foreground leading-relaxed">{t("settings.probePersistenceHelp")}</span>
                <span className="text-muted-foreground leading-relaxed">
                  {t("settings.probeResponseStart")} <code>{'{"ip":"1.2.3.4"}'}</code>
                  {t("settings.probeResponseEnd")}
                </span>
              </div>
            </details>
            {egressReport && (
              <div className="flex flex-col gap-1 text-xs">
                {egressReport.checks.map((c) => {
                  // 经 MITM 时 via 是 HTTP（MITM 自己是代理），标出来会让人以为填错了。
                  const viaCapture = !!c.path && c.path !== egressReport.configured;
                  return (
                    <div key={c.key} className="flex flex-wrap items-center gap-x-2">
                      <span
                        className={
                          c.skipped ? "text-muted-foreground" : c.result.ok ? "text-emerald-600" : "text-destructive"
                        }
                      >
                        {c.skipped ? "—" : c.result.ok ? "✓" : "✗"}
                      </span>

                      <span
                        className="w-56 shrink-0"
                        title={
                          c.key === "direct"
                            ? t("settings.directProbeHint")
                            : viaCapture
                              ? t("settings.captureProbeHint", { path: c.path })
                              : t("settings.proxyProbeHint")
                        }
                      >
                        {c.label}
                      </span>
                      {c.skipped ? (
                        <span className="text-muted-foreground">{c.skip_reason}</span>
                      ) : c.result.ok ? (
                        <span className="font-mono">
                          <span title={t("settings.outboundIpHint")}>{c.result.exit_ip}</span> ·{" "}
                          <span title={t("settings.latencyHint")}>
                            {c.result.latency_ms}ms
                          </span>
                          {c.result.via && c.result.via !== "direct" && !viaCapture && (
                            <span className="text-muted-foreground"> {t("settings.viaPrefix")} {c.result.via_label ?? c.result.via}</span>
                          )}
                        </span>
                      ) : (
                        // 只显示第一个地址的原因：refused=代理没开，timeout=出不了网。
                        <span className="text-destructive">
                          {c.result.probes?.find((p) => p.error)?.error ?? c.result.error}
                        </span>
                      )}
                    </div>
                  );
                })}
                {egressReport.warnings?.map((w) => (
                  <p key={w} className="text-amber-700">
                    ⚠ {w}
                  </p>
                ))}
              </div>
            )}
            <section className="space-y-3 border-t pt-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <p className="text-sm font-medium">
                    {t("settings.proxyPool")} <span className="text-muted-foreground font-normal">{proxyPool.length}</span>
                  </p>
                  <p className="text-muted-foreground mt-1 text-xs">
                    {t("settings.currentProxyPrefix")}
                    {proxyPool.find((entry) => entry.id === proxyPoolActiveId)?.name ??
                      t(proxyPoolActiveId ? "settings.selectedProxy" : "settings.direct")}
                  </p>
                </div>
                <Button type="button" variant="outline" size="sm" onClick={testAllProxyPool}>
                  {t("settings.testAll")}
                </Button>
              </div>
              <details className="rounded-md border px-3 py-2 text-xs">
                <summary className="text-muted-foreground cursor-pointer select-none">{t("settings.importProxies")}</summary>
                <Textarea
                  className="mt-3 font-mono"
                  rows={3}
                  placeholder={t("settings.importPlaceholder")}
                  value={proxyPoolText}
                  onChange={(e) => setProxyPoolText(e.target.value)}
                />
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <Button type="button" size="sm" onClick={importProxyPool} disabled={!proxyPoolText.trim()}>
                    {t("settings.import")}
                  </Button>
                  <span className="text-muted-foreground">{t("settings.proxyCredentialsHidden")}</span>
                </div>
              </details>
              <div className="space-y-2">
                {proxyPool.length === 0 ? (
                  <p className="text-muted-foreground text-xs">{t("settings.emptyProxyPool")}</p>
                ) : (
                  proxyPool.map((entry) => (
                    <div
                      key={entry.id}
                      className="grid gap-3 rounded-md border p-3 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-center"
                    >
                      <div className="flex min-w-0 items-start gap-3">
                        <Switch
                          checked={entry.enabled}
                          onCheckedChange={() => toggleProxyPoolEntry(entry)}
                          aria-label={t("settings.enableProxy")}
                        />
                        <div className="grid min-w-0 flex-1 gap-x-5 gap-y-2 text-xs sm:grid-cols-2">
                          <div className="min-w-0">
                            <p className="text-muted-foreground">{t("settings.proxyAddress")}</p>
                            <p className="truncate font-mono" title={entry.url}>
                              {entry.name ? `${entry.name} · ` : ""}
                              {entry.url}
                            </p>
                          </div>
                          <div>
                            <p className="text-muted-foreground">{t("settings.testOutboundIp")}</p>
                            <p className="break-all font-mono">
                              {entry.egress_ip || t(entry.last_error ? "settings.probeFailed" : "settings.notTested")}
                            </p>
                          </div>
                          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                            <span
                              className={
                                entry.health === "healthy"
                                  ? "text-emerald-600"
                                  : entry.health === "disabled"
                                    ? "text-muted-foreground"
                                    : "text-amber-600"
                              }
                            >
                              {!entry.enabled
                                ? t("settings.disabled")
                                : entry.health === "healthy"
                                  ? t("settings.healthy")
                                  : entry.health === "unhealthy-cooling"
                                    ? t("settings.coolingDown")
                                    : t("settings.pendingCheck")}
                            </span>
                            {entry.id === proxyPoolActiveId && <span className="text-primary">{t("settings.activeProxy")}</span>}
                            <span className="text-muted-foreground">{t("settings.failureCount", { count: entry.consecutive_failures })}</span>
                          </div>
                          <div className="text-muted-foreground">
                            {entry.latency_ms != null ? `${entry.latency_ms} ms` : t("settings.noLatency")}
                            {entry.last_checked_at &&
                              !entry.last_checked_at.startsWith("0001-") &&
                              ` · ${new Date(entry.last_checked_at).toLocaleTimeString()}`}
                            {entry.last_error && <span className="text-destructive"> · {entry.last_error}</span>}
                          </div>
                        </div>
                      </div>
                      <div className="flex justify-end gap-1">
                        <Button type="button" variant="ghost" size="sm" onClick={() => testOneProxyPool(entry.id)}>
                          {t("settings.test")}
                        </Button>
                        <Button type="button" variant="ghost" size="sm" onClick={() => deleteProxyPoolEntry(entry.id)}>
                          {t("settings.delete")}
                        </Button>
                      </div>
                    </div>
                  ))
                )}
              </div>
              <details className="rounded-md border px-3 py-2 text-xs">
                <summary className="text-muted-foreground cursor-pointer select-none">{t("settings.rotationHealth")}</summary>
                <div className="mt-3 space-y-3">
                  <p className="text-muted-foreground">{t("settings.rotationHealthHelp")}</p>
                  <div className="flex flex-wrap items-center gap-x-8 gap-y-3 border-b pb-3">
                    <div className="flex items-center gap-3">
                      <Label htmlFor="proxy-pool-timed">{t("settings.timedRotation")}</Label>
                      <Switch id="proxy-pool-timed" checked={proxyPoolTimed} onCheckedChange={setProxyPoolTimed} />
                    </div>
                    <div className="flex items-center gap-3">
                      <Label htmlFor="proxy-pool-failure">{t("settings.failureRotation")}</Label>
                      <Switch
                        id="proxy-pool-failure"
                        checked={proxyPoolFailure}
                        onCheckedChange={setProxyPoolFailure}
                      />
                    </div>
                  </div>
                  <div className="grid max-w-2xl grid-cols-1 gap-x-5 gap-y-4 sm:grid-cols-2">
                    <div className="space-y-1.5">
                      <Label htmlFor="proxy-pool-strategy">{t("settings.rotationOrder")}</Label>
                      <Select
                        value={proxyPoolStrategy}
                        onValueChange={(v) => setProxyPoolStrategy(v as "sequential" | "random")}
                      >
                        <SelectTrigger id="proxy-pool-strategy" className="w-full">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="sequential">{t("settings.sequential")}</SelectItem>
                          <SelectItem value="random">{t("settings.random")}</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="proxy-pool-interval">{t("settings.rotationInterval")}</Label>
                      <Input
                        id="proxy-pool-interval"
                        type="number"
                        min={3}
                        value={proxyPoolInterval}
                        onChange={(e) => setProxyPoolInterval(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="proxy-pool-threshold">{t("settings.failureThreshold")}</Label>
                      <Input
                        id="proxy-pool-threshold"
                        type="number"
                        min={1}
                        value={proxyPoolThreshold}
                        onChange={(e) => setProxyPoolThreshold(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="proxy-pool-cooldown">{t("settings.cooldown")}</Label>
                      <Input
                        id="proxy-pool-cooldown"
                        type="number"
                        min={1}
                        value={proxyPoolCooldown}
                        onChange={(e) => setProxyPoolCooldown(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="proxy-pool-health-interval">{t("settings.healthInterval")}</Label>
                      <Input
                        id="proxy-pool-health-interval"
                        type="number"
                        min={1}
                        value={proxyPoolHealthInterval}
                        onChange={(e) => setProxyPoolHealthInterval(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="flex justify-end border-t pt-3">
                    <Button
                      type="button"
                      variant="outline"
                      className="w-full sm:w-auto"
                      onClick={saveProxyPoolStrategy}
                    >
                      {t("settings.saveRotation")}
                    </Button>
                  </div>
                </div>
              </details>
              {proxyPoolLogs.length > 0 && (
                <details className="text-xs">
                  <summary className="text-muted-foreground cursor-pointer select-none">
                    {t("settings.switchHistory", { count: proxyPoolLogs.length })}
                  </summary>
                  <div className="mt-2 space-y-1">
                    {proxyPoolLogs
                      .slice(-5)
                      .reverse()
                      .map((log) => (
                        <p key={`${log.at}-${log.to}`} className="text-muted-foreground">
                          {new Date(log.at).toLocaleTimeString()} · {log.from || t("settings.direct")} → {log.to || t("settings.direct")} ·{" "}
                          {log.reason}
                        </p>
                      ))}
                  </div>
                </details>
              )}
            </section>
          </CardContent>
        </Card>
      ),
    },
    {
      id: "evidenceVerify",
      category: "agent",
      keywordKeys: ["settings.keywords.evidence"],
      render: () => (
        <Card className="">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheckIcon className="size-4" />
              {t("settings.evidenceTitle")}
            </CardTitle>
            <CardDescription id="evidence-verify-description">
              {t("settings.evidenceHelp")}
              <b>{t("settings.evidenceModesHelp")}</b>
              <br />
              {t("settings.evidenceDefault")}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="evidence-verify" className="text-sm font-normal text-muted-foreground">
              {t("settings.evidenceLevel")}
            </Label>
            <Select
              value={evidenceVerify}
              onValueChange={(v) => changeEvidenceVerify(evidenceVerifyMode(v))}
              disabled={!loaded || saving}
            >
              <SelectTrigger id="evidence-verify" aria-describedby="evidence-verify-description" className="w-56">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {EVIDENCE_VERIFY_MODES.map((mode) => (
                  <SelectItem key={mode} value={mode}>
                    {evidenceVerifyLabel(mode)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>
      ),
    },
    {
      id: "idleStop",
      category: "agent",
      keywordKeys: ["settings.keywords.idleStop"],
      render: () => (
        <Card className="">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <HourglassIcon className="size-4" />
              {t("settings.idleStopTitle")}
            </CardTitle>
            <CardDescription id="idle-stop-description">
              {t("settings.idleStopHelp")}
              <b>{t("settings.idleStopZero")}</b>
              {t("settings.idleStopReset")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="grid max-w-xl grid-cols-1 gap-x-5 gap-y-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="idle-stop-rounds">{t("settings.idleWorkerCalls")}</Label>
                <Input
                  id="idle-stop-rounds"
                  type="number"
                  min={0}
                  max={100}
                  step={1}
                  value={idleStopRoundsInput}
                  onChange={(e) => setIdleStopRoundsInput(e.target.value)}
                  disabled={!loaded || saving}
                  aria-describedby="idle-stop-description"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="idle-stop-minutes">{t("settings.idleTaskMinutes")}</Label>
                <Input
                  id="idle-stop-minutes"
                  type="number"
                  min={0}
                  step={5}
                  value={idleStopMinutesInput}
                  onChange={(e) => setIdleStopMinutesInput(e.target.value)}
                  disabled={!loaded || saving}
                  aria-describedby="idle-stop-description"
                />
              </div>
            </div>
            <div className="mt-4 flex justify-end border-t pt-3">
              <Button
                type="button"
                variant="outline"
                className="w-full sm:w-auto"
                onClick={saveIdleStop}
                disabled={!loaded || saving}
              >
                {t("settings.saveIdleStop")}
              </Button>
            </div>
          </CardContent>
        </Card>
      ),
    },
    {
      id: "budget",
      category: "agent",
      keywordKeys: ["settings.keywords.budget"],
      render: () => (
        <Card className="">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CoinsIcon className="size-4" />
              {t("settings.budgetTitle")}
            </CardTitle>
            <CardDescription id="budget-description">
              {t("settings.budgetHelp")}
              <b>{t("fixed.budgetDefaults")}</b>
              {t("settings.budgetEffective")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="grid max-w-xl grid-cols-1 gap-x-5 gap-y-4 sm:grid-cols-2">
              <p className="font-medium text-muted-foreground text-sm sm:col-span-2">{t("settings.wholeTask")}</p>
              <div className="space-y-1.5">
                <Label htmlFor="budget-task-tokens">{t("settings.tokenLimitWan")}</Label>
                <Input
                  id="budget-task-tokens"
                  type="number"
                  min={0}
                  step={1}
                  value={budgetInputs.taskTokens}
                  onChange={(e) => setBudgetInputs((prev) => ({ ...prev, taskTokens: e.target.value }))}
                  disabled={!loaded || saving}
                  aria-describedby="budget-description"
                />
                {budgetWanHint(budgetInputs.taskTokens, ui) && (
                  <p className="text-muted-foreground text-xs">{budgetWanHint(budgetInputs.taskTokens, ui)}</p>
                )}
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="budget-task-calls">{t("settings.callLimit")}</Label>
                <Input
                  id="budget-task-calls"
                  type="number"
                  min={0}
                  step={1}
                  value={budgetInputs.taskCalls}
                  onChange={(e) => setBudgetInputs((prev) => ({ ...prev, taskCalls: e.target.value }))}
                  disabled={!loaded || saving}
                  aria-describedby="budget-description"
                />
              </div>
              <p className="font-medium text-muted-foreground text-sm sm:col-span-2">{t("settings.singleIntent")}</p>
              <div className="space-y-1.5">
                <Label htmlFor="budget-intent-tokens">{t("settings.tokenLimitWan")}</Label>
                <Input
                  id="budget-intent-tokens"
                  type="number"
                  min={0}
                  step={1}
                  value={budgetInputs.intentTokens}
                  onChange={(e) => setBudgetInputs((prev) => ({ ...prev, intentTokens: e.target.value }))}
                  disabled={!loaded || saving}
                  aria-describedby="budget-description"
                />
                {budgetWanHint(budgetInputs.intentTokens, ui) && (
                  <p className="text-muted-foreground text-xs">{budgetWanHint(budgetInputs.intentTokens, ui)}</p>
                )}
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="budget-intent-calls">{t("settings.callLimit")}</Label>
                <Input
                  id="budget-intent-calls"
                  type="number"
                  min={0}
                  step={1}
                  value={budgetInputs.intentCalls}
                  onChange={(e) => setBudgetInputs((prev) => ({ ...prev, intentCalls: e.target.value }))}
                  disabled={!loaded || saving}
                  aria-describedby="budget-description"
                />
              </div>
            </div>
            <div className="mt-4 flex justify-end border-t pt-3">
              <Button
                type="button"
                variant="outline"
                className="w-full sm:w-auto"
                onClick={saveBudget}
                disabled={!loaded || saving}
              >
                {t("settings.saveBudget")}
              </Button>
            </div>
          </CardContent>
        </Card>
      ),
    },
    {
      id: "constraints",
      category: "agent",
      keywordKeys: ["settings.keywords.constraints"],
      render: () => (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("settings.constraintInjection")}
            </CardTitle>
            <CardDescription>
              {t("settings.constraintHelpStart")}
              <b>{t("settings.constraints")}</b>
              {t("settings.constraintHelpMiddle")}
              <br />
              {t("settings.constraintTargetsStart")}
              <b>{t("settings.planner")}</b>
              {t("settings.and")}
              <b>{t("settings.worker")}</b>
              {t("settings.constraintTargetsEnd")}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                {t("settings.injectPlanner")}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded || saving}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                {t("settings.injectWorker")}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded || saving}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>
      ),
    },
    {
      id: "intelligence",
      category: "agent",
      keywordKeys: ["settings.keywords.intelligence"],
      render: () => (
        <IntelligenceCard
          loaded={loaded}
          intelligenceEnabled={state.intelligenceEnabled}
          credentialAgent={state.credentialAgent}
          credentialBinding={state.credentialBinding}
          onSettingsUpdated={apply}
        />
      ),
    },
    {
      id: "automation",
      category: "agent",
      keywordKeys: ["settings.keywords.autoTitles", "settings.keywords.noa"],
      render: () => (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              {t("settings.automationTitle")}
            </CardTitle>
            <CardDescription>{t("settings.automationHelp")}</CardDescription>
          </CardHeader>
          <CardContent>
            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="task-auto-title">{t("settings.taskNames")}</FieldLabel>
                <FieldDescription>{t("settings.taskNamesHelp")}</FieldDescription>
              </FieldContent>
              <Switch
                id="task-auto-title"
                checked={taskAutoTitleEnabled}
                disabled={!loaded || saving}
                onCheckedChange={(value) => toggleAutoTitle("task_auto_title_enabled", value)}
              />
            </Field>
            <Field orientation="horizontal" className="mt-5">
              <FieldContent>
                <FieldLabel htmlFor="chat-auto-title">{t("settings.chatTitles")}</FieldLabel>
                <FieldDescription>{t("settings.chatTitlesHelp")}</FieldDescription>
              </FieldContent>
              <Switch
                id="chat-auto-title"
                checked={chatAutoTitleEnabled}
                disabled={!loaded || saving}
                onCheckedChange={(value) => toggleAutoTitle("chat_auto_title_enabled", value)}
              />
            </Field>
            <Field orientation="horizontal" className="mt-5">
              <FieldContent>
                <FieldLabel htmlFor="noa-compaction">
                  {t("settings.noa")}{" "}
                  <Badge variant="outline" className="font-normal text-[11px]">
                    {t("settings.experimentalBadge")}
                  </Badge>
                </FieldLabel>
                <FieldDescription>
                  {t("settings.experimentalHelp")} {t("settings.noaHelpStart")}
                  <b>{t("settings.noaAgentTypes")}</b>
                  {t("settings.noaHelpEnd")}
                </FieldDescription>
              </FieldContent>
              <Switch
                id="noa-compaction"
                checked={noaCompaction}
                disabled={!loaded || saving}
                onCheckedChange={toggleNoaCompaction}
              />
            </Field>
          </CardContent>
        </Card>
      ),
    },
    {
      id: "webSearch",
      category: "preferences",
      keywordKeys: ["settings.keywords.webSearch"],
      render: () => (
        <WebSearchCard
          loaded={loaded}
          settings={{
            enabled: state.webSearch,
            backend: state.backend,
            braveKeySet: state.braveKeySet,
            tavilyKeySet: state.tavilyKeySet,
            deepSeekKeySet: state.deepSeekKeySet,
            proxy: state.webSearchProxy,
          }}
          onSettingsUpdated={apply}
        />
      ),
    },
    {
      id: "chatSend",
      category: "preferences",
      keywordKeys: ["settings.keywords.chatSend"],
      render: () => <ChatPreferencesCard />,
    },
  ];

  const trimmedQuery = settingQuery.trim();
  const visibleItems = items.filter((item) =>
    trimmedQuery
      ? item.keywordKeys.some((key) => matchesSettingsQuery(i18n, key, trimmedQuery)) ||
        (item.keywords ?? []).some((keyword) => keyword.toLowerCase().includes(trimmedQuery.toLowerCase()))
      : item.category === activeCategory,
  );

  const workerCount =
    state.workerPools.length > 0
      ? state.workerPools.reduce((sum, pool) => sum + (Number(pool.workers) || 0), 0)
      : Number(state.workers) || 0;

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    // 与同页其它开关一致加 saving 锁：否则它们能与整份回包那侧的开关同时在飞，
    // 那边的整份回包会把这四个开关写回旧值（本条发现的另一个方向）。
    setSaving(true);
    api
      .setSettings({ constraints_inject_planner: v })
      // 回包只写本字段：四个开关各自在飞，整份回包覆盖会让先到的回包把另一个开关退回旧值。
      .then((s) => setInjectPlanner(s.constraints_inject_planner !== false))
      .catch(() => setInjectPlanner((cur) => rollbackSetting(cur, v))) // 只回滚仍然停在乐观值的那次
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    setSaving(true); // 理由同 toggleInjectPlanner
    api
      .setSettings({ constraints_inject_worker: v })
      // 回包只写本字段（理由同 toggleInjectPlanner）。
      .then((s) => setInjectWorker(s.constraints_inject_worker !== false))
      .catch(() => setInjectWorker((cur) => rollbackSetting(cur, v))) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    setSaving(true); // 理由同 toggleInjectPlanner
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        // 回包只写本字段（理由同 toggleInjectPlanner）。
        setNoaCompaction(s.noa_compaction !== false);
        toast.success(t(s.noa_compaction !== false ? "settings.noaEnabled" : "settings.noaDisabled"));
      })
      .catch((e) => {
        setNoaCompaction((cur) => rollbackSetting(cur, v)); // revert on failure
        toast.error(t("settings.saveFailed", { message: localizedError(e, t) }));
      })
      .finally(() => setSaving(false));
  };

  const toggleAutoTitle = (key: "task_auto_title_enabled" | "chat_auto_title_enabled", value: boolean) => {
    const setter = key === "task_auto_title_enabled" ? setTaskAutoTitleEnabled : setChatAutoTitleEnabled;
    const patch: Partial<Settings> =
      key === "task_auto_title_enabled" ? { task_auto_title_enabled: value } : { chat_auto_title_enabled: value };
    setter(value);
    setSaving(true); // 理由同 toggleInjectPlanner
    api
      .setSettings(patch)
      // 回包只写本字段（理由同 toggleInjectPlanner）。
      .then((s) => setter(s[key] !== false))
      .catch((e) => {
        setter((cur) => rollbackSetting(cur, value)); // revert on failure
        toast.error(t("settings.saveFailedPrefix") + localizedError(e, t));
      })
      .finally(() => setSaving(false));
  };

  const changeEvidenceVerify = (mode: EvidenceVerifyMode) => {
    const previous = evidenceVerify;
    setEvidenceVerify(mode); // optimistic
    setSaving(true);
    api
      .setSettings({ evidence_verify: mode })
      .then((s) => {
        apply(s);
        toast.success(`${t("settings.evidenceTitle")}：${evidenceVerifyLabel(evidenceVerifyMode(s.evidence_verify))}`);
      })
      .catch((e) => {
        setEvidenceVerify(previous); // revert on failure
        toast.error(t("settings.saveFailed", { message: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  const saveIdleStop = () => {
    const rounds = idleStopRoundsFromInput(idleStopRoundsInput);
    const seconds = idleStopSecondsFromMinutes(idleStopMinutesInput);
    if (rounds === null || seconds === null) {
      toast.error(t("settings.idleStopInvalid"));
      return;
    }
    setSaving(true);
    api
      .setSettings({ idle_stop_rounds: rounds, idle_stop_seconds: seconds })
      .then((s) => {
        apply(s);
        const task = t(s.idle_stop_seconds === 0 ? "settings.idleTaskDisabled" : "settings.idleTaskMinutesValue", {
          count: idleStopMinutes(s.idle_stop_seconds),
        });
        toast.success(t("settings.idleStopSaved", { rounds: s.idle_stop_rounds, duration: task }));
      })
      .catch((e) => {
        toast.error(t("settings.saveFailed", { message: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  const saveBudget = () => {
    const taskTokens = budgetTokensFromWan(budgetInputs.taskTokens);
    const taskCalls = budgetCallsFromInput(budgetInputs.taskCalls);
    const intentTokens = budgetTokensFromWan(budgetInputs.intentTokens);
    const intentCalls = budgetCallsFromInput(budgetInputs.intentCalls);
    if (taskTokens === null || taskCalls === null || intentTokens === null || intentCalls === null) {
      toast.error(t("settings.budgetInvalid"));
      return;
    }
    setSaving(true);
    api
      .setSettings({
        task_budget_tokens: taskTokens,
        task_budget_calls: taskCalls,
        intent_budget_tokens: intentTokens,
        intent_budget_calls: intentCalls,
      })
      .then((s) => {
        apply(s);
        const on = (tokens: number, calls: number) => tokens > 0 || calls > 0;
        const text = (tokens: number, calls: number) =>
          `${tokens > 0 ? `${budgetTokenText(tokens)} token` : t("fixed.tokenUnlimited")} / ${calls > 0 ? t("settings.callsValue", { count: calls }) : t("fixed.callsUnlimited")}`;
        toast.success(
          on(s.task_budget_tokens, s.task_budget_calls) || on(s.intent_budget_tokens, s.intent_budget_calls)
            ? t("settings.budgetSavedDetail", {
                task: text(s.task_budget_tokens, s.task_budget_calls),
                intent: text(s.intent_budget_tokens, s.intent_budget_calls),
              })
            : t("fixed.budgetUnlimited"),
        );
      })
      .catch((e) => {
        toast.error(t("settings.saveFailed", { message: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  const saveGlobalProxy = () => {
    if (proxyPool.length > 0) {
      toast.info(t("settings.poolOverridesProxy"));
      return;
    }
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        // 保存后链路变了，旧结果（尤其"尚未保存"）立刻失效。
        clearEgressReport();
        if (showEgressIp) void probeEgress().catch(() => undefined);
        toast.success(t(globalProxyInput.trim() ? "settings.globalProxySaved" : "settings.globalProxyCleared"));
      })
      .catch((e) => toast.error(t("settings.saveFailed", { message: (e as Error).message })))
      .finally(() => setSavingGlobalProxy(false));
  };

  const importProxyPool = () => {
    api
      .importProxyPool({ text: proxyPoolText })
      .then((r) => {
        setProxyPool(r.entries);
        setProxyPoolActiveId(r.active_id);
        setProxyPoolLogs(r.switch_log);
        setProxyPoolText("");
        if (r.errors.length) toast.error(r.errors.map((e) => t("settings.importLineError", { line: e.line, message: e.error })).join("；"));
        else toast.success(t("settings.proxyPoolImported"));
      })
      .catch((e) => toast.error(t("settings.importFailedPrefix") + (e as Error).message));
  };
  const saveProxyPoolStrategy = () => {
    const interval = Number(proxyPoolInterval);
    if (!Number.isFinite(interval) || !Number.isInteger(interval) || interval < 3) {
      toast.error(t("settings.invalidRotationInterval"));
      return;
    }
    api
      .setSettings({
        proxy_rotate_timed_enabled: proxyPoolTimed,
        proxy_rotate_interval_seconds: Number(proxyPoolInterval),
        proxy_rotate_on_failure: proxyPoolFailure,
        proxy_rotate_strategy: proxyPoolStrategy,
        proxy_health_fail_threshold: Number(proxyPoolThreshold),
        proxy_health_cooldown_seconds: Number(proxyPoolCooldown),
        proxy_health_check_interval_seconds: Number(proxyPoolHealthInterval),
      })
      .then((s) => {
        apply(s);
        toast.success(t("settings.rotationSaved"));
      })
      .catch((e) => toast.error(t("settings.saveFailedPrefix") + (e as Error).message));
  };
  const testAllProxyPool = () =>
    api
      .testAllProxyPool()
      .then((r) => {
        setProxyPool(r.entries);
        setProxyPoolActiveId(r.active_id);
        setProxyPoolLogs(r.switch_log);
        toast.success(t("settings.allProxiesTested"));
      })
      .catch((e) => toast.error(t("settings.probeFailedPrefix") + (e as Error).message));
  const testOneProxyPool = (id: string) =>
    api
      .testProxyPoolEntry(id)
      .then(() => api.proxyPool())
      .then((r) => {
        setProxyPool(r.entries);
        setProxyPoolActiveId(r.active_id);
        setProxyPoolLogs(r.switch_log);
      })
      .catch((e) => toast.error(t("settings.probeFailedPrefix") + (e as Error).message));
  const refreshProxyPool = () =>
    api.proxyPool().then((r) => {
      setProxyPool(r.entries);
      setProxyPoolActiveId(r.active_id);
      setProxyPoolLogs(r.switch_log);
    });
  const toggleProxyPoolEntry = (entry: ProxyPoolEntry) =>
    api
      .updateProxyPool(entry.id, { enabled: !entry.enabled })
      .then(() => refreshProxyPool())
      .catch((e) => toast.error(t("settings.updateFailedPrefix") + (e as Error).message));
  const deleteProxyPoolEntry = (id: string) =>
    api
      .deleteProxyPool(id)
      .then(() => refreshProxyPool())
      .catch((e) => toast.error(t("settings.deleteFailedPrefix") + (e as Error).message));

  const saveProxyReconnect = () => {
    api
      .setSettings({
        proxy_reconnect_max_attempts: Number(proxyReconnectMax),
        proxy_reconnect_interval_seconds: Number(proxyReconnectInterval),
      })
      .then((s) => {
        apply(s);
        toast.success(t("settings.reconnectSaved"));
      })
      .catch((e) => toast.error(t("settings.saveFailedPrefix") + (e as Error).message));
  };

  const saveEgressProbeUrl = async () => {
    setSavingEgressProbeUrl(true);
    try {
      const settings = await api.setSettings({ egress_probe_url: egressProbeUrl.trim() });
      setEgressProbeUrl(settings.egress_probe_url ?? "");
      clearEgressReport();
      toast.success(t(settings.egress_probe_url ? "settings.probeServiceSaved" : "settings.probeServiceReset"));
      if (showEgressIp) void probeEgress().catch(() => undefined);
    } catch (e) {
      toast.error(`保存 IP 探测服务失败：${(e as Error).message}`);
    } finally {
      setSavingEgressProbeUrl(false);
    }
  };

  // 测表单里当前的值，不要求先保存；后端返回直连 / 经代理两条。
  const testEgress = () => {
    const seq = ++egressSeq.current;
    setEgressTesting(true);
    setEgressReport(null);
    api
      .testEgressProxy({
        global_proxy: globalProxyInput.trim(),
        resume: true,
        probe_url: egressProbeUrl.trim(),
      })
      .then((rep) => {
        if (seq !== egressSeq.current) return; // 期间改过配置，这份结果已经过期
        setEgressReport(rep);
        if (rep.ok) {
          // 先取 ②：直连那行永远成功，先命中它会把直连 IP 当成出口报出去。
          const hit =
            rep.checks.find((c) => c.key === "global" && !c.skipped && c.result.ok) ??
            rep.checks.find((c) => !c.skipped && c.result.ok);
          toast.success(hit?.result.exit_ip ? t("settings.egressResult", { ip: hit.result.exit_ip }) : t("settings.probeSucceeded"));
        } else {
          toast.error(t("settings.egressFailed"));
        }
      })
      .catch((e) => {
        if (seq === egressSeq.current) toast.error(t("settings.probeFailedPrefix") + (e as Error).message);
      })
      .finally(() => {
        if (seq === egressSeq.current) setEgressTesting(false);
      });
  };

  const currentCategory = categories.find((c) => c.id === activeCategory);

  return (
    <div className="flex flex-1 flex-col gap-5">
      {/* Header + Search + Quick Status Pills */}
      <div className="flex flex-col gap-4 border-b pb-4">
        <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
          <div>
            <h1 className="font-semibold text-xl tracking-tight">{t("settings.title")}</h1>
            <p className="mt-0.5 text-muted-foreground text-sm">{t("settings.subtitle")}</p>
          </div>
          <div className="relative w-full md:w-80">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={settingQuery}
              onChange={(event) => setSettingQuery(event.target.value)}
              placeholder={t("settings.searchPlaceholder")}
              className="pr-8 pl-9"
              aria-label={t("settings.searchLabel")}
            />
            {trimmedQuery ? (
              <button
                type="button"
                onClick={() => setSettingQuery("")}
                aria-label={t("settings.clearSearch")}
                className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground transition-colors hover:text-foreground"
              >
                <XIcon className="size-3.5" />
              </button>
            ) : null}
          </div>
        </div>

        {/* Live status overview strip */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => selectCategory("traffic")}
            className="inline-flex items-center gap-1.5 rounded-full border bg-card px-2.5 py-1 text-xs transition-colors hover:bg-muted"
          >
            <span
              className={cn(
                "size-1.5 rounded-full",
                state.trafficCapture ? "bg-emerald-500" : "bg-muted-foreground/40",
              )}
            />
            <span className="text-muted-foreground">{t("settings.overview.capture")}</span>
            <span className="font-medium">
              {state.trafficCapture ? t("settings.status.on") : t("settings.status.off")}
            </span>
          </button>

          <button
            type="button"
            onClick={() => selectCategory("traffic")}
            className="inline-flex items-center gap-1.5 rounded-full border bg-card px-2.5 py-1 text-xs transition-colors hover:bg-muted"
          >
            <span
              className={cn("size-1.5 rounded-full", state.opsecEnabled ? "bg-emerald-500" : "bg-muted-foreground/40")}
            />
            <span className="text-muted-foreground">{t("settings.overview.opsec")}</span>
            <span className="font-medium">
              {state.opsecEnabled ? t("settings.status.on") : t("settings.status.off")}
            </span>
          </button>

          <button
            type="button"
            onClick={() => selectCategory("preferences")}
            className="inline-flex items-center gap-1.5 rounded-full border bg-card px-2.5 py-1 text-xs transition-colors hover:bg-muted"
          >
            <span
              className={cn("size-1.5 rounded-full", state.webSearch ? "bg-emerald-500" : "bg-muted-foreground/40")}
            />
            <span className="text-muted-foreground">{t("settings.overview.search")}</span>
            <span className="font-medium">{state.webSearch ? t("settings.status.on") : t("settings.status.off")}</span>
          </button>

          <button
            type="button"
            onClick={() => selectCategory("runtime")}
            className="inline-flex items-center gap-1.5 rounded-full border bg-card px-2.5 py-1 text-xs transition-colors hover:bg-muted"
          >
            <span className="text-muted-foreground">{t("settings.overview.workers")}</span>
            <span className="font-medium font-mono tabular-nums">{workerCount}</span>
          </button>
        </div>
      </div>

      {/* Sidebar + Content */}
      <div className="flex min-h-0 flex-1 flex-col gap-5 lg:flex-row lg:items-start">
        <aside className="shrink-0 lg:sticky lg:top-4 lg:w-60">
          <div className="rounded-xl border bg-card/70 p-2">
            <div className="px-2.5 pt-1.5 pb-2 font-medium text-[11px] text-muted-foreground uppercase tracking-wider">
              {t("settings.directory")}
            </div>
            <nav className="flex gap-1 overflow-x-auto lg:flex-col" aria-label={t("settings.categoriesLabel")}>
              {categories.map((category) => {
                const Icon = category.icon;
                const active = !trimmedQuery && activeCategory === category.id;
                const count = items.filter((item) => item.category === category.id).length;
                return (
                  <button
                    key={category.id}
                    type="button"
                    onClick={() => selectCategory(category.id)}
                    className={cn(
                      "group flex min-w-max items-center gap-2.5 rounded-lg px-2.5 py-2.5 text-left transition-colors lg:min-w-0",
                      active ? "bg-primary text-primary-foreground shadow-xs" : "hover:bg-muted/80",
                    )}
                  >
                    <Icon className="size-4 shrink-0" />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-medium text-sm">{category.label}</span>
                      <span
                        className={cn(
                          "hidden truncate text-xs lg:block",
                          active ? "text-primary-foreground/75" : "text-muted-foreground",
                        )}
                      >
                        {category.hint}
                      </span>
                    </span>
                    <span
                      className={cn(
                        "hidden rounded-md px-1.5 py-0.5 font-mono text-[11px] tabular-nums lg:inline-block",
                        active ? "bg-primary-foreground/15 text-primary-foreground" : "bg-muted text-muted-foreground",
                      )}
                    >
                      {count}
                    </span>
                  </button>
                );
              })}
            </nav>
          </div>
        </aside>

        <main className="min-w-0 max-w-4xl flex-1 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
            <div>
              <div className="flex items-center gap-2">
                <h2 className="font-semibold text-base">
                  {trimmedQuery ? t("settings.searchResults") : currentCategory?.label}
                </h2>
                {trimmedQuery ? (
                  <Badge variant="secondary" className="font-normal text-xs tabular-nums">
                    {t("settings.searchCount", { count: visibleItems.length })}
                  </Badge>
                ) : null}
              </div>
              <p className="text-muted-foreground text-xs">
                {trimmedQuery ? t("settings.matchingSettings", { query: trimmedQuery }) : currentCategory?.hint}
              </p>
            </div>
            {trimmedQuery ? (
              <Button type="button" variant="outline" size="sm" onClick={() => setSettingQuery("")}>
                {t("settings.clearSearch")}
              </Button>
            ) : null}
          </div>

          {visibleItems.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed bg-card/40 px-6 py-12 text-center">
              <SearchIcon className="size-6 text-muted-foreground/50" />
              <p className="font-medium text-sm">{t("settings.searchNoResults")}</p>
              <p className="max-w-sm text-muted-foreground text-xs">{t("settings.searchNoResultsHint")}</p>
              <Button type="button" variant="outline" size="sm" className="mt-2" onClick={() => setSettingQuery("")}>
                {t("settings.clearSearch")}
              </Button>
            </div>
          ) : (
            <div className="space-y-4">
              {visibleItems.map((item) => {
                const cat = categories.find((c) => c.id === item.category);
                return (
                  <div key={item.id} className="space-y-1.5">
                    {trimmedQuery && cat ? (
                      <div className="flex items-center gap-1.5 px-1">
                        <Badge variant="outline" className="font-normal text-[11px] text-muted-foreground">
                          {cat.label}
                        </Badge>
                      </div>
                    ) : null}
                    {item.render()}
                  </div>
                );
              })}
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
