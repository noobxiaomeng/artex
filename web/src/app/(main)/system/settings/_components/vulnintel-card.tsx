"use client";

import * as React from "react";

import Link from "next/link";

import { RadarIcon, TriangleAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { VulnIntelSettings, VulnIntelStatus } from "@/lib/types";
import {
  isVulnIntelStatus,
  VULNINTEL_HINT_CVSS_STEPS,
  VULNINTEL_SYNC_INTERVAL_STEPS,
  type VulnIntelSettingsForm,
  vulnIntelHintCvssLabel,
  vulnIntelHintCvssText,
  vulnIntelSettingsForm,
  vulnIntelSettingsOf,
  vulnIntelSettingsPatch,
  vulnIntelStepsWithCurrent,
  vulnIntelSyncIntervalText,
  vulnIntelTimeText,
} from "@/lib/vulnintel-meta";

export function VulnIntelCard() {
  // 这三个可能为空的值下面要判空再用：先接成变量再解构，别让 lint 把判空误报成多余的。
  const savedState = React.useState<VulnIntelSettings | null>(null);
  const formState = React.useState<VulnIntelSettingsForm | null>(null);
  const statusState = React.useState<VulnIntelStatus | null>(null);
  const [saved, setSaved] = savedState;
  const [form, setForm] = formState;
  const [status, setStatus] = statusState;
  const [loadError, setLoadError] = React.useState("");
  const [saveError, setSaveError] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [clearing, setClearing] = React.useState(false);

  React.useEffect(() => {
    let active = true;
    // 设置与状态各取各的，互不等待；状态只是卡片底下的附注，取不到就不显示。
    api
      .vulnintelSettings()
      .then((raw) => {
        const loaded = vulnIntelSettingsOf(raw);
        if (!loaded) throw new Error("设置接口的回包不是预期的形状");
        if (!active) return;
        setSaved(loaded);
        setForm(vulnIntelSettingsForm(loaded));
      })
      .catch((e) => {
        if (active) setLoadError(`读取漏洞情报设置失败：${(e as Error).message}`);
      });
    api
      .vulnintelStatus()
      .then((raw) => {
        if (active && isVulnIntelStatus(raw)) setStatus(raw);
      })
      .catch(() => {
        // 状态只是卡片底下的附注：取不到就不显示，不挡保存。
      });
    return () => {
      active = false;
    };
  }, []);

  const update = (patch: Partial<VulnIntelSettingsForm>) =>
    setForm((current) => (current ? { ...current, ...patch } : current));

  const ready = form !== null && saved !== null;
  const dirty = ready && Object.keys(vulnIntelSettingsPatch(form, saved)).length > 0;
  const busy = saving || clearing;

  const save = async () => {
    if (!form || !saved) return;
    setSaving(true);
    setSaveError("");
    try {
      // 只发改动过的字段；保存之后以接口的回包为准（代理去了首尾空白、key 只剩「设没设」）。
      const next = await api.saveVulnIntelSettings(vulnIntelSettingsPatch(form, saved));
      setSaved(next);
      setForm(vulnIntelSettingsForm(next));
      toast.success("漏洞情报设置已保存");
    } catch (e) {
      setSaveError(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  };

  // 清掉 key 是单独一个动作：保存时输入框空着是「不改」，不是「清掉」。
  const clearKey = async () => {
    if (!saved?.nvd_api_key_set) return;
    if (
      !window.confirm(
        "清掉 NVD 的 API key？清掉之后按没有 key 的限流取数（每页约 6.5 秒），首次全量加载要四十分钟上下。",
      )
    ) {
      return;
    }
    setClearing(true);
    try {
      const next = await api.saveVulnIntelSettings({ nvd_api_key: "" });
      setSaved(next);
      setForm(vulnIntelSettingsForm(next));
      toast.success("已清掉 NVD 的 API key");
    } catch (e) {
      setSaveError(`清掉失败：${(e as Error).message}`);
    } finally {
      setClearing(false);
    }
  };

  const nvd = status?.sources.find((item) => item.source === "nvd");

  return (
    // 设置页是一列卡片用分隔线隔开，卡片自己带着外边距（见 page.tsx 的样式覆盖）。
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <RadarIcon className="size-4" />
          漏洞情报
        </CardTitle>
        <CardDescription id="vulnintel-description">
          离线漏洞库（NVD 的 CVE、CISA 在野利用目录、EPSS）定时同步；Agent 用 search_cve 查，测绘到的产品会自动反查，
          新同步进来的高危 / 在野利用 CVE 会提醒相关任务。库里的内容是外部数据，只当素材。
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {loadError && (
          <p
            role="alert"
            className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-2 text-destructive text-xs"
          >
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
            {loadError}
          </p>
        )}
        {ready && (
          <FieldGroup>
            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="vulnintel-enabled">启用漏洞情报</FieldLabel>
                <FieldDescription>
                  关掉就停止同步，在跑的那一轮也会取消；库里的数据留着，search_cve 仍能查。
                </FieldDescription>
              </FieldContent>
              <Switch
                id="vulnintel-enabled"
                checked={form.enabled}
                disabled={busy}
                aria-describedby="vulnintel-description"
                onCheckedChange={(value) => update({ enabled: value })}
              />
            </Field>
            <Field data-disabled={!form.enabled || busy}>
              <FieldLabel htmlFor="vulnintel-interval">同步间隔</FieldLabel>
              <Select
                value={String(form.sync_interval_minutes)}
                onValueChange={(value) => update({ sync_interval_minutes: Number(value) })}
                disabled={!form.enabled || busy}
              >
                <SelectTrigger id="vulnintel-interval" className="w-44">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {vulnIntelStepsWithCurrent(VULNINTEL_SYNC_INTERVAL_STEPS, form.sync_interval_minutes).map(
                    (minutes) => (
                      <SelectItem key={minutes} value={String(minutes)}>
                        {vulnIntelSyncIntervalText(minutes)}
                      </SelectItem>
                    ),
                  )}
                </SelectContent>
              </Select>
              <FieldDescription>没有 NVD 的 key 时每页要等 6.5 秒，间隔再短也快不了。</FieldDescription>
            </Field>
            <Field data-disabled={busy}>
              <FieldLabel htmlFor="vulnintel-key">NVD API key（可选）</FieldLabel>
              <div className="flex items-center gap-2">
                <Input
                  id="vulnintel-key"
                  type="password"
                  autoComplete="off"
                  className="min-w-0"
                  placeholder={saved.nvd_api_key_set ? "已设置（要换就输入新的）" : "未设置（按没有 key 的限流取数）"}
                  value={form.nvd_api_key}
                  disabled={busy}
                  onChange={(e) => update({ nvd_api_key: e.target.value })}
                />
                {saved.nvd_api_key_set && (
                  <Button type="button" variant="ghost" size="sm" onClick={() => void clearKey()} disabled={busy}>
                    清掉
                  </Button>
                )}
              </div>
              <FieldDescription>
                在 nvd.nist.gov 免费申请；有 key 每页 0.6 秒，首次全量加载从四十分钟缩到几分钟。key
                只写不读，保存后不再显示。
              </FieldDescription>
            </Field>
            <Field data-disabled={!form.enabled || busy}>
              <FieldLabel htmlFor="vulnintel-proxy">取数代理（可选）</FieldLabel>
              <Input
                id="vulnintel-proxy"
                autoComplete="off"
                placeholder="http://host:port 或 socks5://host:port（留空=直连）"
                value={form.proxy}
                disabled={!form.enabled || busy}
                onChange={(e) => update({ proxy: e.target.value })}
              />
              <FieldDescription>只用于从 NVD / CISA / EPSS 取数，不影响任务、网络搜索或 LLM 的代理。</FieldDescription>
            </Field>
            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="vulnintel-hints">提醒相关任务</FieldLabel>
                <FieldDescription>
                  同步进来在野利用的、或 CVSS 不低于阈值的 CVE 时，资产上有对得上产品的任务会在下一轮规划里收到提醒；
                  一条 CVE 一个任务只提醒一次。
                </FieldDescription>
              </FieldContent>
              <Switch
                id="vulnintel-hints"
                checked={form.hints_enabled}
                disabled={busy}
                onCheckedChange={(value) => update({ hints_enabled: value })}
              />
            </Field>
            <Field data-disabled={!form.hints_enabled || busy}>
              <FieldLabel htmlFor="vulnintel-hint-cvss">提醒的 CVSS 阈值</FieldLabel>
              <Select
                value={vulnIntelHintCvssText(form.hint_min_cvss)}
                onValueChange={(value) => update({ hint_min_cvss: Number(value) })}
                disabled={!form.hints_enabled || busy}
              >
                <SelectTrigger id="vulnintel-hint-cvss" className="w-64">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {vulnIntelStepsWithCurrent(VULNINTEL_HINT_CVSS_STEPS, form.hint_min_cvss).map((value) => (
                    <SelectItem key={value} value={vulnIntelHintCvssText(value)}>
                      {vulnIntelHintCvssLabel(value)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <FieldDescription>在野利用的不看分，总会提醒；选「不限」连没有分的也提醒。</FieldDescription>
            </Field>
          </FieldGroup>
        )}
        {saveError && (
          <p role="alert" className="text-destructive text-xs">
            {saveError}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-muted-foreground text-xs">
          {status && <span>库里 {status.counts.total.toLocaleString("zh-CN")} 条 CVE</span>}
          {nvd?.last_success_at && <span>NVD 上次同步 {vulnIntelTimeText(nvd.last_success_at)}</span>}
          {status?.running && <span>正在同步…</span>}
          <Link href="/function/vulnintel" className="ml-auto underline-offset-4 hover:underline">
            打开漏洞情报页
          </Link>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" size="sm" onClick={() => void save()} disabled={!ready || !dirty || busy}>
            {saving ? "保存中…" : "保存"}
          </Button>
          {dirty && <span className="text-muted-foreground text-xs">修改尚未保存</span>}
        </div>
      </CardContent>
    </Card>
  );
}
