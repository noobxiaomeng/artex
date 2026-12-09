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
import { UIText } from "@/i18n/ui-text";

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
      setForm((f) => (f ? { ...f, nvd_api_key: "" } : vulnIntelSettingsForm(next)));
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

          <UIText message="supplement.vulnIntel" />
        </CardTitle>
        <CardDescription id="vulnintel-description">

          <UIText message="supplement.vulnIntelDescription" />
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
                <FieldLabel htmlFor="vulnintel-enabled"><UIText message="supplement.enableVulnIntel" /></FieldLabel>
                <FieldDescription>

                  <UIText message="supplement.disableVulnIntelHint" />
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
              <FieldLabel htmlFor="vulnintel-interval"><UIText message="supplement.syncInterval" /></FieldLabel>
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
              <FieldDescription><UIText message="supplement.syncIntervalNoKeyHint" /></FieldDescription>
            </Field>
            <Field data-disabled={busy}>
              <FieldLabel htmlFor="vulnintel-key"><UIText message="supplement.nvdApiKeyOptional" /></FieldLabel>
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

                    <UIText message="supplement.clearKey" />
                  </Button>
                )}
              </div>
              <FieldDescription>

                <UIText message="supplement.nvdApiKeyHint" />
              </FieldDescription>
            </Field>
            <Field data-disabled={!form.enabled || busy}>
              <FieldLabel htmlFor="vulnintel-proxy"><UIText message="supplement.fetchProxyOptional" /></FieldLabel>
              <Input
                id="vulnintel-proxy"
                autoComplete="off"
                placeholder="http://host:port 或 socks5://host:port（留空=直连）"
                value={form.proxy}
                disabled={!form.enabled || busy}
                onChange={(e) => update({ proxy: e.target.value })}
              />
              <FieldDescription><UIText message="supplement.fetchProxyHint" /></FieldDescription>
            </Field>
            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="vulnintel-hints"><UIText message="supplement.alertRelatedTasks" /></FieldLabel>
                <FieldDescription>

                  <UIText message="supplement.alertRelatedTasksHint" />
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
              <FieldLabel htmlFor="vulnintel-hint-cvss"><UIText message="supplement.alertCvssThreshold" /></FieldLabel>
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
              <FieldDescription><UIText message="supplement.alertCvssThresholdHint" /></FieldDescription>
            </Field>
          </FieldGroup>
        )}
        {saveError && (
          <p role="alert" className="text-destructive text-xs">
            {saveError}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-muted-foreground text-xs">
          {status && <span><UIText message="supplement.libraryCountPrefix" /> {status.counts.total.toLocaleString("zh-CN")}  <UIText message="supplement.libraryCountSuffix" /></span>}
          {nvd?.last_success_at && <span><UIText message="supplement.nvdLastSynced" /> {vulnIntelTimeText(nvd.last_success_at)}</span>}
          {status?.running && <span><UIText message="supplement.syncing" /></span>}
          <Link href="/function/vulnintel" className="ml-auto underline-offset-4 hover:underline">

            <UIText message="supplement.openVulnIntelPage" />
          </Link>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" size="sm" onClick={() => void save()} disabled={!ready || !dirty || busy}>
            {saving ? "保存中…" : "保存"}
          </Button>
          {dirty && <span className="text-muted-foreground text-xs"><UIText message="supplement.changesNotSaved" /></span>}
        </div>
      </CardContent>
    </Card>
  );
}
