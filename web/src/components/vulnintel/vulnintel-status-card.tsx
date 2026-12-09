"use client";

import * as React from "react";

import { Loader2Icon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { VulnIntelSource, VulnIntelStatus } from "@/lib/types";
import {
  VULNINTEL_SOURCE_LABEL,
  vulnIntelProgressPercent,
  vulnIntelSourceText,
  vulnIntelTimeText,
} from "@/lib/vulnintel-meta";

// 三个源的先后：NVD 是主数据，在前。
const SOURCE_ORDER: readonly VulnIntelSource[] = ["nvd", "kev", "epss"];

type Busy = "sync" | "enabled" | null;

/**
 * 「同步状态」卡：开关、间隔与取数配置、三个源各自的状态（NVD 全量加载时带进度条与上次失败的原因）、立即同步。
 * 状态由外层定时取来（useVulnIntelStatus）；这里只发起两个写操作，做完让外层立刻重取。
 */
export function VulnIntelStatusCard({
  status,
  error,
  onReload,
}: {
  status: VulnIntelStatus | null;
  // 状态读不到时的原因：列表不受影响，这张卡照常显示能显示的。
  error: string;
  onReload: () => void;
}) {
  const { ui, liveUI } = useUITranslation();
  const [busy, setBusy] = React.useState<Busy>(null);
  const running = status?.running === true;

  async function syncNow() {
    setBusy("sync");
    try {
      await api.vulnintelSync();
      toast.success(liveUI("vulnintel.syncStarted"));
      onReload();
    } catch (err) {
      // 409 的两句话（正在同步 / 已停用）后端已经写成给人看的，原样转达。
      toast.error(liveUI("vulnintel.syncFailed", { message: (err as Error).message }));
    } finally {
      setBusy(null);
    }
  }

  async function setEnabled(enabled: boolean) {
    setBusy("enabled");
    try {
      await api.saveVulnIntelSettings({ enabled });
      toast.success(liveUI(enabled ? "vulnintel.syncEnabled" : "vulnintel.syncDisabled"));
      onReload();
    } catch (err) {
      toast.error(liveUI("vulnintel.saveFailed", { message: (err as Error).message }));
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card className="py-0">
      <CardContent className="space-y-3 px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-2">
            <div className="flex items-center gap-2">
              <Switch
                id="vulnintel-enabled"
                checked={status?.enabled === true}
                disabled={busy !== null || status === null}
                onCheckedChange={(value) => void setEnabled(value)}
              />
              <Label htmlFor="vulnintel-enabled">{ui("vulnintel.sync")}</Label>
            </div>
            {status ? (
              <p className="min-w-0 break-words text-muted-foreground text-xs">
                {ui("vulnintel.syncSchedule", { minutes: status.sync_interval_minutes })}{" "}
                {ui(status.nvd_api_key_set ? "vulnintel.keySet" : "vulnintel.keyUnset")} ·{" "}
                {status.proxy ? ui("vulnintel.viaProxy", { proxy: status.proxy }) : ui("common.direct")}
              </p>
            ) : null}
          </div>
          <Button
            size="sm"
            variant="outline"
            disabled={busy !== null || running || status?.enabled !== true}
            onClick={() => void syncNow()}
          >
            {running ? (
              <Loader2Icon data-icon="inline-start" className="animate-spin" />
            ) : (
              <RefreshCwIcon data-icon="inline-start" />
            )}
            {ui(running ? "vulnintel.syncing" : "vulnintel.syncNow")}
          </Button>
        </div>

        {error ? <p className="text-destructive text-xs">{ui("vulnintel.statusFailed", { message: error })}</p> : null}
        {status && !status.enabled ? (
          <p className="text-muted-foreground text-xs">{ui("vulnintel.disabledHelp")}</p>
        ) : null}

        {status ? (
          <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[auto_minmax(0,1fr)]">
            {SOURCE_ORDER.map((source) => {
              const state = status.sources.find((item) => item.source === source);
              const percent = source === "nvd" ? vulnIntelProgressPercent(state?.progress) : -1;
              return (
                <React.Fragment key={source}>
                  <dt className="text-muted-foreground">{VULNINTEL_SOURCE_LABEL[source]}</dt>
                  <dd className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      {running && status.step === source ? <Loader2Icon className="size-3.5 animate-spin" /> : null}
                      <span aria-live="polite">
                        {vulnIntelSourceText(source, state, running, status.step, vulnIntelTimeText)}
                      </span>
                    </div>
                    {percent >= 0 ? (
                      <Progress value={percent} aria-label={ui("vulnintel.nvdProgress")} className="h-1.5 max-w-md" />
                    ) : null}
                    {state?.last_error ? (
                      <p className="break-words text-destructive text-xs">{ui("vulnintel.lastFailed", { message: state.last_error })}</p>
                    ) : null}
                  </dd>
                </React.Fragment>
              );
            })}
          </dl>
        ) : null}
        {status === null && !error ? <p className="text-muted-foreground text-xs">{ui("vulnintel.statusLoading")}</p> : null}
      </CardContent>
    </Card>
  );
}
