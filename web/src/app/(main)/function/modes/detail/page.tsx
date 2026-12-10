"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import {
  ArrowLeftIcon,
  ArrowRightIcon,
  CheckIcon,
  ClipboardCopyIcon,
  FlagIcon,
  GaugeIcon,
  ShieldAlertIcon,
  TargetIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { BoxBadge, BoxFlow, CategoryBadge, ExposureBadge, ModeIcon } from "@/components/engagement/engagement-badges";
import { ModeRoute } from "@/components/engagement/engagement-mode-picker";
import { useEngagementModes } from "@/components/engagement/use-engagement-modes";
import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { api, errorStatus } from "@/lib/api";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { EXPOSURE_META, GATE_KIND_LABEL, isEngagementMode } from "@/lib/engagement-meta";
import { profileLabel } from "@/lib/task-profile";
import type { EngagementEvolution, EngagementMode } from "@/lib/types";
import { cn, copyText } from "@/lib/utils";

function GateKindBadge({ kind, manual }: { kind: string; manual: boolean }) {
  const { ui } = useUITranslation();
  return (
    <span className="inline-flex shrink-0 items-center gap-1">
      <Badge variant="outline" className="h-5 px-1.5 text-[10px]">
        {GATE_KIND_LABEL[kind as keyof typeof GATE_KIND_LABEL] ?? kind}
      </Badge>
      {manual ? (
        <Badge variant="secondary" className="h-5 px-1.5 text-[10px]">
          {ui("mode.manual")}
        </Badge>
      ) : null}
    </span>
  );
}

function BulletList({ items, tone }: { items: string[]; tone?: "danger" }) {
  return (
    <ul className="space-y-1.5 text-xs text-muted-foreground">
      {items.map((item) => (
        <li key={item} className="flex gap-1.5">
          <span
            className={cn(
              "mt-1.5 size-1 shrink-0 rounded-full",
              tone === "danger" ? "bg-red-500/60" : "bg-muted-foreground/60",
            )}
          />
          <span className="min-w-0 break-words">{item}</span>
        </li>
      ))}
    </ul>
  );
}

function EvolutionCard({
  rule,
  mode,
  modeByName,
}: {
  rule: EngagementEvolution;
  mode: EngagementMode;
  modeByName: (key: string) => EngagementMode | undefined;
}) {
  const { ui } = useUITranslation();
  const targetMode = rule.to_mode ? modeByName(rule.to_mode) : undefined;
  const targetStage = rule.to_stage ? mode.stages.find((stage) => stage.id === rule.to_stage) : undefined;
  return (
    <div className="rounded-lg border p-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="text-xs font-medium">{rule.trigger}</span>
        <Badge variant={rule.action === "auto" ? "default" : "outline"} className="h-5 px-1.5 text-[10px]">
          {ui(rule.action === "auto" ? "mode.automatic" : "mode.suggested")}
        </Badge>
        <span className="ml-auto flex items-center gap-1 text-[11px] text-muted-foreground">
          {rule.to_box ? (
            <>
              {ui("mode.box")}
              <ArrowRightIcon className="size-3" />
              <BoxBadge box={rule.to_box} className="px-1 py-0 text-[10px]" />
            </>
          ) : (
            ui("mode.boxUnchanged")
          )}
        </span>
      </div>
      <div className="mt-1.5 flex flex-wrap gap-1">
        {rule.signals.map((signal) => (
          <span
            key={signal}
            className="rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
          >
            {signal}
          </span>
        ))}
      </div>
      <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">
        {rule.rationale}
        {targetMode ? (
          <Link
            prefetch={false}
            href={`/function/modes/detail?key=${encodeURIComponent(targetMode.key)}`}
            className="ml-1.5 text-foreground underline underline-offset-2"
          >
            {ui("mode.view", { name: targetMode.name })}
          </Link>
        ) : null}
        {targetStage ? <span className="ml-1.5 text-foreground">{ui("mode.toStage", { name: targetStage.name })}</span> : null}
      </p>
    </div>
  );
}

function ModeDetailInner() {
  const { ui, liveUI } = useUITranslation();
  const searchParams = useSearchParams();
  const key = searchParams.get("key") ?? "";
  const { modes } = useEngagementModes();
  const [mode, setMode] = React.useState<EngagementMode | null>(null);
  // 读不到模式时的原因；空串表示还在读。
  const [notice, setNotice] = React.useState("");
  const [copied, setCopied] = React.useState(false);
  const loadSeq = React.useRef(0);

  // 详情接口按模式默认档位带出作战简报（列表接口不带）。
  React.useEffect(() => {
    const mine = ++loadSeq.current;
    setMode(null);
    setNotice("");
    if (!key) {
      setNotice(ui("mode.keyRequired"));
      return;
    }
    api
      .engagementMode(key)
      .then((result) => {
        if (mine !== loadSeq.current) return;
        if (isEngagementMode(result)) setMode(result);
        else setNotice(ui("mode.notFound", { key }));
      })
      .catch((error) => {
        if (mine !== loadSeq.current) return;
        setNotice(errorStatus(error) === 404 ? ui("mode.notFound", { key }) : ui("mode.loadFailed", { message: (error as Error).message }));
      });
  }, [key, ui]);

  const modeByName = React.useCallback((k: string) => modes.find((item) => item.key === k), [modes]);

  async function copyBrief() {
    if (!mode?.brief) return;
    if (await copyText(mode.brief)) {
      setCopied(true);
      toast.success(liveUI("mode.briefCopied"));
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error(liveUI("mode.copyFailed"));
    }
  }

  if (!mode) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-sm text-muted-foreground">{notice || ui("common.loading")}</p>
        <Button asChild variant="outline" size="sm">
          <Link href="/function/modes">
            <ArrowLeftIcon data-icon="inline-start" />
            {ui("mode.back")}
          </Link>
        </Button>
      </div>
    );
  }

  const gateCount = mode.stages.reduce((sum, stage) => sum + stage.gates.length, 0);
  const deny = mode.constraints.filter((item) => item.kind === "deny").map((item) => item.text);
  const must = mode.constraints.filter((item) => item.kind === "must").map((item) => item.text);
  const createHref = `/function/tasks?mode=${encodeURIComponent(mode.key)}`;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-center gap-2">
        <Button asChild variant="ghost" size="sm">
          <Link href="/function/modes">
            <ArrowLeftIcon data-icon="inline-start" />
            {ui("mode.library")}
          </Link>
        </Button>
        <span className="text-xs text-muted-foreground">/</span>
        <span className="text-sm font-medium">{mode.name}</span>
      </div>

      <Card className="gap-0 py-0">
        <CardContent className="flex flex-col gap-4 px-5 py-5">
          <div className="flex flex-wrap items-start gap-3">
            <span className="flex size-11 shrink-0 items-center justify-center rounded-xl border bg-muted">
              <ModeIcon modeKey={mode.key} className="size-5" />
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-xl font-semibold tracking-tight">{mode.name}</h1>
                <CategoryBadge category={mode.category} />
                <Badge variant="outline">{ui("mode.builtIn")}</Badge>
              </div>
              <p className="mt-1 text-sm text-muted-foreground">{mode.tagline}</p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button type="button" size="sm" variant="outline" onClick={() => void copyBrief()} disabled={!mode.brief}>
                {copied ? <CheckIcon data-icon="inline-start" /> : <ClipboardCopyIcon data-icon="inline-start" />}
                {ui(copied ? "mode.copied" : "mode.copyBrief")}
              </Button>
              <Button asChild size="sm">
                <Link href={createHref}>
                  <TargetIcon data-icon="inline-start" />
                  {ui("mode.createTask")}
                </Link>
              </Button>
            </div>
          </div>

          <p className="text-sm leading-relaxed text-muted-foreground">{mode.description}</p>

          <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
            <div className="rounded-lg border p-3">
              <div className="text-[11px] text-muted-foreground">{ui("mode.boxEvolution")}</div>
              <div className="mt-1.5 flex flex-wrap items-center gap-1">
                <BoxFlow from={mode.entry_box} to={mode.target_box} />
              </div>
            </div>
            <div className="rounded-lg border p-3">
              <div className="text-[11px] text-muted-foreground">{ui("mode.exposure")}</div>
              <div className="mt-1.5 flex items-center gap-2">
                <ExposureBadge exposure={mode.exposure} />
                <span className="line-clamp-1 text-[11px] text-muted-foreground">
                  {EXPOSURE_META[mode.exposure].hint}
                </span>
              </div>
            </div>
            <div className="rounded-lg border p-3">
              <div className="text-[11px] text-muted-foreground">{ui("mode.size")}</div>
              <div className="mt-1.5 flex items-center gap-1.5 text-sm">
                <span className="font-semibold tabular-nums">{mode.stages.length}</span>
                <span className="text-xs text-muted-foreground">{ui("mode.stages")}</span>
                <span className="text-muted-foreground/40">/</span>
                <span className="font-semibold tabular-nums">{gateCount}</span>
                <span className="text-xs text-muted-foreground">{ui("mode.gates")}</span>
                <span className="text-muted-foreground/40">/</span>
                <span className="font-semibold tabular-nums">{mode.evolutions.length}</span>
                <span className="text-xs text-muted-foreground">{ui("mode.evolutions")}</span>
              </div>
            </div>
            <div className="rounded-lg border p-3">
              <div className="text-[11px] text-muted-foreground">{ui("mode.taskDefaults")}</div>
              <div className="mt-1.5 text-xs leading-relaxed">
                {ui("mode.profile", { name: profileLabel(mode.profile) })}{mode.min_workers ? ` · Worker ≥ ${mode.min_workers}` : ""}
                <span className="mt-0.5 flex items-center gap-1.5">
                  <ZapIcon className="size-3.5 text-amber-500" />
                  {ui(mode.seed_first_intent ? "mode.seedEnabled" : "mode.seedDisabled")}
                </span>
                {mode.automation?.coverage === false ? (
                  <span className="mt-0.5 flex items-center gap-1.5 text-muted-foreground">{ui("mode.noCoverage")}</span>
                ) : null}
                {mode.automation?.auto_review === false ? (
                  <span className="mt-0.5 flex items-center gap-1.5 text-muted-foreground">{ui("mode.noAutoReview")}</span>
                ) : null}
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="flex min-w-0 flex-col gap-4">
          <Card className="py-0">
            <CardHeader className="px-4 pt-4 pb-2">
              <CardTitle className="text-sm">{ui("mode.pipeline")}</CardTitle>
              <CardDescription>{ui("mode.pipelineHelp")}</CardDescription>
            </CardHeader>
            <CardContent className="px-4 py-4">
              <ol className="relative space-y-4">
                {mode.stages.map((stage, index) => (
                  <li key={stage.id} className="relative pl-9">
                    <span className="absolute top-0 left-0 flex size-6 items-center justify-center rounded-full border bg-background text-[11px] font-semibold">
                      {index + 1}
                    </span>
                    {index < mode.stages.length - 1 ? (
                      <span className="absolute top-7 bottom-[-1rem] left-[11px] w-px bg-border" aria-hidden />
                    ) : null}
                    <div className="rounded-lg border bg-card p-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-sm font-medium">{stage.name}</span>
                        <BoxBadge box={stage.box} />
                        <span className="ml-auto text-[11px] tabular-nums text-muted-foreground">
                          {ui("mode.budget")} {stage.budget}%
                        </span>
                      </div>
                      <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{stage.intent}</p>
                      <div className="mt-2 flex flex-wrap gap-1">
                        {stage.actions.map((action) => (
                          <span
                            key={action}
                            className="rounded border bg-muted/40 px-1.5 py-0.5 text-[10px] text-muted-foreground"
                          >
                            {action}
                          </span>
                        ))}
                      </div>
                      <Separator className="my-2" />
                      <div className="text-[11px] font-medium text-muted-foreground">{ui("mode.gates")}</div>
                      <ul className="mt-1 space-y-1">
                        {stage.gates.map((gate) => (
                          <li key={gate.id} className="flex items-start gap-2">
                            <CheckIcon className="mt-0.5 size-3 shrink-0 text-muted-foreground" />
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="text-xs font-medium">{gate.label}</span>
                                <GateKindBadge kind={gate.kind} manual={gate.manual} />
                                {gate.when ? (
                                  <code className="rounded bg-muted px-1 py-0.5 text-[10px] text-muted-foreground">
                                    {gate.when}
                                  </code>
                                ) : null}
                              </div>
                              <p className="text-[11px] leading-relaxed text-muted-foreground">{gate.criterion}</p>
                            </div>
                          </li>
                        ))}
                      </ul>
                      <div className="mt-2 flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
                        <FlagIcon className="size-3" />
                        {ui("mode.deliverablePrefix")}{stage.deliverables.join("、")}
                      </div>
                    </div>
                  </li>
                ))}
              </ol>
            </CardContent>
          </Card>

          <Card className="py-0">
            <CardHeader className="px-4 pt-4 pb-2">
              <CardTitle className="flex items-center gap-1.5 text-sm">
                <ZapIcon className="size-4 text-amber-500" />
                {ui("mode.evolutionRules")}
              </CardTitle>
              <CardDescription>{ui("mode.evolutionHelp")}</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-2 px-4 py-3">
              {mode.evolutions.length === 0 ? (
                <p className="py-3 text-xs text-muted-foreground">{ui("mode.noEvolution")}</p>
              ) : (
                mode.evolutions.map((rule) => (
                  <EvolutionCard key={rule.id} rule={rule} mode={mode} modeByName={modeByName} />
                ))
              )}
            </CardContent>
          </Card>
        </div>

        <div className="flex min-w-0 flex-col gap-4">
          <Card className="py-0">
            <CardHeader className="px-4 pt-4 pb-2">
              <CardTitle className="flex items-center gap-1.5 text-sm">
                <TargetIcon className="size-4" />
                {ui("mode.fit")}
              </CardTitle>
            </CardHeader>
            <CardContent className="px-4 py-3">
              <BulletList items={mode.fit} />
            </CardContent>
          </Card>

          <Card className="py-0">
            <CardHeader className="px-4 pt-4 pb-2">
              <CardTitle className="flex items-center gap-1.5 text-sm">
                <ShieldAlertIcon className="size-4 text-red-500" />
                {ui("mode.constraints")}
              </CardTitle>
              <CardDescription>{ui("mode.constraintsHelp")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 px-4 py-3">
              {deny.length > 0 ? (
                <div>
                  <div className="mb-1 text-[11px] font-medium text-muted-foreground">{ui("mode.deny")}</div>
                  <BulletList items={deny} tone="danger" />
                </div>
              ) : null}
              {must.length > 0 ? (
                <div>
                  <div className="mb-1 text-[11px] font-medium text-muted-foreground">{ui("mode.must")}</div>
                  <BulletList items={must} />
                </div>
              ) : null}
            </CardContent>
          </Card>

          <Card className="py-0">
            <CardHeader className="px-4 pt-4 pb-2">
              <CardTitle className="flex items-center gap-1.5 text-sm">
                <GaugeIcon className="size-4" />
                {ui("mode.deliverables")}
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-1 px-4 py-3">
              {mode.deliverables.map((item) => (
                <Badge key={item} variant="outline">
                  {item}
                </Badge>
              ))}
            </CardContent>
          </Card>

          <Card className="py-0">
            <CardHeader className="px-4 pt-4 pb-2">
              <CardTitle className="text-sm">{ui("mode.defaultTemplate")}</CardTitle>
              <CardDescription>{ui("mode.defaultTemplateHelp")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 px-4 py-3">
              <div>
                <div className="text-[11px] text-muted-foreground">{ui("mode.description")}</div>
                <p className="mt-0.5 text-xs leading-relaxed break-words">{mode.default_description}</p>
              </div>
              <div>
                <div className="text-[11px] text-muted-foreground">{ui("mode.goal")}</div>
                <p className="mt-0.5 text-xs leading-relaxed break-words">{mode.default_goal}</p>
              </div>
              <div>
                <div className="text-[11px] text-muted-foreground">{ui("mode.route")}</div>
                <ModeRoute mode={mode} className="mt-1" />
              </div>
            </CardContent>
          </Card>

          <Card className="py-0">
            <CardHeader className="px-4 pt-4 pb-2">
              <CardTitle className="text-sm">{ui("mode.brief")}</CardTitle>
              <CardDescription>{ui("mode.briefHelp", { profile: profileLabel(mode.profile) })}</CardDescription>
            </CardHeader>
            <CardContent className="max-h-[26rem] overflow-y-auto px-4 py-3">
              {mode.brief ? (
                <Markdown text={mode.brief} />
              ) : (
                <p className="text-xs text-muted-foreground">{ui("mode.noBrief")}</p>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function ModeDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <ModeDetailInner />
    </React.Suspense>
  );
}
