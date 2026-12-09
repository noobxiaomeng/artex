"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowRightIcon, InfoIcon, Loader2Icon, PlusIcon, SearchIcon, SparklesIcon, WorkflowIcon } from "lucide-react";

import { BoxBadge, BoxFlow, CategoryBadge, ExposureBadge, ModeIcon } from "@/components/engagement/engagement-badges";
import { ModeRoute } from "@/components/engagement/engagement-mode-picker";
import { useEngagementModes } from "@/components/engagement/use-engagement-modes";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { BOX_ORDER, CATEGORY_ORDER } from "@/lib/engagement-meta";
import type { EngagementCategory, EngagementMode } from "@/lib/types";
import { cn } from "@/lib/utils";

type CategoryFilter = "all" | EngagementCategory;

const CATEGORY_FILTERS: readonly CategoryFilter[] = ["all", ...CATEGORY_ORDER];

function modeMatches(mode: EngagementMode, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return [mode.name, mode.key, mode.tagline, mode.description, ...mode.fit].some((text) =>
    text.toLowerCase().includes(q),
  );
}

function ModeCard({ mode, ui }: { mode: EngagementMode; ui: UITranslate }) {
  const gates = mode.stages.reduce((sum, stage) => sum + stage.gates.length, 0);
  return (
    <Link
      href={`/function/modes/detail?key=${encodeURIComponent(mode.key)}`}
      className="group focus-visible:outline-none"
    >
      <Card className="h-full gap-0 py-0 transition-colors group-hover:border-primary/40 group-focus-visible:ring-2 group-focus-visible:ring-ring/60">
        <CardHeader className="gap-2 px-4 pt-4">
          <div className="flex items-start gap-2.5">
            <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-muted text-foreground">
              <ModeIcon modeKey={mode.key} className="size-4.5" />
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="truncate text-sm font-semibold">{mode.name}</span>
                <CategoryBadge category={mode.category} />
              </div>
              <p className="mt-0.5 line-clamp-2 text-xs leading-relaxed text-muted-foreground">{mode.tagline}</p>
            </div>
            <ArrowRightIcon className="mt-1 size-4 shrink-0 text-muted-foreground/50 transition-transform group-hover:translate-x-0.5 group-hover:text-foreground" />
          </div>
        </CardHeader>
        <CardContent className="flex flex-1 flex-col gap-3 px-4 py-3">
          <ModeRoute mode={mode} />
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <BoxFlow from={mode.entry_box} to={mode.target_box} />
            <ExposureBadge exposure={mode.exposure} className="ml-auto" />
          </div>
        </CardContent>
        <CardFooter className="mt-auto flex items-center gap-2 border-t px-4 py-2.5 text-[11px] text-muted-foreground">
          <Badge variant="outline" className="h-5 px-1.5 text-[10px]">
            {mode.stages.length} {ui("engagement.stages")}
          </Badge>
          <Badge variant="outline" className="h-5 px-1.5 text-[10px]">
            {gates} {ui("engagement.gates")}
          </Badge>
          <Badge variant="outline" className="h-5 px-1.5 text-[10px]">
            {mode.evolutions.length} {ui("engagement.evolutionShort")}
          </Badge>
          <span className="ml-auto">{ui("engagement.builtin")}</span>
        </CardFooter>
      </Card>
    </Link>
  );
}

function ModeGrid({ modes, ui }: { modes: EngagementMode[]; ui: UITranslate }) {
  if (modes.length === 0) {
    return (
      <div className="flex items-center justify-center rounded-lg border border-dashed py-16 text-sm text-muted-foreground">
        {ui("engagement.noMatches")}
      </div>
    );
  }
  return (
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
      {modes.map((mode) => (
        <ModeCard key={mode.key} mode={mode} ui={ui} />
      ))}
    </div>
  );
}

/**
 * 作战模式库：7 个内置模式的只读清单。定义在后端一份（engagement 包），这里只负责展示；
 * 点进去看阶段、闸门、演进规则与作战简报，或带着模式去新建任务。
 */
export default function ModesPage() {
  const { ui } = useUITranslation();
  const { modes, loaded } = useEngagementModes();
  const [category, setCategory] = React.useState<CategoryFilter>("all");
  const [query, setQuery] = React.useState("");

  const stats = React.useMemo(
    () => ({
      stages: modes.reduce((sum, mode) => sum + mode.stages.length, 0),
      gates: modes.reduce((sum, mode) => sum + mode.stages.reduce((inner, stage) => inner + stage.gates.length, 0), 0),
      evolutions: modes.reduce((sum, mode) => sum + mode.evolutions.length, 0),
    }),
    [modes],
  );
  const visible = React.useMemo(
    () => modes.filter((mode) => (category === "all" || mode.category === category) && modeMatches(mode, query)),
    [category, modes, query],
  );

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{ui("engagement.title")}</h1>
          <p className="text-sm text-muted-foreground">{ui("engagement.description")}</p>
        </div>
        <Button asChild size="sm">
          <Link href="/function/tasks">
            <PlusIcon data-icon="inline-start" />
            {ui("engagement.newTask")}
          </Link>
        </Button>
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {[
          { label: ui("engagement.builtinModes"), value: modes.length, icon: WorkflowIcon },
          { label: ui("engagement.stages"), value: stats.stages, icon: SparklesIcon },
          { label: ui("engagement.gates"), value: stats.gates, icon: InfoIcon },
          { label: ui("engagement.evolutions"), value: stats.evolutions, icon: ArrowRightIcon },
        ].map((item) => (
          <Card key={item.label} className="py-0">
            <CardContent className="flex items-center gap-2.5 px-3.5 py-3">
              <span className="flex size-8 items-center justify-center rounded-md bg-muted">
                <item.icon className="size-4 text-muted-foreground" />
              </span>
              <div className="min-w-0">
                <div className="text-lg leading-none font-semibold tabular-nums">{item.value}</div>
                <div className="mt-1 text-[11px] text-muted-foreground">{item.label}</div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="flex flex-wrap items-center gap-1 rounded-lg border p-1">
          {CATEGORY_FILTERS.map((item) => {
            const label = item === "all" ? ui("engagement.all") : ui(`engagement.category.${item}`);
            const active = category === item;
            return (
              <button
                key={item}
                type="button"
                onClick={() => setCategory(item)}
                className={cn(
                  "rounded-md px-2.5 py-1 text-xs font-medium transition-colors",
                  active ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted",
                )}
              >
                {label}
              </button>
            );
          })}
        </div>
        <div className="relative w-full sm:ml-auto sm:w-64">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder={ui("engagement.search")}
            className="pl-8"
            aria-label={ui("engagement.searchLabel")}
          />
        </div>
        <span className="text-xs tabular-nums text-muted-foreground">
          {visible.length}/{modes.length}
        </span>
      </div>

      {!loaded ? (
        <div className="flex items-center justify-center gap-2 rounded-lg border border-dashed py-16 text-sm text-muted-foreground">
          <Loader2Icon className="size-4 animate-spin" /> {ui("engagement.loading")}
        </div>
      ) : (
        <ModeGrid modes={visible} ui={ui} />
      )}

      <Card className="py-0">
        <CardHeader className="px-4 pt-4">
          <CardTitle className="flex items-center gap-2 text-sm">
            <InfoIcon className="size-4 text-muted-foreground" />
            {ui("engagement.boxTitle")}
          </CardTitle>
          <CardDescription>{ui("engagement.boxDescription")}</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3 px-4 py-3 sm:grid-cols-2 xl:grid-cols-4">
          {BOX_ORDER.map((box, index) => (
            <div key={box} className="rounded-lg border p-3">
              <div className="flex items-center gap-1.5">
                <span className="text-[11px] tabular-nums text-muted-foreground">{index + 1}</span>
                <BoxBadge box={box} />
              </div>
              <p className="mt-2 text-xs leading-relaxed text-muted-foreground">{ui(`engagement.box.${box}Description`)}</p>
            </div>
          ))}
        </CardContent>
        <CardFooter className="border-t px-4 py-2.5 text-xs text-muted-foreground">
          {ui("engagement.chain")}{" "}
          <span className="text-foreground">{ui("engagement.toHybrid")}</span>
        </CardFooter>
      </Card>
    </div>
  );
}
