"use client";

import * as React from "react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import { findingEventLine } from "@/lib/finding-events";
import { statusMeta, toneClasses } from "@/lib/status";
import type { FindingEvent } from "@/lib/types";
import { cn } from "@/lib/utils";
import { UIText } from "@/i18n/ui-text";

const timeFormat = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "medium" });

/** FindingTimeline 是一条漏洞的时间线：证据回验、复测结论、处置状态的变化，按发生的顺序。 */
export function FindingTimeline({ findingId }: { findingId: string }) {
  const [items, setItems] = React.useState<FindingEvent[] | null>(null);
  const [error, setError] = React.useState("");
  // 请求序号让晚回来的旧响应作废：换了漏洞或点了重试之后，前一次的响应不会盖掉新的。
  const requestSeq = React.useRef(0);

  const load = React.useCallback(async () => {
    const seq = ++requestSeq.current;
    try {
      const rows = await api.findingEvents(findingId);
      if (seq !== requestSeq.current) return;
      setItems(rows);
      setError("");
    } catch (e) {
      if (seq === requestSeq.current) setError(e instanceof Error ? e.message : String(e));
    }
  }, [findingId]);

  React.useEffect(() => {
    void load();
    return () => {
      requestSeq.current++;
    };
  }, [load]);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm"><UIText message="supplement.timeline" /></CardTitle>
        <CardDescription><UIText message="supplement.timelineDescription" /></CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4" aria-busy={error ? undefined : items === null}>
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>

              <UIText message="supplement.timelineLoadFailed" />{error}
              <Button variant="outline" size="sm" onClick={() => void load()}>

                <UIText message="screen.b8784c8dd5636f" />
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}
        {!error && items === null ? (
          <div className="flex flex-col gap-3" aria-live="polite">
            <span className="sr-only"><UIText message="supplement.loadingTimeline" /></span>
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
          </div>
        ) : null}
        {!error && items?.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle><UIText message="supplement.noRecordsYet" /></EmptyTitle>
              <EmptyDescription><UIText message="supplement.timelineEmptyHint" /></EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : null}
        {!error && items ? (
          <ol className="flex flex-col gap-4 border-l pl-4">
            {items.map((item) => {
              const line = findingEventLine(item, (key) => statusMeta("finding", key).label);
              return (
                <li key={item.id} className="flex min-w-0 flex-col gap-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <time dateTime={item.created_at} className="text-muted-foreground text-xs tabular-nums">
                      {timeFormat.format(new Date(item.created_at))}
                    </time>
                    <span
                      className={cn(
                        "inline-flex items-center rounded-md border px-2 py-0.5 font-medium text-xs",
                        toneClasses[line.tone],
                      )}
                    >
                      {line.title}
                    </span>
                  </div>
                  {line.detail ? <p className="break-words text-sm">{line.detail}</p> : null}
                </li>
              );
            })}
          </ol>
        ) : null}
      </CardContent>
    </Card>
  );
}
