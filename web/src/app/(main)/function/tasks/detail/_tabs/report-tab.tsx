"use client";
import * as React from "react";

import { CheckIcon, CopyIcon, FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import { copyText } from "@/lib/utils";

export function ReportTab({ taskId }: { taskId: string }) {
  const { ui } = useUITranslation();

  const [report, setReport] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);
  // 默认取脱敏后的那一份：这里的「复制」就是把内容带出系统。要原文时自己关掉。
  const [redacted, setRedacted] = React.useState(true);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .report(taskId, { redact: redacted })
      .then((text) => {
        if (active) setReport(text);
      })
      .catch(() => {
        if (active) setReport("");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [redacted, taskId]);

  async function copy() {
    if (!report) return;
    const ok = await copyText(report);
    if (ok) {
      setCopied(true);
      toast.success(ui("screen.891604e7f54fb8"));
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error(ui("screen.c883084221db6b"));
    }
  }

  let content: React.ReactNode;
  if (loading) {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        {ui("screen.4927a53bcc886a")}
      </div>
    );
  } else if (report) {
    content = (
      <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-4">
        <Markdown text={report} />
      </div>
    );
  } else {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        {ui("screen.38148ac20505f9")}
      </div>
    );
  }

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> {ui("screen.023e8491f0b006")}
        </CardTitle>
        <div className="flex items-center gap-3">
          <Label
            className="flex items-center gap-1.5 font-normal text-xs text-muted-foreground"
            title={ui("fixed.reportRedactionHint")}
          >
            <Switch checked={redacted} onCheckedChange={setRedacted} aria-label={ui("fixed.reportRedaction")} />
            {ui("fixed.reportRedaction")}
          </Label>
          {report && (
            <Button size="sm" variant="outline" onClick={copy}>
              {copied ? <CheckIcon /> : <CopyIcon />} {ui("screen.63d90d977348ab")}
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent>{content}</CardContent>
    </Card>
  );
}
