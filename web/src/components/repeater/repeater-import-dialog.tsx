"use client";

import * as React from "react";

import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { ReplayParsed } from "@/lib/types";

import { formatBytes, tabSeedFromParsed } from "./repeater-replay";
import { useRepeaterStore } from "./repeater-store";
import { RepeaterTextPane } from "./repeater-text-pane";
import { UIText } from "@/i18n/ui-text";

const FORMAT_OPTIONS = [
  { value: "", label: "自动识别" },
  { value: "burp", label: "Burp 原始报文" },
  { value: "curl", label: "curl 命令" },
];

const SCHEME_OPTIONS = [
  { value: "", label: "协议自动（原始报文按 HTTP）" },
  { value: "https", label: "HTTPS" },
  { value: "http", label: "HTTP" },
];

const PLACEHOLDER = [
  "POST /api/login HTTP/1.1",
  "Host: example.com",
  "Content-Type: application/json",
  "Cookie: session=...",
  "",
  '{"user":"admin"}',
  "",
  "—— 或者 ——",
  "",
  "curl -X POST 'https://example.com/api/login' -H 'Content-Type: application/json' -d '{\"user\":\"admin\"}'",
].join("\n");

/** 粘贴导入：把 Burp「Copy as raw」报文或 curl 命令解析后写进一个新标签页（只解析、不发包）。 */
export function RepeaterImportDialog({
  open,
  onOpenChange,
  taskId,
  onImported,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  // 新标签页沿用当前的归属任务。
  taskId?: string;
  onImported?: (tabId: string) => void;
}) {
  const createTab = useRepeaterStore((state) => state.createTab);
  const [input, setInput] = React.useState("");
  const [format, setFormat] = React.useState("");
  const [scheme, setScheme] = React.useState("");
  const [parsed, setParsed] = React.useState<ReplayParsed | null>(null);
  const [parsing, setParsing] = React.useState(false);
  const [error, setError] = React.useState("");
  // 解析请求的序号：在途时用户还能改输入，旧解析返回后不能覆盖当前输入的结果。
  const parseSeq = React.useRef(0);

  // 每次打开都从空开始，上一次的报文与解析结果不带进来；在途的那一轮一并作废。
  React.useEffect(() => {
    if (open) {
      parseSeq.current += 1;
      setInput("");
      setParsed(null);
      setError("");
      setParsing(false);
    }
  }, [open]);

  const rawRequest = parsed ? (tabSeedFromParsed(parsed).rawRequest ?? "") : "";

  async function parse() {
    if (!input.trim()) {
      setError("先粘贴 Burp 原始报文或 curl 命令");
      return;
    }
    const seq = ++parseSeq.current;
    setParsing(true);
    try {
      const result = await api.replayParse(input, { format, scheme });
      if (seq !== parseSeq.current) return;
      setParsed(result);
      setError("");
    } catch (parseError) {
      if (seq !== parseSeq.current) return;
      setParsed(null);
      setError((parseError as Error).message);
    } finally {
      if (seq === parseSeq.current) setParsing(false);
    }
  }

  function importTab() {
    if (!parsed) return;
    const tabId = createTab(tabSeedFromParsed(parsed, taskId));
    toast.success(`已导入到新标签页：${parsed.method} ${parsed.host}`);
    onImported?.(tabId);
    onOpenChange(false);
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !parsing && onOpenChange(next)}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle><UIText message="supplement.pasteImport" /></DialogTitle>
          <DialogDescription>

            <UIText message="supplement.pasteImportDescription" />
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 text-xs">
            <label htmlFor="repeater-import-format"><UIText message="screen.0e8b1c78c5f335" /></label>
            <NativeSelect
              id="repeater-import-format"
              className="h-7 w-36 text-xs"
              value={format}
              disabled={parsing}
              onChange={(event) => {
                parseSeq.current += 1;
                setFormat(event.target.value);
                setParsed(null);
              }}
            >
              {FORMAT_OPTIONS.map((option) => (
                <NativeSelectOption key={option.value} value={option.value}>
                  {option.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <label htmlFor="repeater-import-scheme"><UIText message="supplement.protocol" /></label>
            <NativeSelect
              id="repeater-import-scheme"
              className="h-7 w-64 text-xs"
              value={scheme}
              disabled={parsing}
              onChange={(event) => {
                parseSeq.current += 1;
                setScheme(event.target.value);
                setParsed(null);
              }}
            >
              {SCHEME_OPTIONS.map((option) => (
                <NativeSelectOption key={option.value} value={option.value}>
                  {option.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
        </div>
        <Textarea
          aria-label="粘贴的报文"
          value={input}
          disabled={parsing}
          onChange={(event) => {
            parseSeq.current += 1;
            setInput(event.target.value);
            setParsed(null);
            setError("");
          }}
          placeholder={PLACEHOLDER}
          className="min-h-48 font-mono text-xs leading-relaxed"
          spellCheck={false}
        />
        {error ? (
          <p role="alert" className="text-destructive text-xs">
            {error}
          </p>
        ) : null}
        {parsed ? (
          <div className="flex min-w-0 flex-col gap-2">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="secondary" className="font-mono">
                {parsed.method}
              </Badge>
              <span className="break-all font-mono">{parsed.url}</span>
              <Badge variant="outline" className="ml-auto">
                {parsed.format === "curl" ? "curl 命令" : "Burp 原始报文"} · {parsed.scheme.toUpperCase()}
              </Badge>
              <span className="text-muted-foreground">
                {Object.keys(parsed.headers).length}  <UIText message="supplement.headersBodySuffix" />{" "}
                {parsed.body ? formatBytes(new TextEncoder().encode(parsed.body).length) : "空"}
              </span>
            </div>
            <RepeaterTextPane
              id="repeater-import-preview"
              label="原始报文预览"
              value={rawRequest}
              placeholder="解析后显示"
              syntaxHighlight
              panelClassName="min-h-40"
            />
          </div>
        ) : null}
        <DialogFooter>
          <Button type="button" variant="outline" disabled={parsing || !input.trim()} onClick={() => void parse()}>
            {parsing ? "解析中…" : "解析预览"}
          </Button>
          <Button type="button" disabled={!parsed} onClick={importTab}>

            <UIText message="supplement.importToNewTab" />
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
