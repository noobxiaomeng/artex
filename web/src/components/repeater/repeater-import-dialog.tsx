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

  // 每次打开都从空开始，上一次的报文与解析结果不带进来。
  React.useEffect(() => {
    if (open) {
      setInput("");
      setParsed(null);
      setError("");
    }
  }, [open]);

  const rawRequest = parsed ? (tabSeedFromParsed(parsed).rawRequest ?? "") : "";

  async function parse() {
    if (!input.trim()) {
      setError("先粘贴 Burp 原始报文或 curl 命令");
      return;
    }
    setParsing(true);
    try {
      const result = await api.replayParse(input, { format, scheme });
      setParsed(result);
      setError("");
    } catch (parseError) {
      setParsed(null);
      setError((parseError as Error).message);
    } finally {
      setParsing(false);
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
          <DialogTitle>粘贴导入</DialogTitle>
          <DialogDescription>
            粘贴 Burp「Copy as raw」原始报文或 curl 命令，解析后写进一个新标签页；发送前可以再改。
            解析失败时检查请求行或 Host 头。
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 text-xs">
            <label htmlFor="repeater-import-format">格式</label>
            <NativeSelect
              id="repeater-import-format"
              className="h-7 w-36 text-xs"
              value={format}
              onChange={(event) => {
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
            <label htmlFor="repeater-import-scheme">协议</label>
            <NativeSelect
              id="repeater-import-scheme"
              className="h-7 w-64 text-xs"
              value={scheme}
              onChange={(event) => {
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
          onChange={(event) => {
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
                {Object.keys(parsed.headers).length} 个头 · 正文{" "}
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
            导入到新标签页
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
