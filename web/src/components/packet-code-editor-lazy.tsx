"use client";

import * as React from "react";

// 报文编辑器（CodeMirror，压缩后近百 KB）按需加载：用到它的页面（报文查看、重放器）首屏不必等它下完。
// 加载完成前先把内容按纯文本显示——只读场景下内容这时已经能看了。
const PacketCodeEditorAsync = React.lazy(() =>
  import("@/components/packet-code-editor").then((m) => ({ default: m.PacketCodeEditor })),
);

type PacketCodeEditorProps = React.ComponentProps<typeof PacketCodeEditorAsync>;

function PacketCodeEditorFallback({ value }: { value: string }) {
  return <pre className="h-full overflow-auto whitespace-pre-wrap break-all p-3 font-mono text-xs">{value}</pre>;
}

export function PacketCodeEditorLazy(props: PacketCodeEditorProps) {
  return (
    <React.Suspense fallback={<PacketCodeEditorFallback value={props.value} />}>
      <PacketCodeEditorAsync {...props} />
    </React.Suspense>
  );
}
