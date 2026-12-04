import { cn } from "@/lib/utils";
import {
  statusMeta,
  taskStatusLabel,
  toneClasses,
  toneDot,
  type StatusDomain,
  type Tone,
} from "@/lib/status";

export function StatusBadge({
  domain,
  value,
  dot = false,
  stopReason,
  className,
}: {
  domain: StatusDomain;
  value: string;
  dot?: boolean;
  /** 任务的停止原因：无成果止损、空转止损复用 timeout 状态，靠这个字段显示成各自的字。 */
  stopReason?: string;
  className?: string;
}) {
  const meta = statusMeta(domain, value);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap",
        toneClasses[meta.tone],
        className,
      )}
    >
      {dot && (
        <span className={cn("size-1.5 rounded-full", toneDot[meta.tone])} />
      )}
      {domain === "task" ? taskStatusLabel(value, stopReason) : meta.label}
    </span>
  );
}

export function ToneDot({ tone }: { tone: Tone }) {
  return <span className={cn("size-2 rounded-full", toneDot[tone])} />;
}
