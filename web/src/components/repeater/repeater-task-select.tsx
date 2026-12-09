"use client";

import * as React from "react";

import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";
import { UIText } from "@/i18n/ui-text";

// Radix Select 不允许空串当选项值，用这个哨兵表示「不留档」。
const NO_TASK = "none";

/** 归属任务下拉：选了任务，这个标签页的每次发送都会留档。任务清单进组件时取一次。 */
export function RepeaterTaskSelect({
  id,
  value,
  onChange,
  disabled,
  className,
}: {
  id: string;
  value?: string;
  onChange: (taskId: string | undefined) => void;
  disabled?: boolean;
  className?: string;
}) {
  const [tasks, setTasks] = React.useState<Task[] | null>(null);
  React.useEffect(() => {
    let cancelled = false;
    api
      .tasks()
      .then((result) => {
        if (!cancelled) setTasks(result.tasks);
      })
      .catch(() => {
        if (!cancelled) setTasks([]);
      });
    return () => {
      cancelled = true;
    };
  }, []);
  // 选中的任务已经不在清单里（归档了）：仍要能显示它，否则下拉会变成空白。
  const missing = value && tasks && !tasks.some((task) => task.id === value);
  const triggerValue = value ?? NO_TASK;

  return (
    <Select
      value={triggerValue}
      onValueChange={(next) => onChange(next === NO_TASK ? undefined : next)}
      disabled={disabled}
    >
      <SelectTrigger id={id} className={cn("h-7 w-44 text-xs", className)} aria-label="归属任务">
        <SelectValue placeholder="不留档" />
      </SelectTrigger>
      <SelectContent>
        <SelectGroup>
          <SelectItem value={NO_TASK}><UIText message="supplement.noRecord" /></SelectItem>
          {tasks === null ? (
            <SelectItem value="loading" disabled>

              <UIText message="supplement.loadingTasks" />
            </SelectItem>
          ) : null}
          {missing ? <SelectItem value={value}>#{value}<UIText message="supplement.taskNotInList" /></SelectItem> : null}
          {tasks?.map((task) => (
            <SelectItem key={task.id} value={task.id}>
              <span className="truncate">
                #{task.id} {task.name?.trim() || task.description?.trim().slice(0, 24) || "未命名任务"}
              </span>
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  );
}
