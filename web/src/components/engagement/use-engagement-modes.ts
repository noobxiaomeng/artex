"use client";

import * as React from "react";

import { api } from "@/lib/api";
import { isEngagementMode } from "@/lib/engagement-meta";
import type { EngagementMode } from "@/lib/types";

// 模式定义只有后端一份，内置 7 个、进程运行期不变：取一次就缓存在模块里，
// 任务列表的每一行、新建任务表单、模式库共用，不各发一次请求。
let cached: EngagementMode[] | null = null;
let inflight: Promise<EngagementMode[]> | null = null;

// 进缓存之前挡一道：不是完整定义的（演示模式的兜底、后端换了形状）不进，列表徽章退到只显示 key。
function listOfModes(result: { modes?: EngagementMode[] } | null | undefined): EngagementMode[] {
  const modes: EngagementMode[] = Array.isArray(result?.modes) ? result.modes : [];
  return modes.filter(isEngagementMode);
}

export function loadEngagementModes(): Promise<EngagementMode[]> {
  if (cached) return Promise.resolve(cached);
  if (!inflight) {
    inflight = api
      .engagementModes()
      .then((result) => {
        cached = listOfModes(result);
        return cached;
      })
      .finally(() => {
        inflight = null;
      });
  }
  return inflight;
}

/**
 * 全部内置模式。第一次挂载时取一次，之后都读缓存。
 * loaded 在取到或取失败后为真——模式库页面靠它区分「还没取到」与「一个模式都没有」。
 */
export function useEngagementModes(): { modes: EngagementMode[]; loaded: boolean } {
  const [modes, setModes] = React.useState<EngagementMode[]>(() => cached ?? []);
  const [loaded, setLoaded] = React.useState(cached !== null);
  React.useEffect(() => {
    if (cached) return;
    let alive = true;
    loadEngagementModes()
      .then((list) => {
        if (!alive) return;
        setModes(list);
      })
      .catch(() => {
        // 取不到定义时列表徽章只显示 key；下一次挂载会再试。
      })
      .finally(() => {
        if (alive) setLoaded(true);
      });
    return () => {
      alive = false;
    };
  }, []);
  return { modes, loaded };
}
