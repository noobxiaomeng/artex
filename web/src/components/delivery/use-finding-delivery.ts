"use client";

import * as React from "react";

import { api } from "@/lib/api";
import type { FindingDeliveryResponse, FindingReproduction } from "@/lib/types";

// 接口兜底可能回空数组或别的东西：不是对象就当没有，免得界面读到 .delivery / .steps 时崩。
function objectOrNull<T extends object>(value: T | null | undefined): T | null {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value : null;
}

/**
 * 一个漏洞的交付内容（五段 + 就绪度 + 人工覆盖）与结构化复现。详情页左栏的「复现过程」、
 * 右栏的「交付」卡和编辑对话框共用这一份数据；保存后用 reload 再取一次。
 */
export function useFindingDelivery(findingId: string | null, contextTask?: string) {
  const [data, setData] = React.useState<FindingDeliveryResponse | null>(null);
  const [reproduction, setReproduction] = React.useState<FindingReproduction | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  // 序号：换漏洞或重复取数时，晚回来的旧响应不覆盖新的。
  const seq = React.useRef(0);

  const load = React.useCallback(async () => {
    if (!findingId) return;
    const mine = ++seq.current;
    try {
      const [delivery, repro] = await Promise.all([
        api.findingDelivery(findingId, contextTask),
        api.findingReproduction(findingId, contextTask),
      ]);
      if (mine !== seq.current) return;
      setData(objectOrNull(delivery));
      setReproduction(objectOrNull(repro));
    } catch {
      if (mine !== seq.current) return;
      setData(null);
      setReproduction(null);
    } finally {
      if (mine === seq.current) setLoaded(true);
    }
  }, [contextTask, findingId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  return { data, reproduction, loaded, reload: load };
}

/** 有入口点、前置条件或步骤才算有结构化复现。 */
export function hasReproduction(reproduction: FindingReproduction | null): reproduction is FindingReproduction {
  if (!reproduction) return false;
  return (
    (reproduction.steps?.length ?? 0) > 0 ||
    (reproduction.entry_point ?? "") !== "" ||
    (reproduction.prerequisites?.length ?? 0) > 0
  );
}
