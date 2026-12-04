"use client";

import * as React from "react";

import { api } from "@/lib/api";
import { pocImportJobsOf } from "@/lib/poc-meta";
import type { PocImportJob } from "@/lib/types";

// 有任务在跑时 1 秒一次，平时 5 秒一次。
const POLL_RUNNING_MS = 1000;
const POLL_IDLE_MS = 5000;

/**
 * 目录导入任务的轮询，只在导入对话框打开时挂载。
 * 请求带序号，回来得晚的那一次直接丢掉。
 */
export function usePocImportJobs() {
  const [jobs, setJobs] = React.useState<PocImportJob[]>([]);
  const [error, setError] = React.useState("");
  const [reloadKey, setReloadKey] = React.useState(0);
  const seq = React.useRef(0);
  const running = jobs.some((job) => job.state === "running");

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey is an explicit "poll now" trigger.
  React.useEffect(() => {
    let alive = true;
    const tick = async () => {
      const mine = ++seq.current;
      try {
        const next = pocImportJobsOf(await api.pocImportJobs());
        if (!alive || mine !== seq.current) return;
        setJobs(next);
        setError("");
      } catch (err) {
        if (alive && mine === seq.current) setError((err as Error).message);
      }
    };
    void tick();
    const timer = setInterval(() => void tick(), running ? POLL_RUNNING_MS : POLL_IDLE_MS);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [reloadKey, running]);

  const reload = () => setReloadKey((key) => key + 1);
  return { jobs, running, error, reload };
}
