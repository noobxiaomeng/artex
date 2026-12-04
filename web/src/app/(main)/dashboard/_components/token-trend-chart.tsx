"use client";

import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";

type TokenTrendPoint = {
  date: string;
  input: number;
  output: number;
  cacheRead: number;
};

type TokenTrendChartProps = {
  data: TokenTrendPoint[];
  config: ChartConfig;
  fmtTokens: (value: number) => string;
};

// 用量趋势图。单独成文件是为了让仪表盘按需加载它：recharts 压缩后约 100 KB，外网链路上要等一秒多，
// 没必要拖住仪表盘其余部分。
export function TokenTrendChart({ data, config, fmtTokens }: TokenTrendChartProps) {
  return (
    <ChartContainer config={config} className="h-[200px] w-full">
      <BarChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} maxBarSize={40}>
        <CartesianGrid vertical={false} />
        <XAxis
          dataKey="date"
          tickLine={false}
          axisLine={false}
          tick={{ fontSize: 10 }}
          tickMargin={6}
          interval="preserveStartEnd"
        />
        <YAxis
          tickFormatter={(v) => fmtTokens(Number(v))}
          tickLine={false}
          axisLine={false}
          tick={{ fontSize: 10 }}
          width={44}
        />
        <ChartTooltip
          cursor={false}
          content={
            <ChartTooltipContent
              indicator="line"
              formatter={(value, name) => (
                <div className="flex w-full items-center justify-between gap-4">
                  <span>{(config as Record<string, { label: string }>)[String(name)]?.label ?? String(name)}</span>
                  <span className="font-mono font-semibold tabular-nums">{fmtTokens(Number(value))}</span>
                </div>
              )}
            />
          }
        />
        <Bar dataKey="input" stackId="1" fill="var(--color-input)" radius={[0, 0, 0, 0]} />
        <Bar dataKey="output" stackId="1" fill="var(--color-output)" radius={[0, 0, 0, 0]} />
        <Bar dataKey="cacheRead" stackId="1" fill="var(--color-cacheRead)" radius={[4, 4, 0, 0]} />
      </BarChart>
    </ChartContainer>
  );
}
