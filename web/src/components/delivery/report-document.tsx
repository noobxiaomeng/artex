"use client";

import type * as React from "react";

import { ReproSteps } from "@/components/delivery/finding-repro-section";
import { Markdown } from "@/components/markdown";
import type { DeliveryDoc, DeliveryFinding } from "@/lib/types";
import { cn } from "@/lib/utils";
import { UIText } from "@/i18n/ui-text";

/**
 * 交付报告预览：把冻结的快照（DeliveryDoc）排成跟导出的 Word 一个版式——A4，上下 1in、左右 1.25in；
 * 标签宋体、正文微软雅黑、代码 Consolas；可选的首页概览（统计表），然后每个漏洞五个字段，
 * 可选附录。章节顺序与措辞逐条对 report/docx.go，预览看到的就是下载到的。
 */

const SERIF = "SimSun, 'Songti SC', 'Noto Serif SC', serif";
const SANS = "'Microsoft YaHei', 'PingFang SC', Arial, sans-serif";

const PENDING = "（待补录）";

/** 「漏洞危害」那一段的第一行：等级文字加上 CVSS 4.0 技术评分。 */
function hazardLine(f: DeliveryFinding): string {
  let line = f.severity_label || "未定级";
  if (f.cvss4_score != null && (f.cvss4_vector ?? "").trim() !== "") {
    line += `（CVSS 4.0 ${f.cvss4_score.toFixed(1)}`;
    if (f.cvss4_nomenclature) line += `，${f.cvss4_nomenclature}`;
    line += "）";
  }
  return line;
}

function Label({ children }: { children: React.ReactNode }) {
  return (
    <div className="mt-3 mb-1.5 text-[14px] leading-normal" style={{ fontFamily: SERIF }}>
      {children}
    </div>
  );
}

function Plain({ className, children }: { className?: string; children: React.ReactNode }) {
  return (
    <div className={cn("text-[14px] leading-[1.75]", className)} style={{ fontFamily: SANS }}>
      {children}
    </div>
  );
}

/** 正文段落：首行缩进两字（Word 里 p 样式的 420 缇）。Markdown 渲染出来的顶层段落才缩进。 */
function Body({ text }: { text: string }) {
  return (
    <div className="[&>div>p]:indent-[2em]" style={{ fontFamily: SANS }}>
      <Markdown text={text} />
    </div>
  );
}

function Caption({ children }: { children: React.ReactNode }) {
  return (
    <p className="my-1 text-xs leading-relaxed text-slate-500" style={{ fontFamily: SANS }}>
      {children}
    </p>
  );
}

/** 「漏洞复现」一段：结构化复现优先，其次报告章节或证据原文，都没有就标待补录（同 Word）。 */
function ReproductionBlock({ repro }: { repro: DeliveryFinding["reproduction"] }) {
  if (repro.steps) return <ReproSteps plain reproduction={repro.steps} />;
  if (repro.text?.trim()) return <Body text={repro.text} />;
  return <Plain className="text-slate-500">{PENDING}</Plain>;
}

function FindingBlock({ finding }: { finding: DeliveryFinding }) {
  return (
    <section className="text-slate-900">
      <h2 className="mb-2 text-[17px] font-bold leading-snug break-words">{`${finding.number}. ${finding.title}`}</h2>
      {finding.incomplete && <Caption>{`内容不全，待补录：${finding.missing.join("、")}`}</Caption>}

      <Label><UIText message="supplement.vulnerabilityTitleLabel" /></Label>
      <Body text={finding.title} />

      <Label><UIText message="supplement.vulnerabilityImpactLabel" /></Label>
      <Plain>{hazardLine(finding)}</Plain>
      {(finding.cvss4_vector ?? "").trim() !== "" && <Caption>{`CVSS 4.0 向量：${finding.cvss4_vector}`}</Caption>}
      {finding.hazard.text?.trim() && <Body text={finding.hazard.text} />}

      <Label><UIText message="supplement.vulnerabilityDescriptionLabel" /></Label>
      {finding.description.text?.trim() ? (
        <Body text={finding.description.text} />
      ) : (
        <Plain className="text-slate-500">{PENDING}</Plain>
      )}

      <Label><UIText message="supplement.vulnerabilityReproductionLabel" /></Label>
      <ReproductionBlock repro={finding.reproduction} />

      <Label><UIText message="supplement.remediationLabel" /></Label>
      {finding.remediation.text?.trim() ? (
        <Body text={finding.remediation.text} />
      ) : (
        <Plain className="text-slate-500">{PENDING}</Plain>
      )}

      {finding.detailed?.trim() && (
        <div className="mt-10 border-t border-dashed border-slate-300 pt-6">
          <h3 className="mb-2 text-[17px] font-bold break-words">{`附录：${finding.number}. ${finding.title} 的详细报告`}</h3>
          <Body text={finding.detailed} />
        </div>
      )}
    </section>
  );
}

function Overview({ doc }: { doc: DeliveryDoc }) {
  const total = doc.findings.length;
  const day = new Date(doc.generated_at);
  const dateText = Number.isNaN(day.getTime())
    ? ""
    : `${day.getFullYear()} 年 ${String(day.getMonth() + 1).padStart(2, "0")} 月 ${String(day.getDate()).padStart(2, "0")} 日`;
  return (
    <section className="text-slate-900">
      <h1
        className="mt-16 mb-3 text-center text-[21px] font-bold leading-snug break-words"
        style={{ fontFamily: SANS }}
      >
        {doc.title}
      </h1>
      {doc.client && <Plain>{`委托方：${doc.client}`}</Plain>}
      {dateText && <Plain>{dateText}</Plain>}
      <h2 className="mt-6 mb-2 text-[17px] font-bold"><UIText message="supplement.vulnerabilityStatistics" /></h2>
      <Plain>{`共 ${total} 个漏洞：严重 ${doc.stats.critical || 0}、高危 ${doc.stats.high || 0}、中危 ${
        doc.stats.medium || 0
      }、低危 ${doc.stats.low || 0}${doc.stats.unassessed > 0 ? `、待评估 ${doc.stats.unassessed}` : ""}。`}</Plain>
      {doc.incomplete > 0 && <Caption>{`其中 ${doc.incomplete} 个内容不全，正文中已标「待补录」。`}</Caption>}
      {total > 0 && (
        <table
          className="mt-3 w-full table-fixed border-collapse text-[13px] leading-relaxed"
          style={{ fontFamily: SANS }}
        >
          <colgroup>
            <col style={{ width: "10%" }} />
            <col style={{ width: "54%" }} />
            <col style={{ width: "16%" }} />
            <col style={{ width: "20%" }} />
          </colgroup>
          <thead>
            <tr>
              {["序号", "漏洞名称", "等级", "CVSS 4.0"].map((head) => (
                <th key={head} className="border border-slate-400 px-2 py-1 text-left font-bold">
                  {head}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {doc.findings.map((f) => (
              <tr key={f.finding_id}>
                <td className="border border-slate-400 px-2 py-1 tabular-nums">{f.number}</td>
                <td className="border border-slate-400 px-2 py-1 break-words">{f.title}</td>
                <td className="border border-slate-400 px-2 py-1">{f.severity_label}</td>
                <td className="border border-slate-400 px-2 py-1 tabular-nums">
                  {f.cvss4_score != null && (f.cvss4_vector ?? "").trim() !== "" ? f.cvss4_score.toFixed(1) : "未评分"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

export function ReportDocument({ doc }: { doc: DeliveryDoc }) {
  return (
    <article
      className="mx-auto w-full max-w-[794px] bg-white text-slate-900 shadow-xl ring-1 ring-slate-200 print:max-w-none print:bg-white print:shadow-none print:ring-0"
      style={{ padding: "96px 120px" }}
    >
      {doc.include_overview && <Overview doc={doc} />}
      {doc.findings.map((finding, index) => (
        <div
          key={finding.finding_id}
          className={
            index > 0 || doc.include_overview
              ? "mt-16 border-t border-dashed border-slate-300 pt-10 print:break-before-page print:border-0"
              : undefined
          }
        >
          <FindingBlock finding={finding} />
        </div>
      ))}
      {doc.findings.length === 0 && !doc.include_overview && <Plain><UIText message="supplement.noFindings" /></Plain>}
    </article>
  );
}
