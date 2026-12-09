"use client";

import * as React from "react";

import Link from "next/link";

import { ExternalLinkIcon, Loader2Icon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { PocSeverityBadge } from "@/components/pocs/poc-badges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { VulnIntelKEVBadge, VulnIntelSeverityBadge } from "@/components/vulnintel/vulnintel-badges";
import { api } from "@/lib/api";
import type { VulnIntelCVE, VulnIntelLocalPoc } from "@/lib/types";
import {
  type VulnIntelProductRange,
  vulnIntelCveDetailOf,
  vulnIntelCvssText,
  vulnIntelEpssText,
  vulnIntelPocLink,
  vulnIntelRanges,
  vulnIntelRansomwareText,
  vulnIntelRefLinks,
  vulnIntelSsvcText,
  vulnIntelTimeText,
} from "@/lib/vulnintel-meta";
import { UIText } from "@/i18n/ui-text";

const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/;

/** NVD 的条目页：编号来自接口，形状对了才拼得出链接。 */
function nvdHref(id: string): string | null {
  return CVE_ID_RE.test(id) ? `https://nvd.nist.gov/vuln/detail/${id}` : null;
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </>
  );
}

/** 受影响产品与版本：有版本约束就逐个产品列范围；只有产品名（NVD 没给版本范围）就列名字；都没有说一声。 */
function AffectedRanges({ ranges, products }: { ranges: VulnIntelProductRange[]; products: string[] }) {
  if (ranges.length) {
    return (
      <ul className="max-h-[30vh] space-y-1.5 overflow-y-auto rounded-lg border p-3">
        {ranges.map((range) => (
          <li key={`${range.source}\u0000${range.name}\u0000${range.text}`} className="text-sm">
            <div className="flex items-baseline justify-between gap-3">
              <span className="min-w-0 break-all font-medium">{range.name}</span>
              <span className="shrink-0 text-muted-foreground text-xs">
                {range.source === "cna" ? "厂商声明" : "NVD"}
              </span>
            </div>
            <div className="break-all font-mono text-xs">{range.text}</div>
          </li>
        ))}
      </ul>
    );
  }
  if (products.length) {
    return (
      <span className="flex flex-wrap gap-1">
        {products.map((product) => (
          <span key={product} className="rounded bg-muted px-1.5 py-0.5 text-xs">
            {product}
          </span>
        ))}
      </span>
    );
  }
  return <p className="text-muted-foreground text-sm"><UIText message="supplement.noAffectedProducts" /></p>;
}

/** 参考链接的一行：只有 http(s) 才是链接，别的协议只当文字；标签（NVD 给的分类）跟在后面。 */
function RefLine({ link }: { link: { url: string; href: string | null; tags: string[] } }) {
  return (
    <li className="text-xs">
      {link.href ? (
        // 链接与图标各占一格：链接再长也只折它自己，图标不会被挤到下一行。
        <a
          href={link.href}
          target="_blank"
          rel="noopener noreferrer"
          className="flex items-start gap-1 text-primary underline-offset-2 hover:underline"
        >
          <span className="min-w-0 break-all underline underline-offset-2">{link.url}</span>
          <ExternalLinkIcon aria-hidden className="mt-0.5 size-3 shrink-0" />
        </a>
      ) : (
        <span className="break-all text-muted-foreground">{link.url}</span>
      )}
      {link.tags.length ? <div className="mt-0.5 text-muted-foreground">{link.tags.join(" · ")}</div> : null}
    </li>
  );
}

/** 本地 PoC 的一行：名称、等级、是否已验证；点了去 PoC 库看正文（那边按这条 CVE 预填检索词）。 */
function LocalPocLine({ cve, poc }: { cve: string; poc: VulnIntelLocalPoc }) {
  return (
    <li className="flex min-w-0 flex-wrap items-center gap-2 text-sm">
      <Link
        href={vulnIntelPocLink(cve)}
        className="min-w-0 truncate underline underline-offset-2 hover:no-underline"
        title={poc.name}
      >
        {poc.name}
      </Link>
      <PocSeverityBadge severity={poc.severity} />
      {poc.verified ? <Badge variant="secondary"><UIText message="screen.0a1b6f1b57f519" /></Badge> : null}
    </li>
  );
}

/**
 * 一条 CVE 的详情抽屉，只在打开时挂载。传进来的 cve 是列表行（不带参考链接、版本约束与 KEV 的处置细节），
 * 进来后按编号取全量。描述、产品名、参考链接、处置说明都是从 NVD / CISA 取来的外部数据：一律当纯文本显示。
 */
export function VulnIntelDetailSheet({
  cve,
  onOpenChange,
}: {
  cve: VulnIntelCVE;
  onOpenChange: (open: boolean) => void;
}) {
  const [detail, setDetail] = React.useState<VulnIntelCVE | null>(null);
  const [localPocs, setLocalPocs] = React.useState<VulnIntelLocalPoc[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    api
      .vulnintelCve(cve.id)
      .then((result) => {
        if (!alive) return;
        const next = vulnIntelCveDetailOf(result);
        if (!next) {
          setError("没有读到这一条");
          return;
        }
        setDetail(next);
        setLocalPocs(next.local_pocs ?? []);
      })
      .catch((err: unknown) => {
        if (alive) setError((err as Error).message);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [cve.id]);

  // 读取之前先拿列表行顶着显示标题与徽章。
  const shown = detail ?? cve;
  const refs = vulnIntelRefLinks(shown.refs);
  const ranges = vulnIntelRanges(shown.constraints);
  const products = shown.products ?? [];
  const ssvc = vulnIntelSsvcText(shown.ssvc_exploitation);
  const ransomware = vulnIntelRansomwareText(shown.kev_ransomware);
  const nvd = nvdHref(shown.id);

  return (
    <Sheet open onOpenChange={onOpenChange}>
      <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[46rem]! sm:max-w-[46rem]!">
        <SheetHeader className="border-b pr-12">
          <SheetTitle className="pr-4 font-mono" translate="no">
            {shown.id}
          </SheetTitle>
          <SheetDescription className="flex flex-wrap items-center gap-1.5">
            <VulnIntelSeverityBadge cve={shown} />
            {shown.kev ? <VulnIntelKEVBadge /> : null}
            {ssvc ? (
              <Badge variant="outline" className="font-normal">
                {ssvc}
              </Badge>
            ) : null}
            {ransomware ? (
              <Badge variant="outline" className="border-red-500/40 font-normal text-red-700 dark:text-red-400">
                {ransomware}
              </Badge>
            ) : null}
          </SheetDescription>
        </SheetHeader>

        {loading ? (
          <div className="flex flex-1 items-center justify-center gap-2 text-muted-foreground text-sm">
            <Loader2Icon className="size-4 animate-spin" />  <UIText message="supplement.loadingDetails" />
          </div>
        ) : null}
        {!loading && error ? (
          <div className="m-4 flex flex-col items-center justify-center gap-3 rounded-lg border border-destructive/40 py-12 text-destructive text-sm">

            <UIText message="supplement.loadDetailsFailed" />{error}
          </div>
        ) : null}
        {!loading && !error ? (
          <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-4">
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
              <Fact label="披露 / 修改">
                <span className="tabular-nums">
                  {vulnIntelTimeText(shown.published_at)} · {vulnIntelTimeText(shown.last_modified_at)}
                </span>
                {shown.status ? <span className="ml-2 text-muted-foreground text-xs">{shown.status}</span> : null}
              </Fact>
              <Fact label="CVSS">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold tabular-nums">{vulnIntelCvssText(shown.cvss_score)}</span>
                  {shown.cvss2_score ? (
                    <span className="text-muted-foreground text-xs tabular-nums">
                      v2 {vulnIntelCvssText(shown.cvss2_score)}
                    </span>
                  ) : null}
                  {shown.cvss4_score ? (
                    <span className="text-muted-foreground text-xs tabular-nums">
                      v4 {vulnIntelCvssText(shown.cvss4_score)}
                    </span>
                  ) : null}
                </div>
                {shown.cvss_vector ? (
                  <div className="break-all font-mono text-muted-foreground text-xs" translate="no">
                    {shown.cvss_vector}
                  </div>
                ) : null}
              </Fact>
              <Fact label="EPSS">
                <span className="tabular-nums">{vulnIntelEpssText(shown.epss)}</span>
                {(shown.epss_percentile ?? 0) > 0 ? (
                  <span className="ml-2 text-muted-foreground text-xs tabular-nums">

                    <UIText message="supplement.percentile" /> {((shown.epss_percentile ?? 0) * 100).toFixed(1)}%
                  </span>
                ) : null}
              </Fact>
              <Fact label="CWE">
                {shown.cwe?.length ? (
                  <span className="flex flex-wrap gap-1">
                    {shown.cwe.map((cwe) => (
                      <span key={cwe} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs" translate="no">
                        {cwe}
                      </span>
                    ))}
                  </span>
                ) : (
                  "—"
                )}
              </Fact>
              {shown.kev ? (
                <Fact label="在野利用（KEV）">
                  <div className="space-y-0.5">
                    {shown.kev_name ? <div>{shown.kev_name}</div> : null}
                    <div className="text-muted-foreground text-xs tabular-nums">

                      <UIText message="supplement.kevAdded" /> {shown.kev_added || "—"}
                      {shown.kev_due ? ` · 修复期限 ${shown.kev_due}` : ""}
                    </div>
                    {shown.kev_required_action ? (
                      <div className="text-muted-foreground text-xs"><UIText message="supplement.requiredActionLabel" />{shown.kev_required_action}</div>
                    ) : null}
                  </div>
                </Fact>
              ) : null}
            </dl>

            <section>
              <h3 className="mb-1 text-muted-foreground text-xs"><UIText message="screen.dc2ba467fc7ac9" /></h3>
              <p className="whitespace-pre-wrap break-words text-sm leading-relaxed">
                {shown.summary || "（NVD 没有给英文描述）"}
              </p>
            </section>

            <section>
              <h3 className="mb-1 text-muted-foreground text-xs">

                <UIText message="supplement.affectedProductsAndVersions" />{ranges.length ? `（${ranges.length}）` : ""}
              </h3>
              <AffectedRanges ranges={ranges} products={products} />
            </section>

            <section>
              <h3 className="mb-1 text-muted-foreground text-xs"><UIText message="supplement.references" />{refs.length ? `（${refs.length}）` : ""}</h3>
              {refs.length ? (
                <ul className="space-y-1">
                  {refs.map((link) => (
                    <RefLine key={link.url} link={link} />
                  ))}
                </ul>
              ) : (
                <p className="text-muted-foreground text-sm"><UIText message="supplement.noReferences" /></p>
              )}
            </section>

            <section>
              <h3 className="mb-1 text-muted-foreground text-xs"><UIText message="supplement.localPoc" /></h3>
              {localPocs.length ? (
                <ul className="space-y-1.5">
                  {localPocs.map((poc) => (
                    <LocalPocLine key={poc.id} cve={shown.id} poc={poc} />
                  ))}
                </ul>
              ) : (
                <p className="text-muted-foreground text-sm">

                  <UIText message="supplement.noLocalPocForCve" />{" "}
                  <Link
                    href={vulnIntelPocLink(shown.id)}
                    className="text-primary underline underline-offset-2 hover:no-underline"
                  >

                    <UIText message="supplement.searchPocLibrary" />
                  </Link>
                </p>
              )}
            </section>
          </div>
        ) : null}

        <SheetFooter className="flex-row flex-wrap items-center gap-2 border-t">
          <CopyButton text={shown.id} successMessage="已复制 CVE 编号" label="复制编号" size="xs" />
          {nvd ? (
            <Button variant="outline" size="sm" asChild>
              <a href={nvd} target="_blank" rel="noopener noreferrer">

                <UIText message="supplement.viewOnNvd" />
                <ExternalLinkIcon data-icon="inline-end" />
              </a>
            </Button>
          ) : null}
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
