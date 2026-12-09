import { Badge } from "@/components/ui/badge";
import { useUITranslation } from "@/i18n/use-ui-translation";
import type { Finding } from "@/lib/types";

export function FindingCVSSBadge({ finding }: { finding: Finding }) {
  const { ui } = useUITranslation();
  const scored = finding.cvss4_score != null && Boolean(finding.cvss4_vector?.trim());
  const title = scored
    ? [finding.cvss4_nomenclature, finding.cvss4_vector].filter(Boolean).join(" · ")
    : "CVSS 4.0 " + ui("fixed.unscored");

  return (
    <Badge variant="outline" className="w-fit" title={title}>
      CVSS 4.0 {scored ? finding.cvss4_score?.toFixed(1) : ui("fixed.unscored")}
    </Badge>
  );
}
