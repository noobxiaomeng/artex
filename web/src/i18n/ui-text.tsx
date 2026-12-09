"use client";

import { useUITranslation } from "@/i18n/use-ui-translation";

// A rendering boundary for fixed product-authored JSX text. Dynamic domain data
// must remain in ordinary React expressions and never be translated by this component.
export function UIText({ message }: { message: string }) {
  const { ui } = useUITranslation();
  return ui(message);
}
