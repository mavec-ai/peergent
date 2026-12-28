import { useEffect } from "react";

const LOCK_ATTRIBUTE = "data-scroll-locked";

/**
 * CSP-safe replacement for `react-remove-scroll-bar` (used transitively by
 * Radix Dialog when modal). Upstream injects a `<style>` element at runtime,
 * which violates our `style-src 'self'` CSP. We keep scroll locking through
 * the `data-scroll-locked` body attribute and a static rule in index.css.
 */
export function RemoveScrollBar(_props: { noRelative?: boolean; gapMode?: string }) {
  useEffect(() => {
    const body = document.body;
    const current = Number.parseInt(body.getAttribute(LOCK_ATTRIBUTE) ?? "0", 10);
    const counter = Number.isFinite(current) ? current : 0;
    body.setAttribute(LOCK_ATTRIBUTE, String(counter + 1));
    return () => {
      const latest = Number.parseInt(body.getAttribute(LOCK_ATTRIBUTE) ?? "0", 10);
      const next = (Number.isFinite(latest) ? latest : 0) - 1;
      if (next <= 0) body.removeAttribute(LOCK_ATTRIBUTE);
      else body.setAttribute(LOCK_ATTRIBUTE, String(next));
    };
  }, []);
  return null;
}
