import type { PanelKind } from "./types";
export const panelReaders = new Map<PanelKind, () => Promise<void>>();
export async function flushPanel(kind: PanelKind) {
  await panelReaders.get(kind)?.();
}

export const TABLE_ROW_HEIGHT = 32;

export function motionDuration(kind: "panel" | "popover", fallback: number) {
  const css = getComputedStyle(document.documentElement)
    .getPropertyValue("--pm-motion-" + kind)
    .trim();
  const duration = Number.parseFloat(css);
  if (!Number.isFinite(duration)) return fallback;
  return css.endsWith("ms") ? duration : duration * 1000;
}
