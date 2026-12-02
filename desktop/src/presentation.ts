import type { PanelKind } from "./types";
export const panelReaders = new Map<PanelKind, () => Promise<void>>();
export async function flushPanel(kind: PanelKind) {
  await panelReaders.get(kind)?.();
}

export const TABLE_ROW_HEIGHT = 32;
