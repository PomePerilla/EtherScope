import { useLayoutEffect, useRef, useState } from "react";

export type ChartSize = { width: number; height: number };

// Draw offscreen before committing. Neither a failed draw nor a zero-sized
// ResizeObserver event should erase the last frame on the display canvas.
export function paintChart(
  canvas: HTMLCanvasElement | null,
  backing: { current: HTMLCanvasElement | null },
  { width, height }: ChartSize,
  draw: (ctx: CanvasRenderingContext2D, palette: CSSStyleDeclaration) => void,
) {
  if (!canvas || width < 1 || height < 1) return;
  const ratio = Math.min(
    window.devicePixelRatio || 1,
    2,
    Math.sqrt(4_000_000 / (width * height)),
  );
  const w = Math.max(1, Math.round(width * ratio));
  const h = Math.max(1, Math.round(height * ratio));
  const next =
    backing.current ?? (backing.current = document.createElement("canvas"));
  const ctx = next.getContext("2d");
  const display = canvas.getContext("2d");
  if (!ctx || !display) return;
  if (next.width !== w) next.width = w;
  if (next.height !== h) next.height = h;
  ctx.setTransform(w / width, 0, 0, h / height, 0, 0);
  ctx.clearRect(0, 0, width, height);
  draw(ctx, getComputedStyle(canvas));
  // One synchronous commit; "copy" clears any transparent pixels on update.
  if (canvas.width !== w) canvas.width = w;
  if (canvas.height !== h) canvas.height = h;
  display.setTransform(1, 0, 0, 1, 0, 0);
  display.globalCompositeOperation = "copy";
  display.drawImage(next, 0, 0);
  display.globalCompositeOperation = "source-over";
}

function axisCeiling(peak: number) {
  const padded = (peak > 0 ? peak : 1) * 1.08;
  const step = 10 ** Math.floor(Math.log10(padded));
  return (
    ([1, 2, 2.5, 5, 10].find((factor) => factor * step >= padded) ?? 10) * step
  );
}

const AXIS_SETTLE_MS = 1_200;

export function chartScale(
  peak: number,
  previous: { value: number; shrinkAt: number | null } | undefined,
  now: number,
  provisional: boolean,
) {
  const candidate = axisCeiling(peak);
  if (!previous || peak > previous.value)
    return { value: candidate, shrinkAt: null };
  if (
    provisional ||
    peak >= previous.value * 0.45 ||
    candidate >= previous.value
  )
    return { value: previous.value, shrinkAt: null };
  const shrinkAt = previous.shrinkAt ?? now + AXIS_SETTLE_MS;
  return now < shrinkAt
    ? { value: previous.value, shrinkAt }
    : { value: candidate, shrinkAt: null };
}

export function useChartCeiling(
  peak: number,
  scope: string,
  provisional = false,
) {
  const committed = useRef<
    ({ scope: string } & ReturnType<typeof chartScale>) | null
  >(null);
  const [, setRevision] = useState(0);
  const now = performance.now();
  const previous =
    committed.current?.scope === scope ? committed.current : undefined;
  const { value, shrinkAt } = chartScale(peak, previous, now, provisional);
  useLayoutEffect(() => {
    committed.current = { scope, value, shrinkAt };
    if (shrinkAt === null) return;
    const timer = window.setTimeout(
      () => setRevision((revision) => revision + 1),
      Math.max(1, Math.ceil(shrinkAt - performance.now())),
    );
    return () => window.clearTimeout(timer);
  }, [scope, value, shrinkAt]);
  return value;
}
