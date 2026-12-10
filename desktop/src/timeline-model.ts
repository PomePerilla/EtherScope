export type TimeSpan = { start: string; end: string };

// Absolute nanoseconds stay decimal strings; only bounded screen ratios use Number.
export function timeFraction(ns: string, range: TimeSpan) {
  const span = BigInt(range.end) - BigInt(range.start);
  return span > 0n
    ? Math.max(
        0,
        Math.min(1, Number(BigInt(ns) - BigInt(range.start)) / Number(span)),
      )
    : 0;
}
export function timeAt(ratio: number, range: TimeSpan) {
  return (
    BigInt(range.start) +
    ((BigInt(range.end) - BigInt(range.start)) *
      BigInt(Math.round(Math.max(0, Math.min(1, ratio)) * 1000000))) /
      1000000n
  ).toString();
}
export function zoomRange(
  full: TimeSpan,
  center: string,
  factor: number,
  current: TimeSpan,
): TimeSpan {
  const min = BigInt(full.start),
    max = BigInt(full.end),
    total = max - min;
  if (total <= 0n) return full;
  const span = BigInt(
    Math.max(
      1,
      Math.min(
        Number(total),
        Math.round(
          Number(BigInt(current.end) - BigInt(current.start)) * factor,
        ),
      ),
    ),
  );
  let start = BigInt(center) - span / 2n;
  if (start < min) start = min;
  if (start + span > max) start = max - span;
  return { start: start.toString(), end: (start + span).toString() };
}
export function shiftRange(
  range: TimeSpan,
  delta: bigint,
  full: TimeSpan,
): TimeSpan {
  const min = BigInt(full.start),
    max = BigInt(full.end);
  let start = BigInt(range.start),
    end = BigInt(range.end);
  if (end - start > max - min) return full;
  if (start + delta < min) delta = min - start;
  if (end + delta > max) delta = max - end;
  return { start: (start + delta).toString(), end: (end + delta).toString() };
}

export const spanNs = (range: TimeSpan) =>
  BigInt(range.end) - BigInt(range.start);
const proportional = (span: bigint, ratio: number) =>
  (span * BigInt(Math.round(ratio * 1_000_000))) / 1_000_000n;

export function zoomAt(
  full: TimeSpan,
  range: TimeSpan,
  anchor: number,
  factor: number,
): TimeSpan {
  const total = spanNs(full);
  if (total <= 0n) return full;
  const oldSpan = spanNs(range);
  const scaled = proportional(
    oldSpan,
    Math.max(0.000001, Math.min(1024, factor)),
  );
  const span = scaled < 1n ? 1n : scaled > total ? total : scaled;
  const fraction = Math.max(0, Math.min(1, anchor));
  const start = BigInt(range.start) + proportional(oldSpan - span, fraction);
  const next = { start: String(start), end: String(start + span) };
  return shiftRange(next, 0n, full);
}

export function panFraction(
  full: TimeSpan,
  range: TimeSpan,
  delta: number,
): TimeSpan {
  return shiftRange(range, proportional(spanNs(range), delta), full);
}

export function positionViewport(
  full: TimeSpan,
  range: TimeSpan,
  ratio: number,
): TimeSpan {
  const travel = spanNs(full) - spanNs(range);
  if (travel <= 0n) return full;
  const start =
    BigInt(full.start) + proportional(travel, Math.max(0, Math.min(1, ratio)));
  return { start: String(start), end: String(start + spanNs(range)) };
}

export function interpolateRange(
  from: TimeSpan,
  to: TimeSpan,
  progress: number,
): TimeSpan {
  return {
    start: String(
      BigInt(from.start) +
        proportional(BigInt(to.start) - BigInt(from.start), progress),
    ),
    end: String(
      BigInt(from.end) +
        proportional(BigInt(to.end) - BigInt(from.end), progress),
    ),
  };
}

export function wheelNavigation(
  event: Pick<
    WheelEvent,
    | "deltaX"
    | "deltaY"
    | "deltaMode"
    | "ctrlKey"
    | "metaKey"
    | "shiftKey"
    | "altKey"
  >,
  width: number,
) {
  const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? width : 1;
  const x = event.deltaX * unit,
    y = event.deltaY * unit;
  if ((event.ctrlKey || event.metaKey || event.altKey) && y !== 0)
    return {
      kind: "zoom" as const,
      amount: Math.exp(Math.max(-0.5, Math.min(0.5, y * 0.006))),
    };
  if (event.shiftKey || Math.abs(x) > Math.abs(y)) {
    const delta = x || y;
    if (delta)
      return {
        kind: "pan" as const,
        amount: Math.max(-1, Math.min(1, delta / Math.max(1, width))),
      };
  }
  return null;
}

// Choose the smallest unit that still distinguishes neighboring ruler labels.
// Rust indexes lanes with floor(offset * bins / duration). Invert that
// mapping without losing nanoseconds or including the first packet of the next bar.
export function timelineBucket(
  range: TimeSpan,
  bins: number,
  index: number,
): TimeSpan | null {
  const base = BigInt(range.start);
  const total = spanNs(range);
  const step = BigInt(bins);
  const duration = total > 0n ? total : 1n;
  const begin = (BigInt(index) * duration + step - 1n) / step;
  const end =
    index === bins - 1
      ? total
      : (BigInt(index + 1) * duration + step - 1n) / step - 1n;
  return end >= begin && begin <= total
    ? { start: String(base + begin), end: String(base + end) }
    : null;
}

export function rulerPrecision(range: TimeSpan, divisions = 8): 3 | 6 | 9 {
  const tick = spanNs(range) / BigInt(Math.max(1, divisions));
  return tick < 1_000n ? 9 : tick < 1_000_000n ? 6 : 3;
}

export function relativeTime(
  value: string,
  origin: string,
  precision: 3 | 6 | 9 = 3,
) {
  let delta = BigInt(value) - BigInt(origin),
    sign = "";
  if (delta < 0n) {
    sign = "−";
    delta = -delta;
  }
  const seconds = delta / 1000000000n;
  const fraction = (delta % 1000000000n) / 10n ** BigInt(9 - precision);
  return `${sign}${String(seconds / 60n).padStart(2, "0")}:${String(seconds % 60n).padStart(2, "0")}.${String(fraction).padStart(precision, "0")}`;
}

export function sameSpan(a: TimeSpan | null, b: TimeSpan | null) {
  return (
    a === b ||
    (a !== null && b !== null && a.start === b.start && a.end === b.end)
  );
}

export function overlapsSpan(a: TimeSpan, b: TimeSpan) {
  return BigInt(a.start) <= BigInt(b.end) && BigInt(b.start) <= BigInt(a.end);
}
