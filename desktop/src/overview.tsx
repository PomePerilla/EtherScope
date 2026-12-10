import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { OverflowMenu, OverflowMenuItem } from "@carbon/react";
import { paintChart, useChartCeiling } from "./chart-frame";
import { request } from "./api";
import { useT } from "./i18n";
import {
  overlapsSpan,
  relativeTime,
  timeAt,
  timeFraction,
} from "./timeline-model";
import type {
  ApplicationSelection,
  OverviewData,
  OverviewBin,
  PerformanceData,
  PerformanceSample,
  SourceContext,
  TrafficChartStyle,
} from "./types";
import "./overview.css";
export const applicationNames: Record<string, string> = {
  dns: "DNS",
  http1: "HTTP/1",
  http2: "HTTP/2",
  tls: "TLS",
  pending: "待分析",
  unknown: "未识别",
};
export const applicationProtocols = Object.keys(applicationNames);
export function shortCount(value: string | undefined) {
  return BigInt(value ?? "0").toLocaleString();
}
export function binRate(
  bin: OverviewBin,
  direction: number,
  metric: string,
): number | null {
  const seconds = Number(bin.durationNs) / 1e9;
  const count = direction < 0 ? bin.counts : bin.counts.directions[direction];
  if (!count) return null;
  if (metric === "count") return Number(count.packets);
  if (seconds <= 0) return null;
  return metric === "bits"
    ? (Number(count.originalBytes) * 8) / seconds / 1e6
    : Number(count.packets) / seconds;
}
export function OverviewSummary({
  data,
  onReference,
}: {
  data: OverviewData;
  onReference: () => void;
}) {
  const t = useT();
  return (
    <div className="overview-summary" data-overview-summary>
      <span>
        {t("全程")} <b>{shortCount(data.full.packets)}</b> {t("包数")}
      </span>
      <span className="overview-window-count">
        {t("当前范围")}{" "}
        <b
          title={
            data.scope === "full" && data.partialHistory
              ? t("边界统计按完整历史桶显示")
              : undefined
          }
        >
          {data.scope === "full" && data.partialHistory ? "≈" : ""}
          {shortCount(data.selected.packets)}
        </b>
      </span>
      <span className="up">
        ↑ {t("上行")} <b>{shortCount(data.selected.directions[0]?.packets)}</b>
      </span>
      <span className="down">
        ↓ {t("下行")} <b>{shortCount(data.selected.directions[1]?.packets)}</b>
      </span>
      <OverflowMenu size="sm" flipped iconDescription={t("其他方向计数")}>
        {[
          ["本地互访", 2],
          ["组播与广播", 3],
          ["未分类", 4],
        ].map(([label, index]) => (
          <OverflowMenuItem
            key={label}
            itemText={
              t(String(label)) +
              " · " +
              shortCount(data.selected.directions[Number(index)]?.packets)
            }
          />
        ))}
      </OverflowMenu>
      <span className="spacer" />
      <button
        className="compact"
        title={[
          data.reference.label,
          ...data.reference.addresses,
          ...data.reference.macs,
        ].join("\n")}
        onClick={onReference}
      >
        {t("相对本地")} ·{" "}
        {data.reference.addresses[0] ||
          data.reference.macs[0] ||
          t("选择本地主机")}
      </button>
      {data.mixedReference && (
        <span title={t("历史方向按原参照分段保留")}>{t("参照已分段")}</span>
      )}
      {data.rebuilding && <span>{t("重建统计中")}</span>}
    </div>
  );
}
export const trafficChartStyles = [
  ["area", "面积"],
  ["line", "折线"],
  ["bars", "柱状"],
] as const;

export type TrafficDirectionView = "total" | "overlay" | "mirror";

type TrafficSeries = {
  bins: OverviewBin[];
  direction: number;
  color: "reference" | "total" | "up" | "down";
  label: string;
  reverse?: boolean;
  column?: 0 | 1;
};

type PlotBin = {
  left: number;
  right: number;
  value: number | null;
  connected: boolean;
  instant: boolean;
};

function paintSeries(
  ctx: CanvasRenderingContext2D,
  bins: PlotBin[],
  style: TrafficChartStyle,
  color: string,
  series: TrafficSeries,
  width: number,
  baseline: number,
  valueHeight: (n: number) => number,
) {
  ctx.strokeStyle = color;
  ctx.lineWidth = series.color === "reference" ? 1 : 1.4;
  ctx.setLineDash(series.color === "down" && style !== "bars" ? [4, 3] : []);
  ctx.fillStyle = color;
  ctx.globalAlpha = series.color === "reference" ? 0.25 : 1;

  if (style === "bars") {
    for (const bin of bins) {
      if (bin.instant) {
        ctx.fillRect(
          Math.max(0, Math.min(width - 2, bin.left - 1)),
          baseline - 4,
          2,
          4,
        );
        continue;
      }
      if (!bin.value) continue;
      const columnWidth = Math.min(width, Math.max(2, bin.right - bin.left));
      const position = Math.min(bin.left, width - columnWidth);
      const gap = columnWidth >= 8 ? 2 : 0;
      const innerWidth = columnWidth - gap;
      const count = series.column === undefined ? 1 : 2;
      const barWidth = innerWidth / count;
      const left = position + gap / 2 + (series.column ?? 0) * barWidth;
      const top = valueHeight(bin.value);
      ctx.fillRect(
        left,
        Math.min(top, baseline),
        barWidth,
        Math.abs(top - baseline),
      );
    }
  } else {
    ctx.beginPath();
    let previous: PlotBin | undefined;
    const points: Array<[number, number]> = [];
    for (const [index, bin] of bins.entries()) {
      if (bin.value === null) {
        previous = undefined;
        if (bin.instant)
          points.push([
            Math.max(2, Math.min(width - 2, bin.left)),
            baseline - 4,
          ]);
        continue;
      }
      const y = valueHeight(bin.value);
      const left = style === "line" ? (bin.left + bin.right) / 2 : bin.left;
      if (previous && bin.connected) ctx.lineTo(left, y);
      else ctx.moveTo(left, y);

      if (style === "area" && bin.right > bin.left) {
        const lineAlpha = ctx.globalAlpha;
        ctx.globalAlpha = lineAlpha * 0.19;
        ctx.fillRect(
          bin.left,
          Math.min(y, baseline),
          bin.right - bin.left,
          Math.abs(y - baseline),
        );
        ctx.globalAlpha = lineAlpha;
        ctx.lineTo(bin.right, y);
      } else if (
        style === "area" ||
        (!(previous && bin.connected) && !bins[index + 1]?.connected)
      ) {
        points.push([Math.max(2, Math.min(width - 2, left)), y]);
      }
      previous = bin;
    }
    ctx.stroke();
    for (const [x, y] of points) {
      ctx.beginPath();
      ctx.arc(x, y, 2, 0, Math.PI * 2);
      ctx.fill();
    }
  }
  ctx.globalAlpha = 1;
  ctx.setLineDash([]);
}

const trafficNumber = new Intl.NumberFormat(undefined, {
  maximumSignificantDigits: 5,
});

export function TrafficPlot({
  data,
  start,
  end,
  origin,
  precision,
  metric,
  style,
  directionView,
  theme,
  interactive = true,
  axisScope,
}: {
  data: OverviewData;
  start: string;
  end: string;
  origin: string;
  precision: 3 | 6 | 9;
  metric: string;
  style: TrafficChartStyle;
  directionView: TrafficDirectionView;
  theme: string;
  interactive?: boolean;
  axisScope?: string;
}) {
  const t = useT(),
    canvas = useRef<HTMLCanvasElement>(null),
    backing = useRef<HTMLCanvasElement>(null),
    holder = useRef<HTMLDivElement>(null),
    [size, setSize] = useState({ width: 600, height: 110 }),
    [hoverTime, setHoverTime] = useState<string | null>(null);
  const hasReference = Boolean(
    data.reference.addresses.length || data.reference.macs.length,
  );
  const effectiveView = hasReference ? directionView : "total";
  const isMirror = effectiveView === "mirror";
  const unit =
    metric === "bits"
      ? "Mbit/s"
      : metric === "count"
        ? t("包／桶")
        : "packets/s";
  const { plotted, peak } = useMemo(() => {
    const series: TrafficSeries[] = [];
    if (!isMirror)
      series.push({
        bins: data.background,
        direction: -1,
        color: "reference",
        label: "全程",
      });
    if (effectiveView === "total") {
      series.push({
        bins: data.bins,
        direction: -1,
        color: "total",
        label: "当前范围",
      });
    } else {
      series.push(
        {
          bins: data.bins,
          direction: 0,
          color: "up",
          label: "上行",
          column: isMirror ? undefined : 0,
        },
        {
          bins: data.bins,
          direction: 1,
          color: "down",
          label: "下行",
          reverse: isMirror,
          column: isMirror ? undefined : 1,
        },
      );
    }

    let peak = 0;
    const range = { start, end };
    const plotted = series.map((entry) => {
      let previousEnd: bigint | null = null;
      const points = entry.bins
        .filter((bin) =>
          overlapsSpan({ start: bin.startNs, end: bin.endNs }, range),
        )
        .map((bin) => {
          const value = binRate(bin, entry.direction, metric);
          const begin = BigInt(bin.startNs);
          const connected =
            value !== null && previousEnd !== null && begin <= previousEnd;
          previousEnd = value === null ? null : BigInt(bin.endNs);
          if (value !== null) peak = Math.max(peak, value);
          return {
            left: timeFraction(bin.startNs, range) * size.width,
            right: timeFraction(bin.endNs, range) * size.width,
            value,
            connected,
            instant:
              value === null &&
              BigInt(
                (entry.direction < 0
                  ? bin.counts
                  : bin.counts.directions[entry.direction]
                )?.packets ?? "0",
              ) > 0n,
          };
        });
      return { entry, points };
    });
    return { plotted, peak };
  }, [data, effectiveView, isMirror, metric, start, end, size.width]);

  const maximum = useChartCeiling(
    peak,
    JSON.stringify([axisScope, metric, effectiveView, data.directionRevision]),
    !interactive,
  );

  useLayoutEffect(() => {
    if (!holder.current) return;
    const observer = new ResizeObserver((entries) => {
      const r = entries[0].contentRect;
      if (r.width <= 0 || r.height <= 0) return;
      const width = Math.floor(r.width);
      const height = Math.max(36, Math.floor(r.height));
      setSize((old) =>
        old.width === width && old.height === height ? old : { width, height },
      );
    });
    observer.observe(holder.current);
    return () => observer.disconnect();
  }, []);

  useLayoutEffect(() => {
    const { width, height } = size;
    paintChart(canvas.current, backing, size, (ctx, palette) => {
      const top = 24;
      const bottom = height - 4;
      const baseline = isMirror ? (top + bottom) / 2 : bottom;
      const available = baseline - top;
      for (let index = 0; index <= 4; index++) {
        const y = top + ((bottom - top) * index) / 4;
        ctx.strokeStyle = palette
          .getPropertyValue(y === baseline ? "--border" : "--traffic-grid")
          .trim();
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
        ctx.stroke();
      }
      for (const { entry, points } of plotted) {
        const color = palette
          .getPropertyValue(`--traffic-${entry.color}`)
          .trim();
        paintSeries(
          ctx,
          points,
          style,
          color,
          entry,
          width,
          baseline,
          (value) =>
            baseline + (entry.reverse ? 1 : -1) * available * (value / maximum),
        );
      }
    });
  }, [size, plotted, maximum, isMirror, style, theme]);

  const bucketAt = (bins: OverviewBin[]) =>
    hoverTime === null
      ? undefined
      : bins.find(
          (bin) =>
            ((bin.startNs === bin.endNs || BigInt(bin.durationNs) === 0n) &&
              Math.abs(
                timeFraction(bin.startNs, { start, end }) -
                  timeFraction(hoverTime, { start, end }),
              ) *
                size.width <=
                4) ||
            (BigInt(bin.startNs) <= BigInt(hoverTime) &&
              (BigInt(bin.endNs) > BigInt(hoverTime) ||
                (bin.endNs === end && hoverTime === end))),
        );
  const bin = bucketAt(data.bins);
  const background = bucketAt(data.background);
  const format = (bucket: OverviewBin | undefined, direction: number) => {
    const n = bucket ? binRate(bucket, direction, metric) : null;
    return n === null ? "—" : trafficNumber.format(n);
  };
  const hovered = bin ?? background;
  const readout =
    interactive &&
    hoverTime &&
    (hovered
      ? [
          `${relativeTime(hovered.startNs, origin, precision)}–${relativeTime(hovered.endNs, origin, precision)}`,
          `${t("当前范围")} ${format(bin, -1)}`,
          ...(hasReference
            ? [`↑ ${format(bin, 0)}`, `↓ ${format(bin, 1)}`]
            : []),
          `${t("全程")} ${format(background, -1)} ${unit}`,
          `${shortCount(hovered.counts.packets)} ${t("包数")}`,
        ].join(" · ")
      : t("该时间段没有匹配报文"));

  return (
    <div
      className="overview-traffic"
      data-chart-style={style}
      data-direction-view={effectiveView}
      ref={holder}
      onPointerMove={(event) => {
        if (!interactive) return;
        const rect = event.currentTarget.getBoundingClientRect();
        setHoverTime(
          timeAt((event.clientX - rect.left) / Math.max(1, rect.width), {
            start,
            end,
          }),
        );
      }}
      onPointerLeave={() => setHoverTime(null)}
    >
      <canvas
        ref={canvas}
        aria-label={
          t("流量图") +
          " · " +
          t(trafficChartStyles.find(([value]) => value === style)![1])
        }
      />
      <div className="traffic-chart-legend" aria-hidden="true">
        <span className="traffic-chart-unit">
          {trafficNumber.format(maximum)} {unit}
        </span>
        {plotted.map(({ entry }) => (
          <span
            key={entry.color}
            className={`traffic-series traffic-series-${entry.color}`}
          >
            {entry.color === "up" ? "↑ " : entry.color === "down" ? "↓ " : ""}
            {t(entry.label)}
          </span>
        ))}
      </div>
      {readout && (
        <div className="overview-readout" title={readout}>
          {readout}
        </div>
      )}
    </div>
  );
}

const emptyPerformanceSamples: PerformanceSample[] = [];

export function PerformancePlot({
  data,
  metric,
  theme,
  axisScope,
}: {
  data: PerformanceData | null | undefined;
  metric: string;
  theme: string;
  axisScope: string;
}) {
  const t = useT(),
    ref = useRef<HTMLCanvasElement>(null),
    backing = useRef<HTMLCanvasElement>(null),
    holder = useRef<HTMLDivElement>(null),
    [size, setSize] = useState({ width: 600, height: 100 });
  const field =
    (
      {
        latency: "latencyP99Ms",
        memory: "privateMib",
        cpu: "cpuPercent",
        queue: "queuePackets",
        queueBytes: "queueBytes",
      } as Record<string, keyof PerformanceSample>
    )[metric] ?? "latencyP99Ms";
  const unit =
    metric === "memory"
      ? "MiB"
      : metric === "cpu"
        ? "%"
        : metric === "queue"
          ? t("包数")
          : metric === "queueBytes"
            ? "KiB"
            : "ms";
  const samples = data?.samples ?? emptyPerformanceSamples,
    last = samples.at(-1),
    value = last?.[field];
  const runtimeLabel = t("运行时间");
  const values = useMemo(
    () =>
      samples.map((sample) =>
        sample[field] == null
          ? null
          : Number(sample[field]) / (metric === "queueBytes" ? 1024 : 1),
      ),
    [samples, field, metric],
  );
  const peak = useChartCeiling(
    Math.max(1, ...values.map((value) => value ?? 0)),
    JSON.stringify([axisScope, metric]),
  );
  useLayoutEffect(() => {
    if (!holder.current) return;
    const o = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect;
      if (width < 1 || height < 1) return;
      setSize((old) =>
        old.width === Math.floor(width) &&
        old.height === Math.max(56, Math.floor(height))
          ? old
          : {
              width: Math.floor(width),
              height: Math.max(56, Math.floor(height)),
            },
      );
    });
    o.observe(holder.current);
    return () => o.disconnect();
  }, []);
  useLayoutEffect(() => {
    const { width: w, height: h } = size;
    paintChart(ref.current, backing, size, (ctx, palette) => {
      const first = samples[0]?.elapsedMs ?? 0,
        span = Math.max(1000, (samples.at(-1)?.elapsedMs ?? 0) - first);
      ctx.strokeStyle = palette
        .getPropertyValue("--cds-border-subtle-01")
        .trim();
      for (let i = 0; i < 3; i++) {
        const at = 24 + ((h - 40) * i) / 2;
        ctx.beginPath();
        ctx.moveTo(0, at);
        ctx.lineTo(w, at);
        ctx.stroke();
      }
      ctx.strokeStyle = palette.getPropertyValue("--cds-link-primary").trim();
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      let active = false;
      for (let i = 0; i < samples.length; i++) {
        if (values[i] === null) {
          active = false;
          continue;
        }
        const x = ((samples[i].elapsedMs - first) / span) * w,
          y = h - 18 - (values[i]! / peak) * (h - 42);
        if (!active) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
        active = true;
      }
      ctx.stroke();
      ctx.fillStyle = palette.getPropertyValue("--cds-link-primary").trim();
      samples.forEach((sample, i) => {
        const value = values[i];
        if (value === null || values[i - 1] != null || values[i + 1] != null)
          return;
        ctx.beginPath();
        ctx.arc(
          Math.max(2, Math.min(w - 2, ((sample.elapsedMs - first) / span) * w)),
          h - 18 - (value / peak) * (h - 42),
          2,
          0,
          Math.PI * 2,
        );
        ctx.fill();
      });
      ctx.fillStyle = palette.getPropertyValue("--cds-text-secondary").trim();
      ctx.font = palette.getPropertyValue("--pm-data").trim();
      ctx.fillText(peak.toFixed(1) + " " + unit, 7, 16);
      ctx.fillText(
        runtimeLabel +
          " " +
          (first / 1000).toFixed(0) +
          "s → " +
          ((first + span) / 1000).toFixed(0) +
          "s",
        7,
        h - 3,
      );
    });
  }, [samples, values, peak, size, theme, unit, runtimeLabel]);
  return (
    <div className="overview-performance" ref={holder}>
      <canvas ref={ref} aria-label={t("运行性能")} />
      <span className="overview-readout">
        {value == null
          ? t("等待采样")
          : (Number(value) / (metric === "queueBytes" ? 1024 : 1)).toFixed(2) +
            " " +
            unit}{" "}
        · {t("宿主与 WebView 合计")}
      </span>
    </div>
  );
}
export function ApplicationPicker({
  data,
  selection,
  onChange,
  onApply,
  open,
  onClose,
}: {
  data: OverviewData;
  selection: ApplicationSelection | null;
  onChange: (s: ApplicationSelection | null) => void;
  onApply: () => void;
  open: boolean;
  onClose: () => void;
}) {
  const t = useT(),
    active = selection?.protocols ?? applicationProtocols;
  return (
    <aside
      className="application-picker"
      data-open={open}
      aria-label={t("应用分析选择")}
    >
      <div className="application-picker-head">
        <strong>{t("应用分析选择")}</strong>
        <button className="compact" onClick={() => onChange(null)}>
          {t("全部")}
        </button>
        <button
          className="compact picker-close"
          aria-label={t("关闭应用选择")}
          onClick={onClose}
        >
          ×
        </button>
      </div>
      {data.applications.map((row) => (
        <div className="application-choice" key={row.protocol}>
          <label>
            <input
              type="checkbox"
              checked={active.includes(row.protocol)}
              onChange={(event) => {
                const protocols = event.target.checked
                  ? [...active, row.protocol]
                  : active.filter((p) => p !== row.protocol);
                onChange({ ...selection, protocols });
              }}
            />
            <span>{t(applicationNames[row.protocol] ?? row.protocol)}</span>
          </label>
          <button
            className="compact only-app"
            title={t("仅选此项")}
            aria-label={t("仅选此项") + " " + t(applicationNames[row.protocol])}
            onClick={() =>
              onChange({ ...selection, protocols: [row.protocol] })
            }
          >
            {t("仅选")}
          </button>
          <output>{shortCount(row.counts.packets)}</output>
        </div>
      ))}
      <div className="analysis-coverage">
        {Number(data.coverage.unindexed) > 0 && (
          <span>
            {t("索引已过期")} {shortCount(data.coverage.unindexed)}
          </span>
        )}
        <span>{t(data.scope === "full" ? "全程" : "当前保留报文")}</span>
      </div>
      {selection?.target && (
        <div className="overview-target">
          <span>
            {selection.target.mode === "messages"
              ? t("消息报文")
              : t("整个会话")}{" "}
            #
            {selection.target.binding.conversationId ??
              selection.target.binding.packetId}
          </span>
          {selection.target.messageKey &&
            selection.target.binding.conversationId && (
              <button
                className="compact"
                onClick={() =>
                  onChange({
                    ...selection,
                    target: {
                      ...selection.target!,
                      mode:
                        selection.target?.mode === "messages"
                          ? "conversation"
                          : "messages",
                    },
                  })
                }
              >
                {t(
                  selection.target.mode === "messages"
                    ? "整个会话"
                    : "消息报文",
                )}
              </button>
            )}
        </div>
      )}
      <select
        aria-label={t("应用字段")}
        value={selection?.field ? JSON.stringify(selection.field) : ""}
        onChange={(event) =>
          onChange({
            ...selection,
            protocols: active,
            field: event.target.value ? JSON.parse(event.target.value) : null,
          })
        }
      >
        <option value="">{t("全部应用字段")}</option>
        {data.fields.map((f) => (
          <option key={f.key + "\0" + f.value} value={JSON.stringify(f)}>
            {f.key}: {f.value}
          </option>
        ))}
      </select>
      <button
        className="primary compact overview-apply"
        disabled={!active.length}
        onClick={onApply}
      >
        {t("应用到报文列表")}
      </button>
    </aside>
  );
}
export function ReferenceEditor({
  data,
  context,
  onDone,
  onError,
}: {
  data: OverviewData;
  context: SourceContext;
  onDone: () => void;
  onError: (e: unknown) => void;
}) {
  const t = useT(),
    [value, setValue] = useState(
      [...data.reference.addresses, ...data.reference.macs].join(", "),
    ),
    [busy, setBusy] = useState(false);
  return (
    <div
      className="overview-reference"
      role="dialog"
      aria-label={t("选择本地主机")}
    >
      <strong>{t("相对本地")}</strong>
      <input
        autoFocus
        aria-label={t("本地 IP 或 MAC")}
        value={value}
        placeholder="192.0.2.1, 2001:db8::1"
        onChange={(e) => setValue(e.target.value)}
      />
      <div>
        <button
          className="primary compact"
          disabled={busy}
          onClick={() => {
            const tokens = value
              .split(/[,;\s]+/)
              .filter(Boolean)
              .map((v) => v.replaceAll("-", ":"));
            setBusy(true);
            void request("overviewReference", {
              context,
              reference: {
                label: t("指定本地主机"),
                addresses: tokens.filter(
                  (v) => !/^([\da-f]{2}:){5}[\da-f]{2}$/i.test(v),
                ),
                macs: tokens.filter((v) =>
                  /^([\da-f]{2}:){5}[\da-f]{2}$/i.test(v),
                ),
              },
            })
              .then(onDone)
              .catch(onError)
              .finally(() => setBusy(false));
          }}
        >
          {t("应用")}
        </button>
        <button className="compact" onClick={onDone}>
          {t("关闭")}
        </button>
      </div>
    </div>
  );
}
