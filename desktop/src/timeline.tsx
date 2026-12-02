import { Button, ContentSwitcher, Switch } from "@carbon/react";
import { ArrowUpRight } from "@carbon/react/icons";
import {
  memo,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { choose, obsoleteSource, request } from "./api";
import { Icon } from "./icons";
import { useT } from "./i18n";
import {
  ApplicationPicker,
  OverviewSummary,
  TrafficPlot,
  trafficChartStyles,
  type TrafficDirectionView,
  PerformancePlot,
  ReferenceEditor,
} from "./overview";
import {
  relativeTime,
  timeFraction,
  timeAt,
  zoomRange,
  zoomAt,
  shiftRange,
  panFraction,
  positionViewport,
  interpolateRange,
  wheelNavigation,
  spanNs,
  rulerPrecision,
  timelineBucket,
  type TimeSpan,
} from "./timeline-model";
import {
  contextKey,
  type TimelineData,
  type ViewInfo,
  type DisplayFilter,
  type SourceContext,
  type ApplicationSelection,
  type OverviewTarget,
  type TrafficChartStyle,
} from "./types";
import "./timeline.css";
export { relativeTime } from "./timeline-model";
const TRACK_HEIGHT = 24;
const colors: Record<string, string> = {
  TCP: "#56b7d4",
  UDP: "#8eb578",
  ICMP: "#df9b58",
  ICMPv6: "#d29a74",
  ARP: "#b899df",
  IPv6: "#72bbaa",
  IPv4: "#75a4d6",
  Ethernet: "#c4aa70",
  其他: "#9b9ea5",
};
export function formatBytes(n: number) {
  if (n >= 1048576) return (n / 1048576).toFixed(1) + " MiB";
  if (n >= 1024) return (n / 1024).toFixed(1) + " KiB";
  return n + " B";
}
type View = TimeSpan;
export const TimelinePanel = memo(function TimelinePanel({
  info,
  height,
  collapsed,
  onHeight,
  onSeek,
  onFilter,
  onError,
  theme,
  target,
  visible = true,
  chartStyle = "area",
  onChartStyle,
  initialMode = "overview",
}: {
  info: ViewInfo | null;
  theme: string;
  height: number;
  collapsed: boolean;
  onHeight: (n: number) => void;
  onSeek: (
    context: SourceContext,
    id: string,
    index: number,
    jump?: boolean,
  ) => void;
  onFilter: (filter: DisplayFilter, context?: SourceContext) => Promise<void>;
  onError: (e: unknown) => void;
  target?: OverviewTarget | null;
  visible?: boolean;
  chartStyle?: TrafficChartStyle;
  onChartStyle?: (style: TrafficChartStyle) => void;
  initialMode?: "overview" | "tracks";
}) {
  const t = useT(),
    [data, setData] = useState<TimelineData | null>(null),
    [view, setView] = useState<View | null>(null),
    [work, setWork] = useState<View | null>(null),
    [playhead, setPlayhead] = useState<string | null>(null),
    [playing, setPlaying] = useState(false),
    [speed, setSpeed] = useState(1),
    [loop, setLoop] = useState(false),
    [metric, setMetric] = useState("packets"),
    [hover, setHover] = useState<{ x: number; y: number; text: string } | null>(
      null,
    ),
    [showAll, setShowAll] = useState(true),
    [width, setWidth] = useState(800);
  const [mode, setMode] = useState<string>(initialMode),
    [selection, setSelection] = useState<ApplicationSelection | null>(null),
    [applicationsOpen, setApplicationsOpen] = useState(false),
    [referenceOpen, setReferenceOpen] = useState(false),
    [directionView, setDirectionView] =
      useState<TrafficDirectionView>("overlay"),
    [performanceMetric, setPerformanceMetric] = useState("latency"),
    [hint, setHint] = useState("");
  const surface = useRef<HTMLDivElement>(null),
    canvas = useRef<HTMLCanvasElement>(null),
    current = useRef(info),
    dataRef = useRef(data),
    viewRef = useRef(view),
    dragging = useRef(false),
    frame = useRef(0),
    destinationView = useRef<View | null>(null),
    viewportUpdate = useRef<(() => void) | null>(null),
    viewTimer = useRef(0),
    panDrag = useRef<{
      id: number;
      x: number;
      range: View;
      width: number;
    } | null>(null),
    ignoreChartClick = useRef(false),
    pending = useRef(false),
    seen = useRef(""),
    drawn = useRef(0),
    requestVersion = useRef(0),
    workRef = useRef(work),
    seekBusy = useRef(false),
    seekVersion = useRef(0),
    laneAnchor = useRef<{
      ns: string;
      bounds: View;
      track: string;
      selection: ApplicationSelection | null;
    } | null>(null),
    nextSeek = useRef<{
      context: SourceContext;
      ns: string;
      jump: boolean;
      bounds: View;
      selection: ApplicationSelection | null;
      version: number;
      track?: string;
      packetId?: string;
    } | null>(null),
    alive = useRef(true);
  const selectionRef = useRef(selection),
    showAllRef = useRef(showAll);
  selectionRef.current = selection;
  showAllRef.current = showAll;
  current.current = info;
  dataRef.current = data;
  workRef.current = work;
  const key = info ? contextKey(info.context) : "";
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      nextSeek.current = null;
      cancelAnimationFrame(frame.current);
      window.clearTimeout(viewTimer.current);
    };
  }, []);
  useEffect(() => {
    setData(null);
    cancelAnimationFrame(frame.current);
    window.clearTimeout(viewTimer.current);
    destinationView.current = null;
    viewRef.current = null;
    panDrag.current = null;
    setView(null);
    setWork(null);
    setPlayhead(null);
    setPlaying(false);
    seen.current = "";
    requestVersion.current++;
    nextSeek.current = null;
    laneAnchor.current = null;
    dragging.current = false;
    setSelection(null);
    setApplicationsOpen(false);
    setReferenceOpen(false);
    setHint("");
  }, [key]);
  useEffect(() => {
    if (
      !target ||
      !info ||
      contextKey(target.context) !== contextKey(info.context)
    )
      return;
    setSelection(target.selection);
    setHint("");
    setMode("overview");
    setWork({ start: target.startNs, end: target.endNs });
    setPlayhead(target.startNs);
    navigateViewport(null);
    setApplicationsOpen(true);
    seen.current = "";
  }, [target]);
  useEffect(() => {
    if (!visible) return;
    let alive = true;
    const update = async () => {
      const state = current.current;
      if (!state || pending.current) return;
      const viewport = viewRef.current;
      const app = selectionRef.current;
      const all = showAllRef.current;
      const revision =
        state.revision +
        JSON.stringify(viewport) +
        ":" +
        collapsed +
        ":" +
        width;
      const queryKey = [
        revision,
        mode,
        performanceMetric,
        all,
        JSON.stringify(app),
        mode === "performance" && !collapsed
          ? Math.floor(Date.now() / 1000)
          : "",
      ].join("|");
      if (seen.current === queryKey || document.hidden) return;
      pending.current = true;
      const version = ++requestVersion.current;
      const isCurrent = () =>
        alive &&
        version === requestVersion.current &&
        selectionRef.current === app &&
        showAllRef.current === all &&
        current.current !== null &&
        contextKey(state.context) === contextKey(current.current.context);
      try {
        const result = await request<TimelineData>("overview", {
          context: state.context,
          startNs: viewport?.start ?? null,
          endNs: viewport?.end ?? null,
          bins: Math.min(512, Math.max(64, Math.floor(width / 3))),
          performanceMetric,
          tracks: mode === "tracks" && !collapsed,
          navigation: mode !== "performance" && !collapsed,
          withPerformance: mode === "performance" && !collapsed,
          scope: all ? "full" : "visible",
          selection: app,
        });
        if (
          !isCurrent() ||
          contextKey(result.context) !== contextKey(state.context)
        )
          return;
        seen.current = queryKey;
        setData(result);
        if (!dragging.current && !playing)
          setPlayhead(
            (previous) => result.selectedNs ?? previous ?? result.firstNs,
          );
      } catch (e) {
        if (
          isCurrent() &&
          !(await obsoleteSource(e, state.context)) &&
          isCurrent()
        ) {
          if (selectionRef.current?.target) {
            setSelection(null);
            setWork(null);
            setHint(t(String(e)));
          } else onError(e);
        }
      } finally {
        pending.current = false;
      }
    };
    viewportUpdate.current = () => void update();
    void update();
    const timer = setInterval(update, 200);
    return () => {
      alive = false;
      viewportUpdate.current = null;
      clearInterval(timer);
    };
  }, [key, width, collapsed, playing, mode, performanceMetric, visible]);
  useLayoutEffect(() => {
    if (!surface.current) return;
    const resize = new ResizeObserver((entries) =>
      setWidth(Math.floor(entries[0].contentRect.width)),
    );
    resize.observe(surface.current);
    return () => resize.disconnect();
  }, [collapsed]);
  const full = data ? { start: data.firstNs, end: data.lastNs } : null;
  const overviewTrace = data?.overview?.navigation;
  const tracePath = useMemo(() => {
    if (!full || !overviewTrace?.length || spanNs(full) <= 0n) return "";
    const peak = Math.max(
      1,
      ...overviewTrace.map((bin) => Number(bin.packets)),
    );
    let path = "";
    for (const bin of overviewTrace) {
      const left = Math.round(1000 * timeFraction(bin.startNs, full));
      const right = Math.round(1000 * timeFraction(bin.endNs, full));
      const height = (14 * Number(bin.packets)) / peak;
      if (height > 0)
        path += `M${left} 16v${-height.toFixed(2)}h${Math.max(1, right - left)}V16z`;
    }
    return path;
  }, [full?.start, full?.end, overviewTrace]);
  const renderedRange = {
    start: data?.viewStartNs ?? "0",
    end: data?.viewEndNs ?? "1",
  };
  const activeRange = view ?? full ?? renderedRange;
  const first = activeRange.start,
    last = activeRange.end,
    origin = data?.firstNs ?? "0";
  const requestedTicks = Math.max(2, Math.min(8, Math.floor(width / 100)));
  const precision = rulerPrecision(activeRange, requestedTicks);
  const ticks = Math.min(
    requestedTicks,
    Math.max(
      1,
      Math.min(
        Number(spanNs(activeRange)) || 1,
        Math.floor(width / (precision > 3 ? 128 : 100)),
      ),
    ),
  );
  const hasReference = Boolean(
    data?.overview?.reference.addresses.length ||
    data?.overview?.reference.macs.length,
  );
  const hasTime = Boolean(
    data && data.timedPackets !== "0" && mode !== "performance",
  );
  const range = activeRange;
  const scale =
    spanNs(range) > 0n
      ? Number(spanNs(renderedRange)) / Number(spanNs(range))
      : 1;
  const translate =
    spanNs(range) > 0n
      ? (100 * Number(BigInt(renderedRange.start) - BigInt(range.start))) /
        Number(spanNs(range))
      : 0;
  // Project the last real sample range into the viewport while Rust rebuilds its bins.
  const projected = mode !== "performance" && (scale !== 1 || translate !== 0);
  const projection =
    projected && scale > 0 && scale <= 8 && Math.abs(translate) <= 800
      ? `translateX(${translate}%) scaleX(${scale})`
      : undefined;
  const navigationReady = hasTime && full !== null && spanNs(full) > 0n;
  const zoomRatio =
    full && spanNs(range) > 0n
      ? Math.max(0, Math.log2(Number(spanNs(full)) / Number(spanNs(range))))
      : 0;
  const maxZoom = full
    ? Math.max(1, Math.log2(Math.max(1, Number(spanNs(full)))))
    : 1;
  const travel = full ? spanNs(full) - spanNs(range) : 0n;
  const panPosition =
    full && travel > 0n
      ? Number(BigInt(first) - BigInt(full.start)) / Number(travel)
      : 0;
  const playInRange =
    playhead !== null &&
    BigInt(playhead) >= BigInt(first) &&
    BigInt(playhead) <= BigInt(last);
  const overview = data?.overview;
  const retained =
    overview?.retainedStartNs != null && overview.retainedEndNs != null
      ? { start: overview.retainedStartNs, end: overview.retainedEndNs }
      : null;
  const retention =
    hasTime && overview
      ? retained &&
        BigInt(first) <= BigInt(retained.end) &&
        BigInt(last) >= BigInt(retained.start)
        ? BigInt(first) >= BigInt(retained.start) &&
          BigInt(last) <= BigInt(retained.end)
          ? "full"
          : "mixed"
        : "history"
      : null;
  const retainedLabel = retained
    ? `${t("缓存范围")} · ${relativeTime(retained.start, origin, precision)} – ${relativeTime(retained.end, origin, precision)}`
    : t("未保留带时间戳的报文");
  const fraction = (ns: string) => timeFraction(ns, range);
  const atFraction = (ratio: number) => timeAt(ratio, range);
  const coordinate = (x: number) => {
    const rect = surface.current?.getBoundingClientRect();
    return rect?.width
      ? Math.max(0, Math.min(1, (x - rect.left) / rect.width))
      : 0.5;
  };
  const recordingHint = "该时间段仅保留统计，可打开录制文件查看报文";
  const seek = async (
    ns: string,
    {
      jump = false,
      bounds = range,
      track,
      packetId,
    }: {
      jump?: boolean;
      bounds?: View;
      track?: string;
      packetId?: string;
    } = {},
  ) => {
    const state = current.current;
    if (!state || !hasTime) return;
    const version = ++seekVersion.current;
    laneAnchor.current = track
      ? { ns, bounds, track, selection: selectionRef.current }
      : null;
    const overview = dataRef.current?.overview;
    if (
      overview &&
      (overview.retainedStartNs === null ||
        BigInt(bounds.end) < BigInt(overview.retainedStartNs) ||
        BigInt(bounds.start) >
          BigInt(overview.retainedEndNs ?? overview.retainedStartNs))
    ) {
      nextSeek.current = null;
      setHint(recordingHint);
      setPlaying(false);
      return;
    }
    setHint("");
    nextSeek.current = {
      context: state.context,
      ns,
      jump,
      bounds,
      selection: selectionRef.current,
      version,
      track,
      packetId,
    };
    if (seekBusy.current) return;
    seekBusy.current = true;
    try {
      while (nextSeek.current && alive.current) {
        const target = nextSeek.current;
        nextSeek.current = null;
        const isCurrent = () =>
          alive.current &&
          seekVersion.current === target.version &&
          selectionRef.current === target.selection &&
          current.current !== null &&
          contextKey(target.context) === contextKey(current.current.context);
        if (!isCurrent()) continue;
        try {
          const result = await request<{ id: string; index: number } | null>(
            "seekTraffic",
            {
              context: target.context,
              timestampNs: target.ns,
              range: { startNs: target.bounds.start, endNs: target.bounds.end },
              selection: target.selection,
              track: target.track,
              packetId: target.packetId,
            },
          );
          if (!isCurrent()) continue;
          if (!result) {
            setPlaying(false);
            setHint(
              target.packetId
                ? "标记报文不在当前显示范围内"
                : "此范围内没有可定位的报文",
            );
          } else if (target.jump)
            onSeek(target.context, result.id, result.index, true);
          else onSeek(target.context, result.id, result.index);
        } catch (e) {
          if (isCurrent()) {
            setPlaying(false);
            setHint(String(e));
          }
        }
      }
    } finally {
      seekBusy.current = false;
    }
  };
  useEffect(() => {
    if (!visible || !playing || !data) return;
    const start = performance.now(),
      begin = BigInt(playhead ?? data.firstNs),
      base = BigInt(data.firstNs),
      end = BigInt(work?.end ?? data.lastNs),
      loopStart = BigInt(work?.start ?? data.firstNs);
    let lastSeek = 0;
    const timer = setInterval(() => {
      let time =
        begin +
        BigInt(Math.floor((performance.now() - start) * 1000000 * speed));
      if (time > end) {
        if (loop && end > loopStart)
          time = loopStart + ((time - loopStart) % (end - loopStart));
        else {
          time = end;
          setPlaying(false);
        }
      }
      if (time < base) time = base;
      setPlayhead(time.toString());
      if (performance.now() - lastSeek >= 150) {
        lastSeek = performance.now();
        const active = workRef.current;
        void seek(time.toString(), {
          bounds: active ?? {
            start: data.firstNs,
            end: data.lastNs,
          },
        });
      }
    }, 50);
    return () => clearInterval(timer);
  }, [visible, playing, speed, loop, key, work?.start, work?.end]);
  useEffect(() => {
    const ctx = canvas.current?.getContext("2d");
    if (!ctx || !data || collapsed || mode !== "tracks") return;
    const element = canvas.current!;
    const ratio = Math.min(devicePixelRatio || 1, 1.5),
      laneHeight = TRACK_HEIGHT,
      w = width,
      h = Math.max(1, data.lanes.length) * laneHeight;
    element.width = Math.round(w * ratio);
    element.height = Math.round(h * ratio);
    element.style.width = w + "px";
    element.style.height = h + "px";
    ctx.scale(ratio, ratio);
    ctx.clearRect(0, 0, w, h);
    const light = theme === "light";
    for (let i = 0; i <= ticks; i++) {
      const x = Math.round((w * i) / ticks) + 0.5;
      ctx.strokeStyle = light ? "#19202a0e" : "#ffffff0b";
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, h);
      ctx.stroke();
    }
    data.lanes.forEach((lane, index) => {
      const y = index * laneHeight;
      ctx.fillStyle =
        index % 2 ? (light ? "#19202a05" : "#ffffff03") : "transparent";
      ctx.fillRect(0, y, w, laneHeight);
      const counts =
          metric === "bytes"
            ? (showAll ? lane.byteCounts : lane.visibleByteCounts).map(Number)
            : showAll
              ? lane.counts
              : lane.visibleCounts,
        peak = Math.max(1, ...counts),
        barWidth = w / data.bins,
        color = colors[lane.protocol] ?? colors["其他"];
      counts.forEach((count, bin) => {
        if (!count) return;
        const bar = Math.max(3, Math.sqrt(count / peak) * (laneHeight - 7)),
          x = bin * barWidth;
        ctx.globalAlpha = 0.27;
        ctx.fillStyle = color;
        ctx.fillRect(x, y + 3, Math.max(1, barWidth - 0.6), laneHeight - 5);
        ctx.globalAlpha = showAll && lane.visibleCounts[bin] === 0 ? 0.28 : 0.9;
        ctx.fillRect(
          x,
          y + laneHeight - 2 - bar,
          Math.max(1, barWidth - 0.6),
          bar,
        );
        ctx.globalAlpha = 1;
        if (lane.errors[bin]) {
          ctx.fillStyle = light ? "#b42318" : "#f0807c";
          ctx.fillRect(x, y + 2, Math.max(2, barWidth - 0.6), 2);
        }
      });
    });
    drawn.current++;
  }, [data, width, metric, showAll, collapsed, theme, mode, ticks]);
  const commitViewport = (next: View | null) => {
    laneAnchor.current = null;
    seekVersion.current++;
    setHint("");
    viewRef.current = next;
    setView(next);
    setHover(null);
    window.clearTimeout(viewTimer.current);
    // Let high-frequency device input coalesce into a single query when it settles.
    viewTimer.current = window.setTimeout(() => viewportUpdate.current?.(), 45);
  };
  const navigateViewport = (
    next: View | null,
    animate = false,
    followFull = false,
  ) => {
    cancelAnimationFrame(frame.current);
    destinationView.current = next;
    const from = viewRef.current ?? renderedRange;
    if (
      !animate ||
      !next ||
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches
    ) {
      commitViewport(followFull ? null : next);
      return;
    }
    const start = performance.now();
    const tick = (now: number) => {
      const progress = Math.min(1, Math.max(0, (now - start) / 160));
      if (progress >= 1) {
        destinationView.current = followFull ? null : next;
        commitViewport(followFull ? null : next);
      } else
        commitViewport(interpolateRange(from, next, 1 - (1 - progress) ** 3));
      if (progress < 1) frame.current = requestAnimationFrame(tick);
    };
    frame.current = requestAnimationFrame(tick);
  };
  const zoom = (factor: number) => {
    if (!navigationReady || !full) return;
    const base = destinationView.current ?? range;
    navigateViewport(
      zoomAt(
        full,
        base,
        playInRange && playhead ? timeFraction(playhead, base) : 0.5,
        factor,
      ),
      true,
    );
  };
  const pan = (amount: number) => {
    if (!navigationReady || !full) return;
    const base = destinationView.current ?? range;
    navigateViewport(panFraction(full, base, amount), true);
  };
  // React's delegated wheel listener is passive in Chromium. The plot alone owns
  // horizontal and pinch gestures; vertical scrolling stays native.
  const wheelHandler = useRef<(event: WheelEvent) => void>(() => {});
  wheelHandler.current = (event) => {
    if (!navigationReady || !full || !visible || collapsed || !event.cancelable)
      return;
    const nav = wheelNavigation(event, surface.current?.clientWidth || width);
    if (!nav) return;
    event.preventDefault();
    const base = viewRef.current ?? renderedRange;
    navigateViewport(
      nav.kind === "zoom"
        ? zoomAt(full, base, coordinate(event.clientX), nav.amount)
        : panFraction(full, base, nav.amount),
    );
  };
  useEffect(() => {
    const node = surface.current;
    if (!node) return;
    const handle = (e: WheelEvent) => wheelHandler.current(e);
    node.addEventListener("wheel", handle, { passive: false });
    return () => node.removeEventListener("wheel", handle);
  }, [collapsed]);
  const setBoundary = (end: boolean) => {
    if (!data || !hasTime) return;
    const time = playhead ?? first,
      old = workRef.current ?? { start: first, end: last };
    const next = end
      ? {
          start: BigInt(old.start) > BigInt(time) ? time : old.start,
          end: time,
        }
      : { start: time, end: BigInt(old.end) < BigInt(time) ? time : old.end };
    setWork(next);
  };
  const apply = async () => {
    const range = workRef.current;
    if (!range || !current.current) return;
    await onFilter(
      {
        ...structuredClone(current.current.filter),
        timeRange: { startNs: range.start, endNs: range.end },
      },
      current.current.context,
    );
  };
  const rows = data?.lanes ?? [],
    play = playhead ?? first;
  return (
    <section
      hidden={!visible}
      className={"traffic-timeline " + (collapsed ? "collapsed" : "")}
      style={{ height: collapsed ? 38 : height }}
      data-mode={mode}
      data-timeline
      tabIndex={0}
      aria-label={t("流量时间轴")}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          setApplicationsOpen(false);
          setReferenceOpen(false);
        }
        if ((e.target as HTMLElement).closest("input,select,button")) return;
        if (e.ctrlKey || e.altKey || e.metaKey || !hasTime) return;
        if (["ArrowLeft", "ArrowRight", "+", "=", "-", "0"].includes(e.key)) {
          e.preventDefault();
          if (e.key === "0") navigateViewport(null);
          else if (e.key === "+" || e.key === "=") zoom(0.5);
          else if (e.key === "-") zoom(2);
          else
            pan((e.key === "ArrowLeft" ? -1 : 1) * (e.shiftKey ? 0.5 : 0.15));
          return;
        }
        if (e.key === " ") {
          e.preventDefault();
          setPlaying((p) => !p);
        }
        if (e.key.toLowerCase() === "b") {
          e.preventDefault();
          setBoundary(false);
        }
        if (e.key.toLowerCase() === "n") {
          e.preventDefault();
          setBoundary(true);
        }
        if (e.key === "Home" && data) {
          e.preventDefault();
          setPlayhead(first);
          void seek(first);
        }
        if (e.key === "End" && data) {
          e.preventDefault();
          setPlayhead(last);
          void seek(last);
        }
      }}
    >
      <div
        className="timeline-grip"
        onPointerDown={(e) => {
          e.preventDefault();
          const start = e.clientY,
            initial = height,
            node = e.currentTarget;
          node.setPointerCapture(e.pointerId);
          const move = (p: PointerEvent) =>
            onHeight(Math.max(140, Math.min(360, initial + start - p.clientY)));
          const up = () => {
            node.removeEventListener("pointermove", move);
            node.removeEventListener("pointerup", up);
          };
          node.addEventListener("pointermove", move);
          node.addEventListener("pointerup", up);
        }}
      />
      <div className="timeline-head">
        {!collapsed && (
          <ContentSwitcher
            size="sm"
            className="overview-tabs"
            aria-label={t("总览视图")}
            selectedIndex={["overview", "tracks", "performance"].indexOf(mode)}
            onChange={({ name }) => {
              if (typeof name !== "string") return;
              setMode(name);
              setMetric((old) =>
                name === "tracks"
                  ? old === "bits"
                    ? "bytes"
                    : old === "count"
                      ? "packets"
                      : old
                  : old === "bytes"
                    ? "bits"
                    : old,
              );
            }}
          >
            <Switch name="overview" text={t("流量图")} />
            <Switch name="tracks" text={t("协议轨道")} />
            <Switch name="performance" text={t("运行性能")} />
          </ContentSwitcher>
        )}
        <div className="timecode" title={play + " ns"}>
          {relativeTime(play, origin, precision)}
        </div>
        <span className="spacer" />
        {!collapsed && (
          <>
            <button
              className="compact application-picker-toggle"
              aria-label={t("应用分析选择")}
              onClick={() => {
                if (mode === "performance") setMode("tracks");
                setApplicationsOpen((v) => !v);
              }}
            >
              {t("应用")}
            </button>
            <button
              className="compact icon-button"
              title={t("缩小时间轴")}
              aria-label={t("缩小时间轴")}
              disabled={!hasTime}
              onClick={() => zoom(2)}
            >
              −
            </button>
            <input
              className="timeline-zoom"
              aria-label={t("缩放时间轴")}
              title={`${2 ** Math.min(zoomRatio, 30) < 10 ? (2 ** zoomRatio).toFixed(1) : Math.round(2 ** zoomRatio)}×`}
              type="range"
              disabled={!navigationReady}
              min="0"
              max={maxZoom}
              step="0.125"
              value={Math.min(maxZoom, zoomRatio)}
              onChange={(e) => {
                if (!full || !navigationReady) return;
                const factor = 2 ** (zoomRatio - Number(e.currentTarget.value));
                // Use the full range for large slider changes to preserve its reachable endpoints.
                const center = timeAt(0.5, range);
                navigateViewport(
                  Math.abs(Math.log2(factor)) > 9
                    ? zoomRange(
                        full,
                        center,
                        2 ** -Number(e.currentTarget.value),
                        full,
                      )
                    : zoomAt(full, range, 0.5, factor),
                );
              }}
            />
            <button
              className="compact icon-button"
              title={t("放大时间轴")}
              aria-label={t("放大时间轴")}
              disabled={!hasTime}
              onClick={() => zoom(0.5)}
            >
              ＋
            </button>
            <button
              className="compact"
              disabled={!hasTime}
              onClick={() => {
                if (full && viewRef.current) {
                  navigateViewport(full, true, true);
                } else navigateViewport(null);
              }}
            >
              {t("适合全部")}
            </button>
            <button
              className="compact icon-button"
              title={t("标记当前报文")}
              aria-label={t("标记当前报文")}
              disabled={!info?.selectedPacket}
              onClick={() =>
                info?.selectedPacket &&
                void request("bookmark", {
                  context: info.context,
                  id: info.selectedPacket,
                })
                  .then(() => {
                    seen.current = "";
                  })
                  .catch(onError)
              }
            >
              <Icon name="marker" />
            </button>
          </>
        )}
      </div>
      {!collapsed && data?.overview && (
        <OverviewSummary
          data={data.overview}
          onReference={() => setReferenceOpen((v) => !v)}
        />
      )}
      {referenceOpen && data?.overview && info && (
        <ReferenceEditor
          data={data.overview}
          context={info.context}
          onDone={() => {
            setReferenceOpen(false);
            seen.current = "";
          }}
          onError={onError}
        />
      )}
      {!collapsed && (
        <>
          <div className="timeline-controls">
            <div className="timeline-action-group">
              <div className="transport-controls">
                <button
                  className="compact icon-button"
                  aria-label={t("返回开始")}
                  title={t("返回开始")}
                  disabled={!data?.timedPackets || data.timedPackets === "0"}
                  onClick={() => {
                    setPlayhead(first);
                    void seek(first);
                  }}
                >
                  <Icon name="skip" />
                </button>
                <button
                  className={"play-button " + (playing ? "active" : "")}
                  aria-label={t(playing ? "暂停回放" : "回放定位")}
                  title={t(playing ? "暂停回放" : "回放定位")}
                  disabled={!data || data.timedPackets === "0"}
                  onClick={() => setPlaying((v) => !v)}
                >
                  <Icon name={playing ? "pause" : "start"} />
                </button>
                <select
                  value={speed}
                  aria-label={t("回放速度")}
                  onChange={(e) => setSpeed(Number(e.target.value))}
                >
                  {[0.25, 0.5, 1, 2, 4, 8].map((v) => (
                    <option value={v} key={v}>
                      {v}×
                    </option>
                  ))}
                </select>
                <button
                  className={"compact icon-button " + (loop ? "active" : "")}
                  aria-label={t("循环选区")}
                  title={t("循环选区")}
                  onClick={() => setLoop(!loop)}
                >
                  <Icon name="loop" />
                </button>
              </div>
              <span className="control-divider" />
              <button
                className="compact"
                title={t("设置选区起点") + " · B"}
                disabled={!hasTime}
                onClick={() => setBoundary(false)}
              >
                [ {t("入点")}
              </button>
              <button
                className="compact"
                title={t("设置选区终点") + " · N"}
                disabled={!hasTime}
                onClick={() => setBoundary(true)}
              >
                {t("出点")} ]
              </button>
              <button
                className="compact"
                disabled={!work}
                onClick={() => void apply().catch(onError)}
              >
                <Icon name="filter" />
                {t("筛选选区")}
              </button>
              {work && full && mode !== "performance" && (
                <button
                  className="compact"
                  disabled={spanNs(work) <= 0n}
                  onClick={() =>
                    navigateViewport(shiftRange(work, 0n, full), true)
                  }
                >
                  {t("缩放至选区")}
                </button>
              )}
              {work && (
                <button className="compact" onClick={() => setWork(null)}>
                  {t("清除选区")}
                </button>
              )}
              {mode !== "performance" && (
                <Button
                  kind="ghost"
                  size="sm"
                  renderIcon={ArrowUpRight}
                  disabled={!hasTime}
                  onClick={() => {
                    setPlaying(false);
                    const lane = laneAnchor.current;
                    if (
                      !work &&
                      lane &&
                      lane.selection === selectionRef.current
                    ) {
                      void seek(lane.ns, {
                        jump: true,
                        bounds: lane.bounds,
                        track: lane.track,
                      });
                      return;
                    }
                    const bounds = work ?? range;
                    const time =
                      BigInt(play) >= BigInt(bounds.start) &&
                      BigInt(play) <= BigInt(bounds.end)
                        ? play
                        : bounds.start;
                    void seek(time, { jump: true, bounds });
                  }}
                >
                  {t("查看对应报文")}
                </Button>
              )}
            </div>
            <div className="timeline-view-group">
              {mode !== "performance" && (
                <select
                  className="traffic-chart-style"
                  aria-label={t("图表样式")}
                  title={t("图表样式")}
                  value={chartStyle}
                  onChange={(event) =>
                    onChartStyle?.(
                      event.currentTarget.value as TrafficChartStyle,
                    )
                  }
                >
                  {trafficChartStyles.map(([value, label]) => (
                    <option key={value} value={value}>
                      {t(label)}
                    </option>
                  ))}
                </select>
              )}
              <select
                className={
                  mode === "overview" ? "traffic-chart-metric" : undefined
                }
                value={mode === "performance" ? performanceMetric : metric}
                aria-label={t("时间轴指标")}
                onChange={(e) =>
                  mode === "performance"
                    ? setPerformanceMetric(e.target.value)
                    : setMetric(e.target.value)
                }
              >
                {mode === "performance" ? (
                  <>
                    <option value="latency">{t("界面延迟")} · ms</option>
                    <option value="memory">{t("私有内存")} · MiB</option>
                    <option value="cpu">CPU · %</option>
                    <option value="queue">
                      {t("队列")} · {t("包数")}
                    </option>
                    <option value="queueBytes">{t("队列")} · KiB</option>
                  </>
                ) : mode === "tracks" ? (
                  <>
                    <option value="packets">{t("包数")}</option>
                    <option value="bytes">{t("捕获字节")}</option>
                  </>
                ) : (
                  <>
                    <option value="packets">{t("包速率")} · packets/s</option>
                    <option value="bits">{t("记录吞吐")} · Mbit/s</option>
                    <option value="count">{t("包／桶")}</option>
                  </>
                )}
              </select>
              {mode !== "performance" && (
                <select
                  className="traffic-direction-view"
                  aria-label={t("方向视图")}
                  title={t("方向视图")}
                  value={hasReference ? directionView : "total"}
                  disabled={!hasReference}
                  onChange={(event) =>
                    setDirectionView(
                      event.currentTarget.value as TrafficDirectionView,
                    )
                  }
                >
                  <option value="total">{t("合计")}</option>
                  <option value="overlay">{t("叠加")}</option>
                  <option value="mirror">{t("镜像")}</option>
                </select>
              )}
              <button
                className={"compact " + (!showAll ? "active" : "")}
                onClick={() => setShowAll((v) => !v)}
              >
                {t(
                  showAll
                    ? mode === "tracks"
                      ? "当前保留报文"
                      : "全程"
                    : "筛选结果",
                )}
              </button>
            </div>
          </div>
          <div
            className={
              "timeline-editor " + (mode === "tracks" ? "" : "overview-editor")
            }
          >
            {mode === "tracks" && (
              <div className="track-labels">
                <div className="track-label-head">
                  {t("协议轨道")}
                  <span>{t(metric === "bytes" ? "字节" : "包数")}</span>
                </div>
                {data?.overview && (
                  <div className="timeline-aggregate-label">
                    <strong>{t("流量汇总")}</strong>
                    <span>
                      {t(
                        data.overview.scope === "full"
                          ? "全程"
                          : "当前保留报文",
                      )}
                    </span>
                  </div>
                )}
                {rows.map((lane, i) => (
                  <button
                    className="track-label"
                    key={lane.protocol}
                    style={
                      {
                        "--track-color":
                          colors[lane.protocol] ?? colors["其他"],
                      } as React.CSSProperties
                    }
                    title={t("按协议筛选") + " · " + lane.protocol}
                    disabled={lane.protocol === "其他"}
                    onClick={() =>
                      info &&
                      void onFilter(
                        {
                          ...structuredClone(info.filter),
                          addresses: {
                            ...info.filter.addresses,
                            protocol: lane.protocol,
                            icmpType: null,
                          },
                        },
                        info.context,
                      ).catch(onError)
                    }
                  >
                    <span className="track-number">
                      {String(i + 1).padStart(2, "0")}
                    </span>
                    <span className="track-swatch" />
                    <strong>{t(lane.protocol)}</strong>
                    <span>
                      {metric === "bytes"
                        ? formatBytes(
                            showAll
                              ? Number(lane.bytes)
                              : lane.visibleByteCounts.reduce(
                                  (total, value) => total + Number(value),
                                  0,
                                ),
                          )
                        : showAll
                          ? lane.packets
                          : lane.visibleCounts.reduce(
                              (total, value) => total + value,
                              0,
                            )}
                    </span>
                  </button>
                ))}
              </div>
            )}
            <div
              className="timeline-surface"
              data-runtime={mode === "performance"}
              ref={surface}
              onPointerDownCapture={(e) => {
                ignoreChartClick.current = false;
                if (
                  !navigationReady ||
                  !(e.button === 1 || (e.button === 0 && e.shiftKey)) ||
                  (e.target as HTMLElement).closest("button,.work-range")
                )
                  return;
                e.preventDefault();
                e.stopPropagation();
                const node = e.currentTarget;
                node.setPointerCapture(e.pointerId);
                panDrag.current = {
                  id: e.pointerId,
                  x: e.clientX,
                  range,
                  width: node.clientWidth || width,
                };
                ignoreChartClick.current = true;
              }}
              onPointerMove={(e) => {
                const drag = panDrag.current;
                if (drag?.id !== e.pointerId || !full) return;
                navigateViewport(
                  panFraction(
                    full,
                    drag.range,
                    (drag.x - e.clientX) / drag.width,
                  ),
                );
              }}
              onLostPointerCapture={() => {
                panDrag.current = null;
              }}
            >
              <div
                className="time-ruler"
                onPointerDown={(e) => {
                  if (!data || !hasTime) return;
                  e.preventDefault();
                  e.currentTarget.setPointerCapture(e.pointerId);
                  dragging.current = true;
                  setPlaying(false);
                  const update = (x: number) => {
                    if (
                      !current.current ||
                      contextKey(current.current.context) !== key
                    )
                      return null;
                    const time = atFraction(coordinate(x));
                    setPlayhead(time);
                    return time;
                  };
                  update(e.clientX);
                  const move = (p: PointerEvent) => update(p.clientX);
                  const up = (p: PointerEvent) => {
                    dragging.current = false;
                    const ns = update(p.clientX);
                    if (ns !== null) void seek(ns);
                    node.removeEventListener("pointermove", move);
                    node.removeEventListener("pointerup", up);
                    node.removeEventListener("pointercancel", cancel);
                  };
                  const cancel = () => {
                    dragging.current = false;
                    node.removeEventListener("pointermove", move);
                    node.removeEventListener("pointerup", up);
                    node.removeEventListener("pointercancel", cancel);
                  };
                  const node = e.currentTarget;
                  node.addEventListener("pointermove", move);
                  node.addEventListener("pointerup", up);
                  node.addEventListener("pointercancel", cancel);
                }}
              >
                {Array.from({ length: ticks + 1 }, (_, i) => (
                  <span key={i} style={{ left: `${(i * 100) / ticks}%` }}>
                    {relativeTime(atFraction(i / ticks), origin, precision)}
                  </span>
                ))}
              </div>
              <div className="timeline-workbar">
                {retained && retention !== "history" && (
                  <div
                    className="cache-range"
                    title={retainedLabel}
                    style={{
                      left: `${fraction(retained.start) * 100}%`,
                      width: `${(fraction(retained.end) - fraction(retained.start)) * 100}%`,
                    }}
                  />
                )}
                {work && (
                  <div
                    className="work-range"
                    title={t("移动选区")}
                    onPointerDown={(e) => {
                      if (!workRef.current || !data) return;
                      e.preventDefault();
                      const node = e.currentTarget,
                        initial = workRef.current,
                        start = BigInt(atFraction(coordinate(e.clientX))),
                        sourceKey = key;
                      node.setPointerCapture(e.pointerId);
                      dragging.current = true;
                      const move = (p: PointerEvent) => {
                        if (
                          !current.current ||
                          contextKey(current.current.context) !== sourceKey
                        )
                          return;
                        const delta =
                          BigInt(atFraction(coordinate(p.clientX))) - start;
                        setWork(
                          shiftRange(initial, delta, {
                            start: data.firstNs,
                            end: data.lastNs,
                          }),
                        );
                      };
                      const up = () => {
                        dragging.current = false;
                        node.removeEventListener("pointermove", move);
                        node.removeEventListener("pointerup", up);
                        node.removeEventListener("pointercancel", up);
                      };
                      node.addEventListener("pointermove", move);
                      node.addEventListener("pointerup", up);
                      node.addEventListener("pointercancel", up);
                    }}
                    style={{
                      left: fraction(work.start) * 100 + "%",
                      width:
                        Math.max(
                          0.1,
                          (fraction(work.end) - fraction(work.start)) * 100,
                        ) + "%",
                    }}
                  >
                    {(["start", "end"] as const).map((boundary) => (
                      <button
                        key={boundary}
                        className={"work-handle " + boundary}
                        title={t(
                          boundary === "start"
                            ? "设置选区起点"
                            : "设置选区终点",
                        )}
                        aria-label={t(
                          boundary === "start"
                            ? "设置选区起点"
                            : "设置选区终点",
                        )}
                        onPointerDown={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          const node = e.currentTarget;
                          node.setPointerCapture(e.pointerId);
                          dragging.current = true;
                          const move = (p: PointerEvent) => {
                            if (
                              !current.current ||
                              contextKey(current.current.context) !== key
                            )
                              return;
                            const time = atFraction(coordinate(p.clientX));
                            setWork((old) =>
                              old
                                ? boundary === "start"
                                  ? {
                                      start:
                                        BigInt(time) > BigInt(old.end)
                                          ? old.end
                                          : time,
                                      end: old.end,
                                    }
                                  : {
                                      start: old.start,
                                      end:
                                        BigInt(time) < BigInt(old.start)
                                          ? old.start
                                          : time,
                                    }
                                : null,
                            );
                          };
                          const up = () => {
                            dragging.current = false;
                            node.removeEventListener("pointermove", move);
                            node.removeEventListener("pointerup", up);
                            node.removeEventListener("pointercancel", up);
                          };
                          node.addEventListener("pointermove", move);
                          node.addEventListener("pointerup", up);
                          node.addEventListener("pointercancel", up);
                        }}
                      />
                    ))}
                  </div>
                )}
              </div>
              <div
                className="timeline-lanes"
                onPointerMove={(e) => {
                  if (
                    !data ||
                    mode !== "tracks" ||
                    projected ||
                    panDrag.current
                  )
                    return;
                  const rect = e.currentTarget.getBoundingClientRect();
                  const chartHeight =
                    e.currentTarget
                      .querySelector(".timeline-aggregate-plot")
                      ?.getBoundingClientRect().height ?? 0;
                  if (e.clientY - rect.top < chartHeight) {
                    setHover(null);
                    return;
                  }
                  const index = Math.floor(
                    (e.clientY - rect.top - chartHeight) / TRACK_HEIGHT,
                  );
                  const bin = Math.min(
                    data.bins - 1,
                    Math.floor(coordinate(e.clientX) * data.bins),
                  );
                  const lane = rows[index];
                  if (!lane) setHover(null);
                  else
                    setHover({
                      x: e.clientX - rect.left,
                      y: e.clientY - rect.top,
                      text: `${lane.protocol} · ${relativeTime(atFraction(bin / data.bins), origin, precision)} · ${(showAll ? lane.counts : lane.visibleCounts)[bin]} ${t("包数")} · ${formatBytes(Number((showAll ? lane.byteCounts : lane.visibleByteCounts)[bin]))}`,
                    });
                }}
                onPointerLeave={() => setHover(null)}
                onClick={(e) => {
                  if (!hasTime || ignoreChartClick.current || projected) return;
                  const ratio = coordinate(e.clientX),
                    ns = atFraction(ratio);
                  let track: string | undefined,
                    bounds = range;
                  if (mode === "tracks" && data) {
                    const laneY =
                      e.clientY -
                      e.currentTarget.getBoundingClientRect().top -
                      (e.currentTarget
                        .querySelector(".timeline-aggregate-plot")
                        ?.getBoundingClientRect().height ?? 0);
                    if (laneY >= 0) {
                      track = rows[Math.floor(laneY / TRACK_HEIGHT)]?.protocol;
                      if (!track) return;
                      const bin = Math.min(
                        data.bins - 1,
                        Math.floor(ratio * data.bins),
                      );
                      const bucket = timelineBucket(range, data.bins, bin);
                      if (!bucket) {
                        laneAnchor.current = null;
                        setPlaying(false);
                        setHint("此范围内没有可定位的报文");
                        return;
                      }
                      bounds = bucket;
                    }
                  }
                  setPlaying(false);
                  setPlayhead(ns);
                  void seek(ns, { track, bounds });
                }}
              >
                <div
                  className="timeline-render-window"
                  style={
                    mode === "tracks"
                      ? {
                          height: `calc(${rows.length * TRACK_HEIGHT}px + ${data?.overview ? "var(--timeline-aggregate-height)" : "0px"})`,
                        }
                      : undefined
                  }
                  aria-hidden={projected || undefined}
                >
                  <div
                    className="timeline-render-layer"
                    style={{
                      transform: projection,
                      visibility:
                        projected && !projection ? "hidden" : undefined,
                    }}
                  >
                    {mode !== "performance" && data?.overview && (
                      <div
                        className={
                          mode === "tracks"
                            ? "timeline-aggregate-plot"
                            : "timeline-standalone-plot"
                        }
                      >
                        <TrafficPlot
                          data={data.overview}
                          start={renderedRange.start}
                          end={renderedRange.end}
                          metric={
                            mode === "tracks" && metric === "bytes"
                              ? "bits"
                              : metric
                          }
                          origin={origin}
                          precision={precision}
                          style={chartStyle}
                          directionView={directionView}
                          theme={theme}
                        />
                      </div>
                    )}
                    {mode === "tracks" ? (
                      <canvas ref={canvas} aria-label={t("协议流量密度")} />
                    ) : mode === "performance" ? (
                      <PerformancePlot
                        data={data?.performance}
                        metric={performanceMetric}
                        theme={theme}
                      />
                    ) : null}
                  </div>
                </div>
                {mode !== "performance" && !hasTime && (
                  <div className="timeline-empty">
                    {t("捕获或打开文件以浏览时间轴")}
                  </div>
                )}
                {work && mode !== "performance" && (
                  <div
                    className="selected-time-span"
                    style={{
                      left: fraction(work.start) * 100 + "%",
                      width:
                        Math.max(
                          0,
                          (fraction(work.end) - fraction(work.start)) * 100,
                        ) + "%",
                    }}
                  />
                )}
                {hover && (
                  <div
                    className="timeline-tooltip"
                    style={{
                      left: Math.min(hover.x + 12, width - 270),
                      top: Math.max(0, hover.y - 28),
                    }}
                  >
                    {hover.text}
                  </div>
                )}
              </div>
              {mode !== "performance" &&
                data?.bookmarks
                  .filter(
                    (b) =>
                      BigInt(b.timestampNs) >= BigInt(first) &&
                      BigInt(b.timestampNs) <= BigInt(last),
                  )
                  .map((b) => (
                    <button
                      key={b.id}
                      className={
                        "time-marker " + (!b.available ? "expired" : "")
                      }
                      style={{ left: fraction(b.timestampNs) * 100 + "%" }}
                      title={`#${b.id} · ${b.label}${b.available ? "" : " · " + t("已覆盖")}`}
                      disabled={!b.available}
                      aria-label={t("定位标记") + " #" + b.id}
                      onClick={() =>
                        void seek(b.timestampNs, { packetId: b.id })
                      }
                    >
                      <Icon name="marker" />
                    </button>
                  ))}
              {mode !== "performance" && playInRange && (
                <div
                  className="playhead"
                  style={{ left: fraction(play) * 100 + "%" }}
                >
                  <span />
                  <i />
                </div>
              )}
            </div>
            {mode !== "performance" && data?.overview && (
              <ApplicationPicker
                data={data.overview}
                selection={selection}
                onChange={(next) => {
                  laneAnchor.current = null;
                  setHint("");
                  if (
                    next?.target &&
                    next.target.mode !== selection?.target?.mode
                  ) {
                    const frozen = next.target;
                    void request<OverviewTarget>("overviewTarget", {
                      binding: frozen.binding,
                      messageKey: frozen.messageKey,
                      mode: frozen.mode,
                    })
                      .then((result) => {
                        if (
                          current.current &&
                          contextKey(current.current.context) ===
                            contextKey(result.context) &&
                          selectionRef.current?.target === frozen
                        ) {
                          setWork({ start: result.startNs, end: result.endNs });
                          setPlayhead(result.startNs);
                        }
                      })
                      .catch(onError);
                  }
                  setSelection(next);
                  seen.current = "";
                }}
                open={applicationsOpen}
                onClose={() => setApplicationsOpen(false)}
                onApply={() => {
                  if (info)
                    void onFilter(
                      {
                        ...structuredClone(info.filter),
                        application: selection,
                        timeRange: work
                          ? { startNs: work.start, endNs: work.end }
                          : info.filter.timeRange,
                      },
                      info.context,
                    ).catch(onError);
                }}
              />
            )}
          </div>
          {mode !== "performance" && full && navigationReady && (
            <div className="timeline-navigator">
              <button
                className="compact icon-button"
                type="button"
                aria-label={t("向左平移时间轴")}
                title={t("向左平移时间轴")}
                disabled={travel <= 0n || first === full.start}
                onClick={() => pan(-0.25)}
              >
                ‹
              </button>
              <span className="timeline-navigator-label">
                {relativeTime(full.start, origin, precision)}
              </span>
              <div className="timeline-navigation-rail">
                {retained && (
                  <div
                    className="timeline-retained-mark"
                    aria-hidden="true"
                    style={{
                      left: `${timeFraction(retained.start, full) * 100}%`,
                      right: `${(1 - timeFraction(retained.end, full)) * 100}%`,
                    }}
                  />
                )}
                {tracePath && (
                  <svg
                    className="timeline-whole-trace"
                    viewBox="0 0 1000 16"
                    preserveAspectRatio="none"
                    aria-hidden="true"
                  >
                    <path d={tracePath} />
                  </svg>
                )}
                <div
                  className="timeline-viewport-mark"
                  aria-hidden="true"
                  style={{
                    left: `${timeFraction(first, full) * 100}%`,
                    right: `${(1 - timeFraction(last, full)) * 100}%`,
                  }}
                />
                <input
                  type="range"
                  min="0"
                  max="1000"
                  step="1"
                  disabled={travel <= 0n}
                  aria-label={t("平移时间轴")}
                  aria-valuetext={`${relativeTime(first, origin, precision)} – ${relativeTime(last, origin, precision)}`}
                  title={t("双指横滑平移，捏合缩放；也可按住 Shift 拖动")}
                  value={Math.round(
                    Math.max(0, Math.min(1, panPosition)) * 1000,
                  )}
                  onChange={(e) =>
                    navigateViewport(
                      positionViewport(
                        full,
                        range,
                        Number(e.currentTarget.value) / 1000,
                      ),
                    )
                  }
                />
              </div>
              <span className="timeline-navigator-label">
                {relativeTime(full.end, origin, precision)}
              </span>
              <button
                className="compact icon-button"
                type="button"
                aria-label={t("向右平移时间轴")}
                title={t("向右平移时间轴")}
                disabled={travel <= 0n || last === full.end}
                onClick={() => pan(0.25)}
              >
                ›
              </button>
            </div>
          )}
          <div className="timeline-bottom">
            {(retention === "history" || retention === "mixed") && (
              <span
                className="timeline-coverage"
                data-coverage={retention}
                title={retainedLabel}
              >
                {t(
                  retention === "history" ? "仅历史统计" : "部分原始报文仍保留",
                )}
              </span>
            )}
            {hasTime && overview?.partialHistory && (
              <span
                className="timeline-bucket-note"
                title={t("边界统计按完整历史桶显示")}
              >
                {t("边界按桶")}
              </span>
            )}
            <span className="spacer" />
            {work && (
              <span className="work-duration">
                {relativeTime(work.start, origin, precision)} →{" "}
                {relativeTime(work.end, origin, precision)}
              </span>
            )}
            <span>
              {formatBytes(Number(data?.totalBytes ?? 0))} ·{" "}
              {data?.untimedPackets && data.untimedPackets !== "0" ? (
                data.untimedPackets + " " + t("无时间戳")
              ) : hasTime && retained ? (
                <span title={retainedLabel}>{t("缓存范围")}</span>
              ) : (
                t("全程")
              )}
            </span>
            {hint && (
              <span className="timeline-status" role="status" title={t(hint)}>
                {t(hint)}
              </span>
            )}
            {(retention === "history" || hint === recordingHint) && (
              <button
                className="compact"
                onClick={() =>
                  void choose("capture")
                    .then((path) =>
                      path ? request("open", { path }) : undefined,
                    )
                    .catch(onError)
                }
              >
                {t("打开录制文件")}
              </button>
            )}
            <button
              className="compact"
              title={t("保存总览记录")}
              onClick={() => {
                if (info)
                  void choose("overview")
                    .then((path) =>
                      path
                        ? request("exportOverview", {
                            context: info.context,
                            path,
                          })
                        : undefined,
                    )
                    .catch(onError);
              }}
            >
              {t("保存总览")}
            </button>
          </div>
        </>
      )}
    </section>
  );
});
