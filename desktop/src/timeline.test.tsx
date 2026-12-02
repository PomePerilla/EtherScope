import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  waitFor,
} from "@testing-library/react";
import { TimelinePanel, relativeTime } from "./timeline";
import {
  timeAt,
  timeFraction,
  zoomRange,
  shiftRange,
  zoomAt,
  panFraction,
  positionViewport,
  rulerPrecision,
  timelineBucket,
} from "./timeline-model";
import {
  emptyFilter,
  type OverviewData,
  type TimelineData,
  type ViewInfo,
} from "./types";
const mocks = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock("./api", () => ({
  request: mocks.request,
  obsoleteSource: () => false,
}));
const context = { sourceId: 1, dataGeneration: "2", analysisGeneration: "3" };
const info = {
  context,
  revision: "1",
  filter: emptyFilter(),
  task: {},
  selectedPacket: "1",
  recording: {},
  captureState: "idle",
} as ViewInfo;
const snapshot = (packets = "2"): TimelineData => ({
  context,
  revision: "1",
  firstNs: "1700000000000000000",
  lastNs: "1700000001000000000",
  viewStartNs: "1700000000000000000",
  viewEndNs: "1700000001000000000",
  selectedNs: "1700000000000000000",
  selectedId: "1",
  timedPackets: packets,
  untimedPackets: "0",
  totalBytes: "100",
  bins: 64,
  lanes: [],
  bookmarks: [],
});
const props = () => ({
  info,
  height: 224,
  collapsed: false,
  theme: "dark",
  onHeight: vi.fn(),
  onSeek: vi.fn(),
  onFilter: vi.fn(async () => {}),
  onError: vi.fn(),
});
beforeEach(() => {
  mocks.request.mockReset();
  mocks.request.mockImplementation(async (action) =>
    action === "overview" ? snapshot() : { id: "2", index: 1 },
  );
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      disconnect() {}
    },
  );
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue({
    scale() {},
    clearRect() {},
    beginPath() {},
    moveTo() {},
    lineTo() {},
    stroke() {},
    fillRect() {},
    setTransform() {},
    setLineDash() {},
    fill() {},
  } as unknown as CanvasRenderingContext2D);
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});
describe("timeline ranges", () => {
  it("shows microseconds and nanoseconds for short captures", () => {
    expect(relativeTime("1700000000000123456", "1700000000000000000", 6)).toBe(
      "00:00.000123",
    );
    expect(relativeTime("1700000000000000001", "1700000000000000000", 9)).toBe(
      "00:00.000000001",
    );
    expect(relativeTime("-1", "0", 9)).toBe("−00:00.000000001");
  });
  it("keeps neighboring ruler labels distinct across millisecond and microsecond captures", () => {
    const range = { start: "1700000000000000000", end: "1700000000002000000" };
    const precision = rulerPrecision(range);
    const labels = new Set(
      Array.from({ length: 9 }, (_, i) =>
        relativeTime(timeAt(i / 8, range), range.start, precision),
      ),
    );
    expect(precision).toBe(6);
    expect(labels.size).toBe(9);
    expect(rulerPrecision({ start: "0", end: "3000" })).toBe(9);
  });
  it("keeps nanosecond identities precise and bounds screen coordinates", () => {
    const range = { start: "9223372036854775000", end: "9223372036854775800" };
    expect(timeAt(0.5, range)).toBe("9223372036854775400");
    expect(timeFraction("9223372036854775400", range)).toBe(0.5);
    expect(timeAt(-1, range)).toBe(range.start);
    expect(timeAt(2, range)).toBe(range.end);
  });
  it("zooms a single timestamp without creating an invalid or negative range", () => {
    const range = { start: "0", end: "0" };
    expect(zoomRange(range, "0", 0.5, range)).toEqual(range);
    expect(
      zoomRange({ start: "0", end: "100" }, "100", 0.5, {
        start: "0",
        end: "100",
      }),
    ).toEqual({ start: "50", end: "100" });
  });
  it("keeps a pinch anchor fixed at large absolute nanosecond times", () => {
    const full = { start: "1700000000000000000", end: "1700000000000000800" };
    const zoomed = zoomAt(full, full, 0.25, 0.5);
    expect(timeAt(0.25, zoomed)).toBe(timeAt(0.25, full));
    expect(zoomed).toEqual({
      start: "1700000000000000100",
      end: "1700000000000000500",
    });
    expect(panFraction(full, zoomed, -5).start).toBe(full.start);
    expect(positionViewport(full, zoomed, 1).end).toBe(full.end);
  });
  it("inverts track buckets without overlapping neighboring timestamps", () => {
    const range = { start: "10", end: "17" };
    expect(timelineBucket(range, 4, 0)).toEqual({ start: "10", end: "11" });
    expect(timelineBucket(range, 4, 1)).toEqual({ start: "12", end: "13" });
    expect(timelineBucket(range, 4, 3)).toEqual({ start: "16", end: "17" });
    expect(timelineBucket({ start: "10", end: "11" }, 4, 2)).toBeNull();
  });
  it("moves a work area while retaining its duration at both edges", () => {
    const full = { start: "-20", end: "100" },
      range = { start: "10", end: "30" };
    expect(shiftRange(range, -100n, full)).toEqual({ start: "-20", end: "0" });
    expect(shiftRange(range, 100n, full)).toEqual({ start: "80", end: "100" });
  });
});
describe("timeline operations", () => {
  it("disables empty playback and ignores empty ruler and keyboard seek", async () => {
    mocks.request.mockResolvedValue(snapshot("0"));
    const r = render(<TimelinePanel {...props()} />);
    await waitFor(() =>
      expect(r.getByText("捕获或打开文件以浏览时间轴")).toBeTruthy(),
    );
    expect((r.getByLabelText("回放定位") as HTMLButtonElement).disabled).toBe(
      true,
    );
    fireEvent.keyDown(r.container.querySelector("section")!, { key: " " });
    fireEvent.pointerDown(r.container.querySelector(".time-ruler")!, {
      clientX: 20,
    });
    expect(
      mocks.request.mock.calls.every((call) => call[0] === "overview"),
    ).toBe(true);
  });
  it("handles pinch and lateral scroll without intercepting vertical scroll or seeking a packet", async () => {
    const p = props();
    const r = render(<TimelinePanel {...p} initialMode="tracks" />);
    const surface = r.container.querySelector(".timeline-surface")!;
    vi.spyOn(surface, "getBoundingClientRect").mockReturnValue({
      left: 0,
      width: 800,
    } as DOMRect);
    const rail = () => r.getByLabelText("平移时间轴") as HTMLInputElement;
    const wheel = (init: WheelEventInit) =>
      new WheelEvent("wheel", { bubbles: true, cancelable: true, ...init });
    await waitFor(() => expect(rail().disabled).toBe(true));
    const vertical = wheel({ deltaY: 24 });
    fireEvent(surface, vertical);
    expect(vertical.defaultPrevented).toBe(false);
    const pinch = wheel({ deltaY: -70, ctrlKey: true, clientX: 200 });
    fireEvent(surface, pinch);
    expect(pinch.defaultPrevented).toBe(true);
    expect(rail().disabled).toBe(false);
    const first = Number(rail().value);
    const lateral = wheel({ deltaX: 80, deltaY: 2 });
    fireEvent(surface, lateral);
    expect(lateral.defaultPrevented).toBe(true);
    expect(Number(rail().value)).toBeGreaterThan(first);
    await waitFor(() =>
      expect(
        mocks.request.mock.calls.some(
          ([kind, payload]) =>
            kind === "overview" &&
            payload.startNs &&
            BigInt(payload.startNs) > BigInt(snapshot().firstNs),
        ),
      ).toBe(true),
    );
    expect(p.onSeek).not.toHaveBeenCalled();
  });
  it("keeps the navigator current while zoomed into history outside the retained range", async () => {
    const origin = snapshot().firstNs;
    const at = (ns: number) => (BigInt(origin) + BigInt(ns)).toString();
    let growing = false;
    const p = props();
    mocks.request.mockImplementation(async (action, query) => {
      if (action !== "overview") return null;
      const fullEnd = at(growing ? 2_000_000_000 : 1_000_000_000);
      const count = {
        packets: "2",
        originalBytes: "100",
        capturedBytes: "100",
        directions: [],
      };
      return {
        ...snapshot(),
        lastNs: fullEnd,
        viewStartNs: query.startNs ?? origin,
        viewEndNs: query.endNs ?? fullEnd,
        overview: {
          reference: { addresses: [], macs: [] },
          full: count,
          selected: count,
          scope: "full",
          partialHistory: Boolean(query.endNs),
          coverage: {},
          applications: [],
          fields: [],
          retainedStartNs: at(800_000_000),
          retainedEndNs: fullEnd,
          bins: [],
          background: [],
          navigation: [
            { startNs: origin, endNs: at(200_000_000), packets: "2" },
            ...(growing
              ? [{ startNs: at(1_200_000_000), endNs: fullEnd, packets: "3" }]
              : []),
          ],
        } as unknown as OverviewData,
      };
    });
    const r = render(<TimelinePanel {...p} initialMode="tracks" />);
    await waitFor(() => expect(r.getByText("部分原始报文仍保留")).toBeTruthy());
    const path = () =>
      r.container
        .querySelector(".timeline-whole-trace path")
        ?.getAttribute("d");
    const oldPath = path();
    const node = r.container.querySelector(".timeline-surface")!;
    vi.spyOn(node, "getBoundingClientRect").mockReturnValue({
      left: 0,
      width: 800,
    } as DOMRect);
    fireEvent(
      node,
      new WheelEvent("wheel", {
        bubbles: true,
        cancelable: true,
        deltaY: -120,
        ctrlKey: true,
      }),
    );
    await waitFor(() => expect(r.getByText("仅历史统计")).toBeTruthy());
    await waitFor(() => expect(r.getByText("边界按桶")).toBeTruthy());
    expect(r.getByRole("button", { name: "打开录制文件" })).toBeTruthy();
    const range = () =>
      r.getByLabelText("平移时间轴").getAttribute("aria-valuetext");
    const fixedRange = range();
    growing = true;
    r.rerender(
      <TimelinePanel
        {...p}
        info={{ ...info, revision: "2" }}
        initialMode="tracks"
      />,
    );
    await waitFor(() => expect(path()).not.toBe(oldPath));
    expect(range()).toBe(fixedRange);
    expect(mocks.request).toHaveBeenCalledWith(
      "overview",
      expect.objectContaining({ navigation: true, startNs: origin }),
    );
    expect(r.container.querySelector(".timeline-retained-mark")).toBeTruthy();
  });
  it("ANDs work area with the complete current filter", async () => {
    const p = props();
    p.info = {
      ...info,
      filter: {
        ...emptyFilter(),
        expression: 'ip.src == "2001:db8::1"',
        addresses: { ...emptyFilter().addresses, protocol: "TCP" },
      },
    };
    const r = render(<TimelinePanel {...p} />);
    await waitFor(() =>
      expect((r.getByText("[ 入点") as HTMLButtonElement).disabled).toBe(false),
    );
    fireEvent.keyDown(r.container.querySelector("section")!, { key: "b" });
    fireEvent.click(r.getByText("筛选选区"));
    expect(p.onFilter).toHaveBeenCalledWith(
      {
        ...p.info.filter,
        timeRange: { startNs: snapshot().firstNs, endNs: snapshot().lastNs },
      },
      context,
    );
  });
  it("serializes rapid seeks and retains only the latest pending target", async () => {
    const p = props();
    let resolve: (v: unknown) => void = () => {};
    mocks.request.mockImplementation((action) =>
      action === "overview"
        ? Promise.resolve(snapshot())
        : new Promise((r) => {
            resolve = r;
          }),
    );
    const r = render(<TimelinePanel {...p} />);
    await waitFor(() =>
      expect((r.getByLabelText("回放定位") as HTMLButtonElement).disabled).toBe(
        false,
      ),
    );
    const section = r.container.querySelector("section")!;
    fireEvent.keyDown(section, { key: "Home" });
    fireEvent.keyDown(section, { key: "End" });
    fireEvent.keyDown(section, { key: "Home" });
    expect(
      mocks.request.mock.calls.filter((call) => call[0] === "seekTraffic"),
    ).toHaveLength(1);
    await act(async () => resolve({ id: "1", index: 0 }));
    expect(
      mocks.request.mock.calls.filter((call) => call[0] === "seekTraffic"),
    ).toHaveLength(2);
    expect(
      mocks.request.mock.calls.filter((call) => call[0] === "seekTraffic")[1][1]
        .timestampNs,
    ).toBe(snapshot().firstNs);
    await act(async () => resolve({ id: "1", index: 0 }));
  });
  it("keeps locate in the selected interval and reports an empty result in the timeline", async () => {
    const p = props();
    mocks.request.mockImplementation(async (action) =>
      action === "overview" ? snapshot() : null,
    );
    const r = render(<TimelinePanel {...p} />);
    await waitFor(() =>
      expect((r.getByText("查看对应报文") as HTMLButtonElement).disabled).toBe(
        false,
      ),
    );
    fireEvent.keyDown(r.container.querySelector("section")!, { key: "n" });
    fireEvent.click(r.getByText("查看对应报文"));
    await waitFor(() =>
      expect(r.getByRole("status").textContent).toBe(
        "此范围内没有可定位的报文",
      ),
    );
    expect(mocks.request).toHaveBeenCalledWith(
      "seekTraffic",
      expect.objectContaining({
        range: { startNs: snapshot().firstNs, endNs: snapshot().firstNs },
      }),
    );
    expect(p.onSeek).not.toHaveBeenCalled();
    expect(p.onError).not.toHaveBeenCalled();
  });
  it("rejects a seek reply after switching sources", async () => {
    const p = props();
    let resolve: (v: unknown) => void = () => {};
    mocks.request.mockImplementation((action) =>
      action === "overview"
        ? Promise.resolve(snapshot())
        : new Promise((r) => {
            resolve = r;
          }),
    );
    const r = render(<TimelinePanel {...p} />);
    await waitFor(() =>
      expect((r.getByLabelText("回放定位") as HTMLButtonElement).disabled).toBe(
        false,
      ),
    );
    fireEvent.keyDown(r.container.querySelector("section")!, { key: "End" });
    r.rerender(
      <TimelinePanel
        {...p}
        info={{ ...info, context: { ...context, dataGeneration: "4" } }}
      />,
    );
    await act(async () => resolve({ id: "2", index: 1 }));
    expect(p.onSeek).not.toHaveBeenCalled();
  });
});
