import { afterEach, describe, it, expect, vi } from "vitest";
import { cleanup, fireEvent, render } from "@testing-library/react";
import {
  binRate,
  ApplicationPicker,
  OverviewSummary,
  TrafficPlot,
} from "./overview";
import type { OverviewBin, OverviewData } from "./types";

describe("traffic overview", () => {
  it("separates full-capture and time-range counts", () => {
    const data = {
      full: { packets: "50" },
      selected: {
        packets: "12",
        directions: [{ packets: "8" }, { packets: "4" }],
      },
      reference: { label: "", addresses: [], macs: [] },
    } as unknown as OverviewData;
    vi.stubGlobal(
      "ResizeObserver",
      class {
        observe() {}
        disconnect() {}
      },
    );
    const result = render(
      <OverviewSummary data={data} onReference={() => {}} />,
    );
    expect(
      result.container.querySelector(".overview-summary > span")?.textContent,
    ).toContain("50");
    expect(
      result.container.querySelector(".overview-window-count")?.textContent,
    ).toBe("当前范围 12");
    expect(
      result.container.querySelector(".overview-summary .down")?.textContent,
    ).toContain("4");
    result.unmount();
    vi.unstubAllGlobals();
  });
  it("uses original frame bytes and the observed bucket duration", () => {
    const bin = {
      durationNs: "500000000",
      counts: {
        packets: "2",
        originalBytes: "1000",
        capturedBytes: "128",
        directions: [],
      },
    } as unknown as OverviewBin;
    expect(binRate(bin, -1, "packets")).toBe(4);
    expect(binRate(bin, -1, "bits")).toBe(0.016);
    bin.durationNs = "0";
    expect(binRate(bin, -1, "bits")).toBeNull();
    expect(binRate(bin, -1, "count")).toBe(2);
  });
  it("previews a single app before applying to the packet table", () => {
    const data = {
      applications: [{ protocol: "dns", counts: { packets: "17" } }],
      coverage: { identified: "17", pending: "0", unindexed: "0" },
      scope: "full",
      fields: [],
    } as unknown as OverviewData;
    const onChange = vi.fn(),
      onApply = vi.fn();
    const view = render(
      <ApplicationPicker
        data={data}
        selection={null}
        onChange={onChange}
        onApply={onApply}
        open
        onClose={() => {}}
      />,
    );
    fireEvent.click(view.getByRole("button", { name: "仅选此项 DNS" }));
    expect(onChange).toHaveBeenCalledWith({ protocols: ["dns"] });
    expect(onApply).not.toHaveBeenCalled();
    fireEvent.click(view.getByRole("button", { name: "应用到报文列表" }));
    expect(onApply).toHaveBeenCalledOnce();
  });
});

describe("traffic chart rendering", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("draws discontinuous lines and shows the same bins on either side of the mirror", () => {
    vi.stubGlobal(
      "ResizeObserver",
      class {
        observe() {}
        disconnect() {}
      },
    );
    const ctx = {
      setTransform: vi.fn(),
      clearRect: vi.fn(),
      drawImage: vi.fn(),
      setLineDash: vi.fn(),
      beginPath: vi.fn(),
      stroke: vi.fn(),
      fill: vi.fn(),
      moveTo: vi.fn(),
      lineTo: vi.fn(),
      arc: vi.fn(),
      fillRect: vi.fn(),
    };
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(
      ctx as unknown as CanvasRenderingContext2D,
    );
    const count = { packets: "1", originalBytes: "80", capturedBytes: "80" };
    const bucket = (startNs: string, endNs: string, durationNs: string) =>
      ({
        startNs,
        endNs,
        durationNs,
        counts: { ...count, directions: [count, count] },
      }) as OverviewBin;
    const bins = [
      bucket("0", "1000000000", "1000000000"),
      bucket("2000000000", "3000000000", "1000000000"),
      bucket("4000000000", "4000000000", "0"),
    ];
    const data = {
      bins,
      background: bins,
      reference: { addresses: ["192.0.2.1"], macs: [] },
    } as unknown as OverviewData;
    const props = {
      data,
      start: "0",
      end: "4000000000",
      origin: "0",
      precision: 3,
      metric: "packets",
      directionView: "mirror",
      theme: "dark",
    } as const;
    const chart = render(<TrafficPlot {...props} style="line" />);
    expect(ctx.arc).toHaveBeenCalledTimes(6);
    ctx.arc.mockClear();
    chart.rerender(<TrafficPlot {...props} style="bars" />);
    const bars = ctx.fillRect.mock.calls;
    expect(bars).toHaveLength(6);
    expect(bars.slice(0, 2).every((b) => b[1] < 65)).toBe(true);
    expect(bars.slice(3, 5).every((b) => b[1] === 65)).toBe(true);
    expect(bars[0][3]).toBe(bars[3][3]);
    ctx.fillRect.mockClear();
    chart.rerender(<TrafficPlot {...props} style="bars" metric="count" />);
    expect(ctx.fillRect).toHaveBeenCalledTimes(6);
  });
});
