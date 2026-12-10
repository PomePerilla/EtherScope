import { afterEach, expect, it, vi } from "vitest";
import { chartScale, paintChart } from "./chart-frame";

afterEach(() => vi.restoreAllMocks());

it("keeps the display untouched if background drawing fails or the view is hidden", () => {
  const canvas = document.createElement("canvas");
  const scratch = document.createElement("canvas");
  const visible = { drawImage: vi.fn(), setTransform: vi.fn() };
  const buffer = { clearRect: vi.fn(), setTransform: vi.fn() };
  vi.spyOn(canvas, "getContext").mockReturnValue(
    visible as unknown as CanvasRenderingContext2D,
  );
  vi.spyOn(scratch, "getContext").mockReturnValue(
    buffer as unknown as CanvasRenderingContext2D,
  );
  const backing = { current: scratch };
  const size = { width: 440, height: 110 };
  const width = canvas.width;
  expect(() =>
    paintChart(canvas, backing, size, () => {
      throw new Error("draw interrupted");
    }),
  ).toThrow();
  paintChart(canvas, backing, { width: 0, height: 0 }, vi.fn());
  expect(canvas.width).toBe(width);
  expect(visible.drawImage).not.toHaveBeenCalled();
  paintChart(canvas, backing, size, () => {});
  expect(visible.drawImage).toHaveBeenCalledExactlyOnceWith(scratch, 0, 0);
  const resized = vi.spyOn(canvas, "width", "set");
  paintChart(canvas, backing, size, () => {});
  expect(resized).not.toHaveBeenCalled();
});

it("holds the scale across previews and brief dips, but grows for an actual spike", () => {
  const base = chartScale(21, undefined, 0, false);
  expect(chartScale(24, base, 20, false)).toEqual(base);
  const dipped = chartScale(1, base, 30, false);
  expect(dipped.value).toBe(base.value);
  expect(chartScale(1, dipped, 1210, false)).toEqual(dipped);
  expect(chartScale(1, dipped, 1250, true)).toEqual(base);
  expect(chartScale(1, dipped, 1250, false).value).toBeLessThan(base.value);
  expect(chartScale(70, dipped, 31, false)).toEqual({
    value: 100,
    shrinkAt: null,
  });
});
