import { afterEach, describe, it, expect } from "vitest";
import { render, fireEvent, cleanup } from "@testing-library/react";
import { Fields, Hex, reconcileField } from "./detail";
import type { Field, BytePage } from "./types";
afterEach(cleanup);
const f = (key: string, offset: number, value = "x"): Field => ({
  key,
  name: key,
  value,
  offset,
  length: 2,
  children: [],
});
const page = (length: number, offset = 0): BytePage => ({
  id: "1",
  context: { sourceId: 1, dataGeneration: "1", analysisGeneration: "1" },
  offset,
  total: length,
  bytes: [65, 66, 67],
});
describe("read state", () => {
  it("keeps selection across value changes and reorder, and clears removed fields", () => {
    const previous = {
      id: "/http.host:10:0",
      field: f("http.host", 10, "old"),
    };
    const next = reconcileField(previous, [
      f("other", 0),
      f("http.host", 10, "new"),
    ]);
    expect(next?.field.value).toBe("new");
    expect(reconcileField(previous, [f("other", 10)])).toBeNull();
  });
  it("distinguishes repeated fields at the same position", () => {
    const previous = { id: "/dns.qry.name:10:1", field: f("dns.qry.name", 10) };
    const next = reconcileField(previous, [
      f("dns.qry.name", 10, "first"),
      f("dns.qry.name", 10, "second"),
    ]);
    expect(next?.field.value).toBe("second");
  });
  it("hides single-page navigation and clamps button availability at both ends", () => {
    const onPage = (offset: number) => {};
    const r = render(<Hex page={page(4096)} field={null} onPage={onPage} />);
    expect(r.queryByLabelText("上一页")).toBeNull();
    r.rerender(<Hex page={page(8193)} field={null} onPage={onPage} />);
    expect((r.getByLabelText("上一页") as HTMLButtonElement).disabled).toBe(
      true,
    );
    expect((r.getByLabelText("下一页") as HTMLButtonElement).disabled).toBe(
      false,
    );
    r.rerender(<Hex page={page(8193, 8192)} field={null} onPage={onPage} />);
    expect((r.getByLabelText("下一页") as HTMLButtonElement).disabled).toBe(
      true,
    );
  });
  it("keeps text nodes and text selection for an unchanged byte page", () => {
    const callback = () => {};
    const p = page(3);
    const r = render(<Hex page={p} field={null} onPage={callback} />);
    const node = r.container.querySelector(".hex-values span")!.firstChild!;
    const range = document.createRange();
    range.setStart(node, 0);
    range.setEnd(node, 2);
    window.getSelection()!.addRange(range);
    r.rerender(
      <Hex
        page={{ ...p, bytes: [...p.bytes] }}
        field={null}
        onPage={callback}
      />,
    );
    expect(r.container.querySelector(".hex-values span")!.firstChild).toBe(
      node,
    );
    expect(window.getSelection()!.toString()).toBe("41");
  });
  it("retains expansion when fields update with stable keys", () => {
    const parent = { ...f("parent", 0), children: [f("child", 1)] };
    const onSelect = () => {},
      setHelp = () => {};
    const r = render(
      <Fields
        fields={[parent]}
        selected={null}
        onSelect={onSelect}
        help={false}
        setHelp={setHelp}
      />,
    );
    fireEvent.click(r.getByLabelText("收起"));
    r.rerender(
      <Fields
        fields={[{ ...parent, value: "updated" }]}
        selected={null}
        onSelect={onSelect}
        help={false}
        setHelp={setHelp}
      />,
    );
    expect(r.queryByText("child")).toBeNull();
  });
});
