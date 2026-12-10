import { memo, useEffect, useMemo, useRef, useState } from "react";
import type { BytePage, Field } from "./types";
import { useT } from "./i18n";
export type SelectedField = { id: string; field: Field };
export function Fields({
  fields,
  selected,
  onSelect,
  onMenu,
  title = "字段",
  reveal = "",
}: {
  fields: Field[];
  selected: SelectedField | null;
  onSelect: (f: SelectedField) => void;
  onMenu?: (e: React.MouseEvent, f: SelectedField) => void;
  title?: string;
  reveal?: string;
}) {
  const t = useT();
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!reveal || !selected) return;
    const frame = requestAnimationFrame(() => {
      const row = ref.current?.querySelector('[aria-selected="true"]');
      row?.scrollIntoView?.({ block: "nearest" });
    });
    return () => cancelAnimationFrame(frame);
  }, [reveal, selected?.id]);
  useEffect(() => {
    if (!reveal || !selected) return;
    setCollapsed(
      (old) =>
        new Set(
          [...old].filter(
            (id) => id !== selected.id && !selected.id.startsWith(id + "/"),
          ),
        ),
    );
  }, [reveal, selected?.id]);
  const render = (
    items: Field[],
    level: number,
    parent: string,
  ): React.ReactNode => {
    const occurrences = new Map<string, number>();
    return items.map((f) => {
      const base = `${f.key || f.name}:${f.offset}`,
        ordinal = occurrences.get(base) ?? 0;
      occurrences.set(base, ordinal + 1);
      const id = `${parent}/${base}:${ordinal}`;
      const choice = { id, field: f },
        open = !collapsed.has(id);
      return (
        <div key={id}>
          <div
            role="treeitem"
            aria-selected={selected?.id === id}
            aria-expanded={f.children.length ? open : undefined}
            tabIndex={selected?.id === id ? 0 : -1}
            className={"field-row " + (selected?.id === id ? "selected" : "")}
            style={{ paddingLeft: 6 + level * 14 }}
            onClick={(e) => {
              e.currentTarget.focus();
              onSelect(choice);
            }}
            onContextMenu={(e) => {
              e.preventDefault();
              onSelect(choice);
              onMenu?.(e, choice);
            }}
            onKeyDown={(e) => {
              if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
                e.preventDefault();
                const rect = e.currentTarget.getBoundingClientRect();
                onMenu?.(
                  {
                    preventDefault() {},
                    clientX: rect.left + 30,
                    clientY: rect.bottom,
                  } as React.MouseEvent,
                  choice,
                );
              }
            }}
            title={`${t(f.name)}: ${t(f.value)}`}
          >
            {f.children.length > 0 ? (
              <button
                className="tree-expander"
                tabIndex={-1}
                aria-label={open ? t("收起") : t("展开")}
                onClick={(e) => {
                  e.stopPropagation();
                  setCollapsed((old) => {
                    const v = new Set(old);
                    if (open) v.add(id);
                    else v.delete(id);
                    return v;
                  });
                }}
              >
                {f.children.length ? (open ? "▾" : "▸") : ""}
              </button>
            ) : (
              <span className="tree-expander" />
            )}
            <span>{t(f.name)}</span>
            <span className="field-value">{t(f.value)}</span>
          </div>
          {open && f.children.length > 0 && render(f.children, level + 1, id)}
        </div>
      );
    });
  };
  return (
    <div
      className="field-pane"
      onKeyDown={(e) => {
        if (
          e.ctrlKey &&
          e.key.toLowerCase() === "c" &&
          !getSelection()?.toString() &&
          selected
        ) {
          e.preventDefault();
          e.stopPropagation();
          void navigator.clipboard.writeText(selected.field.value);
        }
      }}
    >
      <div className="section-title field-title">
        <strong>{t(title)}</strong>
      </div>
      <div className="field-scroll" ref={ref} role="tree" tabIndex={0}>
        {fields.length ? (
          render(fields, 0, "")
        ) : (
          <div className="empty">{t("无字段")}</div>
        )}
      </div>
    </div>
  );
}
export function reconcileField(
  selected: SelectedField | null,
  fields: Field[],
): SelectedField | null {
  return selected ? findField(selected.id, fields) : null;
}
export function findField(
  idToFind: string,
  fields: Field[],
): SelectedField | null {
  const walk = (items: Field[], parent: string): SelectedField | null => {
    const seen = new Map<string, number>();
    for (const f of items) {
      const base = `${f.key || f.name}:${f.offset}`,
        ordinal = seen.get(base) ?? 0;
      seen.set(base, ordinal + 1);
      const id = `${parent}/${base}:${ordinal}`;
      if (idToFind === id) return { id, field: f };
      const child = walk(f.children, id);
      if (child) return child;
    }
    return null;
  };
  return walk(fields, "");
}
export const Hex = memo(
  function Hex({
    page,
    field,
    onPage,
    title = "原始字节",
    range,
    reveal = "",
  }: {
    page: BytePage | null;
    field: Field | null;
    onPage: (offset: number) => void;
    title?: string;
    range?: { offset: number; length: number };
    reveal?: string;
  }) {
    const t = useT();
    const scroll = useRef<HTMLDivElement>(null);
    const previous = useRef("");
    const signature = useMemo(
      () => (page ? `${page.id}:${page.offset}:${page.bytes.join(",")}` : ""),
      [page],
    );
    useEffect(() => {
      if (previous.current !== signature) {
        const selection = getSelection();
        if (
          selection?.anchorNode &&
          scroll.current?.contains(selection.anchorNode)
        )
          selection.removeAllRanges();
        previous.current = signature;
      }
    }, [signature]);
    const hitPage =
      page &&
      range &&
      range.offset >= page.offset &&
      range.offset < page.offset + page.bytes.length;
    useEffect(() => {
      if (reveal && hitPage && scroll.current) {
        scroll.current
          .querySelector(".highlight")
          ?.scrollIntoView?.({ block: "nearest" });
      }
    }, [reveal, page?.offset, page?.id]);
    const columns = useMemo(() => {
      if (!page) return { addresses: "", hex: "", ascii: "" };
      const addresses: string[] = [],
        hex: string[] = [],
        ascii: string[] = [];
      for (let i = 0; i < page.bytes.length; i += 16) {
        const row = page.bytes.slice(i, i + 16);
        addresses.push((page.offset + i).toString(16).padStart(6, "0"));
        hex.push(row.map((b) => b.toString(16).padStart(2, "0")).join(" "));
        ascii.push(
          row
            .map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : "."))
            .join(""),
        );
      }
      return {
        addresses: addresses.join("\n"),
        hex: hex.join("\n"),
        ascii: ascii.join("\n"),
      };
    }, [page]);
    // Each byte starts three characters after the previous byte, including line breaks.
    const charOffset = (offset: number) =>
      Math.min(
        columns.hex.length,
        Math.max(0, (offset - (page?.offset ?? 0)) * 3),
      );
    const marker = range ?? field;
    const low = marker ? charOffset(marker.offset) : columns.hex.length;
    const high = marker
      ? Math.max(
          low,
          Math.min(
            columns.hex.length,
            (marker.offset + marker.length - (page?.offset ?? 0)) * 3 - 1,
          ),
        )
      : low;
    return (
      <div className="bytes-pane">
        <div className="section-title">
          <strong>{t(title)}</strong>
          <span>
            {page?.total ?? 0} {t("字节")}
          </span>
          <span className="spacer" />
          {page && page.total > 4096 && (
            <div className="pagination">
              <button
                className="compact"
                title={t("上一页")}
                aria-label={t("上一页")}
                disabled={page.offset === 0}
                onClick={() => onPage(page.offset - 4096)}
              >
                ‹
              </button>
              <span>
                {page.offset + 1}–{Math.min(page.offset + 4096, page.total)} ·{" "}
                {page.offset / 4096 + 1}/{Math.ceil(page.total / 4096)}
              </span>
              <button
                className="compact"
                title={t("下一页")}
                aria-label={t("下一页")}
                disabled={page.offset + 4096 >= page.total}
                onClick={() => onPage(page.offset + 4096)}
              >
                ›
              </button>
            </div>
          )}
        </div>
        <div className="hex-scroll" ref={scroll} tabIndex={0}>
          {page ? (
            <div className="hex-row">
              <span className="hex-address">{columns.addresses}</span>
              <span className="hex-values">
                <span>{columns.hex.slice(0, low)}</span>
                {high > low && (
                  <span className="highlight">
                    {columns.hex.slice(low, high)}
                  </span>
                )}
                {high < columns.hex.length && (
                  <span>{columns.hex.slice(high)}</span>
                )}
              </span>
              <span className="ascii">{columns.ascii}</span>
            </div>
          ) : (
            <div className="empty">{t("无字节")}</div>
          )}
        </div>
      </div>
    );
  },
  (a, b) =>
    a.page?.context.sourceId === b.page?.context.sourceId &&
    a.page?.context.dataGeneration === b.page?.context.dataGeneration &&
    a.page?.context.analysisGeneration === b.page?.context.analysisGeneration &&
    a.onPage === b.onPage &&
    a.page?.id === b.page?.id &&
    a.page?.offset === b.page?.offset &&
    a.page?.total === b.page?.total &&
    a.field?.offset === b.field?.offset &&
    a.field?.length === b.field?.length &&
    a.range?.offset === b.range?.offset &&
    a.range?.length === b.range?.length &&
    a.reveal === b.reveal &&
    a.title === b.title &&
    a.page?.bytes.length === b.page?.bytes.length &&
    a.page?.bytes.every((v, i) => v === b.page?.bytes[i]) === true,
);
export function Splitter({
  vertical = false,
  onChange,
}: {
  vertical?: boolean;
  onChange: (delta: number) => void;
}) {
  return (
    <div
      role="separator"
      aria-orientation={vertical ? "vertical" : "horizontal"}
      className={"splitter " + (vertical ? "vertical" : "horizontal")}
      onPointerDown={(e) => {
        e.preventDefault();
        const node = e.currentTarget;
        node.setPointerCapture(e.pointerId);
        let last = vertical ? e.clientX : e.clientY;
        const move = (event: PointerEvent) => {
          const value = vertical ? event.clientX : event.clientY;
          onChange(value - last);
          last = value;
        };
        const up = () => {
          node.removeEventListener("pointermove", move);
          node.removeEventListener("pointerup", up);
        };
        node.addEventListener("pointermove", move);
        node.addEventListener("pointerup", up);
      }}
    />
  );
}
