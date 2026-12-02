import { useEffect, useLayoutEffect, useRef } from "react";
import { useT } from "./i18n";
export interface MenuItem {
  label: string;
  run?: () => void;
  disabled?: boolean;
  tip?: string;
  separator?: boolean;
}
export function ContextMenu({
  x,
  y,
  items,
  onClose,
  trigger,
}: {
  x: number;
  y: number;
  items: MenuItem[];
  onClose: () => void;
  trigger?: HTMLElement;
}) {
  const t = useT(),
    ref = useRef<HTMLDivElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);
  useLayoutEffect(() => {
    const node = ref.current;
    if (!node) return;
    const focused = document.activeElement;
    if (focused instanceof HTMLElement && !node.contains(focused)) {
      previousFocus.current = focused;
    }
    node.style.left =
      Math.max(4, Math.min(x, innerWidth - node.offsetWidth - 4)) + "px";
    node.style.top =
      Math.max(4, Math.min(y, innerHeight - node.offsetHeight - 4)) + "px";
    (
      node.querySelector<HTMLButtonElement>("button:not(:disabled)") ?? node
    ).focus();
  }, [x, y, items]);
  useEffect(() => {
    const dismiss = (e: PointerEvent) => {
      const target = e.target as Node;
      if (!ref.current?.contains(target) && !trigger?.contains(target))
        onClose();
    };
    document.addEventListener("pointerdown", dismiss, true);
    return () => document.removeEventListener("pointerdown", dismiss, true);
  }, [onClose, trigger]);
  return (
    <div
      role="menu"
      tabIndex={-1}
      className="context-menu"
      ref={ref}
      style={{ left: x, top: y }}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          onClose();
          (trigger ?? previousFocus.current)?.focus();
          e.preventDefault();
          e.stopPropagation();
        }
        if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          const buttons = [
            ...ref.current!.querySelectorAll<HTMLButtonElement>(
              "button:not(:disabled)",
            ),
          ];
          const next =
            (buttons.indexOf(document.activeElement as HTMLButtonElement) +
              (e.key === "ArrowDown" ? 1 : -1) +
              buttons.length) %
            buttons.length;
          buttons[next]?.focus();
          e.preventDefault();
        }
      }}
    >
      {items.map((item, i) =>
        item.separator ? (
          <hr key={i} />
        ) : (
          <button
            key={i}
            role="menuitem"
            disabled={item.disabled}
            title={item.tip ? t(item.tip) : item.label}
            onClick={() => {
              onClose();
              (trigger ?? previousFocus.current)?.focus();
              item.run?.();
            }}
          >
            {item.label}
          </button>
        ),
      )}
    </div>
  );
}
