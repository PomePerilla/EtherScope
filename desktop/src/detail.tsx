import { memo, useEffect, useMemo, useRef, useState } from "react";
import type { BytePage, Field } from "./types";
import { useT } from "./i18n";
import { Icon } from "./icons";
const explanations: Record<string, string> = {
  "eth.src": "发送此以太网帧的链路地址。",
  "eth.dst": "接收此以太网帧的链路地址。",
  "eth.type": "指示后续负载的协议或帧长度。",
  "vlan.id": "标识此帧所属的虚拟局域网。",
  "ip.src": "发送 IPv4 数据报的地址。",
  "ip.dst": "接收 IPv4 数据报的地址。",
  "ip.ttl": "数据报剩余的路由跳数，每经过路由器递减。",
  "ip.len": "IPv4 首部和负载的总字节数。",
  "ip.checksum": "用于校验 IPv4 首部。",
  "ipv6.src": "发送 IPv6 数据报的地址。",
  "ipv6.dst": "接收 IPv6 数据报的地址。",
  "ipv6.hlim": "IPv6 数据报剩余的路由跳数。",
  "ipv6.plen": "IPv6 固定首部之后的字节数。",
  "tcp.srcport": "发送端 TCP 应用端口。",
  "tcp.dstport": "接收端 TCP 应用端口。",
  "udp.srcport": "发送端 UDP 应用端口。",
  "udp.dstport": "接收端 UDP 应用端口。",
  "tcp.seq": "此 TCP 段的绝对序列号。",
  "tcp.ack": "接收端期望的下一个绝对序列号。",
  "tcp.window": "TCP 首部中的原始接收窗口值，单位为字节。",
  "tcp.flags": "此 TCP 段的连接控制标志。",
  "tcp.len": "此 TCP 段的负载字节数。",
  "udp.len": "UDP 首部和负载的总字节数。",
  "tcp.checksum": "校验 TCP 首部、负载及 IP 伪首部。",
  "udp.checksum": "校验 UDP 首部、负载及 IP 伪首部。",
  "icmp.type":
    "标识 ICMP 消息种类：0 回显应答、3 目的不可达、8 回显请求、11 超时。",
  "icmp.code": "进一步区分此 ICMP 类型的具体原因。",
  "icmpv6.type": "标识 ICMPv6 消息种类。",
  "icmpv6.code": "进一步区分此 ICMPv6 类型的具体原因。",
  "dns.qry.name": "DNS 查询的域名。",
  "http.host": "HTTP 请求指定的目标主机。",
  "tls.sni": "TLS ClientHello 指定的服务器名称。",
};
const en: Record<string, string> = {
  "eth.src": "The link address sending this Ethernet frame.",
  "eth.dst": "The link address receiving this Ethernet frame.",
  "eth.type": "Identifies the next protocol or the frame length.",
  "vlan.id": "Identifies the virtual LAN carrying this frame.",
  "ip.src": "The sender of this IPv4 datagram.",
  "ip.dst": "The recipient of this IPv4 datagram.",
  "ip.ttl": "Remaining router hops, decremented by each router.",
  "ip.len": "Total IPv4 header and payload length in bytes.",
  "ip.checksum": "Verifies the IPv4 header.",
  "ipv6.src": "The sender of this IPv6 datagram.",
  "ipv6.dst": "The recipient of this IPv6 datagram.",
  "ipv6.hlim": "Remaining IPv6 router hops.",
  "ipv6.plen": "Bytes following the fixed IPv6 header.",
  "tcp.srcport": "The sending TCP application port.",
  "tcp.dstport": "The receiving TCP application port.",
  "udp.srcport": "The sending UDP application port.",
  "udp.dstport": "The receiving UDP application port.",
  "tcp.seq": "The absolute sequence number of this TCP segment.",
  "tcp.ack": "The next absolute sequence number expected by the receiver.",
  "tcp.window": "The raw TCP receive window, in bytes.",
  "tcp.flags": "Connection control flags in this TCP segment.",
  "tcp.len": "TCP payload length in bytes.",
  "udp.len": "Total UDP header and payload length in bytes.",
  "tcp.checksum": "Verifies the TCP header, payload and IP pseudo-header.",
  "udp.checksum": "Verifies the UDP header, payload and IP pseudo-header.",
  "icmp.type":
    "ICMP type: 0 echo reply, 3 destination unreachable, 8 echo request, 11 time exceeded.",
  "icmp.code": "The specific reason within this ICMP type.",
  "icmpv6.type": "Identifies the ICMPv6 message type.",
  "icmpv6.code": "The specific reason within this ICMPv6 type.",
  "dns.qry.name": "The domain name requested by DNS.",
  "http.host": "The target host requested by HTTP.",
  "tls.sni": "The server name specified in TLS ClientHello.",
};
const tw: Record<string, string> = {
  "eth.src": "傳送此乙太網路框架的鏈路位址。",
  "eth.dst": "接收此乙太網路框架的鏈路位址。",
  "eth.type": "指出後續負載的通訊協定或框架長度。",
  "vlan.id": "標識此框架所屬的虛擬區域網路。",
  "ip.src": "傳送 IPv4 資料報的位址。",
  "ip.dst": "接收 IPv4 資料報的位址。",
  "ip.ttl": "資料報剩餘的路由跳數，每經過路由器遞減。",
  "ip.len": "IPv4 標頭與負載的總位元組數。",
  "ip.checksum": "用於校驗 IPv4 標頭。",
  "ipv6.src": "傳送 IPv6 資料報的位址。",
  "ipv6.dst": "接收 IPv6 資料報的位址。",
  "ipv6.hlim": "IPv6 資料報剩餘的路由跳數。",
  "ipv6.plen": "IPv6 固定標頭之後的位元組數。",
  "tcp.srcport": "傳送端 TCP 應用程式連接埠。",
  "tcp.dstport": "接收端 TCP 應用程式連接埠。",
  "udp.srcport": "傳送端 UDP 應用程式連接埠。",
  "udp.dstport": "接收端 UDP 應用程式連接埠。",
  "tcp.seq": "此 TCP 區段的絕對序列號。",
  "tcp.ack": "接收端預期的下一個絕對序列號。",
  "tcp.window": "TCP 標頭中的原始接收視窗值，單位為位元組。",
  "tcp.flags": "此 TCP 區段的連線控制旗標。",
  "tcp.len": "此 TCP 區段的負載位元組數。",
  "udp.len": "UDP 標頭與負載的總位元組數。",
  "tcp.checksum": "校驗 TCP 標頭、負載及 IP 虛擬標頭。",
  "udp.checksum": "校驗 UDP 標頭、負載及 IP 虛擬標頭。",
  "icmp.type": "ICMP 類型：0 回應、3 目的地無法到達、8 要求回應、11 逾時。",
  "icmp.code": "進一步區分此 ICMP 類型的具體原因。",
  "icmpv6.type": "標識 ICMPv6 訊息類型。",
  "icmpv6.code": "進一步區分此 ICMPv6 類型的具體原因。",
  "dns.qry.name": "DNS 查詢的網域名稱。",
  "http.host": "HTTP 要求指定的目標主機。",
  "tls.sni": "TLS ClientHello 指定的伺服器名稱。",
};
import { useContext } from "react";
import { LanguageContext } from "./i18n";
export type SelectedField = { id: string; field: Field };
export function Fields({
  fields,
  selected,
  onSelect,
  onMenu,
  help,
  setHelp,
  title = "字段",
  suffix = "",
}: {
  fields: Field[];
  selected: SelectedField | null;
  onSelect: (f: SelectedField) => void;
  onMenu?: (e: React.MouseEvent, f: SelectedField) => void;
  help: boolean;
  setHelp: (v: boolean) => void;
  title?: string;
  suffix?: string;
}) {
  const t = useT(),
    language = useContext(LanguageContext);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const ref = useRef<HTMLDivElement>(null);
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
  const f = selected?.field,
    description = f
      ? (language === "en" ? en : language === "zh-TW" ? tw : explanations)[
          f.key
        ]
      : undefined;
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
      <div className="section-title">
        <strong>{t(title)}</strong>
        <span>{suffix}</span>
        <span className="spacer" />
        <button
          className="compact"
          onClick={() => setHelp(!help)}
          aria-expanded={help}
        >
          <Icon name="help" />
          {t("字段说明")}
        </button>
      </div>
      {help && (
        <div className="help" tabIndex={0}>
          {f ? (
            <>
              {description && <span>{description} </span>}
              <strong>{t(f.name)}</strong>：{t(f.value)}
              <div className="muted">
                {t("范围")} {f.offset}–{f.offset + f.length} · {f.length}{" "}
                {t("字节")}
              </div>
            </>
          ) : (
            t("选择字段查看用途和当前值。")
          )}
        </div>
      )}
      <div className="field-scroll" ref={ref} role="tree" tabIndex={0}>
        {fields.length ? (
          render(fields, 0, "")
        ) : (
          <div className="empty">{t("选择数据包查看字段")}</div>
        )}
      </div>
    </div>
  );
}
export function reconcileField(
  selected: SelectedField | null,
  fields: Field[],
): SelectedField | null {
  if (!selected) return null;
  const walk = (items: Field[], parent: string): SelectedField | null => {
    const seen = new Map<string, number>();
    for (const f of items) {
      const base = `${f.key || f.name}:${f.offset}`,
        ordinal = seen.get(base) ?? 0;
      seen.set(base, ordinal + 1);
      const id = `${parent}/${base}:${ordinal}`;
      if (selected.id === id) return { id, field: f };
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
  }: {
    page: BytePage | null;
    field: Field | null;
    onPage: (offset: number) => void;
    title?: string;
  }) {
    const t = useT();
    const scroll = useRef<HTMLDivElement>(null);
    const previous = useRef("");
    const signature = useMemo(
      () => page ? `${page.id}:${page.offset}:${page.bytes.join(",")}` : "",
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
    const low = field ? charOffset(field.offset) : columns.hex.length;
    const high = field
      ? Math.max(
          low,
          Math.min(
            columns.hex.length,
            (field.offset + field.length - (page?.offset ?? 0)) * 3 - 1,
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
            <div className="empty">{t("选择数据包查看原始字节")}</div>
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
