import { useEffect, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { request } from "./api";
import {
  Fields,
  Hex,
  Splitter,
  reconcileField,
  type SelectedField,
} from "./detail";
import {
  bindingKey,
  contextKey,
  type AnalysisInfo,
  type Binding,
  type BytePage,
  type StreamPage,
  type Conversation,
  type Field,
  type MessageDetails,
  type PanelKind,
  type ViewInfo,
  type DockMode,
} from "./types";
import { useT } from "./i18n";
import { Icon } from "./icons";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { panelReaders, TABLE_ROW_HEIGHT } from "./presentation";
const statusLabels = {
  pending: "待分析",
  complete: "完成",
  incomplete: "未完整",
  limited: "资源受限",
  missing_keys: "缺少密钥",
  unsupported: "不支持",
  authentication_failed: "认证失败",
};
const streamStateLabels = {
  unselected: "选择 TCP 会话",
  pending: "正在重组 TCP 流",
  ready: "正在读取流字节",
  unavailable: "会话已不在缓存中",
  stale: "分析来源已变更",
  failed: "TCP 流重组失败",
} as const;
const tcpStateLabels: Record<string, string> = {
  midstream: "捕获中途",
  handshake: "握手中",
  established: "已建立",
  closing: "关闭中",
  closed: "已关闭",
  reset: "已重置",
};
export interface AnalysisProps {
  kind: PanelKind;
  mainInfo: ViewInfo | null;
  onLocate: (binding: Binding, id: string) => void;
  onCurrent: (kind: PanelKind) => Promise<void>;
  onMode: (kind: PanelKind, mode: DockMode) => void;
  floating?: boolean;
  onError: (e: unknown) => void;
  onMenu?: (
    e: React.MouseEvent,
    field: SelectedField,
    binding: Binding,
    message: string,
  ) => void;
}
export function AnalysisPanel({
  kind,
  mainInfo,
  onLocate,
  onCurrent,
  onMode,
  floating,
  onError,
  onMenu,
}: AnalysisProps) {
  const t = useT();
  const [info, setInfo] = useState<AnalysisInfo | null>(null),
    [selected, setSelected] = useState<string | null>(null),
    [message, setMessage] = useState<MessageDetails | null>(null),
    [bytes, setBytes] = useState<BytePage | null>(null),
    [field, setField] = useState<SelectedField | null>(null),
    [notice, setNotice] = useState(""),
    [packet, setPacket] = useState(""),
    [tab, setTab] = useState("messages"),
    [ratio, setRatio] = useState(0.35),
    [sessions, setSessions] = useState<Conversation[]>([]),
    [sort, setSort] = useState({ column: "id", descending: false }),
    [direction, setDirection] = useState(0);
  const [pendingSession, setPendingSession] = useState<string | null>(null);
  const [stream, setStream] = useState<{
    key: string;
    result: StreamPage;
  } | null>(null);
  const [streamPageRequest, requestStreamPage] = useState(0);
  const [streamReadError, setStreamReadError] = useState("");
  const queuedSession = useRef<Binding | null>(null);
  const selectingSession = useRef(false);
  const selectionMounted = useRef(true);
  const streamRequest = useRef(0);
  useEffect(() => {
    selectionMounted.current = true;
    return () => {
      selectionMounted.current = false;
      queuedSession.current = null;
      rebindRevision.current++;
    };
  }, []);
  const container = useRef<HTMLDivElement>(null),
    scroll = useRef<HTMLDivElement>(null),
    read = useRef({
      binding: "",
      initialized: false,
      selected: null as string | null,
      page: 0,
      field: null as SelectedField | null,
      restoring: false,
      packetMessage: "",
    }),
    requests = useRef(0),
    rebindRevision = useRef(0),
    rebinding = useRef(false),
    scrollPositions = useRef(new Map<string, number>()),
    fieldsRef = useRef<Field[]>([]);
  const binding = info?.binding,
    key = binding ? bindingKey(binding) : "";
  const [restored, setRestored] = useState(0);
  const streamKey = key + ":" + direction;
  const streamResult =
    stream?.key === streamKey && !pendingSession ? stream.result : null;
  const streamState = pendingSession
    ? "pending"
    : (info?.streamAvailability.state ?? "unselected");
  const viewStreamPage =
    streamState === "ready" ? (streamResult?.page ?? null) : null;
  useEffect(() => {
    if (!floating) return;
    const listener = listen<string>("restore-presentation", (event) => {
      if (event.payload !== kind) return;
      read.current.binding = "";
      setRestored((value) => value + 1);
    });
    return () => {
      void listener.then((unlisten) => unlisten());
    };
  }, [floating, kind]);
  const snapshot = useRef<Record<string, unknown>>({});
  snapshot.current = {
    initialized: read.current.initialized,
    selected,
    page: read.current.page,
    field,

    packet,
    tab,
    ratio,
    sort,
    direction,
  };
  useEffect(() => {
    if (!binding) return;
    const save = async () => {
      if (
        read.current.restoring ||
        (floating && !(await getCurrentWindow().isVisible()))
      )
        return;
      await invoke<void>("save_view_state", {
        kind,
        binding,
        value: {
          ...snapshot.current,
          scrolls: [
            ...(container.current?.querySelectorAll<HTMLElement>(
              ".message-list,.field-scroll,.hex-scroll,.session-scroll",
            ) ?? []),
          ].map((n) => n.scrollTop),
        },
      });
    };
    panelReaders.set(kind, save);
    return () => {
      void save().catch(() => {});
      if (panelReaders.get(kind) === save) panelReaders.delete(kind);
    };
  }, [kind, key]);
  useEffect(() => {
    const timer = setTimeout(() => {
      void panelReaders
        .get(kind)?.()
        .catch(() => {});
    }, 150);
    return () => clearTimeout(timer);
  }, [
    selected,
    field,
    packet,
    tab,
    ratio,
    sort,
    direction,
    bytes?.offset,
    viewStreamPage?.offset,
  ]);
  const restoreScroll = useRef<number[] | null>(null);
  useEffect(() => {
    if ((tab === "bytes" ? viewStreamPage : message) && restoreScroll.current) {
      const values = restoreScroll.current;
      restoreScroll.current = null;
      requestAnimationFrame(() =>
        container.current
          ?.querySelectorAll<HTMLElement>(
            ".message-list,.field-scroll,.hex-scroll,.session-scroll",
          )
          .forEach((n, i) => {
            n.scrollTop = values[i] ?? 0;
          }),
      );
    }
  }, [message, tab, viewStreamPage?.offset]);
  const list = useVirtualizer({
    count: info?.messageTotal ?? 0,
    getScrollElement: () => scroll.current,
    estimateSize: () => TABLE_ROW_HEIGHT,
    overscan: 6,
  });
  const pageOptions = useRef({ offset: 0, count: 64, selected, events: false });
  const visibleMessages = list.getVirtualItems();
  const offset = Math.floor((visibleMessages[0]?.index ?? 0) / 32) * 32;
  pageOptions.current = {
    offset,
    count: Math.max(
      64,
      (visibleMessages.at(-1)?.index ?? offset) - offset + 33,
    ),
    selected,
    events: tab === "events",
  };
  useEffect(() => {
    let mounted = true,
      busy = false;
    const update = async () => {
      if (busy || rebinding.current) return;
      busy = true;
      const revision = rebindRevision.current;
      try {
        if (floating && !(await getCurrentWindow().isVisible())) return;
        const next = await invoke<AnalysisInfo>("analysis_view", {
          panel: kind,
          ...pageOptions.current,
        });
        if (!mounted || revision !== rebindRevision.current) return;
        setInfo((old) =>
          old?.revision === next.revision &&
          JSON.stringify(old) === JSON.stringify(next)
            ? old
            : next,
        );
        if (kind === "tcp" && next.valid) {
          const rows = await request<Conversation[]>("conversations", {
            context: next.binding.context,
          });
          if (mounted && revision === rebindRevision.current) setSessions(rows);
        }
      } catch (e) {
        if (mounted) setNotice(String(e));
      } finally {
        busy = false;
      }
    };
    void update();
    const timer = setInterval(update, 250);
    return () => {
      mounted = false;
      clearInterval(timer);
    };
  }, [kind]);
  useEffect(() => {
    if (!info) return;
    const state = read.current;
    if (state.binding !== key) {
      state.binding = key;
      state.initialized = false;
      state.selected = null;
      state.field = null;
      state.page = 0;
      setSelected(null);
      setMessage(null);
      setBytes(null);
      setField(null);
      setNotice("");

      requests.current++;
      scrollPositions.current.clear();
      state.restoring = true;
      void invoke<Record<string, any> | null>("read_view_state", {
        kind,
        binding: info.binding,
      })
        .then((saved) => {
          if (read.current.binding !== key) return;
          if (saved) {
            state.initialized = Boolean(saved.initialized);
            state.selected = saved.selected ?? null;
            state.page = Number(saved.page ?? 0);
            state.field = saved.field ?? null;
            setSelected(state.selected);
            setField(state.field);

            setPacket(saved.packet ?? "");
            state.packetMessage = saved.selected ?? "";
            setTab(saved.tab ?? "messages");
            setRatio(saved.ratio ?? 0.35);
            setSort(saved.sort ?? { column: "id", descending: false });
            setDirection(saved.direction ?? 0);
            restoreScroll.current = saved.scrolls ?? null;
          }
        })
        .catch(onError)
        .finally(() => {
          if (read.current.binding === key) {
            state.restoring = false;
            setRestored((v) => v + 1);
          }
        });
    }
    if (state.restoring) return;
    if (!info.valid) {
      setMessage(null);
      setBytes(null);
      setField(null);
      setNotice("来源已重置");
      return;
    }
    if (!state.initialized && info.firstKey) {
      state.initialized = true;
      state.selected = info.firstKey;
      setSelected(state.selected);
    } else if (
      state.selected &&
      info.requestedSelection === state.selected &&
      !info.messages.some((row) => row.key === state.selected)
    ) {
      state.selected = null;
      setSelected(null);
      setMessage(null);
      setBytes(null);
      setField(null);
      setNotice("所选消息已失效");
      requests.current++;
    }
  }, [key, info?.revision, info?.valid, info?.requestedSelection, restored]);
  const fetchMessage = async (
    offset: number,
    selectField?: SelectedField | null,
  ) => {
    if (!binding || !selected) return;
    const number = ++requests.current;
    const target = selected;
    try {
      const [m, page] = await Promise.all([
        request<MessageDetails>("message", { binding, key: target }),
        request<BytePage>("messageBytes", { binding, key: target, offset }),
      ]);
      if (number !== requests.current) return;
      const fields: Field[] = m.fields.map((f) => ({
        ...f,
        value: String(f.value),
        offset: Math.max(0, f.offset - m.offset),
        children: [],
      }));
      fieldsRef.current = fields;
      const next = reconcileField(
        selectField === undefined ? read.current.field : selectField,
        fields,
      );
      read.current.field = next;
      read.current.page = page.offset;
      setField(next);
      setMessage(m);
      setBytes((old) =>
        old &&
        old.id === page.id &&
        old.offset === page.offset &&
        old.total === page.total &&
        contextKey(old.context) === contextKey(page.context) &&
        old.bytes.length === page.bytes.length &&
        old.bytes.every((byte, i) => byte === page.bytes[i])
          ? old
          : page,
      );
      const firstForMessage = read.current.packetMessage !== target;
      setPacket((old) =>
        info?.messages
          .find((x) => x.key === target)
          ?.availablePacketIds.includes(old)
          ? old
          : firstForMessage
            ? (info?.messages.find((x) => x.key === target)
                ?.availablePacketIds[0] ?? "")
            : "",
      );
      read.current.packetMessage = target;
    } catch (e) {
      if (number === requests.current) {
        setMessage(null);
        setBytes(null);
        setField(null);
        setNotice(String(e));
      }
    }
  };
  useEffect(() => {
    if (!info?.valid || !selected) return;
    void fetchMessage(read.current.page);
  }, [key, selected, info?.revision]);
  const chooseMessage = (id: string) => {
    if (read.current.selected === id) return;
    read.current.selected = id;
    read.current.page = 0;
    read.current.field = null;
    setField(null);
    setSelected(id);
    setNotice("");
  };
  const selectField = (v: SelectedField) => {
    read.current.field = v;
    setField(v);
    if (
      bytes &&
      v.field.length &&
      Math.floor(v.field.offset / 4096) !== bytes.offset / 4096
    ) {
      void fetchMessage(v.field.offset, v);
    }
  };
  const analyzeCurrent = async () => {
    if (rebinding.current) return;
    rebinding.current = true;
    rebindRevision.current++;
    requests.current++;
    streamRequest.current++;
    setStream(null);
    setStreamReadError("");
    setInfo(null);
    setSessions([]);
    setNotice("");
    try {
      await onCurrent(kind);
    } finally {
      rebinding.current = false;
    }
  };
  const selectSession = async (id: string) => {
    if (!binding || (rebinding.current && !selectingSession.current)) return;
    queuedSession.current = {
      context: binding.context,
      conversationId: id,
      packetId: null,
    };
    rebindRevision.current++;
    streamRequest.current++;
    requests.current++;
    setPendingSession(id);
    setStream(null);
    setStreamReadError("");
    setNotice("");
    if (selectingSession.current) return;

    selectingSession.current = true;
    rebinding.current = true;
    try {
      while (selectionMounted.current && queuedSession.current) {
        const target = queuedSession.current;
        const revision = rebindRevision.current;
        queuedSession.current = null;
        try {
          await request("bind", { panel: kind, binding: target });
          if (!selectionMounted.current || revision !== rebindRevision.current)
            continue;
          const next = await invoke<AnalysisInfo>("analysis_view", {
            panel: kind,
            ...pageOptions.current,
          });
          if (selectionMounted.current && revision === rebindRevision.current)
            setInfo(next);
        } catch (error) {
          if (selectionMounted.current && revision === rebindRevision.current)
            setNotice(String(error));
        }
      }
    } finally {
      selectingSession.current = false;
      rebinding.current = false;
      if (selectionMounted.current) setPendingSession(null);
    }
  };
  const actualFields = message ? fieldsRef.current : [];
  const sorted = [...sessions].sort((a, b) => {
    const column = sort.column as keyof Conversation;
    const x = a[column],
      y = b[column];
    const n = ["id", "packets", "bytes", "payload"].includes(column)
      ? BigInt(String(x ?? 0)) < BigInt(String(y ?? 0))
        ? -1
        : BigInt(String(x ?? 0)) > BigInt(String(y ?? 0))
          ? 1
          : 0
      : String(x).localeCompare(String(y));
    return sort.descending ? -n : n;
  });
  const sessionScroll = useRef<HTMLDivElement>(null);
  const sessionVirtual = useVirtualizer({
    count: sorted.length,
    getScrollElement: () => sessionScroll.current,
    estimateSize: () => TABLE_ROW_HEIGHT,
    overscan: 6,
    getItemKey: (i) => sorted[i].id,
  });
  useEffect(() => {
    if (
      kind !== "tcp" ||
      tab !== "bytes" ||
      !binding ||
      pendingSession ||
      streamState !== "ready" ||
      read.current.restoring
    )
      return;
    const sequence = ++streamRequest.current;
    let active = true;
    setStreamReadError("");
    void request<StreamPage>("streamBytes", {
      binding,
      direction,
      offset: read.current.page,
    })
      .then((result) => {
        if (!active || sequence !== streamRequest.current) return;
        if (result.page) read.current.page = result.page.offset;
        setStream((previous) => {
          const before = previous?.result.page;
          const next = result.page;
          return previous?.key === streamKey &&
            result.availability.state === "ready" &&
            before &&
            next &&
            before.offset === next.offset &&
            before.total === next.total &&
            before.bytes.length === next.bytes.length &&
            before.bytes.every((byte, i) => byte === next.bytes[i])
            ? previous
            : { key: streamKey, result };
        });
      })
      .catch((error) => {
        if (active && sequence === streamRequest.current)
          setStreamReadError(String(error));
      });
    return () => {
      active = false;
    };
  }, [
    kind,
    tab,
    streamKey,
    streamState,
    info?.streamAvailability.revision,
    streamPageRequest,
    pendingSession,
    restored,
  ]);
  const row = info?.messages.find((m) => m.key === selected);
  const packets = row?.availablePacketIds ?? [];
  return (
    <div
      className={"analysis-panel " + (kind === "tcp" ? "tcp-panel" : "")}
      ref={container}
      data-analysis={kind}
    >
      <div className="analysis-source">
        <span className="source" title={info?.sourceName || ""}>
          {info?.sourceName || t("来源")}
        </span>
        {binding?.conversationId && (
          <span className="identity">
            {t("会话号")} #{binding.conversationId}
          </span>
        )}
        {binding?.packetId && (
          <span className="identity">
            {t("包号")} #{binding.packetId}
          </span>
        )}
        <button className="compact" onClick={() => void analyzeCurrent()}>
          {t(kind === "tcp" ? "分析当前来源" : "分析当前报文")}
        </button>
        {floating && (
          <button
            className="compact"
            title={t("在会话页打开")}
            onClick={() => onMode(kind, "right")}
          >
            <Icon name="dock" />
            {t("在会话页打开")}
          </button>
        )}
      </div>
      {info && (
        <div className={"analysis-status " + info.status}>
          <span className="status-dot" aria-hidden="true" />
          {t(info.running ? "分析中" : statusLabels[info.status])}
          {info.error && (
            <span className="analysis-error" title={t(info.error)}>
              {t(info.error)}
            </span>
          )}
          {info.valid && !info.canLocate && <span>{t("来源不同")}</span>}
        </div>
      )}
      {notice && (
        <div className="panel-notice" role="status">
          {t(notice)}
        </div>
      )}
      {kind === "tcp" && (
        <div className="sessions">
          <div className="session-header">
            {["id", "a", "b", "packets", "bytes", "state"].map((s, i) => (
              <button
                className="compact"
                key={s}
                onClick={() =>
                  setSort({
                    column: s,
                    descending: sort.column === s ? !sort.descending : true,
                  })
                }
              >
                {t(["会话号", "源地址", "目的地址", "包数", "字节", "状态"][i])}
                {sort.column === s ? (sort.descending ? " ↓" : " ↑") : ""}
              </button>
            ))}
          </div>
          <div className="session-scroll" ref={sessionScroll}>
            <div
              style={{
                height: sessionVirtual.getTotalSize(),
                position: "relative",
                minWidth: 510,
              }}
            >
              {sessionVirtual.getVirtualItems().map((v) => {
                const s = sorted[v.index];
                return (
                  <div
                    role="row"
                    tabIndex={0}
                    className={
                      "session-row " +
                      (s.id === (pendingSession ?? binding?.conversationId)
                        ? "selected"
                        : "")
                    }
                    key={s.id}
                    data-session={s.id}
                    style={{
                      position: "absolute",
                      left: 0,
                      right: 0,
                      transform: `translateY(${v.start}px)`,
                    }}
                    onClick={() => void selectSession(s.id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void selectSession(s.id);
                    }}
                  >
                    <span>{s.id}</span>
                    <span title={`${s.a}:${s.aPort}`}>
                      {s.a}:{s.aPort}
                    </span>
                    <span title={`${s.b}:${s.bPort}`}>
                      {s.b}:{s.bPort}
                    </span>
                    <span>{s.packets}</span>
                    <span>{s.bytes}</span>
                    <span
                      className="session-state"
                      title={t(tcpStateLabels[s.state] ?? s.state)}
                    >
                      {t(tcpStateLabels[s.state] ?? s.state)}
                    </span>
                  </div>
                );
              })}
            </div>
            {!sorted.length && <div className="empty">{t("无 TCP 会话")}</div>}
          </div>
        </div>
      )}
      <div className="analysis-actions">
        {kind === "tcp" && (
          <div className="tab-buttons">
            {["messages", "bytes", "events"].map((v, i) => (
              <button
                className={"compact " + (tab === v ? "active" : "")}
                onClick={() => {
                  if (tab === v) return;
                  streamRequest.current++;
                  setTab(v);
                  read.current.page = 0;
                  setStream(null);
                  setStreamReadError("");
                }}
                key={v}
              >
                {t(["消息页", "流字节", "事件"][i])}
              </button>
            ))}
          </div>
        )}
        <span className="spacer" />
        {tab === "bytes" && (
          <select
            value={direction}
            aria-label={t("流方向")}
            onChange={(e) => {
              streamRequest.current++;
              read.current.page = 0;
              setStreamReadError("");
              setDirection(Number(e.target.value));
            }}
          >
            <option value={0}>A → B</option>
            <option value={1}>B → A</option>
          </select>
        )}
        {tab === "messages" && (
          <>
            <button
              className="compact"
              disabled={!binding || !selected || !info?.canLocate}
              title={t(info?.canLocate ? "在总览中查看" : "切回分析来源查看")}
              onClick={() =>
                binding &&
                selected &&
                void invoke("focus_overview", {
                  binding,
                  messageKey: selected,
                  mode: "messages",
                }).catch((e) => setNotice(String(e)))
              }
            >
              {t("在总览中查看")}
            </button>
            {kind === "tcp" && (
              <button
                className="compact"
                disabled={!binding?.conversationId || !info?.canLocate}
                onClick={() =>
                  binding &&
                  void invoke("focus_overview", {
                    binding,
                    messageKey: null,
                    mode: "conversation",
                  }).catch((e) => setNotice(String(e)))
                }
              >
                {t("按此会话选择")}
              </button>
            )}
            <select
              value={packet}
              disabled={!packets.length}
              onChange={(e) => setPacket(e.target.value)}
              aria-label={t("包号")}
            >
              {packets.map((p) => (
                <option key={p} value={p}>
                  #{p}
                </option>
              ))}
            </select>
            <button
              className="compact"
              disabled={
                !info?.canLocate || !packet || !packets.includes(packet)
              }
              title={!info?.canLocate ? t("来源不同") : t("定位")}
              onClick={() => binding && onLocate(binding, packet)}
            >
              <Icon name="locate" />
              {t("定位")}
            </button>
          </>
        )}
      </div>
      {tab === "messages" && (
        <div className="application-body">
          <div
            className="message-list"
            style={{ flexBasis: `${ratio * 100}%` }}
            ref={scroll}
            onScroll={(e) =>
              scrollPositions.current.set("messages", e.currentTarget.scrollTop)
            }
          >
            <div style={{ height: list.getTotalSize(), position: "relative" }}>
              {list.getVirtualItems().map((v) => {
                const m = info!.messages.find(
                  (row) =>
                    row.key ===
                    info!.messageKeys[v.index - info!.messageOffset],
                );
                if (!m) return null;
                return (
                  <div
                    key={m.key}
                    data-message={m.key}
                    role="row"
                    aria-selected={m.key === selected}
                    tabIndex={m.key === selected ? 0 : -1}
                    className={
                      "message-row " + (m.key === selected ? "selected" : "")
                    }
                    style={{ transform: `translateY(${v.start}px)` }}
                    onClick={() => chooseMessage(m.key)}
                    onKeyDown={(e) => {
                      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                        const next = v.index + (e.key === "ArrowDown" ? 1 : -1);
                        const nextKey =
                          info?.messageKeys[next - info.messageOffset];
                        if (nextKey) {
                          chooseMessage(nextKey);
                          list.scrollToIndex(next);
                        }
                        e.preventDefault();
                      }
                    }}
                    title={m.summary}
                  >
                    <span className="protocol">{m.protocol}</span>
                    <span className="identity">
                      {m.direction ? "B → A" : "A → B"}
                      {m.streamId ? " #" + m.streamId : ""}
                    </span>
                    <span>{m.summary}</span>
                    <span className="muted">{m.length}</span>
                  </div>
                );
              })}
            </div>
            {!info?.messageTotal && <div className="empty">{t("无消息")}</div>}
          </div>
          <Splitter
            onChange={(d) =>
              setRatio((v) =>
                Math.max(
                  0.15,
                  Math.min(
                    0.65,
                    v + d / (container.current?.clientHeight || 600),
                  ),
                ),
              )
            }
          />
          <div className="message-detail">
            <Fields
              fields={actualFields}
              selected={field}
              onSelect={selectField}

              title="消息字段"
              onMenu={(e, f) =>
                binding && selected && onMenu?.(e, f, binding, selected)
              }
            />
            <Hex
              page={bytes}
              field={field?.field ?? null}
              title="消息字节"
              onPage={(offset) => void fetchMessage(offset)}
            />
          </div>
        </div>
      )}
      {tab === "bytes" &&
        (viewStreamPage?.total ? (
          <Hex
            page={viewStreamPage}
            field={null}
            onPage={(offset) => {
              streamRequest.current++;
              read.current.page = offset;
              requestStreamPage((number) => number + 1);
            }}
            title="流字节"
          />
        ) : (
          <div className="empty stream-empty" role="status">
            {t(
              viewStreamPage
                ? "此方向无负载"
                : streamReadError
                  ? "读取流字节失败"
                  : streamStateLabels[
                      streamState === "ready"
                        ? (streamResult?.availability.state ?? "ready")
                        : streamState
                    ],
            )}
            {(streamReadError ||
              (streamState === "failed" && info?.streamAvailability.error)) && (
              <span
                title={t(
                  streamReadError || info?.streamAvailability.error || "",
                )}
              >
                {t(streamReadError || info?.streamAvailability.error || "")}
              </span>
            )}
          </div>
        ))}
      {tab === "events" && (
        <div className="event-list">
          {info?.stream?.directions.map((d, i) => (
            <div className="event-summary" key={i}>
              <strong>{i ? "B → A" : "A → B"}</strong> · {d.uniqueBytes}{" "}
              {t("字节")} · {t("缺口")} {d.gaps} · {t("重传")}{" "}
              {d.duplicateSegments} · {t("冲突字节")} {d.conflictBytes}
            </div>
          ))}
          {info?.stream?.events.map((e, i) => (
            <div className="event-row" key={i}>
              <span>#{e.packetId}</span>
              <span>{e.kind}</span>
              <span>{e.direction ? "B → A" : "A → B"}</span>
              <span>
                {e.sequence} · {e.length}
              </span>
              <button
                className="compact"
                disabled={!info.canLocate || e.packetId === "0"}
                onClick={() => binding && onLocate(binding, e.packetId)}
              >
                {t("定位")}
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
