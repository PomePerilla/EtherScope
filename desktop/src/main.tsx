import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type MouseEvent,
} from "react";
import { createRoot } from "react-dom/client";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  getCurrentWindow,
  LogicalPosition,
  LogicalSize,
  availableMonitors,
} from "@tauri-apps/api/window";
import { useVirtualizer } from "@tanstack/react-virtual";
import { request, subscribe, choose, obsoleteSource } from "./api";
import { LanguageContext, useT } from "./i18n";
import { Icon } from "./icons";
import { Fields, Hex, type SelectedField, reconcileField } from "./detail";
import { AnalysisPanel } from "./analysis";
import { flushPanel, TABLE_ROW_HEIGHT } from "./presentation";
import { TimelinePanel, relativeTime } from "./timeline";
import { StatisticsPanel } from "./statistics";
import { packetColumns, packetCell, addressExpression } from "./packet-display";
import { ContextMenu, type MenuItem } from "./menu";
import {
  contextKey,
  emptyFilter,
  type ViewInfo,
  type Preferences,
  type Interface,
  type PacketPage,
  type PacketSummary,
  type PacketDetails,
  type BytePage,
  type DisplayFilter,
  type Field,
  type PanelKind,
  type DockMode,
  type Binding,
  type Layout,
  type OverviewTarget,
} from "./types";
import {
  Button,
  ComposedModal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  InlineNotification,
  Tab,
  TabList,
  TabPanel,
  TabPanels,
  Tabs,
  Table,
  TableHead,
  TableHeader,
  TableRow,
  TableBody,
  TableCell,
} from "@carbon/react";
import { ArrowUpRight, Close, Network_3 } from "@carbon/react/icons";
import {
  CaptureToolbar,
  FilterEditor,
  MeridianShell,
  PacketTableActions,
  WorkbenchStatus,
  ViewHeading,
  PRODUCT_NAME,
  PREVIEW_VERSION,
  type Destination,
} from "./workbench";
import brandLight from "./assets/packet-meridian/mark-light.svg";
import brandDark from "./assets/packet-meridian/mark-dark.svg";
import "./style.css";
import "./workspace.css";
import "./meridian.scss";

document.documentElement.style.setProperty(
  "--table-row-height",
  `${TABLE_ROW_HEIGHT}px`,
);
const panel = new URLSearchParams(location.search).get(
  "panel",
) as PanelKind | null;
const windowHandle = getCurrentWindow();
function PacketInspectorBody({
  narrow,
  tab,
  onTab,
  t,
  fields,
  bytes,
}: {
  narrow: boolean;
  tab: number;
  onTab: (value: number) => void;
  t: ReturnType<typeof useT>;
  fields: React.ReactNode;
  bytes: React.ReactNode;
}) {
  if (!narrow)
    return (
      <div className="pm-inspector-detail combined">
        {fields}
        {bytes}
      </div>
    );
  return (
    <Tabs
      selectedIndex={tab}
      onChange={({ selectedIndex }) => onTab(selectedIndex)}
    >
      <TabList aria-label={t("报文详情")} contained size="sm">
        <Tab>{t("字段")}</Tab>
        <Tab>{t("原始字节")}</Tab>
      </TabList>
      <TabPanels>
        <TabPanel>{fields}</TabPanel>
        <TabPanel>{bytes}</TabPanel>
      </TabPanels>
    </Tabs>
  );
}

function Root() {
  const [prefs, setPrefs] = useState<Preferences | null>(null),
    [failure, setFailure] = useState("");
  useEffect(() => {
    invoke<Preferences>("preferences")
      .then(setPrefs)
      .catch((e) => setFailure(String(e)));
    const promise = listen<Preferences>("preferences-changed", (e) =>
      setPrefs(e.payload),
    );
    return () => {
      void promise.then((fn) => fn());
    };
  }, []);
  useEffect(() => {
    if (prefs) {
      document.documentElement.dataset.theme = prefs.theme;
      document.documentElement.dataset.carbonTheme =
        prefs.theme === "light" ? "white" : "g100";
      document.documentElement.lang = prefs.language;
    }
  }, [prefs?.theme, prefs?.language]);
  if (!prefs) return <div className="empty">{failure || PRODUCT_NAME}</div>;
  return (
    <LanguageContext value={prefs.language}>
      <App prefs={prefs} setPrefs={setPrefs} />
    </LanguageContext>
  );
}
function App({
  prefs,
  setPrefs,
}: {
  prefs: Preferences;
  setPrefs: (p: Preferences) => void;
}) {
  const t = useT();
  useEffect(() => {
    if (panel)
      void windowHandle.setTitle(
        t(panel === "tcp" ? "TCP 会话" : "应用分析") + " · " + PRODUCT_NAME,
      );
  }, [prefs.language]);
  const [destination, setDestination] = useState<Destination>("capture");
  const [sessionKind, setSessionKind] = useState<PanelKind>("tcp");
  const [inspector, setInspector] = useState(false);
  const [detailTab, setDetailTab] = useState(0);
  const [boundPanels, setBoundPanels] = useState<PanelKind[]>([]);
  const [commandQuery, setCommandQuery] = useState("");
  const [overviewTarget, setOverviewTarget] = useState<OverviewTarget | null>(
    null,
  );
  const [info, setInfo] = useState<ViewInfo | null>(null),
    [page, setPage] = useState<PacketPage | null>(null),
    [interfaces, setInterfaces] = useState<Interface[]>([]),
    [selected, setSelected] = useState<string | null>(null),
    [details, setDetails] = useState<PacketDetails | null>(null),
    [bytes, setBytes] = useState<BytePage | null>(null),
    [field, setField] = useState<SelectedField | null>(null),
    [help, setHelp] = useState(false),
    [error, setError] = useState(""),
    [notice, setNotice] = useState(""),
    [addresses, setAddresses] = useState(false),
    [draft, setDraft] = useState<DisplayFilter>(emptyFilter()),
    [helpExpression, setHelpExpression] = useState(false),
    [find, setFind] = useState(false),
    [query, setQuery] = useState(""),
    [modal, setModal] = useState(""),
    [recording, setRecording] = useState(false),
    [menu, setMenu] = useState<{
      x: number;
      y: number;
      items: MenuItem[];
      trigger?: HTMLButtonElement;
      kind?: string;
    } | null>(null),
    [layout, setLayout] = useState<Layout>(prefs.layoutV1),
    [size, setSize] = useState({ width: innerWidth, height: innerHeight });
  const scroll = useRef<HTMLDivElement>(null),
    currentDestination = useRef<Destination>(destination),
    pendingPacketFocus = useRef<number | null>(null),
    detailPanel = useRef<HTMLElement>(null),
    filterForm = useRef<HTMLDivElement>(null),
    requestNumber = useRef(0),
    first = useRef(true),
    context = useRef(""),
    selection = useRef<string | null>(null),
    infoRef = useRef(info),
    prefsRef = useRef(prefs),
    layoutRef = useRef(layout),
    saveTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined),
    history = useRef<string[]>([]),
    previousSource = useRef("");
  infoRef.current = info;
  currentDestination.current = destination;
  prefsRef.current = prefs;
  layoutRef.current = layout;
  selection.current = selected;
  const onError = useCallback((e: unknown) => setError(String(e)), []),
    refresh = useCallback(
      () => invoke<ViewInfo>("view_info").then(setInfo).catch(onError),
      [],
    );
  useEffect(() => {
    const listener = listen<OverviewTarget>("overview-selection", (event) => {
      if (
        !infoRef.current ||
        contextKey(infoRef.current.context) !==
          contextKey(event.payload.context)
      ) {
        setNotice(t("应用选择来源不同，请切回分析来源"));
        return;
      }
      setOverviewTarget(event.payload);
      setDestination("traffic");
    });
    return () => {
      void listener.then((fn) => fn());
    };
  }, []);
  const savePrefs = (next: Preferences) => {
    setPrefs(next);
    prefsRef.current = next;
    clearTimeout(saveTimer.current);
    saveTimer.current = setTimeout(
      () => invoke("save_preferences", { value: next }).catch(onError),
      350,
    );
  };
  const saveLayout = (next: Layout) => {
    setLayout(next);
    layoutRef.current = next;
    savePrefs({ ...prefsRef.current, layoutV1: next });
  };
  const run = async (action: string, payload: unknown = {}) => {
    try {
      await request(action, payload);
      await refresh();
    } catch (e) {
      onError(e);
      throw e;
    }
  };
  useEffect(() => {
    void refresh();
    void subscribe(setInfo).catch(onError);
    void invoke<Interface[]>("interfaces").then(setInterfaces).catch(onError);
    const resize = () => setSize({ width: innerWidth, height: innerHeight });
    addEventListener("resize", resize);
    return () => removeEventListener("resize", resize);
  }, []);
  useEffect(() => {
    if (!info) return;
    const key = contextKey(info.context);
    if (context.current !== key) {
      context.current = key;
      const dataKey = `${info.context.sourceId}:${info.context.dataGeneration}`;
      setMenu(null);
      requestNumber.current++;
      if (previousSource.current !== dataKey) {
        previousSource.current = dataKey;
        first.current = true;
        selection.current = null;
        setSelected(null);
        setField(null);
        setDetails(null);
        setBytes(null);
        setHelp(false);
        setInspector(false);
        setDetailTab(0);
        pendingPacketFocus.current = null;
        setMenu(null);
        requestNumber.current++;
        history.current = [];
        if (scroll.current) scroll.current.scrollTop = 0;
      }
    }
    setDraft(structuredClone(info.filter));
  }, [
    info?.context.sourceId,
    info?.context.dataGeneration,
    info?.context.analysisGeneration,
    JSON.stringify(info?.filter),
  ]);
  useEffect(() => {
    setLayout(prefs.layoutV1);
  }, [JSON.stringify(prefs.layoutV1)]);
  useEffect(() => {
    if (info && !first.current && selection.current && !info.selectedPacket) {
      requestNumber.current++;
      setSelected(null);
      setDetails(null);
      setBytes(null);
      setField(null);
    }
  }, [info?.revision]);
  const virtual = useVirtualizer({
    count: panel || destination !== "capture" ? 0 : (info?.total ?? 0),
    getScrollElement: () => scroll.current,
    estimateSize: () => TABLE_ROW_HEIGHT,
    overscan: 12,
  });
  const virtualRows = virtual.getVirtualItems(),
    offset = Math.floor((virtualRows[0]?.index ?? 0) / 32) * 32;
  useEffect(() => {
    if (!info || panel || destination !== "capture") return;
    let current = true;
    const key = contextKey(info.context);
    invoke<PacketPage>("packet_rows", {
      context: info.context,
      offset,
      count: Math.max(
        64,
        Math.min(512, (virtualRows.at(-1)?.index ?? offset) - offset + 33),
      ),
    })
      .then((p) => {
        if (!current || key !== context.current) return;
        setPage(p);
        if (first.current && p.rows.length) {
          first.current = false;
          setSelected(info.selectedPacket ?? p.rows[0].id);
        }
        if (info.context.sourceId === 0 && info.follow && info.total) {
          virtual.scrollToIndex(info.total - 1);
          if (p.offset + p.rows.length >= info.total)
            setSelected(p.rows.at(-1)!.id);
        }
      })
      .catch(async (error) => {
        if (
          current &&
          key === context.current &&
          !(await obsoleteSource(error, info.context)) &&
          current &&
          key === context.current
        ) {
          onError(error);
        }
      });
    return () => {
      current = false;
    };
  }, [info?.revision, offset, size.height, destination]);
  useEffect(() => {
    if (
      destination !== "capture" ||
      pendingPacketFocus.current === null ||
      !info?.total
    )
      return;
    const index = pendingPacketFocus.current;
    pendingPacketFocus.current = null;
    const frame = requestAnimationFrame(() => {
      virtual.scrollToIndex(index, { align: "center" });
      scroll.current?.focus();
    });
    return () => cancelAnimationFrame(frame);
  }, [destination, selected, info?.total]);
  const getDetails = async (id: string, byteOffset: number, keep: boolean) => {
    const current = infoRef.current;
    if (!current) return;
    const number = ++requestNumber.current;
    const source = contextKey(current.context);
    const isCurrent = () =>
      number === requestNumber.current && source === context.current;
    try {
      const [d, b] = await Promise.all([
        invoke<PacketDetails>("packet_details", {
          context: current.context,
          id,
        }),
        invoke<BytePage>("packet_bytes", {
          context: current.context,
          id,
          offset: byteOffset,
        }),
      ]);
      if (
        !isCurrent() ||
        contextKey(d.context) !== source ||
        contextKey(b.context) !== source
      )
        return;
      setDetails(d);
      setBytes((old) =>
        old && JSON.stringify(old) === JSON.stringify(b) ? old : b,
      );
      setField((old) => (keep ? reconcileField(old, d.fields) : null));
    } catch (e) {
      if (
        isCurrent() &&
        !(await obsoleteSource(e, current.context)) &&
        isCurrent()
      ) {
        setDetails(null);
        setBytes(null);
        setField(null);
        onError(e);
      }
    }
  };
  useEffect(() => {
    if (selected && selected === selection.current) {
      void getDetails(selected, 0, false);
    }
  }, [selected, info?.context.dataGeneration, info?.context.sourceId]);
  const choosePacket = (id: string) => {
    if (selected && selected !== id) {
      history.current.push(selected);
      history.current = history.current.slice(-20);
    }
    setSelected(id);
    setInspector(true);
    if (info && !panel)
      void run("select", { context: info.context, id }).catch(() => {});
    if (info?.context.sourceId === 0 && info.follow)
      void run("follow", { context: info.context, enabled: false }).catch(
        () => {},
      );
  };
  const selectField = (v: SelectedField) => {
    setField(v);
    if (
      bytes &&
      v.field.length &&
      Math.floor(v.field.offset / 4096) !== bytes.offset / 4096 &&
      selected
    )
      void getDetails(selected, v.field.offset, true);
  };
  const applyFilter = async (filter: DisplayFilter, bound = info?.context) => {
    if (
      !bound ||
      !infoRef.current ||
      contextKey(bound) !== contextKey(infoRef.current.context)
    )
      throw Error(t("当前操作目标已失效，请重新选择"));
    await run("filter", { context: bound, filter });
    if (
      infoRef.current &&
      contextKey(bound) === contextKey(infoRef.current.context)
    )
      savePrefs({ ...prefsRef.current, filter });
  };
  const addExpression = async (
    value: string,
    only: boolean,
    sourceContext = info?.context,
  ) => {
    const current = infoRef.current;
    if (
      !current ||
      !sourceContext ||
      contextKey(current.context) !== contextKey(sourceContext)
    )
      throw Error(t("当前操作目标已失效，请重新选择"));
    const filter = only ? emptyFilter() : structuredClone(current.filter);
    filter.expression =
      only || !filter.expression
        ? value
        : `(${filter.expression}) and (${value})`;
    await applyFilter(filter);
  };
  const start = async () => {
    try {
      if (!prefs.device) throw Error(t("选择网卡"));
      setDestination("capture");
      await run("start", {
        device: prefs.device,
        bpf: prefs.bpf,
        recording: recording ? prefs.recording : null,
      });
    } catch (e) {
      onError(e);
    }
  };
  const open = async () => {
    try {
      const path = await choose("capture");
      if (path) {
        setDestination("capture");
        await run("open", { path });
      }
    } catch (e) {
      onError(e);
    }
  };
  const exportFile = async (format = "pcapng", visibleOnly = false) => {
    if (!info) return;
    try {
      const path = await choose(format === "pcap" ? "exportPcap" : "export");
      if (path)
        await run("export", {
          context: info.context,
          path,
          format,
          visibleOnly,
        });
    } catch (e) {
      onError(e);
    }
  };
  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text);
    setNotice(t("复制完成"));
    setTimeout(() => setNotice(""), 1500);
  };
  const bind = async (kind: PanelKind, frozen?: Binding) => {
    const current = infoRef.current;
    if (!current) return;
    const binding: Binding = frozen ?? {
      context: current.context,
      packetId: panel ? current.selectedPacket : selection.current,
      conversationId: null,
    };
    await request("bind", { panel: kind, binding });
  };
  const openPanel = async (kind: PanelKind, frozen?: Binding) => {
    try {
      await bind(kind, frozen);
      if (panel) {
        await invoke("open_analysis", { kind });
      } else {
        setSessionKind(kind);
        setBoundPanels((old) => (old.includes(kind) ? old : [...old, kind]));
        setDestination("sessions");
        await invoke("set_panel_visibility", { kind, visible: false });
      }
    } catch (e) {
      onError(e);
    }
  };
  const setPanelMode = async (kind: PanelKind, mode: DockMode) => {
    await flushPanel(kind).catch(onError);
    try {
      if (mode === "float") {
        await invoke("open_analysis", { kind });
        return;
      }
      if (panel) {
        await invoke("focus_sessions", { kind });
        await windowHandle.hide();
      } else {
        setSessionKind(kind);
        setBoundPanels((old) => (old.includes(kind) ? old : [...old, kind]));
        setDestination("sessions");
      }
    } catch (e) {
      onError(e);
    }
  };
  useEffect(() => {
    if (panel) return;
    const listener = listen<PanelKind>("focus-sessions", (event) => {
      setSessionKind(event.payload);
      setBoundPanels((old) =>
        old.includes(event.payload) ? old : [...old, event.payload],
      );
      setDestination("sessions");
    });
    return () => {
      void listener.then((unlisten) => unlisten());
    };
  }, []);
  const showPacket = (id: string, index: number) => {
    if (currentDestination.current === "capture") {
      virtual.scrollToIndex(index, { align: "center" });
      scroll.current?.focus();
    } else pendingPacketFocus.current = index;
    choosePacket(id);
    setDestination("capture");
  };
  const locate = async (binding: Binding, id: string) => {
    try {
      const index = await request<number>("locate", {
        context: binding.context,
        id,
      });
      if (panel) {
        await invoke("focus_packet", { context: binding.context, id, index });
      } else {
        showPacket(id, index);
      }
      await refresh();
    } catch (e) {
      onError(e);
    }
  };
  useEffect(() => {
    const p = listen<{
      context: ViewInfo["context"];
      id: string;
      index: number;
    }>("focus-packet", (e) => {
      if (panel) return;
      if (
        infoRef.current &&
        contextKey(e.payload.context) === contextKey(infoRef.current.context)
      ) {
        showPacket(e.payload.id, e.payload.index);
      }
    });
    return () => {
      void p.then((fn) => fn());
    };
  }, []);
  const currentAnalysis = async (kind: PanelKind) => {
    try {
      await bind(kind);
    } catch (e) {
      onError(e);
    }
  };
  const packetMenu = (e: React.MouseEvent, p: PacketSummary, cell: string) => {
    e.preventDefault();
    choosePacket(p.id);
    const frozen = structuredClone(p),
      bound = info!.context;
    const valid = async () => {
      if (
        !infoRef.current ||
        contextKey(bound) !== contextKey(infoRef.current.context)
      )
        throw Error(t("当前操作目标已失效，请重新选择"));
      await request("validateTarget", {
        binding: { context: bound, packetId: frozen.id, conversationId: null },
        id: frozen.id,
      });
    };
    const action = (fn: () => Promise<unknown>) => () => {
      void valid().then(fn).catch(onError);
    };
    const items: MenuItem[] = [
      {
        label: t("复制当前单元格"),
        run: action(() => copy(packetCell(frozen, cell, t))),
      },
      {
        label: t("复制整行"),
        run: action(() =>
          copy(visibleColumns.map((k) => packetCell(frozen, k, t)).join("\t")),
        ),
      },
      { label: "", separator: true },
    ];
    for (const [label, key, value] of [
      [t("源地址"), "ip.src", frozen.source],
      [t("目的地址"), "ip.dst", frozen.destination],
      [t("协议"), "", frozen.protocol],
    ])
      for (const only of [true, false]) {
        const address = key
          ? addressExpression(value, key === "ip.src" ? "src" : "dst")
          : null;
        const expression = key
          ? (address ?? "")
          : ((
              { IPv4: "ip", IPv6: "ipv6", Ethernet: "eth" } as Record<
                string,
                string
              >
            )[frozen.protocol] ?? frozen.protocol.toLowerCase());
        items.push({
          label: `${label} · ${t(only ? "作为唯一筛选" : "加入当前筛选")}`,
          disabled: key
            ? !address
            : ![
                "Ethernet",
                "IPv4",
                "IPv6",
                "ARP",
                "ICMP",
                "ICMPv6",
                "TCP",
                "UDP",
              ].includes(value),
          run: action(() => addExpression(expression, only, bound)),
        });
      }
    items.push(
      { label: "", separator: true },
      {
        label: t("查看 TCP 会话"),
        disabled: !["TCP"].includes(frozen.protocol),
        run: action(() =>
          openPanel("tcp", {
            context: bound,
            packetId: frozen.id,
            conversationId: null,
          }),
        ),
      },
      {
        label: t("应用分析"),
        run: action(() =>
          openPanel("application", {
            context: bound,
            packetId: frozen.id,
            conversationId: null,
          }),
        ),
      },
    );
    setMenu({ x: e.clientX, y: e.clientY, items });
  };
  const fieldMenu = (
    e: React.MouseEvent,
    choice: SelectedField,
    binding?: Binding,
    message?: string,
  ) => {
    e.preventDefault();
    const f = structuredClone(choice.field),
      bound = binding ?? {
        context: info!.context,
        packetId: selected,
        conversationId: null,
      };
    const valid = () =>
      request("validateTarget", {
        binding: bound,
        id: bound.packetId,
        key: message,
        fieldId: choice.id,
        fieldKey: f.key,
        fieldOffset: f.offset,
        fieldName: f.name,
      });
    const action = (fn: () => Promise<unknown>) => () =>
      void valid().then(fn).catch(onError);
    const items: MenuItem[] = [
      { label: t("复制值"), run: action(() => copy(f.value)) },
      {
        label: t("复制字段名和值"),
        run: action(() => copy(`${t(f.name)}: ${f.value}`)),
      },
      {
        label: t("复制十六进制字节"),
        disabled: !f.length,
        run: action(async () => {
          const values: number[] = [];
          for (
            let at = Math.floor(f.offset / 4096) * 4096;
            at < f.offset + f.length;
            at += 4096
          ) {
            const p = message
              ? await request<BytePage>("messageBytes", {
                  binding: bound,
                  key: message,
                  offset: at,
                })
              : await invoke<BytePage>("packet_bytes", {
                  context: bound.context,
                  id: bound.packetId,
                  offset: at,
                });
            for (let j = 0; j < p.bytes.length; j++) {
              const pos = p.offset + j;
              if (pos >= f.offset && pos < f.offset + f.length)
                values.push(p.bytes[j]);
            }
          }
          await copy(
            values.map((b) => b.toString(16).padStart(2, "0")).join(" "),
          );
        }),
      },
    ];
    if (
      f.key &&
      [
        "eth.src",
        "eth.dst",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
        "icmp.type",
        "icmpv6.type",
        "dns.qry.name",
        "http.host",
        "tls.sni",
      ].includes(f.key)
    ) {
      const value = /^\d+$/.test(f.value) ? f.value : JSON.stringify(f.value);
      for (const only of [true, false])
        items.push({
          label: t(only ? "作为唯一筛选" : "加入当前筛选"),
          run: action(() =>
            addExpression(`${f.key} == ${value}`, only, bound.context),
          ),
        });
    }
    setMenu({ x: e.clientX, y: e.clientY, items });
  };
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.isComposing) return;
      const input = (e.target as HTMLElement).closest(
        "input,textarea,select,[contenteditable=true]",
      );
      if (e.key === "Escape" && !e.defaultPrevented) {
        setMenu(null);
        setModal("");
        setFind(false);
        setHelpExpression(false);
      }
      if (e.ctrlKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        showCommands();
        return;
      }
      if (e.ctrlKey && e.key === "Enter") {
        e.preventDefault();
        setAddresses(true);
        void applyFilter(draft).catch(onError);
        return;
      }
      if (input && !(e.ctrlKey && e.key.toLowerCase() === "o")) return;
      if (e.ctrlKey && e.key.toLowerCase() === "o") {
        e.preventDefault();
        if (!actions.open.disabled) actions.open.run();
      }
      if (e.ctrlKey && e.key.toLowerCase() === "s") {
        e.preventDefault();
        if (!actions.save.disabled) actions.save.run();
      }
      if (e.ctrlKey && e.key.toLowerCase() === "f") {
        e.preventDefault();
        setDestination("capture");
        setFind(true);
      }
      if (e.key === "F5") {
        e.preventDefault();
        if (!actions.refresh.disabled) actions.refresh.run();
      }
      if (e.key === "F6") {
        e.preventDefault();
        if (!actions.stop.disabled) actions.stop.run();
      }
      if (e.ctrlKey && e.key.toLowerCase() === "z" && infoRef.current) {
        e.preventDefault();
        if (!actions.undo.disabled) actions.undo.run();
      }
      if (
        e.ctrlKey &&
        e.key.toLowerCase() === "c" &&
        !getSelection()?.toString()
      ) {
        e.preventDefault();
        if ((e.target as HTMLElement).closest(".field-pane") && field)
          void copy(field.field.value).catch(onError);
        else if (
          selected &&
          (e.target as HTMLElement).closest(".packet-scroll")
        ) {
          const p = page?.rows.find((p) => p.id === selected);
          if (p)
            void copy(
              visibleColumns.map((k) => packetCell(p, k, t)).join("\t"),
            ).catch(onError);
        }
      }
    };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [prefs, info, field, selected, page, destination, recording, draft]);
  useEffect(() => {
    const started = performance.now(),
      values: number[] = [],
      intervalValues: number[] = [];
    let previous = started;
    const timer = setInterval(() => {
      const now = performance.now();
      const delay = Math.max(0, now - previous - 20);
      values.push(delay);
      intervalValues.push(delay);
      if (values.length > 180000) values.shift();
      previous = now;
    }, 20);
    const report = setInterval(() => {
      const sorted = [...values].sort((a, b) => a - b);
      const interval = intervalValues.splice(0).sort((a, b) => a - b);
      invoke("gate_metrics", {
        metrics: {
          window: windowHandle.label,
          elapsedMs: performance.now() - started,
          renderedRows:
            scroll.current?.querySelectorAll("[data-packet]").length ?? 0,
          total: infoRef.current?.total ?? 0,
          heartbeatP99Ms: sorted[Math.floor(sorted.length * 0.99)] ?? 0,
          heartbeatMaxMs: sorted.at(-1) ?? 0,
          heartbeatSamples: values.length,
          intervalP99Ms: interval[Math.floor(interval.length * 0.99)] ?? 0,
          intervalMaxMs: interval.at(-1) ?? 0,
        },
      }).catch(() => {});
    }, 2000);
    return () => {
      clearInterval(timer);
      clearInterval(report);
    };
  }, []);
  const cols = layout.columns ?? [64, 112, 144, 144, 80, 72, 260];
  const visibleColumns = packetColumns.filter(
    (key) => key === "id" || !layout.hiddenColumns?.includes(key),
  );
  const visibleWidths = visibleColumns.map(
    (key) => cols[packetColumns.indexOf(key)],
  );
  const tableWidth = visibleWidths.reduce((a, b) => a + b, 0);
  const columns = visibleWidths
    .map((n, i) =>
      i === visibleWidths.length - 1 ? `minmax(${n}px,1fr)` : `${n}px`,
    )
    .join(" ");
  const analysisProps = {
    mainInfo: info,
    onLocate: locate,
    onCurrent: currentAnalysis,
    onMode: setPanelMode,
    onError,
    onMenu: fieldMenu,
  };
  const hasSessionView = boundPanels.includes(sessionKind);
  const capturing = ["starting", "capturing", "stopping"].includes(
    info?.captureState ?? "",
  );
  const openInspector = !!(inspector && selected);
  const narrow = size.width < 1120;
  const navigate = (next: Destination) => {
    if (next === "sessions" && !hasSessionView && info?.retained) {
      void openPanel("tcp");
    } else setDestination(next);
  };
  const closeInspector = () => {
    setInspector(false);
    requestAnimationFrame(() => {
      const row = scroll.current?.querySelector<HTMLElement>(
        `[data-packet="${selected ?? ""}"]`,
      );
      (row ?? scroll.current)?.focus({ preventScroll: true });
    });
  };
  useEffect(() => {
    if (addresses && destination === "capture")
      filterForm.current?.querySelector<HTMLElement>("select")?.focus();
  }, [addresses, destination]);
  useEffect(() => {
    if (!openInspector || !narrow || destination !== "capture") return;
    const panel = detailPanel.current;
    // The narrow inspector is modal; keep keyboard actions inside its context.
    panel?.querySelector<HTMLElement>("button")?.focus({ preventScroll: true });
    const trap = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        closeInspector();
      }
      if (event.key === "Tab" && panel) {
        const controls = [
          ...panel.querySelectorAll<HTMLElement>(
            'button:not([disabled]),[tabindex="0"]',
          ),
        ].filter((node) => node.getClientRects().length);
        const first = controls[0],
          last = controls.at(-1);
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last?.focus();
        }
        if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first?.focus();
        }
      }
    };
    panel?.addEventListener("keydown", trap);
    return () => panel?.removeEventListener("keydown", trap);
  }, [openInspector, narrow, destination]);
  const showCommands = () => {
    setCommandQuery("");
    setModal("commands");
  };
  const hasConditions = Boolean(
    info &&
    (Object.entries(info.filter.addresses).some(
      ([key, value]) =>
        !key.endsWith("Direction") && value !== "" && value !== null,
    ) ||
      info.filter.expression ||
      info.filter.timeRange ||
      info.filter.application),
  );
  const actions = {
    start: {
      name: "开始",
      disabled: capturing || !prefs.device,
      run: () => void start(),
    },
    stop: {
      name: "停止",
      shortcut: "F6",
      disabled: !capturing || info?.captureState === "stopping",
      run: () => void run("stop").catch(() => {}),
    },
    open: {
      name: "打开",
      shortcut: "Ctrl+O",
      disabled: info?.task.opening,
      run: () => void open(),
    },
    save: {
      name: "保存",
      shortcut: "Ctrl+S",
      disabled: !info?.retained || info.task.exporting,
      run: () => void exportFile(),
    },
    refresh: {
      name: "刷新接口",
      disabled: capturing,
      run: () =>
        void invoke<Interface[]>("interfaces")
          .then(setInterfaces)
          .catch(onError),
    },
    tcp: { name: "TCP 会话", run: () => void openPanel("tcp") },
    application: {
      name: "应用分析",
      disabled: !selected,
      tip: "尚未选择报文",
      run: () => void openPanel("application"),
    },
    undo: {
      name: "撤回筛选",
      disabled: !info?.canUndo,
      run: () => {
        if (info) void run("undo", { context: info.context }).catch(() => {});
      },
    },
    clear: {
      name: "清空筛选",
      disabled: !hasConditions,
      run: () => void applyFilter(emptyFilter()).catch(onError),
    },
    overview: { name: "流量总览", run: () => navigate("traffic") },
    statistics: { name: "统计", run: () => setModal("statistics") },
    diagnostics: { name: "诊断", run: () => setModal("diagnostics") },
    captureSettings: { name: "捕获设置", run: () => setModal("capture") },
    appearance: { name: "外观与语言", run: () => setModal("appearance") },
    resetLayout: {
      name: "恢复默认布局",
      run: () => saveLayout({}),
    },
  };
  const commands: {
    name: string;
    shortcut?: string;
    disabled?: boolean;
    run: () => void;
  }[] = [
    actions.start,
    actions.stop,
    actions.open,
    actions.save,
    actions.tcp,
    actions.application,
    actions.overview,
    actions.statistics,
    actions.diagnostics,
    actions.captureSettings,
    actions.appearance,
    actions.resetLayout,
  ];
  const asMenuItem = (action: {
    name: string;
    run: () => void;
    disabled?: boolean;
    tip?: string;
  }): MenuItem => ({
    label: t(action.name),
    run: action.run,
    disabled: action.disabled,
    tip: action.tip,
  });
  const openMenu = (event: MouseEvent<HTMLButtonElement>, kind: string) => {
    const trigger = event.currentTarget;
    if (menu?.kind === kind) {
      setMenu(null);
      return;
    }
    const bounds = trigger.getBoundingClientRect();
    const anchor = { x: bounds.left, y: bounds.bottom, trigger, kind };
    const separator = { label: "", separator: true };
    const showMenu = (items: MenuItem[]) => setMenu({ ...anchor, items });
    if (kind === "columns") {
      showMenu(
        packetColumns.slice(1).map((column, i) => ({
          label:
            (visibleColumns.includes(column) ? "✓  " : "     ") +
            t(["时间", "源地址", "目的地址", "协议", "长度", "摘要"][i]),
          run: () =>
            saveLayout({
              ...layoutRef.current,
              hiddenColumns: visibleColumns.includes(column)
                ? [...(layoutRef.current.hiddenColumns ?? []), column]
                : (layoutRef.current.hiddenColumns ?? []).filter(
                    (key) => key !== column,
                  ),
            }),
        })),
      );
    } else if (kind === "export") {
      showMenu([
        { label: t("保存为 PCAPNG"), run: actions.save.run },
        { label: t("经典 PCAP"), run: () => void exportFile("pcap") },
        {
          label: t("仅保存显示报文"),
          run: () => void exportFile("pcapng", true),
        },
      ]);
    } else {
      showMenu([
        asMenuItem(actions.application),
        asMenuItem(actions.tcp),
        separator,
        asMenuItem(actions.undo),
        {
          label: t("最近筛选"),
          run: () => {
            void request<
              { context: ViewInfo["context"]; filter: DisplayFilter }[]
            >("recent")
              .then((recent) =>
                showMenu(
                  recent.length
                    ? recent.map((item) => ({
                        label:
                          item.filter.expression ||
                          [
                            item.filter.addresses.mac,
                            item.filter.addresses.ip,
                            item.filter.addresses.protocol,
                            item.filter.application && t("应用选择"),
                            item.filter.timeRange && t("时间选区"),
                          ]
                            .filter(Boolean)
                            .join(" · ") ||
                          t("清空筛选"),
                        disabled:
                          !infoRef.current ||
                          contextKey(item.context) !==
                            contextKey(infoRef.current.context),
                        run: () =>
                          void applyFilter(item.filter, item.context).catch(
                            onError,
                          ),
                      }))
                    : [{ label: t("暂无筛选记录"), disabled: true }],
                ),
              )
              .catch(onError);
          },
        },
        {
          label: t(info?.follow ? "暂停跟随" : "恢复跟随"),
          disabled: !info || info.context.sourceId !== 0,
          run: () => {
            if (info)
              void run("follow", {
                context: info.context,
                enabled: !info.follow,
              }).catch(() => {});
          },
        },
        asMenuItem(actions.statistics),
        asMenuItem(actions.diagnostics),
        { label: t("命令面板") + " · Ctrl+K", run: showCommands },
      ]);
    }
  };
  return (
    <div className="app">
      {!panel &&
        (
          [
            "North",
            "South",
            "East",
            "West",
            "NorthEast",
            "NorthWest",
            "SouthEast",
            "SouthWest",
          ] as const
        ).map((direction) => (
          <div
            aria-hidden="true"
            key={direction}
            className={"resize-handle " + direction}
            onPointerDown={(e) => {
              e.preventDefault();
              void windowHandle.startResizeDragging(direction).catch(onError);
            }}
          />
        ))}
      {panel ? (
        <div className="pm-floating">
          <AnalysisPanel kind={panel} {...analysisProps} floating />
        </div>
      ) : (
        <MeridianShell
          destination={destination}
          onNavigate={navigate}
          minimize={() => void windowHandle.minimize()}
          maximize={() => void windowHandle.toggleMaximize()}
          close={() => void windowHandle.close()}
          onGlobal={setModal}
        >
          {(error || info?.error || info?.task.error) && (
            <InlineNotification
              className="pm-error"
              lowContrast
              kind="error"
              title={t(error || info?.error || info?.task.error || "")}
              aria-label={t("关闭")}
              onClose={() => {
                setError("");
                void run("dismiss").catch(() => {});
              }}
            />
          )}
          <section
            className="pm-page pm-capture"
            hidden={destination !== "capture"}
          >
            <ViewHeading title={t("捕获")} source={info?.sourceName}>
              <CaptureToolbar
                interfaces={interfaces}
                device={prefs.device}
                onDevice={(device) => savePrefs({ ...prefs, device })}
                capturing={capturing}
                refresh={actions.refresh}
                capture={capturing ? actions.stop : actions.start}
                open={actions.open}
                source={info?.context.sourceId ?? 0}
                onSource={(source) =>
                  void run("source", { source }).catch(() => {})
                }
              />
            </ViewHeading>
            {addresses && (
              <div ref={filterForm}>
                <FilterEditor
                  draft={draft}
                  applied={info?.filter ?? null}
                  onChange={setDraft}
                  onApply={() =>
                    void applyFilter(draft)
                      .then(() => setAddresses(false))
                      .catch(onError)
                  }
                  onClose={() => setAddresses(false)}
                  onHelp={() => setHelpExpression(!helpExpression)}
                />
              </div>
            )}
            {addresses && helpExpression && (
              <div className="expression-help">
                <div>
                  {t("点击示例填入草稿，按 Enter 应用。")}{" "}
                  {t("显示表达式筛选已接收报文；BPF 决定网卡采集范围。")}
                </div>
                <div className="examples">
                  {[
                    "tcp",
                    'ip.src == "192.0.2.1"',
                    'ipv6.addr == "2001:db8::/32"',
                    "tcp.port == 443",
                    "packet.error",
                    'http.host contains "example"',
                    'dns.qry.name == "example.com"',
                    'tls.sni == "example.com"',
                  ].map((v) => (
                    <button
                      className="compact"
                      key={v}
                      onClick={() => setDraft({ ...draft, expression: v })}
                    >
                      {v}
                    </button>
                  ))}
                </div>
                <div>{t("应用字段在分析完成前可能为未知。")}</div>
              </div>
            )}
            <div className="pm-capture-grid">
              <section
                className="packet-section"
                inert={narrow && openInspector}
              >
                <div className="section-title pm-packet-toolbar">
                  <strong>{t("数据包")}</strong>
                  <span
                    className="packet-count"
                    title={t("已接收") + " " + (info?.received ?? 0)}
                  >
                    {(info?.total ?? 0).toLocaleString()}
                    {info && String(info.total) !== info.received
                      ? " / " + BigInt(info.received).toLocaleString()
                      : ""}
                  </span>
                  <span className="spacer" />
                  {selected && !openInspector && (
                    <Button
                      kind="ghost"
                      size="sm"
                      onClick={() => setInspector(true)}
                    >
                      {t("报文详情")}
                    </Button>
                  )}
                  <PacketTableActions
                    count={
                      info
                        ? Object.entries(info.filter.addresses).filter(
                            ([key, value]) =>
                              !key.endsWith("Direction") &&
                              value !== "" &&
                              value !== null,
                          ).length +
                          Number(!!info.filter.expression) +
                          Number(!!info.filter.timeRange) +
                          Number(!!info.filter.application)
                        : 0
                    }
                    filterOpen={addresses}
                    onFilter={() => setAddresses(!addresses)}
                    onClear={actions.clear.run}
                    onFind={() => setFind(!find)}
                    onColumns={(event) => openMenu(event, "columns")}
                    onExport={(event) => openMenu(event, "export")}
                    onMore={(event) => openMenu(event, "more")}
                    canExport={!actions.save.disabled}
                  />
                </div>
                {info && hasConditions && (
                  <div className="conditions">
                    {info.filter.application && (
                      <button
                        className="chip"
                        aria-label={t("移除筛选条件") + " · " + t("应用选择")}
                        title={info.filter.application.protocols.join(", ")}
                        onClick={() =>
                          void applyFilter({
                            ...info.filter,
                            application: null,
                          }).catch(onError)
                        }
                      >
                        <span>
                          {t("应用选择")} ·{" "}
                          {info.filter.application.protocols.join(" + ")}
                        </span>{" "}
                        ×
                      </button>
                    )}
                    {info.filter.timeRange && (
                      <button
                        className="chip"
                        aria-label={t("移除筛选条件") + " · " + t("时间选区")}
                        title={
                          info.filter.timeRange.startNs +
                          "–" +
                          info.filter.timeRange.endNs +
                          " ns"
                        }
                        onClick={() =>
                          void applyFilter({
                            ...info.filter,
                            timeRange: null,
                          }).catch(onError)
                        }
                      >
                        <span>
                          {t("时间选区")} ·{" "}
                          {relativeTime(
                            info.filter.timeRange.endNs,
                            info.filter.timeRange.startNs,
                          )}
                        </span>{" "}
                        ×
                      </button>
                    )}
                    {Object.entries(info.filter.addresses)
                      .filter(
                        ([k, v]) =>
                          !k.endsWith("Direction") && v !== "" && v !== null,
                      )
                      .map(([key, value]) => (
                        <button
                          className="chip"
                          key={key}
                          title={String(value)}
                          aria-label={t("移除筛选条件") + " · " + String(value)}
                          onClick={() => {
                            const filter = structuredClone(info.filter);
                            (
                              filter.addresses as unknown as Record<
                                string,
                                unknown
                              >
                            )[key] = ["icmpType", "conversation"].includes(key)
                              ? null
                              : "";
                            void applyFilter(filter).catch(onError);
                          }}
                        >
                          <span>
                            {key}: {String(value)}
                          </span>{" "}
                          ×
                        </button>
                      ))}
                    {info.filter.expression && (
                      <button
                        className="chip"
                        title={info.filter.expression}
                        aria-label={
                          t("移除筛选条件") + " · " + info.filter.expression
                        }
                        onClick={() =>
                          void applyFilter({
                            ...info.filter,
                            expression: "",
                          }).catch(onError)
                        }
                      >
                        <span>{info.filter.expression}</span> ×
                      </button>
                    )}
                  </div>
                )}
                {find && (
                  <div className="find-bar">
                    <Icon name="search" />
                    <input
                      value={query}
                      autoFocus
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder={t("查找")}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && info)
                          void request<string | null>("find", {
                            context: info.context,
                            query,
                            after: selected,
                          })
                            .then((id) =>
                              id
                                ? request<number>("locate", {
                                    context: info.context,
                                    id,
                                  }).then((index) => {
                                    choosePacket(id);
                                    virtual.scrollToIndex(index, {
                                      align: "center",
                                    });
                                  })
                                : setNotice(t("未找到匹配报文")),
                            )
                            .catch(onError);
                      }}
                    />
                    <button className="compact" onClick={() => setFind(false)}>
                      {t("关闭")}
                    </button>
                  </div>
                )}
                <div
                  className="packet-scroll"
                  ref={scroll}
                  tabIndex={0}
                  aria-label={t("数据包")}
                  onKeyDown={(e) => {
                    if (!selected || !page) return;
                    const i = page.rows.findIndex((p) => p.id === selected);
                    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                      const index =
                        page.offset + i + (e.key === "ArrowDown" ? 1 : -1);
                      const row = page.rows[index - page.offset];
                      if (row) {
                        choosePacket(row.id);
                        virtual.scrollToIndex(index);
                      }
                      e.preventDefault();
                    }
                    if (
                      e.key === "ContextMenu" ||
                      (e.shiftKey && e.key === "F10")
                    ) {
                      const p = page.rows.find((p) => p.id === selected);
                      if (p) {
                        const r = e.currentTarget.getBoundingClientRect();
                        packetMenu(
                          {
                            preventDefault() {},
                            clientX: r.left + 60,
                            clientY: r.top + 50,
                          } as React.MouseEvent,
                          p,
                          "summary",
                        );
                        e.preventDefault();
                      }
                    }
                  }}
                >
                  {!!info?.total && (
                    <Table
                      size="sm"
                      className="pm-packet-table"
                      aria-label={t("数据包")}
                      aria-rowcount={info.total + 1}
                    >
                      <TableHead>
                        <TableRow
                          className="table-head"
                          style={{
                            gridTemplateColumns: columns,
                            minWidth: tableWidth,
                          }}
                        >
                          {visibleColumns.map((key) => {
                            const i = packetColumns.indexOf(key);
                            const c = [
                              "编号",
                              "时间",
                              "源地址",
                              "目的地址",
                              "协议",
                              "长度",
                              "摘要",
                            ][i];
                            const sortColumn = [
                              "id",
                              "timestamp",
                              "source",
                              "destination",
                              "protocol",
                              "length",
                            ][i];
                            const sorted = info.sort.column === sortColumn;
                            return (
                              <TableHeader
                                key={key}
                                aria-sort={
                                  sorted
                                    ? info.sort.descending
                                      ? "descending"
                                      : "ascending"
                                    : undefined
                                }
                              >
                                <button
                                  type="button"
                                  className="pm-sort-heading"
                                  disabled={i === 6}
                                  onClick={() =>
                                    info &&
                                    i < 6 &&
                                    void run("sort", {
                                      context: info.context,
                                      sort: {
                                        column: [
                                          "id",
                                          "timestamp",
                                          "source",
                                          "destination",
                                          "protocol",
                                          "length",
                                        ][i],
                                        descending:
                                          info.sort.column ===
                                          [
                                            "id",
                                            "timestamp",
                                            "source",
                                            "destination",
                                            "protocol",
                                            "length",
                                          ][i]
                                            ? !info.sort.descending
                                            : false,
                                      },
                                    }).catch(() => {})
                                  }
                                >
                                  {t(c)}
                                  {sorted
                                    ? info.sort.descending
                                      ? " ↓"
                                      : " ↑"
                                    : ""}
                                </button>
                                <i
                                  className="column-resizer"
                                  onPointerDown={(e) => {
                                    e.preventDefault();
                                    e.stopPropagation();
                                    const node = e.currentTarget;
                                    node.setPointerCapture(e.pointerId);
                                    const start = e.clientX,
                                      width = cols[i];
                                    const move = (v: PointerEvent) => {
                                      const next = [...cols];
                                      next[i] = Math.max(
                                        45,
                                        width + v.clientX - start,
                                      );
                                      const l = {
                                        ...layoutRef.current,
                                        columns: next,
                                      };
                                      setLayout(l);
                                      layoutRef.current = l;
                                    };
                                    const up = () => {
                                      node.removeEventListener(
                                        "pointermove",
                                        move,
                                      );
                                      node.removeEventListener("pointerup", up);
                                      saveLayout(layoutRef.current);
                                    };
                                    node.addEventListener("pointermove", move);
                                    node.addEventListener("pointerup", up);
                                  }}
                                />
                              </TableHeader>
                            );
                          })}
                        </TableRow>
                      </TableHead>
                      <TableBody
                        style={{
                          height: virtual.getTotalSize(),
                          position: "relative",
                          minWidth: tableWidth,
                        }}
                      >
                        {virtualRows.map((v) => {
                          const p = page?.rows[v.index - (page?.offset ?? 0)];
                          return p ? (
                            <TableRow
                              data-packet={p.id}
                              key={p.id}
                              aria-rowindex={v.index + 2}
                              tabIndex={p.id === selected ? 0 : -1}
                              aria-selected={p.id === selected}
                              className={
                                "packet-row " +
                                (p.id === selected ? "selected" : "") +
                                (p.error ? " malformed" : "")
                              }
                              style={{
                                transform: `translateY(${v.start}px)`,
                                gridTemplateColumns: columns,
                              }}
                              onClick={() => choosePacket(p.id)}
                              onKeyDown={(event) => {
                                if (event.key === "Enter") {
                                  event.preventDefault();
                                  choosePacket(p.id);
                                }
                              }}
                              onContextMenu={(e) =>
                                packetMenu(
                                  e,
                                  p,
                                  (e.target as HTMLElement).dataset.cell ??
                                    "summary",
                                )
                              }
                              title={p.error || p.summary}
                            >
                              {visibleColumns.map((key) => (
                                <TableCell
                                  data-cell={key}
                                  data-protocol={
                                    key === "protocol" ? p.protocol : undefined
                                  }
                                  key={key}
                                  title={
                                    key === "timestampNs"
                                      ? p.timestampValid
                                        ? packetCell(p, key, t) +
                                          " · " +
                                          p.timestampNs +
                                          " ns"
                                        : "—"
                                      : packetCell(p, key, t)
                                  }
                                >
                                  {packetCell(p, key, t)}
                                </TableCell>
                              ))}
                            </TableRow>
                          ) : null;
                        })}
                      </TableBody>
                    </Table>
                  )}
                  {!info?.total && (
                    <div className="empty empty-workspace">
                      <Icon
                        name={
                          info?.filter.expression ||
                          info?.filter.addresses.protocol
                            ? "filter"
                            : "tcp"
                        }
                      />
                      <strong>
                        {t(
                          info?.retained
                            ? "筛选结果为空"
                            : info?.captureState === "capturing"
                              ? "等待数据包"
                              : info?.context.sourceId === 0 &&
                                  !interfaces.length
                                ? "没有可用网卡"
                                : "尚未开始",
                        )}
                      </strong>
                      <p>{t("首次打开可从开始捕获或打开文件进入。")}</p>
                      <div>
                        <button onClick={() => void open()}>
                          {t("打开文件")}
                        </button>
                        {info?.retained ? (
                          <button
                            onClick={() =>
                              void applyFilter(emptyFilter()).catch(onError)
                            }
                          >
                            {t("清空筛选")}
                          </button>
                        ) : (
                          <button
                            disabled={capturing || !prefs.device}
                            className="primary"
                            onClick={() => void start()}
                          >
                            {t("开始")}
                          </button>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              </section>
              {openInspector && (
                <>
                  {narrow && (
                    <div
                      className="pm-inspector-scrim"
                      onClick={closeInspector}
                    />
                  )}
                  <aside
                    ref={detailPanel}
                    className={
                      "pm-inspector" + (narrow ? " pm-inspector-overlay" : "")
                    }
                    role={narrow ? "dialog" : "complementary"}
                    aria-modal={narrow || undefined}
                    aria-labelledby="packet-inspector-title"
                  >
                    <div className="pm-inspector-title">
                      <h2 id="packet-inspector-title">
                        {t("报文详情")} <span>#{selected}</span>
                      </h2>
                      <Button
                        kind="ghost"
                        size="sm"
                        hasIconOnly
                        renderIcon={Close}
                        iconDescription={t("关闭")}
                        onClick={closeInspector}
                      />
                    </div>
                    <PacketInspectorBody
                      narrow={narrow}
                      tab={detailTab}
                      onTab={setDetailTab}
                      t={t}
                      fields={
                        <Fields
                          key={info?.context.dataGeneration + ":" + selected}
                          fields={details?.fields ?? []}
                          selected={field}
                          onSelect={selectField}
                          help={help}
                          setHelp={setHelp}
                          onMenu={(event, value) => fieldMenu(event, value)}
                        />
                      }
                      bytes={
                        <Hex
                          page={bytes}
                          field={field?.field ?? null}
                          onPage={(offset) =>
                            selected && void getDetails(selected, offset, true)
                          }
                        />
                      }
                    />
                    <div className="pm-inspector-actions">
                      <Button
                        size="sm"
                        kind="ghost"
                        renderIcon={Network_3}
                        onClick={() => void openPanel("application")}
                      >
                        {t("应用分析")}
                      </Button>
                    </div>
                  </aside>
                </>
              )}
            </div>
          </section>
          <section
            className="pm-page pm-traffic"
            hidden={destination !== "traffic"}
          >
            <ViewHeading title={t("流量")} source={info?.sourceName} />
            <TimelinePanel
              info={info}
              theme={prefs.theme}
              collapsed={false}
              visible={destination === "traffic"}
              initialMode="tracks"
              height={400}
              onHeight={() => {}}
              onSeek={(source, id, index, jump) => {
                if (
                  infoRef.current &&
                  contextKey(source) === contextKey(infoRef.current.context)
                ) {
                  if (jump) showPacket(id, index);
                  else choosePacket(id);
                }
              }}
              onFilter={applyFilter}
              onError={onError}
              target={overviewTarget}
              chartStyle={
                layout.trafficChartStyle === "area" ||
                layout.trafficChartStyle === "bars"
                  ? layout.trafficChartStyle
                  : "line"
              }
              onChartStyle={(trafficChartStyle) =>
                saveLayout({ ...layoutRef.current, trafficChartStyle })
              }
            />
          </section>
          <section
            className="pm-page pm-sessions"
            hidden={destination !== "sessions"}
          >
            <ViewHeading title={t("会话")} source={info?.sourceName}>
              <Button
                kind="ghost"
                size="sm"
                renderIcon={ArrowUpRight}
                disabled={!hasSessionView}
                onClick={() => void setPanelMode(sessionKind, "float")}
              >
                {t("独立窗口")}
              </Button>
            </ViewHeading>
            <Tabs
              selectedIndex={sessionKind === "tcp" ? 0 : 1}
              onChange={({ selectedIndex }) => {
                const kind = selectedIndex === 0 ? "tcp" : "application";
                if (boundPanels.includes(kind)) setSessionKind(kind);
                else void openPanel(kind);
              }}
            >
              <TabList aria-label={t("会话")} contained size="sm">
                <Tab>{t("TCP 会话")}</Tab>
                <Tab
                  disabled={!selected && !boundPanels.includes("application")}
                >
                  {t("应用分析")}
                </Tab>
              </TabList>
              <TabPanels>
                {(["tcp", "application"] as const).map((kind) => (
                  <TabPanel key={kind}>
                    {destination === "sessions" &&
                      kind === sessionKind &&
                      (hasSessionView ? (
                        <AnalysisPanel kind={kind} {...analysisProps} />
                      ) : (
                        <div className="pm-empty-session">
                          <h2>{t("选择来源后查看会话")}</h2>
                          <Button
                            size="sm"
                            onClick={() => setDestination("capture")}
                          >
                            {t("转到捕获")}
                          </Button>
                        </div>
                      ))}
                  </TabPanel>
                ))}
              </TabPanels>
            </Tabs>
          </section>
        </MeridianShell>
      )}
      <WorkbenchStatus
        info={info}
        notice={notice}
        onCancel={(kind) => void run("cancel", { kind }).catch(() => {})}
      />
      {menu && <ContextMenu {...menu} onClose={() => setMenu(null)} />}
      {modal && (
        <ComposedModal
          open
          onClose={() => setModal("")}
          size="sm"
          className="pm-modal"
        >
          <ModalHeader
            title={t(
              (
                {
                  commands: "命令面板",
                  settings: "设置",
                  help: "帮助",
                  about: "关于",
                  appearance: "外观与语言",
                  capture: "捕获设置",
                  recording: "录制",
                  statistics: "统计",
                  diagnostics: "诊断",
                } as Record<string, string>
              )[modal] ?? "设置",
            )}
            closeModal={() => setModal("")}
          />
          <ModalBody className="modal-body">
            {modal === "settings" && (
              <div className="pm-settings-actions">
                {[
                  actions.appearance,
                  actions.captureSettings,
                  actions.statistics,
                  actions.diagnostics,
                  { name: "录制", run: () => setModal("recording") },
                  {
                    name: "TLS 密钥",
                    run: () =>
                      void choose("keys")
                        .then((path) => (path ? run("keys", { path }) : null))
                        .catch(onError),
                  },
                  {
                    name: "导入旧版设置",
                    run: () =>
                      void choose("ini")
                        .then((path) =>
                          path
                            ? invoke<Preferences>("import_preferences", {
                                path,
                              }).then(setPrefs)
                            : null,
                        )
                        .catch(onError),
                  },
                  actions.resetLayout,
                ].map((action) => (
                  <Button
                    key={action.name}
                    kind="ghost"
                    size="sm"
                    onClick={action.run}
                  >
                    {t(action.name)}
                  </Button>
                ))}
              </div>
            )}
            {modal === "help" && (
              <div className="pm-help">
                <p>
                  {t(
                    "打开文件或选择网卡开始捕获。选中报文可查看字段和原始字节。",
                  )}
                </p>
                <dl>
                  {[
                    ["Ctrl+O", "打开文件"],
                    ["Ctrl+F", "查找"],
                    ["Ctrl+Z", "撤回筛选"],
                    ["Ctrl+K", "命令面板"],
                    ["F6", "停止"],
                  ].map(([key, label]) => (
                    <div key={key}>
                      <dt>
                        <kbd>{key}</kbd>
                      </dt>
                      <dd>{t(label)}</dd>
                    </div>
                  ))}
                </dl>
              </div>
            )}
            {modal === "about" && (
              <div className="pm-about">
                <img
                  src={prefs.theme === "light" ? brandLight : brandDark}
                  width={64}
                  height={64}
                  alt=""
                />
                <strong>{PRODUCT_NAME}</strong>
                <p>{t("网络报文分析")}</p>
                <p>{PREVIEW_VERSION}</p>
              </div>
            )}
            {modal === "commands" && (
              <div className="command-palette">
                <input
                  autoFocus
                  placeholder={t("搜索命令")}
                  aria-label={t("搜索命令")}
                  value={commandQuery}
                  onChange={(e) => setCommandQuery(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key !== "Enter" && e.key !== "ArrowDown") return;
                    e.preventDefault();
                    const first =
                      e.currentTarget.parentElement?.querySelector<HTMLButtonElement>(
                        "button:not(:disabled)",
                      );
                    if (e.key === "Enter") first?.click();
                    else first?.focus();
                  }}
                />
                {commands
                  .filter((c) =>
                    t(c.name)
                      .toLowerCase()
                      .includes(commandQuery.toLowerCase()),
                  )
                  .map((command) => (
                    <button
                      key={command.name}
                      disabled={command.disabled}
                      onKeyDown={(e) => {
                        if (!["ArrowUp", "ArrowDown"].includes(e.key)) return;
                        e.preventDefault();
                        const buttons = [
                          ...e.currentTarget.parentElement!.querySelectorAll<HTMLButtonElement>(
                            "button:not(:disabled)",
                          ),
                        ];
                        const index = buttons.indexOf(e.currentTarget),
                          next = index + (e.key === "ArrowDown" ? 1 : -1);
                        if (next < 0)
                          e.currentTarget.parentElement
                            ?.querySelector("input")
                            ?.focus();
                        else buttons[next % buttons.length]?.focus();
                      }}
                      onClick={() => {
                        setModal("");
                        command.run();
                      }}
                    >
                      <span>{t(command.name)}</span>
                      <kbd>{command.shortcut ?? "↵"}</kbd>
                    </button>
                  ))}
              </div>
            )}
            {modal === "capture" && (
              <>
                <label>
                  BPF
                  <input
                    value={prefs.bpf}
                    onChange={(e) =>
                      savePrefs({ ...prefs, bpf: e.target.value })
                    }
                    placeholder="tcp port 443"
                    disabled={capturing}
                  />
                </label>
                <p className="muted">
                  {t("显示表达式筛选已接收报文；BPF 决定网卡采集范围。")}
                </p>
              </>
            )}
            {modal === "appearance" && (
              <>
                <label>
                  {t("外观")}
                  <select
                    value={prefs.theme}
                    onChange={(e) =>
                      savePrefs({
                        ...prefs,
                        theme: e.target.value as Preferences["theme"],
                      })
                    }
                  >
                    <option value="dark">{t("深色")}</option>
                    <option value="light">{t("浅色")}</option>
                  </select>
                </label>
                <label>
                  {t("语言")}
                  <select
                    value={prefs.language}
                    onChange={(e) =>
                      savePrefs({
                        ...prefs,
                        language: e.target.value as Preferences["language"],
                      })
                    }
                  >
                    <option value="zh-CN">简体中文</option>
                    <option value="zh-TW">繁體中文</option>
                    <option value="en">English</option>
                  </select>
                </label>
                <p className="muted">
                  {t(
                    "选择旧版 preferences.json 或 INI。导入的偏好保存到 Packet Meridian。",
                  )}
                </p>
              </>
            )}
            {modal === "recording" && (
              <>
                <label className="checkbox">
                  <input
                    type="checkbox"
                    checked={recording}
                    disabled={capturing}
                    onChange={(e) => setRecording(e.target.checked)}
                  />
                  {t("启用滚动录制")}
                </label>
                <label>
                  {t("目录")}
                  <div className="input-action">
                    <input
                      value={prefs.recording.directory}
                      disabled={capturing}
                      onChange={(e) =>
                        savePrefs({
                          ...prefs,
                          recording: {
                            ...prefs.recording,
                            directory: e.target.value,
                          },
                        })
                      }
                    />
                    <button
                      disabled={capturing}
                      onClick={() =>
                        void choose("directory")
                          .then(
                            (path) =>
                              path &&
                              savePrefs({
                                ...prefs,
                                recording: {
                                  ...prefs.recording,
                                  directory: path,
                                },
                              }),
                          )
                          .catch(onError)
                      }
                    >
                      …
                    </button>
                  </div>
                </label>
                <label>
                  {t("文件前缀")}
                  <input
                    value={prefs.recording.prefix}
                    disabled={capturing}
                    onChange={(e) =>
                      savePrefs({
                        ...prefs,
                        recording: {
                          ...prefs.recording,
                          prefix: e.target.value,
                        },
                      })
                    }
                  />
                </label>
                <label>
                  {t("每文件 MiB")}
                  <input
                    type="number"
                    min="1"
                    max="4096"
                    disabled={capturing}
                    value={prefs.recording.segmentMib}
                    onChange={(e) =>
                      savePrefs({
                        ...prefs,
                        recording: {
                          ...prefs.recording,
                          segmentMib: Number(e.target.value),
                        },
                      })
                    }
                  />
                </label>
                <label>
                  {t("文件数上限")}
                  <input
                    type="number"
                    min="1"
                    max="10000"
                    disabled={capturing}
                    value={prefs.recording.maximumFiles}
                    onChange={(e) =>
                      savePrefs({
                        ...prefs,
                        recording: {
                          ...prefs.recording,
                          maximumFiles: Number(e.target.value),
                        },
                      })
                    }
                  />
                </label>
                <p className="muted">{info?.recording.error}</p>
              </>
            )}
            {modal === "diagnostics" && (
              <dl>
                <dt>{t("来源")}</dt>
                <dd>{info?.sourcePath || info?.sourceName}</dd>
                <dt>{t("已保留")}</dt>
                <dd>
                  {info?.retained} ·{" "}
                  {((info?.retainedBytes ?? 0) / 1048576).toFixed(2)} MiB
                </dd>
                <dt>{t("队列丢弃")}</dt>
                <dd>{info?.queueDropped}</dd>
                <dt>{t("驱动丢弃")}</dt>
                <dd>{info?.driverDropped ?? t("未知")}</dd>
                <dt>{t("录制")}</dt>
                <dd>
                  {info?.recording.files.join("\n") ||
                    info?.recording.error ||
                    "—"}
                </dd>
              </dl>
            )}
            {modal === "statistics" && info && (
              <StatisticsPanel info={info} onError={onError} />
            )}
          </ModalBody>
          <ModalFooter>
            <Button kind="secondary" onClick={() => setModal("")}>
              {t("关闭")}
            </Button>
          </ModalFooter>
        </ComposedModal>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<Root />);
