import { useEffect, useState, type MouseEvent, type ReactNode } from "react";
import {
  Button,
  Grid,
  Column as GridColumn,
  Header,
  HeaderGlobalAction,
  HeaderGlobalBar,
  HeaderMenuButton,
  HeaderName,
  Select,
  SelectItem,
  SideNav,
  SideNavItems,
  SideNavLink,
  TextInput,
  Theme,
  Tile,
} from "@carbon/react";
import {
  Activity,
  ChartBar,
  RadioButtonChecked,
  Stethoscope,
  Close,
  Column,
  DataTable,
  Download,
  Filter,
  FolderOpen,
  Help,
  Information,
  OverflowMenuHorizontal,
  Play,
  Renew,
  Search,
  Settings,
  Stop,
  Network_3,
} from "@carbon/react/icons";
import { useT } from "./i18n";
import { emptyFilter, type DisplayFilter, type ViewInfo } from "./types";
import mark from "./assets/packet-meridian/mark-dark.svg";

export const PRODUCT_NAME = "Packet Meridian";
export const PREVIEW_VERSION = "3.0.0-preview.2";
export type Destination = "capture" | "traffic" | "sessions" | "files";
export type WorkbenchTool = "recording" | "statistics" | "diagnostics";
export const destinations = [
  { id: "capture", label: "捕获", icon: DataTable },
  { id: "traffic", label: "流量", icon: Activity },
  { id: "sessions", label: "会话", icon: Network_3 },
  { id: "files", label: "文件", icon: FolderOpen },
] as const;
const tools = [
  { id: "recording", label: "录制", icon: RadioButtonChecked },
  { id: "statistics", label: "统计", icon: ChartBar },
  { id: "diagnostics", label: "诊断", icon: Stethoscope },
] as const;

type Action = { run: () => void; disabled?: boolean };
type MenuTrigger = (event: MouseEvent<HTMLButtonElement>) => void;

export function MeridianShell({
  destination,
  onNavigate,
  onTool,
  minimize,
  maximize,
  close,
  onGlobal,
  children,
}: {
  destination: Destination;
  onNavigate: (destination: Destination) => void;
  onTool: (tool: WorkbenchTool, launcher: HTMLElement) => void;
  minimize: () => void;
  maximize: () => void;
  close: () => void;
  onGlobal: (item: "settings" | "help" | "about") => void;
  children: ReactNode;
}) {
  const t = useT();
  const [expanded, setExpanded] = useState(false);
  const [wide, setWide] = useState(
    () => matchMedia("(min-width: 66rem)").matches,
  );
  useEffect(() => {
    const media = matchMedia("(min-width: 66rem)");
    const update = () => setWide(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  useEffect(() => {
    if (!expanded || wide) return;
    const dismiss = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setExpanded(false);
        document.querySelector<HTMLButtonElement>(".pm-menu-toggle")?.focus();
      }
    };
    document.addEventListener("keydown", dismiss);
    return () => document.removeEventListener("keydown", dismiss);
  }, [expanded, wide]);
  const selectPage = (next: Destination) => {
    onNavigate(next);
    setExpanded(false);
    requestAnimationFrame(() =>
      document
        .querySelector<HTMLElement>(".pm-page:not([hidden]) .pm-page-title")
        ?.focus(),
    );
  };
  return (
    <>
      <Theme theme="g100" className="pm-shell">
        <Header aria-label={PRODUCT_NAME} className="pm-header">
          {!wide && (
            <HeaderMenuButton
              aria-label={t(expanded ? "关闭导航" : "打开导航")}
              aria-controls="product-nav"
              aria-expanded={expanded}
              isActive={expanded}
              className="pm-menu-toggle"
              onClick={() => setExpanded(!expanded)}
            />
          )}
          <HeaderName
            href="#capture"
            prefix=""
            onClick={(event) => {
              event.preventDefault();
              selectPage("capture");
            }}
          >
            <img src={mark} width="24" height="24" alt="" />
            <span>{PRODUCT_NAME}</span>
          </HeaderName>
          <div className="pm-drag" data-tauri-drag-region />
          <HeaderGlobalBar className="pm-global">
            <HeaderGlobalAction
              aria-label={t("设置")}
              tooltipAlignment="end"
              onClick={() => onGlobal("settings")}
            >
              <Settings size={20} />
            </HeaderGlobalAction>
            <HeaderGlobalAction
              aria-label={t("快捷键")}
              tooltipAlignment="end"
              onClick={() => onGlobal("help")}
            >
              <Help size={20} />
            </HeaderGlobalAction>
            <HeaderGlobalAction
              aria-label={t("关于")}
              tooltipAlignment="end"
              onClick={() => onGlobal("about")}
            >
              <Information size={20} />
            </HeaderGlobalAction>
          </HeaderGlobalBar>
          <button
            className="pm-window-action"
            type="button"
            aria-label={t("最小化")}
            onClick={minimize}
          >
            ―
          </button>
          <button
            className="pm-window-action"
            type="button"
            aria-label={t("最大化或还原")}
            onClick={maximize}
          >
            □
          </button>
          <button
            className="pm-window-action pm-window-close"
            type="button"
            aria-label={t("关闭")}
            onClick={close}
          >
            ×
          </button>
        </Header>
      </Theme>
      <div className={"pm-frame" + (wide ? " pm-wide" : "")}>
        <SideNav
          id="product-nav"
          aria-label={t("工作区")}
          expanded={wide || expanded}
          inert={!wide && !expanded}
          isPersistent={wide}
          isChildOfHeader={false}
          className="pm-side-nav"
          onSideNavBlur={() => {
            if (!wide) setExpanded(false);
          }}
        >
          <SideNavItems>
            <li className="pm-nav-label" role="presentation">
              {t("工作区")}
            </li>
            {destinations.map((item) => (
              <SideNavLink
                key={item.id}
                href={"#" + item.id}
                renderIcon={item.icon}
                isActive={item.id === destination}
                aria-current={item.id === destination ? "page" : undefined}
                onClick={(event) => {
                  event.preventDefault();
                  selectPage(item.id);
                }}
              >
                {t(item.label)}
              </SideNavLink>
            ))}
            <li className="pm-nav-label pm-nav-tools" role="presentation">
              {t("工具")}
            </li>
            {tools.map((item) => (
              <SideNavLink
                as="button"
                type="button"
                key={item.id}
                data-tool={item.id}
                aria-haspopup="dialog"
                renderIcon={item.icon}
                onClick={(event) => {
                  const launcher = wide
                    ? event.currentTarget
                    : (document.querySelector<HTMLElement>(".pm-menu-toggle") ??
                      event.currentTarget);
                  setExpanded(false);
                  onTool(item.id, launcher);
                }}
              >
                {t(item.label)}
              </SideNavLink>
            ))}
          </SideNavItems>
        </SideNav>
        <main className="pm-content" id="main-content">
          {children}
        </main>
      </div>
    </>
  );
}

export function ViewHeading({
  title,
  source,
  children,
}: {
  title: string;
  source?: string;
  children?: ReactNode;
}) {
  return (
    <Grid className="pm-view-heading" narrow fullWidth>
      <GridColumn
        sm={4}
        md={8}
        lg={children ? 4 : 16}
        className="pm-heading-copy"
      >
        <h1 className="pm-page-title" tabIndex={-1}>
          {title}
        </h1>
        {source && <p title={source}>{source}</p>}
      </GridColumn>
      {children && (
        <GridColumn sm={4} md={8} lg={12} className="pm-heading-actions">
          {children}
        </GridColumn>
      )}
    </Grid>
  );
}

export function CaptureToolbar({
  interfaces,
  device,
  onDevice,
  capturing,
  refresh,
  capture,
  open,
  source,
  onSource,
}: {
  interfaces: { name: string; description: string; addresses: string[] }[];
  device: string;
  onDevice: (device: string) => void;
  capturing: boolean;
  refresh: Action;
  capture: Action;
  open: Action;
  source: number;
  onSource: (source: number) => void;
}) {
  const t = useT();
  return (
    <div
      className="pm-capture-controls"
      role="group"
      aria-label={t("捕获与文件")}
    >
      <Select
        id="capture-source"
        size="sm"
        hideLabel
        value={source}
        onChange={(event) => onSource(Number(event.target.value))}
        labelText={t("数据来源")}
      >
        <SelectItem value="0" text={t("实时")} />
        <SelectItem value="1" text={t("文件")} />
      </Select>
      <Select
        id="capture-device"
        size="sm"
        hideLabel
        value={device}
        disabled={capturing}
        onChange={(e) => onDevice(e.target.value)}
        labelText={t("选择网卡")}
        title={device}
      >
        <SelectItem value="" text={t("选择网卡")} />
        {device && !interfaces.some((item) => item.name === device) && (
          <SelectItem value={device} text={device} />
        )}
        {interfaces.map((item) => (
          <SelectItem
            key={item.name}
            value={item.name}
            text={item.description || item.name}
          />
        ))}
      </Select>
      <Button
        kind="ghost"
        hasIconOnly
        size="sm"
        renderIcon={Renew}
        iconDescription={t("刷新接口")}
        disabled={refresh.disabled}
        onClick={refresh.run}
      />
      <Button
        kind="tertiary"
        size="sm"
        className="pm-open-action"
        renderIcon={FolderOpen}
        disabled={open.disabled}
        onClick={open.run}
      >
        {t("打开文件")}
      </Button>
      <Button
        size="sm"
        className="pm-capture-action"
        renderIcon={capturing ? Stop : Play}
        disabled={capture.disabled}
        onClick={capture.run}
      >
        {t(capturing ? "停止" : "开始")}
      </Button>
    </div>
  );
}

export function PacketTableActions({
  filterOpen,
  onFilter,
  onFind,
  onColumns,
  onExport,
  onMore,
  canExport,
}: {
  filterOpen: boolean;
  onFilter: () => void;
  onFind: () => void;
  onColumns: MenuTrigger;
  onExport: MenuTrigger;
  onMore: MenuTrigger;
  canExport: boolean;
}) {
  const t = useT();
  return (
    <div className="pm-table-actions" role="group" aria-label={t("报文表操作")}>
      <Button
        kind="ghost"
        size="sm"
        hasIconOnly
        renderIcon={Search}
        iconDescription={t("查找")}
        onClick={onFind}
      />
      <Button
        kind="ghost"
        size="sm"
        renderIcon={Filter}
        onClick={onFilter}
        aria-expanded={filterOpen}
      >
        {t("筛选")}
      </Button>
      <Button
        kind="ghost"
        size="sm"
        hasIconOnly
        renderIcon={Column}
        iconDescription={t("列设置")}
        onClick={onColumns}
        aria-haspopup="menu"
      />
      <Button
        kind="ghost"
        size="sm"
        hasIconOnly
        renderIcon={Download}
        iconDescription={t("导出")}
        disabled={!canExport}
        onClick={onExport}
        aria-haspopup="menu"
      />
      <Button
        kind="ghost"
        size="sm"
        hasIconOnly
        renderIcon={OverflowMenuHorizontal}
        iconDescription={t("更多")}
        onClick={onMore}
        aria-haspopup="menu"
      />
    </div>
  );
}

export function FilterEditor({
  applied,
  draft,
  onChange,
  onApply,
  onClose,
  onExamples,
  examplesOpen,
}: {
  applied: DisplayFilter | null;
  draft: DisplayFilter;
  onChange: (value: DisplayFilter) => void;
  onApply: () => void;
  onClose: () => void;
  onExamples: () => void;
  examplesOpen: boolean;
}) {
  const t = useT();
  const address = (
    key: keyof DisplayFilter["addresses"],
    value: string | number | null,
  ) => onChange({ ...draft, addresses: { ...draft.addresses, [key]: value } });
  return (
    <Tile className="pm-filter-editor">
      <form
        onSubmit={(event) => {
          event.preventDefault();
          onApply();
        }}
      >
        <header>
          <h2>{t("显示筛选")}</h2>
          <Button
            kind="ghost"
            size="sm"
            hasIconOnly
            renderIcon={Close}
            iconDescription={t("关闭")}
            onClick={onClose}
          />
        </header>
        <div className="pm-filter-fields">
          <Select
            id="filter-protocol"
            size="sm"
            value={draft.addresses.protocol}
            labelText={t("协议")}
            onChange={(e) =>
              onChange({
                ...draft,
                addresses: {
                  ...draft.addresses,
                  protocol: e.target.value,
                  icmpType: null,
                },
              })
            }
          >
            {[
              "",
              "Ethernet",
              "IPv4",
              "IPv6",
              "ARP",
              "ICMP",
              "ICMPv6",
              "TCP",
              "UDP",
            ].map((value) => (
              <SelectItem
                key={value}
                value={value}
                text={value || t("全部协议")}
              />
            ))}
          </Select>
          {draft.addresses.protocol === "ICMP" && (
            <Select
              id="filter-icmp"
              size="sm"
              value={draft.addresses.icmpType ?? ""}
              labelText={t("ICMP 类型")}
              onChange={(e) =>
                address(
                  "icmpType",
                  e.target.value === "" ? null : Number(e.target.value),
                )
              }
            >
              {["", 8, 0, 11, 3].map((v) => (
                <SelectItem
                  key={v}
                  value={v}
                  text={v === "" ? t("全部类型") : String(v)}
                />
              ))}
            </Select>
          )}
          {(["mac", "ip"] as const).map((key) => {
            const direction = key === "mac" ? "macDirection" : "ipDirection";
            return (
              <div className="pm-address-field" key={key}>
                <TextInput
                  id={"filter-" + key}
                  size="sm"
                  value={draft.addresses[key]}
                  labelText={t(key === "mac" ? "MAC 地址" : "IP 地址")}
                  onChange={(e) => address(key, e.target.value)}
                />
                <Select
                  id={"filter-dir-" + key}
                  size="sm"
                  value={draft.addresses[direction]}
                  labelText={t("方向")}
                  onChange={(e) => address(direction, e.target.value)}
                >
                  {["either", "source", "destination"].map((value, i) => (
                    <SelectItem
                      key={value}
                      value={value}
                      text={t(["任一方向", "源地址", "目的地址"][i])}
                    />
                  ))}
                </Select>
              </div>
            );
          })}
          <div className="pm-expression">
            <TextInput
              id="display-expression"
              size="sm"
              value={draft.expression}
              labelText={t("显示表达式")}
              onChange={(e) =>
                onChange({ ...draft, expression: e.target.value })
              }
            />
            <Button
              kind="ghost"
              size="sm"
              type="button"
              aria-expanded={examplesOpen}
              aria-controls="expression-examples"
              onClick={onExamples}
            >
              {t("示例")}
            </Button>
          </div>
        </div>
        <div className="pm-filter-actions">
          <Button
            kind="ghost"
            size="sm"
            type="button"
            onClick={() => onChange(applied ?? emptyFilter())}
          >
            {t("恢复已应用条件")}
          </Button>
          <Button size="sm" type="submit">
            {t("应用筛选")}
          </Button>
        </div>
      </form>
    </Tile>
  );
}

const captureLabels: Record<string, string> = {
  starting: "启动中",
  capturing: "捕获中",
  stopping: "停止中",
  failed: "捕获失败",
};

export function WorkbenchStatus({
  info,
  notice,
  onCancel,
}: {
  info: ViewInfo | null;
  notice: string;
  onCancel: (task: "open" | "export") => void;
}) {
  const t = useT();
  const capture = info?.captureState ?? "idle";
  const opening = info?.task.opening;
  const exporting = info?.task.exporting;
  const recording = info?.recording;
  return (
    <footer className="workbench-status">
      <span
        className={
          "status-dot" +
          (capture === "failed" ? " failed" : capture === "idle" ? " idle" : "")
        }
        aria-hidden="true"
      />
      <span>{t(captureLabels[capture] ?? "就绪")}</span>
      {(opening || exporting) && (
        <span className="status-task">
          <span>
            {opening
              ? t("打开中")
              : t("导出中") + " " + (info?.task.exportProgress ?? 0) + "%"}
          </span>
          <button
            className="ghost compact"
            onClick={() => onCancel(opening ? "open" : "export")}
          >
            {t("取消任务")}
          </button>
        </span>
      )}
      {recording?.active && (
        <span className="record-dot">
          ● {t("录制")} · {t("已写入")} {recording.packets}
        </span>
      )}
      {recording?.filtered && (
        <span className="recording-counts">
          {!recording.active && (
            <span>
              {t("已写入")} {recording.packets}
            </span>
          )}
          <span>
            {t("待判定")} {recording.filtered.pending}
          </span>
          <span>
            {t("未判定")} {recording.filtered.undetermined}
          </span>
          {recording.filtered.evicted > 0 && (
            <span className="status-warning">
              {t("缓存淘汰")} {recording.filtered.evicted}
            </span>
          )}
        </span>
      )}
      {!!recording?.queueDropped && (
        <span className="status-warning">
          {t("录制队列丢弃")} {recording.queueDropped}
        </span>
      )}
      {recording?.error && !recording.queueDropped && (
        <span className="status-warning" title={t(recording.error)}>
          {t("写盘失败")}
        </span>
      )}
      {recording?.stopping && !recording.active && (
        <span>{t("录制收尾中")}</span>
      )}
      <span className="spacer" />
      <span className="status-notice" title={notice || undefined} role="status">
        {notice}
      </span>
      <span
        className={
          Number(info?.queueDropped) > 0 || Number(info?.driverDropped) > 0
            ? "status-warning"
            : ""
        }
        title={t("驱动丢弃") + " · " + (info?.driverDropped ?? t("未知"))}
      >
        {t("队列丢弃")} {info?.queueDropped ?? 0}
        {Number(info?.driverDropped) > 0 &&
          " · " + t("驱动丢弃") + " " + info?.driverDropped}
      </span>
    </footer>
  );
}
