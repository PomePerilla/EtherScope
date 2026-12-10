export interface SourceContext {
  sourceId: number;
  dataGeneration: string;
  analysisGeneration: string;
}
export type PanelKind = "tcp" | "application";
export interface AddressFilter {
  mac: string;
  ip: string;
  macDirection: "either" | "source" | "destination";
  ipDirection: "either" | "source" | "destination";
  protocol: string;
  icmpType: number | null;
  conversation: string | null;
}
export interface DisplayFilter {
  application?: ApplicationSelection | null;
  timeRange?: { startNs: string; endNs: string } | null;
  addresses: AddressFilter;
  expression: string;
}
export interface RecordingSettings {
  mode?: "all" | "matching";
  directory: string;
  prefix: string;
  segmentMib: number;
  maximumFiles: number;
  format: "pcap" | "pcapng";
  diskMib?: number;
  seconds?: number;
}
export interface RecordingInfo {
  queueDropped?: number;
  filtered?: {
    criteria: DisplayFilter;
    pending: number;
    undetermined: number;
    evicted: number;
  };
  active: boolean;
  stopping: boolean;
  packets: string;
  bytes: string;
  files: string[];
  error: string;
}
export type DockMode = "closed" | "right" | "bottom" | "float";
export type TrafficChartStyle = "area" | "line" | "bars";
export interface Layout {
  trafficChartStyle?: TrafficChartStyle;
  workbenchMode?: "inspect" | "timeline" | "analysis" | "overview";
  timelineHeight?: number;
  packetTimelineVisible?: boolean;
  docks?: Record<PanelKind, DockMode>;
  active?: PanelKind;
  detailRatio?: number;
  fieldRatio?: number;
  dockWidth?: number;
  dockHeight?: number;
  columns?: number[];
  hiddenColumns?: string[];
  windows?: Record<
    string,
    { x: number; y: number; width: number; height: number; maximized?: boolean }
  >;
}
export interface Preferences {
  version: number;
  theme: "dark" | "light";
  language: "zh-CN" | "zh-TW" | "en";
  device: string;
  bpf: string;
  filter: DisplayFilter;
  recording: RecordingSettings;
  paths: Record<string, string>;
  layoutV1: Layout;
  importedFrom: string;
}
export interface ViewInfo {
  context: SourceContext;
  revision: string;
  sourceName: string;
  sourcePath: string;
  selectedPacket: string | null;
  total: number;
  retained: number;
  retainedBytes: number;
  received: string;
  stage: string;
  captureState: string;
  queueDropped: string;
  driverDropped: string | null;
  error: string;
  follow: boolean;
  filter: DisplayFilter;
  canUndo: boolean;
  sort: { column: string; descending: boolean };
  task: {
    opening: boolean;
    fileOpen?: {
      id: string;
      path: string;
      state: "opening" | "opened" | "failed" | "cancelled";
      error: string;
    } | null;
    exporting: boolean;
    exportProgress: number;
    error: string;
  };
  recording: RecordingInfo;
}
export interface PacketSummary {
  id: string;
  timestampNs: string;
  timestampValid: boolean;
  source: string;
  destination: string;
  protocol: string;
  summary: string;
  length: number;
  error: string;
  warnings: string[];
}
export interface PacketPage {
  context: SourceContext;
  revision: string;
  offset: number;
  total: number;
  rows: PacketSummary[];
}
export interface Field {
  key: string;
  name: string;
  value: string;
  offset: number;
  length: number;
  children: Field[];
}
export interface PacketDetails {
  context: SourceContext;
  id: string;
  fields: Field[];
  byteCount: number;
  conversationId: string | null;
}
export interface BytePage {
  context: SourceContext;
  id: string;
  offset: number;
  total: number;
  bytes: number[];
}
export interface Binding {
  viewGeneration?: string;
  context: SourceContext;
  packetId: string | null;
  conversationId: string | null;
}
export type AnalysisStatus =
  | "pending"
  | "complete"
  | "incomplete"
  | "limited"
  | "missing_keys"
  | "unsupported"
  | "authentication_failed";
export interface MessageRow {
  availablePacketIds: string[];
  key: string;
  protocol: string;
  summary: string;
  direction: number;
  streamId: number;
  source: string;
  status: AnalysisStatus;
  length: number;
  packetIds: string[];
}
export interface ApplicationField {
  name: string;
  key: string;
  value: string | number | boolean;
  offset: number;
  length: number;
}
export interface MessageDetails extends MessageRow {
  offset: number;
  fields: ApplicationField[];
}
export interface StreamDirection {
  uniqueBytes: number;
  duplicateSegments: number;
  overlapSegments: number;
  gaps: number;
  conflictBytes: number;
  prefixMissing: boolean;
  suffixMissing: boolean;
  limited: boolean;
  blocks: {
    sequence: number;
    length: number;
    packetId: string;
    rawOffset: number;
  }[];
}
export interface StreamAvailability {
  state:
    "unselected" | "pending" | "ready" | "unavailable" | "stale" | "failed";
  revision: string | null;
  error: string | null;
}
export interface StreamPage {
  availability: StreamAvailability;
  page: BytePage | null;
}
export interface AnalysisInfo {
  streamAvailability: StreamAvailability;
  binding: Binding;
  sourceName: string;
  valid: boolean;
  canLocate: boolean;
  running: boolean;
  revision: string;
  status: AnalysisStatus;
  error: string;
  messages: MessageRow[];
  messageKeys: string[];
  messageOffset: number;
  messageTotal: number;
  firstKey: string | null;
  requestedSelection: string | null;
  stream: {
    directions: StreamDirection[];
    events: {
      kind: string;
      direction: number;
      packetId: string;
      relatedPacketId: string;
      sequence: number;
      length: number;
    }[];
    cachePartial: boolean;
    inputLimited: boolean;
  } | null;
}
export interface Conversation {
  id: string;
  a: string;
  b: string;
  aPort: number;
  bPort: number;
  packets: string;
  bytes: string;
  payload: string;
  state: string;
  firstNs: string | null;
  lastNs: string | null;
  handshakeNs: string | null;
  events: {
    kind: string;
    packetId: string;
    direction: number;
    sequence: number;
    acknowledgment: number;
  }[];
}
export interface Interface {
  name: string;
  description: string;
  addresses: string[];
}
export const emptyFilter = (): DisplayFilter => ({
  addresses: {
    mac: "",
    ip: "",
    macDirection: "either",
    ipDirection: "either",
    protocol: "",
    icmpType: null,
    conversation: null,
  },
  expression: "",
});
export const contextKey = (c: SourceContext) =>
  `${c.sourceId}:${c.dataGeneration}:${c.analysisGeneration}`;
export const bindingKey = (b: Binding) =>
  `${contextKey(b.context)}:${b.conversationId ?? ""}:${b.packetId ?? ""}:${b.viewGeneration ?? "0"}`;
export const fieldKey = (f: Field, index = 0) =>
  `${f.key || f.name}:${f.offset}:${index}`;
export interface TimelineLane {
  protocol: string;
  packets: string;
  bytes: string;
  counts: number[];
  visibleCounts: number[];
  byteCounts: string[];
  visibleByteCounts: string[];
  errors: number[];
}
export interface TimelineData {
  overview?: OverviewData;
  performance?: PerformanceData | null;
  context: SourceContext;
  revision: string;
  firstNs: string;
  lastNs: string;
  viewStartNs: string;
  viewEndNs: string;
  selectedNs: string | null;
  selectedId: string | null;
  timedPackets: string;
  untimedPackets: string;
  totalBytes: string;
  bins: number;
  lanes: TimelineLane[];
  bookmarks: {
    id: string;
    timestampNs: string;
    label: string;
    available: boolean;
  }[];
}
export interface DirectionReference {
  label: string;
  addresses: string[];
  macs: string[];
}
export interface DirectionCount {
  packets: string;
  originalBytes: string;
  capturedBytes: string;
}
export interface OverviewCount extends DirectionCount {
  directions: DirectionCount[];
}
export interface OverviewBin {
  startNs: string;
  endNs: string;
  durationNs: string;
  counts: OverviewCount;
  peakPacketsPerSecond: string;
  peakBytesPerSecond: string;
  peakPartial: boolean;
  directionRevision: string;
}
export interface ApplicationSelection {
  protocols: string[];
  target?: {
    binding: Binding;
    messageKey: string | null;
    mode: "messages" | "conversation";
    packetIds?: string[];
  } | null;
  field?: { key: string; value: string } | null;
}
export interface OverviewTarget {
  context: SourceContext;
  selection: ApplicationSelection;
  startNs: string;
  endNs: string;
  packetId: string;
}
export interface NavigationBin {
  startNs: string;
  endNs: string;
  packets: string;
}
export interface OverviewData {
  full: OverviewCount;
  selected: OverviewCount;
  untimed: OverviewCount;
  bins: OverviewBin[];
  background: OverviewBin[];
  navigation?: NavigationBin[];
  partialHistory?: boolean;
  applications: { protocol: string; counts: OverviewCount }[];
  coverage: {
    identified: string;
    pending: string;
    unindexed: string;
    unknown: string;
    retainedIdentified: string;
    partial: boolean;
  };
  reference: DirectionReference;
  directionRevision: string;
  directionSegments: {
    revision: string;
    reference: DirectionReference;
    startNs: string | null;
  }[];
  mixedReference: boolean;
  retainedStartNs: string | null;
  retainedEndNs: string | null;
  scope: string;
  resolutionNs: string;
  memoryBytes: number;
  rebuilding: boolean;
  selection: ApplicationSelection | null;
  fields: { key: string; value: string }[];
}
export interface PerformanceSample {
  elapsedMs: number;
  context: SourceContext;
  privateMib: number | null;
  cpuPercent: number | null;
  processCount: number;
  complete: boolean;
  queuePackets: string;
  queueBytes: string;
  latencyP99Ms: number | null;
  latencyMaxMs: number | null;
}
export interface PerformanceData {
  samples: PerformanceSample[];
  revision: string;
  available: boolean;
  scope: string;
}
