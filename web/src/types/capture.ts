export type CaptureFormat = "Pcap" | "Pcapng";

export interface PacketRow {
  number: number;
  rel_time_secs: number;
  ts_secs: number;
  ts_nanos: number;
  src: string;
  dst: string;
  protocol: string;
  len: number;
  info: string;
  tcp_stream?: number | null;
}

export interface PacketPage {
  total_packets: number;
  filtered_packets: number;
  offset: number;
  rows: PacketRow[];
}

export interface FieldNode {
  name: string;
  label: string;
  value: string;
  offset: number;
  len: number;
  malformed: boolean;
  children: FieldNode[];
}

export interface LayerNode {
  protocol: string;
  label: string;
  offset: number;
  len: number;
  malformed: boolean;
  children: FieldNode[];
}

export interface PacketDetail {
  number: number;
  rel_time_secs: number;
  timestamp_utc: string;
  orig_len: number;
  cap_len: number;
  protocol: string;
  info: string;
  tcp_stream?: number | null;
  layers: LayerNode[];
  raw_bytes: number[];
}

export interface IngestProgress {
  added_packets: number;
  total_packets: number;
  bytes_consumed: number;
  format?: CaptureFormat | null;
}

export interface FilterResult {
  valid: boolean;
  error?: string | null;
  error_start?: number | null;
  error_end?: number | null;
  matched_packets: number;
  total_packets: number;
}

export interface FilterValidation {
  valid: boolean;
  error?: string | null;
  error_start?: number | null;
  error_end?: number | null;
}

export type TcpState = "SynSent" | "Established" | "Closed" | "Reset";

export interface TcpConversation {
  stream_id: number;
  client: string;
  server: string;
  client_packets: number;
  server_packets: number;
  client_bytes: number;
  server_bytes: number;
  total_packets: number;
  total_bytes: number;
  payload_bytes: number;
  duration_secs: number;
  state: TcpState;
}

export type StreamDir = "Client" | "Server";

export interface StreamChunk {
  dir: StreamDir;
  first_pkt: number;
  byte_len: number;
  ascii: string;
  hex: string;
  marker?: { Lost: number } | { Dropped: number } | null;
}

export interface StreamDetail {
  stream_id: number;
  client: string;
  server: string;
  client_bytes: number;
  server_bytes: number;
  chunks: StreamChunk[];
}

export interface HierarchyNode {
  path: string;
  depth: number;
  protocol: string;
  packets: number;
  bytes: number;
  packet_pct: number;
  byte_pct: number;
}

export interface ProtocolShare {
  protocol: string;
  packets: number;
  bytes: number;
  packet_pct: number;
}

export interface TalkerEntry {
  addr: string;
  tx_packets: number;
  tx_bytes: number;
  rx_packets: number;
  rx_bytes: number;
  total_packets: number;
  total_bytes: number;
}

export interface StatsSummary {
  total_packets: number;
  total_bytes: number;
  duration_secs: number;
  avg_pps: number;
  avg_bps: number;
  hierarchy: HierarchyNode[];
  top_protocols: ProtocolShare[];
  top_talkers: TalkerEntry[];
}

export interface ByteRange {
  start: number;
  end: number;
  label: string;
}

export type WorkerCommand =
  | { type: "reset" }
  | { type: "pushChunk"; chunk: Uint8Array }
  | { type: "finish" }
  | { type: "getPackets"; offset: number; limit: number }
  | { type: "getPacketDetail"; number: number }
  | { type: "setFilter"; expr: string }
  | { type: "validateFilter"; expr: string }
  | { type: "getTcpStreams" }
  | { type: "followTcpStream"; streamId: number }
  | { type: "getStats" };

export type WorkerRequest = WorkerCommand & { id: number };

export type WorkerResponse =
  | { id: number; ok: true; data: unknown }
  | { id: number; ok: false; error: string };
