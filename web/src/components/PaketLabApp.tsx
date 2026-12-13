"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type {
  ByteRange,
  CaptureFormat,
  FilterValidation,
  PacketDetail,
  PacketPage,
  PacketRow,
  StatsSummary,
  StreamDetail,
  TcpConversation,
} from "@/types/capture";
import { PcapWorkerClient } from "@/lib/workerClient";
import { formatBytes } from "@/lib/format";
import { FilterBar } from "./FilterBar";
import { PacketTable } from "./PacketTable";
import { LayerTree } from "./LayerTree";
import { HexView } from "./HexView";
import { FollowStreamPanel } from "./FollowStreamPanel";
import { StreamsView } from "./StreamsView";
import { StatsView } from "./StatsView";

type ActiveTab = "packets" | "streams" | "stats";

const PRIVACY_WARNING =
  "Dosya cihazından çıkmaz; yalnızca kendi veya izinli yakalamalarını yükle.";

const SAMPLES = [
  {
    name: "web-session.pcap",
    title: "Web Oturumu (.pcap)",
    desc: "Sentetik ARP, DNS, çok parçalı HTTP/1.1, TLS 1.3 SNI ve ICMP trafiği",
    url: "/samples/web-session.pcap",
  },
  {
    name: "ipv6-and-mixed.pcapng",
    title: "IPv6 & Karma (.pcapng)",
    desc: "Sentetik PCAPNG: IPv6/ICMPv6, DNS AAAA, HTTP POST ve TLS ClientHello",
    url: "/samples/ipv6-and-mixed.pcapng",
  },
];

export function PaketLabApp() {
  const clientRef = useRef<PcapWorkerClient | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [tab, setTab] = useState<ActiveTab>("packets");
  const [fileName, setFileName] = useState<string | null>(null);
  const [format, setFormat] = useState<CaptureFormat | null>(null);
  const [totalPackets, setTotalPackets] = useState(0);
  const [filteredPackets, setFilteredPackets] = useState(0);
  const [tableGeneration, setTableGeneration] = useState(0);

  const [loading, setLoading] = useState(false);
  const [progressText, setProgressText] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);

  const [filterInput, setFilterInput] = useState("");
  const [appliedFilter, setAppliedFilter] = useState("");
  const [filterValidation, setFilterValidation] =
    useState<FilterValidation | null>(null);

  const [selectedPacketNo, setSelectedPacketNo] = useState<number | null>(null);
  const [packetDetail, setPacketDetail] = useState<PacketDetail | null>(null);
  const [selectedRange, setSelectedRange] = useState<ByteRange | null>(null);

  const [tcpStreams, setTcpStreams] = useState<TcpConversation[]>([]);
  const [activeStream, setActiveStream] = useState<StreamDetail | null>(null);
  const [followModalOpen, setFollowModalOpen] = useState(false);
  const [stats, setStats] = useState<StatsSummary | null>(null);

  useEffect(() => {
    const client = new PcapWorkerClient();
    clientRef.current = client;
    return () => {
      client.dispose();
      clientRef.current = null;
    };
  }, []);

  // Debounced filter syntax validation
  useEffect(() => {
    const trimmed = filterInput.trim();
    if (!trimmed) {
      setFilterValidation(null);
      return;
    }
    const timer = window.setTimeout(() => {
      const client = clientRef.current;
      if (!client) return;
      void client
        .validateFilter(trimmed)
        .then((res) => setFilterValidation(res))
        .catch(() => setFilterValidation(null));
    }, 140);
    return () => window.clearTimeout(timer);
  }, [filterInput]);

  const hydrateAfterLoad = useCallback(
    async (name: string, fmt: CaptureFormat | null | undefined, count: number) => {
      const client = clientRef.current;
      if (!client) return;
      setFileName(name);
      setFormat(fmt ?? null);
      setTotalPackets(count);
      setFilteredPackets(count);
      setFilterInput("");
      setAppliedFilter("");
      setFilterValidation(null);
      setSelectedRange(null);
      setActiveStream(null);
      setFollowModalOpen(false);
      setTableGeneration((g) => g + 1);

      const [streamsRes, statsRes] = await Promise.all([
        client.getTcpStreams(),
        client.getStats(),
      ]);
      setTcpStreams(streamsRes);
      setStats(statsRes);

      if (count > 0) {
        setSelectedPacketNo(1);
        const detail = await client.getPacketDetail(1);
        setPacketDetail(detail);
      } else {
        setSelectedPacketNo(null);
        setPacketDetail(null);
      }
    },
    [],
  );

  const handleFile = useCallback(
    async (file: File) => {
      const client = clientRef.current;
      if (!client) return;
      setLoading(true);
      setErrorMsg(null);
      setProgressText(`Okunuyor: ${file.name} (${formatBytes(file.size)})…`);
      try {
        const result = await client.loadFile(
          file,
          (loaded, total, pktCount) => {
            const pct = total > 0 ? Math.round((loaded / total) * 100) : 100;
            setProgressText(
              `Ayrıştırılıyor: %${pct} (${pktCount.toLocaleString("tr-TR")} paket)`,
            );
          },
        );
        await hydrateAfterLoad(file.name, result.format, result.total_packets);
      } catch (err) {
        setErrorMsg(
          err instanceof Error ? err.message : "Dosya ayrıştırılamadı.",
        );
      } finally {
        setLoading(false);
        setProgressText(null);
      }
    },
    [hydrateAfterLoad],
  );

  const handleLoadSample = useCallback(
    async (sample: (typeof SAMPLES)[number]) => {
      const client = clientRef.current;
      if (!client) return;
      setLoading(true);
      setErrorMsg(null);
      setProgressText(`Örnek yükleniyor: ${sample.name}…`);
      try {
        const res = await fetch(sample.url);
        if (!res.ok) {
          throw new Error(`Örnek indirilemedi (HTTP ${res.status})`);
        }
        const buf = await res.arrayBuffer();
        const result = await client.loadBuffer(buf);
        await hydrateAfterLoad(
          sample.name,
          result.format,
          result.total_packets,
        );
      } catch (err) {
        setErrorMsg(
          err instanceof Error ? err.message : "Örnek dosya yüklenemedi.",
        );
      } finally {
        setLoading(false);
        setProgressText(null);
      }
    },
    [hydrateAfterLoad],
  );

  const fetchPage = useCallback(
    async (offset: number, limit: number): Promise<PacketPage> => {
      const client = clientRef.current;
      if (!client) {
        return {
          total_packets: 0,
          filtered_packets: 0,
          offset,
          rows: [],
        };
      }
      return client.getPackets(offset, limit);
    },
    [],
  );

  const handleSelectPacket = useCallback(async (row: PacketRow) => {
    const client = clientRef.current;
    if (!client) return;
    setSelectedPacketNo(row.number);
    setSelectedRange(null);
    try {
      const detail = await client.getPacketDetail(row.number);
      setPacketDetail(detail);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Paket detayı alınamadı.",
      );
    }
  }, []);

  const handleApplyFilter = useCallback(async (expr: string) => {
    const client = clientRef.current;
    if (!client) return;
    setErrorMsg(null);
    try {
      const res = await client.setFilter(expr);
      setFilterValidation({
        valid: res.valid,
        error: res.error,
        error_start: res.error_start,
        error_end: res.error_end,
      });
      if (!res.valid) return;
      setAppliedFilter(expr.trim());
      setFilteredPackets(res.matched_packets);
      setTableGeneration((g) => g + 1);
      if (res.matched_packets > 0) {
        const firstPage = await client.getPackets(0, 1);
        const first = firstPage.rows[0];
        if (first) {
          setSelectedPacketNo(first.number);
          setSelectedRange(null);
          const detail = await client.getPacketDetail(first.number);
          setPacketDetail(detail);
        }
      } else {
        setSelectedPacketNo(null);
        setPacketDetail(null);
        setSelectedRange(null);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Filtre uygulanamadı.");
    }
  }, []);

  const handleClearFilter = useCallback(() => {
    setFilterInput("");
    setFilterValidation(null);
    void handleApplyFilter("");
  }, [handleApplyFilter]);

  const handleFollowStream = useCallback(
    async (streamId: number, openModal: boolean) => {
      const client = clientRef.current;
      if (!client) return;
      try {
        const detail = await client.followTcpStream(streamId);
        setActiveStream(detail);
        if (openModal) {
          setFollowModalOpen(true);
        }
      } catch (err) {
        setErrorMsg(
          err instanceof Error ? err.message : "TCP akışı okunamadı.",
        );
      }
    },
    [],
  );

  const handleJumpFilterExpr = useCallback(
    (expr: string) => {
      setTab("packets");
      setFollowModalOpen(false);
      setFilterInput(expr);
      void handleApplyFilter(expr);
    },
    [handleApplyFilter],
  );

  const onDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const f = e.dataTransfer.files[0];
    if (f) {
      void handleFile(f);
    }
  };

  const hasCapture = fileName !== null;

  return (
    <div
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) {
          setDragging(false);
        }
      }}
      onDrop={onDrop}
      className="relative flex h-screen flex-col overflow-hidden bg-slate-950 text-slate-100"
    >
      {/* Drag overlay */}
      {dragging && (
        <div className="pointer-events-none absolute inset-0 z-50 flex items-center justify-center border-2 border-dashed border-sky-400 bg-slate-950/85 backdrop-blur-sm">
          <div className="rounded-xl border border-sky-500/50 bg-slate-900 px-8 py-6 text-center shadow-2xl">
            <div className="text-lg font-semibold text-sky-200">
              .pcap veya .pcapng dosyasını bırak
            </div>
            <div className="mt-1 text-xs text-slate-400">{PRIVACY_WARNING}</div>
          </div>
        </div>
      )}

      {/* Top Header */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 bg-slate-900/95 px-4 py-2.5">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2">
            <span className="inline-flex h-7 w-7 items-center justify-center rounded-md bg-sky-500/20 font-mono text-sm font-bold text-sky-300 ring-1 ring-sky-500/40">
              PL
            </span>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-sm font-bold tracking-tight text-white">
                  PaketLab
                </h1>
                <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                  WASM · Sunucusuz
                </span>
              </div>
              {fileName && (
                <div className="font-mono text-[11px] text-slate-400">
                  {fileName}
                  {format ? ` · ${format.toUpperCase()}` : ""} ·{" "}
                  {totalPackets.toLocaleString("tr-TR")} paket
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Privacy warning badge */}
        <div className="order-last w-full rounded border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-[11px] text-amber-200 lg:order-none lg:w-auto">
          {PRIVACY_WARNING}
        </div>

        {/* Actions + Tabs */}
        <div className="flex items-center gap-2">
          <input
            ref={fileInputRef}
            type="file"
            accept=".pcap,.pcapng,.cap"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) {
                void handleFile(f);
              }
              e.target.value = "";
            }}
          />
          <button
            type="button"
            disabled={loading}
            onClick={() => fileInputRef.current?.click()}
            className="rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 transition-colors hover:border-sky-500 hover:bg-slate-700 disabled:opacity-50"
          >
            Dosya Aç
          </button>

          {hasCapture && (
            <nav className="inline-flex rounded-md border border-slate-800 bg-slate-950 p-0.5 text-xs">
              {(
                [
                  ["packets", "Paketler"],
                  ["streams", `TCP Akışları (${tcpStreams.length})`],
                  ["stats", "İstatistikler"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setTab(key)}
                  className={`rounded px-2.5 py-1 font-medium transition-colors ${
                    tab === key
                      ? "bg-sky-600 text-white"
                      : "text-slate-400 hover:text-slate-100"
                  }`}
                >
                  {label}
                </button>
              ))}
            </nav>
          )}
        </div>
      </header>

      {/* Progress / Error banner */}
      {(progressText || errorMsg) && (
        <div
          className={`flex items-center justify-between border-b px-4 py-1.5 text-xs ${
            errorMsg
              ? "border-rose-500/40 bg-rose-950/50 text-rose-200"
              : "border-sky-500/40 bg-sky-950/50 text-sky-200"
          }`}
        >
          <span className="font-mono">{errorMsg ?? progressText}</span>
          {errorMsg && (
            <button
              type="button"
              onClick={() => setErrorMsg(null)}
              className="text-rose-300 hover:text-white"
            >
              ✕
            </button>
          )}
        </div>
      )}

      {/* Main Content */}
      {!hasCapture ? (
        <main className="flex flex-1 flex-col items-center justify-center overflow-auto p-6">
          <div className="w-full max-w-2xl space-y-6">
            <div
              onClick={() => fileInputRef.current?.click()}
              className="cursor-pointer rounded-xl border-2 border-dashed border-slate-700 bg-slate-900/50 p-10 text-center transition-colors hover:border-sky-500/70 hover:bg-slate-900/90"
            >
              <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-lg bg-sky-500/15 font-mono text-lg font-bold text-sky-300 ring-1 ring-sky-500/30">
                .pcap
              </div>
              <h2 className="text-base font-semibold text-white">
                .pcap veya .pcapng dosyasını buraya sürükleyip bırak
              </h2>
              <p className="mt-1.5 text-xs text-slate-400">
                Tüm ayrıştırma, filtreleme ve TCP akış birleştirme işlemleri
                tarayıcındaki Web Worker içinde Rust → WebAssembly motoruyla
                yapılır.
              </p>
              <div className="mt-4 inline-block rounded-md bg-sky-600 px-4 py-2 text-xs font-semibold text-white">
                Bilgisayardan Dosya Seç
              </div>
            </div>

            <div>
              <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                Veya Sentetik Örnek Yakalama ile Dene
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                {SAMPLES.map((s) => (
                  <button
                    key={s.name}
                    type="button"
                    disabled={loading}
                    onClick={() => void handleLoadSample(s)}
                    className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 text-left transition-colors hover:border-sky-500/60 hover:bg-slate-900 disabled:opacity-50"
                  >
                    <div className="font-mono text-xs font-semibold text-sky-300">
                      {s.title}
                    </div>
                    <p className="mt-1 text-xs text-slate-400">{s.desc}</p>
                  </button>
                ))}
              </div>
            </div>

            <div className="rounded-lg border border-slate-800/80 bg-slate-900/40 p-3 text-center text-xs text-slate-400">
              {PRIVACY_WARNING}
            </div>
          </div>
        </main>
      ) : tab === "packets" ? (
        <main className="flex flex-1 flex-col overflow-hidden">
          <FilterBar
            value={filterInput}
            appliedFilter={appliedFilter}
            validation={filterValidation}
            matchedPackets={filteredPackets}
            totalPackets={totalPackets}
            disabled={loading}
            onChange={setFilterInput}
            onApply={(expr) => void handleApplyFilter(expr)}
            onClear={handleClearFilter}
          />

          <div className="grid flex-1 grid-rows-[minmax(180px,52%)_1fr] overflow-hidden">
            {/* Virtualized Packet Table */}
            <div className="overflow-hidden border-b border-slate-800">
              <PacketTable
                totalFiltered={filteredPackets}
                generation={tableGeneration}
                selectedPacketNo={selectedPacketNo}
                fetchPage={fetchPage}
                onSelectPacket={(row) => void handleSelectPacket(row)}
                onFollowStream={(sid) => void handleFollowStream(sid, true)}
              />
            </div>

            {/* Detail split: Layer Tree + Hex View */}
            {packetDetail ? (
              <div className="grid grid-cols-1 overflow-hidden lg:grid-cols-2">
                <div className="overflow-hidden border-b border-slate-800 lg:border-b-0 lg:border-r">
                  <LayerTree
                    layers={packetDetail.layers}
                    selectedRange={selectedRange}
                    onSelectRange={setSelectedRange}
                  />
                </div>
                <div className="overflow-hidden">
                  <HexView
                    bytes={packetDetail.raw_bytes}
                    selectedRange={selectedRange}
                  />
                </div>
              </div>
            ) : (
              <div className="flex items-center justify-center text-xs text-slate-500">
                Katman ağacı ve hex görünümü için yukarıdan bir paket seçin.
              </div>
            )}
          </div>
        </main>
      ) : tab === "streams" ? (
        <main className="flex-1 overflow-hidden">
          <StreamsView
            streams={tcpStreams}
            selectedStream={activeStream}
            onSelectStream={(sid) => void handleFollowStream(sid, false)}
            onFilterStream={(sid) => handleJumpFilterExpr(`tcp.stream == ${sid}`)}
          />
        </main>
      ) : (
        <main className="flex-1 overflow-hidden">
          <StatsView stats={stats} onFilterExpr={handleJumpFilterExpr} />
        </main>
      )}

      {/* Follow TCP Stream Modal (triggered from Packet Table) */}
      {followModalOpen && activeStream && (
        <div
          onClick={() => setFollowModalOpen(false)}
          className="fixed inset-0 z-40 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="h-[80vh] w-full max-w-4xl overflow-hidden rounded-xl border border-slate-700 bg-slate-950 shadow-2xl"
          >
            <FollowStreamPanel
              stream={activeStream}
              onFilterStream={(sid) =>
                handleJumpFilterExpr(`tcp.stream == ${sid}`)
              }
              onClose={() => setFollowModalOpen(false)}
            />
          </div>
        </div>
      )}
    </div>
  );
}
