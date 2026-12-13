"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { PacketPage, PacketRow } from "@/types/capture";
import {
  formatRelTime,
  protocolBadgeClass,
  protocolRowTint,
} from "@/lib/format";

const ROW_HEIGHT = 28;
const PAGE_SIZE = 200;
const OVERSCAN = 12;

interface PacketTableProps {
  totalFiltered: number;
  generation: number;
  selectedPacketNo: number | null;
  fetchPage: (offset: number, limit: number) => Promise<PacketPage>;
  onSelectPacket: (row: PacketRow) => void;
  onFollowStream: (streamId: number) => void;
}

export function PacketTable({
  totalFiltered,
  generation,
  selectedPacketNo,
  fetchPage,
  onSelectPacket,
  onFollowStream,
}: PacketTableProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(320);
  const [rowsMap, setRowsMap] = useState<Map<number, PacketRow>>(() => new Map());
  const inFlightPagesRef = useRef<Set<number>>(new Set());
  const fetchedPagesRef = useRef<Set<number>>(new Set());

  // Reset cache when capture or filter changes
  useEffect(() => {
    setRowsMap(new Map());
    inFlightPagesRef.current = new Set();
    fetchedPagesRef.current = new Set();
    setScrollTop(0);
    if (containerRef.current) {
      containerRef.current.scrollTop = 0;
    }
  }, [generation]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const update = () => setViewportHeight(el.clientHeight || 320);
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const startIndex = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const endIndex = Math.min(
    totalFiltered,
    Math.ceil((scrollTop + viewportHeight) / ROW_HEIGHT) + OVERSCAN,
  );

  const ensureRangeLoaded = useCallback(
    (start: number, end: number, currentGen: number) => {
      if (totalFiltered === 0) return;
      const firstPage = Math.floor(start / PAGE_SIZE);
      const lastPage = Math.floor(Math.max(start, end - 1) / PAGE_SIZE);
      for (let page = firstPage; page <= lastPage; page++) {
        if (
          fetchedPagesRef.current.has(page) ||
          inFlightPagesRef.current.has(page)
        ) {
          continue;
        }
        inFlightPagesRef.current.add(page);
        const offset = page * PAGE_SIZE;
        void fetchPage(offset, PAGE_SIZE)
          .then((res) => {
            if (currentGen !== generation) return;
            fetchedPagesRef.current.add(page);
            setRowsMap((prev) => {
              const next = new Map(prev);
              for (let i = 0; i < res.rows.length; i++) {
                const r = res.rows[i];
                if (r) {
                  next.set(res.offset + i, r);
                }
              }
              return next;
            });
          })
          .finally(() => {
            inFlightPagesRef.current.delete(page);
          });
      }
    },
    [fetchPage, generation, totalFiltered],
  );

  useEffect(() => {
    ensureRangeLoaded(startIndex, endIndex, generation);
  }, [startIndex, endIndex, generation, ensureRangeLoaded]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (totalFiltered === 0) return;
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();

    let currentIdx = -1;
    if (selectedPacketNo !== null) {
      for (const [idx, row] of rowsMap.entries()) {
        if (row.number === selectedPacketNo) {
          currentIdx = idx;
          break;
        }
      }
    }
    const nextIdx =
      e.key === "ArrowDown"
        ? Math.min(totalFiltered - 1, currentIdx + 1)
        : Math.max(0, currentIdx <= 0 ? 0 : currentIdx - 1);
    const nextRow = rowsMap.get(nextIdx);
    if (nextRow) {
      onSelectPacket(nextRow);
      const el = containerRef.current;
      if (el) {
        const rowTop = nextIdx * ROW_HEIGHT;
        const rowBottom = rowTop + ROW_HEIGHT;
        if (rowTop < el.scrollTop) {
          el.scrollTop = rowTop;
        } else if (rowBottom > el.scrollTop + el.clientHeight) {
          el.scrollTop = rowBottom - el.clientHeight;
        }
      }
    }
  };

  const totalHeight = totalFiltered * ROW_HEIGHT;
  const visibleIndices: number[] = [];
  for (let i = startIndex; i < endIndex; i++) {
    visibleIndices.push(i);
  }

  return (
    <div className="flex h-full flex-col overflow-hidden bg-slate-950">
      {/* Header */}
      <div className="grid grid-cols-[64px_100px_165px_165px_86px_72px_1fr] border-b border-slate-800 bg-slate-900/95 px-2 py-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400 select-none">
        <div>No</div>
        <div>Zaman (sn)</div>
        <div>Kaynak</div>
        <div>Hedef</div>
        <div>Protokol</div>
        <div className="text-right pr-2">Uzunluk</div>
        <div className="pl-2">Bilgi</div>
      </div>

      {/* Virtualized body */}
      <div
        ref={containerRef}
        tabIndex={0}
        onKeyDown={handleKeyDown}
        onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
        className="relative flex-1 overflow-auto focus:outline-none"
      >
        {totalFiltered === 0 ? (
          <div className="flex h-full items-center justify-center p-6 text-xs text-slate-500">
            Mevcut filtreyle eşleşen paket yok.
          </div>
        ) : (
          <div style={{ height: `${totalHeight}px`, position: "relative" }}>
            {visibleIndices.map((idx) => {
              const row = rowsMap.get(idx);
              const top = idx * ROW_HEIGHT;
              if (!row) {
                return (
                  <div
                    key={idx}
                    style={{
                      position: "absolute",
                      top: `${top}px`,
                      height: `${ROW_HEIGHT}px`,
                      left: 0,
                      right: 0,
                    }}
                    className="flex items-center px-3 font-mono text-xs text-slate-600"
                  >
                    Yükleniyor…
                  </div>
                );
              }
              const selected = row.number === selectedPacketNo;
              return (
                <div
                  key={row.number}
                  style={{
                    position: "absolute",
                    top: `${top}px`,
                    height: `${ROW_HEIGHT}px`,
                    left: 0,
                    right: 0,
                  }}
                  onClick={() => onSelectPacket(row)}
                  onDoubleClick={() => {
                    if (row.tcp_stream !== null) {
                      onFollowStream(row.tcp_stream);
                    }
                  }}
                  className={`grid cursor-pointer grid-cols-[64px_100px_165px_165px_86px_72px_1fr] items-center border-b border-slate-900/80 px-2 font-mono text-xs transition-colors ${
                    selected
                      ? "bg-sky-600/30 text-white"
                      : `${idx % 2 === 0 ? "bg-slate-950" : "bg-slate-900/35"} text-slate-200 ${protocolRowTint(row.protocol)}`
                  }`}
                >
                  <div className="truncate text-slate-400">{row.number}</div>
                  <div className="truncate text-slate-300">
                    {formatRelTime(row.rel_time_secs)}
                  </div>
                  <div className="truncate pr-2" title={row.src}>
                    {row.src || "—"}
                  </div>
                  <div className="truncate pr-2" title={row.dst}>
                    {row.dst || "—"}
                  </div>
                  <div>
                    <span
                      className={`inline-block rounded border px-1.5 py-0 text-[10px] font-semibold ${protocolBadgeClass(row.protocol)}`}
                    >
                      {row.protocol}
                    </span>
                  </div>
                  <div className="truncate pr-2 text-right text-slate-400">
                    {row.len}
                  </div>
                  <div className="flex items-center justify-between gap-2 overflow-hidden pl-2">
                    <span className="truncate text-slate-200" title={row.info}>
                      {row.info}
                    </span>
                    {row.tcp_stream !== null && selected && (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          if (row.tcp_stream !== null) {
                            onFollowStream(row.tcp_stream);
                          }
                        }}
                        className="shrink-0 rounded border border-sky-400/50 bg-sky-500/20 px-1.5 py-0.5 text-[10px] font-sans font-medium text-sky-200 hover:bg-sky-500/35"
                      >
                        Akışı İzle (#{row.tcp_stream})
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
