"use client";

import { useState } from "react";
import type { StreamDetail, StreamDir } from "@/types/capture";
import { formatBytes } from "@/lib/format";

interface FollowStreamPanelProps {
  stream: StreamDetail;
  onFilterStream: (streamId: number) => void;
  onClose?: () => void;
}

export function FollowStreamPanel({
  stream,
  onFilterStream,
  onClose,
}: FollowStreamPanelProps) {
  const [mode, setMode] = useState<"ascii" | "hex">("ascii");
  const [dirFilter, setDirFilter] = useState<"all" | StreamDir>("all");

  const visibleChunks = stream.chunks.filter(
    (c) => dirFilter === "all" || c.dir === dirFilter,
  );

  return (
    <div className="flex h-full flex-col overflow-hidden bg-slate-950">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-900/90 px-3 py-2">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="rounded bg-sky-500/20 px-2 py-0.5 font-mono font-semibold text-sky-200">
            tcp.stream == {stream.stream_id}
          </span>
          <span className="font-mono text-rose-300">{stream.client}</span>
          <span className="text-slate-500">⇄</span>
          <span className="font-mono text-cyan-300">{stream.server}</span>
          <span className="text-slate-400">
            (İstemci: {formatBytes(stream.client_bytes)} · Sunucu:{" "}
            {formatBytes(stream.server_bytes)})
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <div className="inline-flex rounded border border-slate-700 bg-slate-950 p-0.5 text-[11px]">
            {(
              [
                ["all", "Tümü"],
                ["Client", "İstemci"],
                ["Server", "Sunucu"],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => setDirFilter(k)}
                className={`rounded px-2 py-0.5 transition-colors ${
                  dirFilter === k
                    ? "bg-slate-700 text-white"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="inline-flex rounded border border-slate-700 bg-slate-950 p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setMode("ascii")}
              className={`rounded px-2 py-0.5 ${
                mode === "ascii"
                  ? "bg-sky-600 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              ASCII
            </button>
            <button
              type="button"
              onClick={() => setMode("hex")}
              className={`rounded px-2 py-0.5 ${
                mode === "hex"
                  ? "bg-sky-600 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Hex
            </button>
          </div>

          <button
            type="button"
            onClick={() => onFilterStream(stream.stream_id)}
            className="rounded border border-sky-500/60 bg-sky-500/15 px-2.5 py-1 text-[11px] font-medium text-sky-200 hover:bg-sky-500/30"
          >
            Paketlerde Filtrele
          </button>

          {onClose && (
            <button
              type="button"
              onClick={onClose}
              className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
            >
              Kapat
            </button>
          )}
        </div>
      </div>

      <div className="flex-1 overflow-auto p-3 space-y-2.5">
        {visibleChunks.length === 0 ? (
          <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
            Bu akışta seçili yönde uygulama verisi yok (yalnızca TCP el sıkışma /
            kontrol paketleri olabilir).
          </div>
        ) : (
          visibleChunks.map((chunk, idx) => {
            const isClient = chunk.dir === "Client";
            const boxClass = chunk.marker
              ? "border-amber-500/40 bg-amber-950/20 text-amber-200"
              : isClient
                ? "border-rose-500/30 bg-rose-950/20 text-rose-100"
                : "border-cyan-500/30 bg-cyan-950/20 text-cyan-100";
            return (
              <div
                key={`${chunk.first_pkt}-${idx}`}
                className={`rounded-md border ${boxClass}`}
              >
                <div className="flex items-center justify-between border-b border-white/5 px-2.5 py-1 text-[11px]">
                  <span className="font-semibold">
                    {isClient ? "İstemci → Sunucu" : "Sunucu → İstemci"}
                  </span>
                  <span className="font-mono text-slate-400">
                    Paket #{chunk.first_pkt} · {formatBytes(chunk.byte_len)}
                  </span>
                </div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-all p-2.5 font-mono text-xs leading-5">
                  {mode === "ascii" ? chunk.ascii : chunk.hex}
                </pre>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
