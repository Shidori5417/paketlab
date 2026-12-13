"use client";

import type { StreamDetail, TcpConversation } from "@/types/capture";
import { formatBytes } from "@/lib/format";
import { FollowStreamPanel } from "./FollowStreamPanel";

interface StreamsViewProps {
  streams: TcpConversation[];
  selectedStream: StreamDetail | null;
  onSelectStream: (streamId: number) => void;
  onFilterStream: (streamId: number) => void;
}

function stateBadge(state: TcpConversation["state"]): string {
  switch (state) {
    case "Established":
      return "bg-emerald-500/20 text-emerald-300 border-emerald-500/40";
    case "Closed":
      return "bg-slate-600/30 text-slate-300 border-slate-500/40";
    case "Reset":
      return "bg-rose-500/20 text-rose-300 border-rose-500/40";
    case "SynSent":
      return "bg-amber-500/20 text-amber-300 border-amber-500/40";
  }
}

export function StreamsView({
  streams,
  selectedStream,
  onSelectStream,
  onFilterStream,
}: StreamsViewProps) {
  return (
    <div className="grid h-full grid-rows-[minmax(180px,42%)_1fr] overflow-hidden bg-slate-950">
      <div className="flex flex-col overflow-hidden border-b border-slate-800">
        <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900/80 px-3 py-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
          <span>TCP Akışları / Konuşmalar ({streams.length})</span>
          <span className="font-normal normal-case text-slate-500">
            Follow TCP Stream için bir akış seç
          </span>
        </div>

        <div className="flex-1 overflow-auto">
          {streams.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500">
              Bu yakalamada TCP akışı bulunamadı.
            </div>
          ) : (
            <table className="w-full border-collapse text-left font-mono text-xs">
              <thead className="sticky top-0 bg-slate-900 text-[11px] uppercase text-slate-400">
                <tr className="border-b border-slate-800">
                  <th className="px-3 py-1.5">Stream</th>
                  <th className="px-3 py-1.5">İstemci</th>
                  <th className="px-3 py-1.5">Sunucu</th>
                  <th className="px-3 py-1.5">Durum</th>
                  <th className="px-3 py-1.5 text-right">Paket</th>
                  <th className="px-3 py-1.5 text-right">Toplam Bayt</th>
                  <th className="px-3 py-1.5 text-right">Birleşik Yük</th>
                  <th className="px-3 py-1.5 text-right">Süre (sn)</th>
                  <th className="px-3 py-1.5 text-right">İşlem</th>
                </tr>
              </thead>
              <tbody>
                {streams.map((s) => {
                  const active = selectedStream?.stream_id === s.stream_id;
                  return (
                    <tr
                      key={s.stream_id}
                      onClick={() => onSelectStream(s.stream_id)}
                      className={`cursor-pointer border-b border-slate-900 transition-colors ${
                        active
                          ? "bg-sky-600/25 text-white"
                          : "text-slate-300 hover:bg-slate-900/70"
                      }`}
                    >
                      <td className="px-3 py-1.5 text-sky-300">#{s.stream_id}</td>
                      <td className="px-3 py-1.5">{s.client}</td>
                      <td className="px-3 py-1.5">{s.server}</td>
                      <td className="px-3 py-1.5">
                        <span
                          className={`inline-block rounded border px-1.5 py-0 text-[10px] ${stateBadge(s.state)}`}
                        >
                          {s.state}
                        </span>
                      </td>
                      <td className="px-3 py-1.5 text-right">
                        {s.total_packets}
                      </td>
                      <td className="px-3 py-1.5 text-right">
                        {formatBytes(s.total_bytes)}
                      </td>
                      <td className="px-3 py-1.5 text-right text-emerald-300">
                        {formatBytes(s.payload_bytes)}
                      </td>
                      <td className="px-3 py-1.5 text-right text-slate-400">
                        {s.duration_secs.toFixed(3)}
                      </td>
                      <td className="px-3 py-1.5 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onFilterStream(s.stream_id);
                          }}
                          className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-sans text-[11px] text-slate-200 hover:border-sky-500 hover:text-sky-200"
                        >
                          Filtrele
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="overflow-hidden">
        {selectedStream ? (
          <FollowStreamPanel
            stream={selectedStream}
            onFilterStream={onFilterStream}
          />
        ) : (
          <div className="flex h-full items-center justify-center text-xs text-slate-500">
            İçeriğini birleştirilmiş görmek için yukarıdan bir TCP akışı seçin.
          </div>
        )}
      </div>
    </div>
  );
}
