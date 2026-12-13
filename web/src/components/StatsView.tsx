"use client";

import type { StatsSummary } from "@/types/capture";
import { formatBytes } from "@/lib/format";

interface StatsViewProps {
  stats: StatsSummary | null;
  onFilterExpr: (expr: string) => void;
}

export function StatsView({ stats, onFilterExpr }: StatsViewProps) {
  if (!stats) {
    return (
      <div className="flex h-full items-center justify-center bg-slate-950 text-xs text-slate-500">
        İstatistikler için bir yakalama dosyası yükleyin.
      </div>
    );
  }

  const maxTalkerBytes = stats.top_talkers[0]?.total_bytes ?? 1;

  return (
    <div className="h-full overflow-auto bg-slate-950 p-4 space-y-5">
      {/* Özet kartlar */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Toplam Paket
          </div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-100">
            {stats.total_packets.toLocaleString("tr-TR")}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Toplam Trafik
          </div>
          <div className="mt-1 font-mono text-xl font-semibold text-sky-300">
            {formatBytes(stats.total_bytes)}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Yakalama Süresi
          </div>
          <div className="mt-1 font-mono text-xl font-semibold text-emerald-300">
            {stats.duration_secs.toFixed(3)} sn
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Ortalama Hız
          </div>
          <div className="mt-1 font-mono text-sm font-semibold text-violet-300">
            {stats.avg_pps.toFixed(1)} pkt/sn ·{" "}
            {formatBytes(Math.round(stats.avg_bps))}/sn
          </div>
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        {/* Protokol Hiyerarşisi */}
        <section className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/50">
          <div className="border-b border-slate-800 bg-slate-900/90 px-3 py-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            Protokol Hiyerarşisi
          </div>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left font-mono text-xs">
              <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
                <tr>
                  <th className="px-3 py-1.5">Protokol</th>
                  <th className="px-3 py-1.5 text-right">Paket</th>
                  <th className="px-3 py-1.5 w-32">Oran</th>
                  <th className="px-3 py-1.5 text-right">Bayt</th>
                </tr>
              </thead>
              <tbody>
                {stats.hierarchy.map((node) => (
                  <tr
                    key={node.path}
                    onClick={() => onFilterExpr(node.protocol)}
                    title={`"${node.protocol}" filtresini uygula`}
                    className="cursor-pointer border-b border-slate-800/60 text-slate-200 hover:bg-slate-800/60"
                  >
                    <td className="px-3 py-1.5">
                      <span
                        style={{ paddingLeft: `${node.depth * 14}px` }}
                        className="inline-flex items-center gap-1"
                      >
                        {node.depth > 0 && (
                          <span className="text-slate-600">└─</span>
                        )}
                        <span className="font-semibold text-sky-300">
                          {node.protocol}
                        </span>
                      </span>
                    </td>
                    <td className="px-3 py-1.5 text-right">{node.packets}</td>
                    <td className="px-3 py-1.5">
                      <div className="flex items-center gap-2">
                        <div className="h-1.5 flex-1 overflow-hidden rounded bg-slate-800">
                          <div
                            className="h-full bg-sky-500"
                            style={{
                              width: `${Math.min(100, node.packet_pct)}%`,
                            }}
                          />
                        </div>
                        <span className="w-11 text-right text-[11px] text-slate-400">
                          {node.packet_pct.toFixed(1)}%
                        </span>
                      </div>
                    </td>
                    <td className="px-3 py-1.5 text-right text-slate-300">
                      {formatBytes(node.bytes)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* En Çok Konuşanlar */}
        <section className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/50">
          <div className="border-b border-slate-800 bg-slate-900/90 px-3 py-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            En Çok Konuşanlar (IP Uç Noktaları)
          </div>
          <div className="overflow-x-auto">
            {stats.top_talkers.length === 0 ? (
              <div className="p-4 text-xs text-slate-500">
                IP trafiği bulunamadı.
              </div>
            ) : (
              <table className="w-full border-collapse text-left font-mono text-xs">
                <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
                  <tr>
                    <th className="px-3 py-1.5">IP Adresi</th>
                    <th className="px-3 py-1.5 text-right">Gönderilen</th>
                    <th className="px-3 py-1.5 text-right">Alınan</th>
                    <th className="px-3 py-1.5 text-right">Toplam</th>
                  </tr>
                </thead>
                <tbody>
                  {stats.top_talkers.map((t) => {
                    const isV6 = t.addr.includes(":");
                    const filterField = isV6 ? "ipv6.addr" : "ip.addr";
                    const pct = (t.total_bytes / Math.max(1, maxTalkerBytes)) * 100;
                    return (
                      <tr
                        key={t.addr}
                        onClick={() => onFilterExpr(`${filterField} == ${t.addr}`)}
                        title={`${filterField} == ${t.addr} filtresini uygula`}
                        className="cursor-pointer border-b border-slate-800/60 text-slate-200 hover:bg-slate-800/60"
                      >
                        <td className="px-3 py-1.5">
                          <div className="font-semibold text-emerald-300">
                            {t.addr}
                          </div>
                          <div className="mt-1 h-1 w-full overflow-hidden rounded bg-slate-800">
                            <div
                              className="h-full bg-emerald-500/80"
                              style={{ width: `${Math.min(100, pct)}%` }}
                            />
                          </div>
                        </td>
                        <td className="px-3 py-1.5 text-right text-slate-300">
                          {formatBytes(t.tx_bytes)}
                          <div className="text-[10px] text-slate-500">
                            {t.tx_packets} pkt
                          </div>
                        </td>
                        <td className="px-3 py-1.5 text-right text-slate-300">
                          {formatBytes(t.rx_bytes)}
                          <div className="text-[10px] text-slate-500">
                            {t.rx_packets} pkt
                          </div>
                        </td>
                        <td className="px-3 py-1.5 text-right font-semibold text-slate-100">
                          {formatBytes(t.total_bytes)}
                          <div className="text-[10px] font-normal text-slate-400">
                            {t.total_packets} pkt
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
