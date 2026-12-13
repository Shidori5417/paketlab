"use client";

import type { FormEvent } from "react";
import type { FilterValidation } from "@/types/capture";

const QUICK_FILTERS = [
  "dns",
  "http",
  "tls",
  "tcp.port == 443",
  "tcp",
  "udp",
  "icmp || icmpv6",
  "arp",
];

interface FilterBarProps {
  value: string;
  appliedFilter: string;
  validation: FilterValidation | null;
  matchedPackets: number;
  totalPackets: number;
  disabled: boolean;
  onChange: (next: string) => void;
  onApply: (expr: string) => void;
  onClear: () => void;
}

export function FilterBar({
  value,
  appliedFilter,
  validation,
  matchedPackets,
  totalPackets,
  disabled,
  onChange,
  onApply,
  onClear,
}: FilterBarProps) {
  const isInvalid =
    value.trim().length > 0 && validation !== null && !validation.valid;
  const isValid =
    value.trim().length > 0 && validation !== null && validation.valid;

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!disabled) {
      onApply(value);
    }
  };

  const borderClass = isInvalid
    ? "border-rose-500/80 focus-within:border-rose-400 bg-rose-950/20"
    : isValid
      ? "border-emerald-500/70 focus-within:border-emerald-400 bg-emerald-950/10"
      : "border-slate-700 focus-within:border-sky-500 bg-slate-900/90";

  return (
    <div className="border-b border-slate-800 bg-slate-900/70 px-3 py-2">
      <form onSubmit={handleSubmit} className="flex flex-wrap items-center gap-2">
        <div
          className={`flex flex-1 min-w-[260px] items-center gap-2 rounded-md border px-2.5 py-1.5 transition-colors ${borderClass}`}
        >
          <span className="select-none text-xs font-semibold uppercase tracking-wider text-slate-400">
            Filtre
          </span>
          <input
            type="text"
            value={value}
            disabled={disabled}
            onChange={(e) => onChange(e.target.value)}
            placeholder='Örn: ip.addr == 198.51.100.42 && tcp.port == 443  |  dns || http  |  tls.sni contains "paketlab"'
            spellCheck={false}
            className="w-full bg-transparent font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none disabled:opacity-50"
          />
          {value.length > 0 && (
            <button
              type="button"
              onClick={onClear}
              className="rounded px-1.5 py-0.5 text-xs text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              title="Filtreyi temizle"
            >
              ✕
            </button>
          )}
        </div>

        <button
          type="submit"
          disabled={disabled || isInvalid}
          className="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-40"
        >
          Uygula
        </button>

        <div className="ml-auto flex items-center gap-2 text-xs text-slate-400 font-mono">
          <span>
            Gösterilen:{" "}
            <strong className="text-slate-100">{matchedPackets}</strong> /{" "}
            {totalPackets}
          </span>
        </div>
      </form>

      {isInvalid && validation?.error && (
        <p className="mt-1.5 font-mono text-xs text-rose-400">
          Filtre hatası: {validation.error}
          {validation.error_start !== null && validation.error_end !== null
            ? ` (konum ${validation.error_start}..${validation.error_end})`
            : ""}
        </p>
      )}

      <div className="mt-2 flex flex-wrap items-center gap-1.5">
        <span className="text-[11px] text-slate-500">Hızlı:</span>
        {QUICK_FILTERS.map((preset) => {
          const active = appliedFilter.trim() === preset;
          return (
            <button
              key={preset}
              type="button"
              disabled={disabled}
              onClick={() => {
                onChange(preset);
                onApply(preset);
              }}
              className={`rounded border px-2 py-0.5 font-mono text-[11px] transition-colors disabled:opacity-40 ${
                active
                  ? "border-sky-500/80 bg-sky-500/20 text-sky-200"
                  : "border-slate-700/80 bg-slate-800/60 text-slate-300 hover:border-slate-600 hover:bg-slate-800"
              }`}
            >
              {preset}
            </button>
          );
        })}
        {appliedFilter.trim().length > 0 && (
          <button
            type="button"
            onClick={onClear}
            className="rounded border border-slate-700 px-2 py-0.5 text-[11px] text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            Tümü
          </button>
        )}
      </div>
    </div>
  );
}
