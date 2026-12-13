"use client";

import { useEffect, useRef, useState } from "react";
import type { ByteRange } from "@/types/capture";

interface HexViewProps {
  bytes: number[];
  selectedRange: ByteRange | null;
}

const BYTES_PER_ROW = 16;

function toAscii(b: number): string {
  return b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
}

export function HexView({ bytes, selectedRange }: HexViewProps) {
  const rowRefs = useRef<Map<number, HTMLDivElement>>(new Map());
  const [inspectedOffset, setInspectedOffset] = useState<number | null>(null);

  useEffect(() => {
    if (!selectedRange || selectedRange.end <= selectedRange.start) return;
    const rowIdx = Math.floor(selectedRange.start / BYTES_PER_ROW);
    const el = rowRefs.current.get(rowIdx);
    if (el) {
      el.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }, [selectedRange]);

  const rowCount = Math.ceil(bytes.length / BYTES_PER_ROW);
  const rows: number[] = [];
  for (let r = 0; r < rowCount; r++) {
    rows.push(r);
  }

  const isHighlighted = (off: number): boolean =>
    selectedRange !== null &&
    selectedRange.end > selectedRange.start &&
    off >= selectedRange.start &&
    off < selectedRange.end;

  const inspectedByte =
    inspectedOffset !== null ? bytes[inspectedOffset] : undefined;

  return (
    <div className="flex h-full flex-col overflow-hidden bg-slate-950">
      <div className="flex items-center justify-between gap-2 border-b border-slate-800 bg-slate-900/80 px-3 py-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
        <span>Hex / ASCII ({bytes.length} bayt)</span>
        <span className="truncate font-mono text-[11px] font-normal normal-case text-sky-300">
          {selectedRange && selectedRange.end > selectedRange.start
            ? `Seçili: ${selectedRange.start}..${selectedRange.end} (${selectedRange.end - selectedRange.start} B)`
            : inspectedOffset !== null && inspectedByte !== undefined
              ? `Ofset 0x${inspectedOffset.toString(16).padStart(4, "0")} (${inspectedOffset}): 0x${inspectedByte.toString(16).padStart(2, "0")} (${inspectedByte})`
              : "Bayt seçimi yok"}
        </span>
      </div>

      <div className="flex-1 overflow-auto p-2 font-mono text-xs leading-5">
        {rows.map((rowIdx) => {
          const base = rowIdx * BYTES_PER_ROW;
          return (
            <div
              key={rowIdx}
              ref={(el) => {
                if (el) {
                  rowRefs.current.set(rowIdx, el);
                } else {
                  rowRefs.current.delete(rowIdx);
                }
              }}
              className="flex items-center gap-3 whitespace-pre hover:bg-slate-900/60"
            >
              {/* Offset */}
              <span className="select-none text-slate-500">
                {base.toString(16).padStart(4, "0")}
              </span>

              {/* Hex columns */}
              <div className="flex items-center">
                {Array.from({ length: BYTES_PER_ROW }).map((_, col) => {
                  const off = base + col;
                  const b = bytes[off];
                  const gap = col === 8 ? "ml-2" : "";
                  if (b === undefined) {
                    return (
                      <span
                        key={col}
                        className={`inline-block w-[22px] text-center ${gap}`}
                      >
                        {"  "}
                      </span>
                    );
                  }
                  const hi = isHighlighted(off);
                  const active = inspectedOffset === off;
                  return (
                    <span
                      key={col}
                      onClick={() => setInspectedOffset(off)}
                      className={`inline-block w-[22px] cursor-pointer rounded-sm text-center ${gap} ${
                        hi
                          ? "bg-sky-500/40 text-sky-100 font-semibold"
                          : active
                            ? "bg-amber-500/35 text-amber-100"
                            : "text-slate-300 hover:bg-slate-800"
                      }`}
                    >
                      {b.toString(16).padStart(2, "0")}
                    </span>
                  );
                })}
              </div>

              {/* ASCII columns */}
              <div className="border-l border-slate-800 pl-2 text-slate-400">
                {Array.from({ length: BYTES_PER_ROW }).map((_, col) => {
                  const off = base + col;
                  const b = bytes[off];
                  if (b === undefined) return null;
                  const hi = isHighlighted(off);
                  return (
                    <span
                      key={col}
                      onClick={() => setInspectedOffset(off)}
                      className={`cursor-pointer ${
                        hi
                          ? "bg-sky-500/40 text-sky-100 font-semibold"
                          : "hover:text-slate-100"
                      }`}
                    >
                      {toAscii(b)}
                    </span>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
