"use client";

import { useState } from "react";
import type { ByteRange, FieldNode, LayerNode } from "@/types/capture";

interface LayerTreeProps {
  layers: LayerNode[];
  selectedRange: ByteRange | null;
  onSelectRange: (range: ByteRange) => void;
}

interface FieldItemProps {
  node: FieldNode;
  depth: number;
  selectedRange: ByteRange | null;
  onSelectRange: (range: ByteRange) => void;
}

function FieldItem({
  node,
  depth,
  selectedRange,
  onSelectRange,
}: FieldItemProps) {
  const hasChildren = node.children.length > 0;
  const [open, setOpen] = useState(depth < 1);

  const isSelected =
    selectedRange !== null &&
    selectedRange.start === node.offset &&
    selectedRange.end === node.offset + node.len &&
    selectedRange.label === node.label;

  return (
    <div>
      <div
        onClick={() => {
          onSelectRange({
            start: node.offset,
            end: node.offset + node.len,
            label: node.label,
          });
        }}
        style={{ paddingLeft: `${depth * 14 + 8}px` }}
        className={`flex cursor-pointer items-center gap-1.5 rounded px-1.5 py-0.5 font-mono text-xs transition-colors ${
          isSelected
            ? "bg-sky-500/25 text-sky-100 ring-1 ring-inset ring-sky-400/50"
            : "text-slate-300 hover:bg-slate-800/80"
        }`}
      >
        {hasChildren ? (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setOpen((v) => !v);
            }}
            className="w-4 shrink-0 text-center text-[10px] text-slate-400 hover:text-slate-100"
            aria-label={open ? "Daralt" : "Genişlet"}
          >
            {open ? "▼" : "▶"}
          </button>
        ) : (
          <span className="w-4 shrink-0 text-center text-[10px] text-slate-600">
            ·
          </span>
        )}
        <span className={node.malformed ? "text-rose-400" : "text-slate-200"}>
          {node.label}
        </span>
        {node.len > 0 && (
          <span className="ml-auto shrink-0 text-[10px] text-slate-500">
            @{node.offset} · {node.len} B
          </span>
        )}
      </div>

      {hasChildren && open && (
        <div>
          {node.children.map((child, idx) => (
            <FieldItem
              key={`${child.name}-${child.offset}-${idx}`}
              node={child}
              depth={depth + 1}
              selectedRange={selectedRange}
              onSelectRange={onSelectRange}
            />
          ))}
        </div>
      )}
    </div>
  );
}

interface LayerItemProps {
  layer: LayerNode;
  defaultOpen: boolean;
  selectedRange: ByteRange | null;
  onSelectRange: (range: ByteRange) => void;
}

function LayerItem({
  layer,
  defaultOpen,
  selectedRange,
  onSelectRange,
}: LayerItemProps) {
  const [open, setOpen] = useState(defaultOpen);
  const isSelected =
    selectedRange !== null &&
    selectedRange.start === layer.offset &&
    selectedRange.end === layer.offset + layer.len &&
    selectedRange.label === layer.label;

  return (
    <div className="border-b border-slate-800/70 last:border-b-0">
      <div
        onClick={() => {
          onSelectRange({
            start: layer.offset,
            end: layer.offset + layer.len,
            label: layer.label,
          });
        }}
        className={`flex cursor-pointer items-center gap-1.5 px-2 py-1 font-mono text-xs font-semibold transition-colors ${
          isSelected
            ? "bg-sky-500/25 text-sky-100"
            : "bg-slate-900/60 text-slate-100 hover:bg-slate-800/80"
        }`}
      >
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            setOpen((v) => !v);
          }}
          className="w-4 shrink-0 text-center text-[10px] text-slate-400 hover:text-white"
          aria-label={open ? "Katmanı daralt" : "Katmanı genişlet"}
        >
          {open ? "▼" : "▶"}
        </button>
        <span className={layer.malformed ? "text-rose-400" : ""}>
          {layer.label}
        </span>
        {layer.malformed && (
          <span className="rounded bg-rose-500/20 px-1 text-[10px] font-normal text-rose-300">
            bozuk
          </span>
        )}
        <span className="ml-auto shrink-0 text-[10px] font-normal text-slate-400">
          @{layer.offset} · {layer.len} B
        </span>
      </div>

      {open && (
        <div className="py-1">
          {layer.children.map((field, idx) => (
            <FieldItem
              key={`${field.name}-${field.offset}-${idx}`}
              node={field}
              depth={1}
              selectedRange={selectedRange}
              onSelectRange={onSelectRange}
            />
          ))}
        </div>
      )}
    </div>
  );
}

export function LayerTree({
  layers,
  selectedRange,
  onSelectRange,
}: LayerTreeProps) {
  return (
    <div className="flex h-full flex-col overflow-hidden bg-slate-950">
      <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900/80 px-3 py-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
        <span>Katman Ağacı</span>
        <span className="font-normal normal-case text-slate-500">
          Alana tıkla → Hex vurgula
        </span>
      </div>
      <div className="flex-1 overflow-auto">
        {layers.map((layer, idx) => (
          <LayerItem
            key={`${layer.protocol}-${layer.offset}-${idx}`}
            layer={layer}
            defaultOpen={idx >= layers.length - 2 || layer.protocol === "ip"}
            selectedRange={selectedRange}
            onSelectRange={onSelectRange}
          />
        ))}
      </div>
    </div>
  );
}
