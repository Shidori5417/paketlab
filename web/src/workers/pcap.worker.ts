/// <reference lib="webworker" />

import type { WorkerRequest, WorkerResponse } from "../types/capture";

interface WasmSession {
  push_chunk(chunk: Uint8Array): unknown;
  finish(): unknown;
  get_packets(offset: number, limit: number): unknown;
  get_packet_detail(number: number): unknown;
  set_filter(expr: string): unknown;
  validate_filter(expr: string): unknown;
  get_tcp_streams(): unknown;
  follow_tcp_stream(streamId: number): unknown;
  get_stats(): unknown;
  free(): void;
}

interface WasmModule {
  default: (input?: { module_or_path: string | URL }) => Promise<unknown>;
  PaketLabSession: new () => WasmSession;
}

let wasmModPromise: Promise<WasmModule> | null = null;
let session: WasmSession | null = null;

async function loadWasm(): Promise<WasmModule> {
  if (!wasmModPromise) {
    wasmModPromise = (async () => {
      const origin = self.location.origin;
      const jsUrl = `${origin}/wasm/paketlab_wasm.js`;
      const wasmUrl = `${origin}/wasm/paketlab_wasm_bg.wasm`;
      const mod = (await import(
        /* webpackIgnore: true */ jsUrl
      )) as WasmModule;
      await mod.default({ module_or_path: wasmUrl });
      return mod;
    })();
  }
  return wasmModPromise;
}

async function ensureSession(): Promise<WasmSession> {
  if (!session) {
    const mod = await loadWasm();
    session = new mod.PaketLabSession();
  }
  return session;
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  try {
    let data: unknown;
    switch (req.type) {
      case "reset": {
        const mod = await loadWasm();
        if (session) {
          session.free();
        }
        session = new mod.PaketLabSession();
        data = null;
        break;
      }
      case "pushChunk": {
        const s = await ensureSession();
        data = s.push_chunk(req.chunk);
        break;
      }
      case "finish": {
        const s = await ensureSession();
        data = s.finish();
        break;
      }
      case "getPackets": {
        const s = await ensureSession();
        data = s.get_packets(req.offset, req.limit);
        break;
      }
      case "getPacketDetail": {
        const s = await ensureSession();
        data = s.get_packet_detail(req.number);
        break;
      }
      case "setFilter": {
        const s = await ensureSession();
        data = s.set_filter(req.expr);
        break;
      }
      case "validateFilter": {
        const s = await ensureSession();
        data = s.validate_filter(req.expr);
        break;
      }
      case "getTcpStreams": {
        const s = await ensureSession();
        data = s.get_tcp_streams();
        break;
      }
      case "followTcpStream": {
        const s = await ensureSession();
        data = s.follow_tcp_stream(req.streamId);
        break;
      }
      case "getStats": {
        const s = await ensureSession();
        data = s.get_stats();
        break;
      }
    }
    const res: WorkerResponse = { id: req.id, ok: true, data };
    self.postMessage(res);
  } catch (err) {
    const message =
      err instanceof Error
        ? err.message
        : typeof err === "string"
          ? err
          : "WASM işlem hatası";
    const res: WorkerResponse = { id: req.id, ok: false, error: message };
    self.postMessage(res);
  }
};
