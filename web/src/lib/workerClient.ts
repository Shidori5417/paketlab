import type {
  FilterResult,
  FilterValidation,
  IngestProgress,
  PacketDetail,
  PacketPage,
  StatsSummary,
  StreamDetail,
  TcpConversation,
  WorkerCommand,
  WorkerRequest,
  WorkerResponse,
} from "../types/capture";

interface PendingCall {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
}

const CHUNK_SIZE = 512 * 1024; // 512 KiB parçalar

export class PcapWorkerClient {
  private worker: Worker;
  private nextId = 1;
  private pending = new Map<number, PendingCall>();

  constructor() {
    this.worker = new Worker(
      new URL("../workers/pcap.worker.ts", import.meta.url),
      { type: "module" },
    );
    this.worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
      const msg = event.data;
      const call = this.pending.get(msg.id);
      if (!call) return;
      this.pending.delete(msg.id);
      if (msg.ok) {
        call.resolve(msg.data);
      } else {
        call.reject(new Error(msg.error));
      }
    };
    this.worker.onerror = (event) => {
      const err = new Error(event.message || "Web Worker çalışma hatası");
      for (const [, call] of this.pending) {
        call.reject(err);
      }
      this.pending.clear();
    };
  }

  private call<T>(
    payload: WorkerCommand,
    transfer?: Transferable[],
  ): Promise<T> {
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
      });
      const msg = { ...payload, id } as WorkerRequest;
      if (transfer && transfer.length > 0) {
        this.worker.postMessage(msg, transfer);
      } else {
        this.worker.postMessage(msg);
      }
    });
  }

  async reset(): Promise<void> {
    await this.call<null>({ type: "reset" });
  }

  async pushChunk(chunk: Uint8Array): Promise<IngestProgress> {
    return this.call<IngestProgress>(
      { type: "pushChunk", chunk },
      [chunk.buffer],
    );
  }

  async finish(): Promise<IngestProgress> {
    return this.call<IngestProgress>({ type: "finish" });
  }

  async loadFile(
    file: File,
    onProgress?: (loadedBytes: number, totalBytes: number, packets: number) => void,
  ): Promise<IngestProgress> {
    await this.reset();
    let offset = 0;
    let last: IngestProgress = {
      added_packets: 0,
      total_packets: 0,
      bytes_consumed: 0,
      format: null,
    };
    while (offset < file.size) {
      const slice = file.slice(offset, Math.min(offset + CHUNK_SIZE, file.size));
      const buf = await slice.arrayBuffer();
      const bytes = new Uint8Array(buf);
      offset += bytes.byteLength;
      last = await this.pushChunk(bytes);
      onProgress?.(offset, file.size, last.total_packets);
    }
    return this.finish();
  }

  async loadBuffer(
    buffer: ArrayBuffer,
    onProgress?: (loadedBytes: number, totalBytes: number, packets: number) => void,
  ): Promise<IngestProgress> {
    await this.reset();
    const view = new Uint8Array(buffer);
    let offset = 0;
    let last: IngestProgress = {
      added_packets: 0,
      total_packets: 0,
      bytes_consumed: 0,
      format: null,
    };
    while (offset < view.byteLength) {
      const end = Math.min(offset + CHUNK_SIZE, view.byteLength);
      const copy = view.slice(offset, end);
      offset = end;
      last = await this.pushChunk(copy);
      onProgress?.(offset, view.byteLength, last.total_packets);
    }
    return this.finish();
  }

  getPackets(offset: number, limit: number): Promise<PacketPage> {
    return this.call<PacketPage>({ type: "getPackets", offset, limit });
  }

  getPacketDetail(number: number): Promise<PacketDetail> {
    return this.call<PacketDetail>({ type: "getPacketDetail", number });
  }

  setFilter(expr: string): Promise<FilterResult> {
    return this.call<FilterResult>({ type: "setFilter", expr });
  }

  validateFilter(expr: string): Promise<FilterValidation> {
    return this.call<FilterValidation>({ type: "validateFilter", expr });
  }

  getTcpStreams(): Promise<TcpConversation[]> {
    return this.call<TcpConversation[]>({ type: "getTcpStreams" });
  }

  followTcpStream(streamId: number): Promise<StreamDetail> {
    return this.call<StreamDetail>({ type: "followTcpStream", streamId });
  }

  getStats(): Promise<StatsSummary> {
    return this.call<StatsSummary>({ type: "getStats" });
  }

  dispose(): void {
    this.worker.terminate();
    this.pending.clear();
  }
}
