import type { Context } from "@earendil-works/chord/context";
import {
  type BinaryReader,
  type DirReader,
  err,
  ExecutionError,
  type ExecutionEnv,
  type FileChange,
  FileError,
  type FileInfo,
  type FileWatcher,
  type LineScan,
  LineScanner,
  ok,
  type Result,
  type ShellExecOptions,
  type ShellExecResult,
  StreamDecoder,
  type TextLine,
  type TextLineReader,
  type WatchTarget,
} from "@earendil-works/pi-durable/env";
import { randomUUID } from "node:crypto";
import posix from "node:path/posix";
import {
  KelsonHttpClient,
  type FsEntryResponse,
  type FsListDirResponse,
  type FsStatResponse,
  type FsTreeResponse,
  type HeadResponse,
  isAbortError,
} from "./client.js";

const WORKSPACE_ROOT = "/workspace";
const DEFAULT_CWD = "/workspace/work";
const TMP_ROOT = "/workspace/.kelson-tmp";
const SCAN_CHUNK_SIZE = 64 * 1024;
const WATCH_POLL_MS = 50;

const encoder = new TextEncoder();

export interface KelsonEnvOptions {
  baseUrl: string;
  workspaceId: string;
  branch?: string;
  cwd?: string;
  watchPollMs?: number;
  apiKey?: string;
}

function abortFileResult<T>(signal: AbortSignal | undefined, p?: string): Result<T, FileError> | undefined {
  return signal?.aborted ? err(new FileError("aborted", "aborted", p)) : undefined;
}

function toFileError(error: unknown, fallbackPath?: string): FileError {
  if (error instanceof FileError) return error;
  if (isAbortError(error)) return new FileError("aborted", "aborted", fallbackPath);
  const msg = error instanceof Error ? error.message : String(error);
  return new FileError("unknown", msg, fallbackPath);
}

function decodeBase64(b64: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64, "base64"));
}

function encodeBase64(data: string | Uint8Array): string {
  const bytes = typeof data === "string" ? encoder.encode(data) : data;
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
}

function toAbsPath(rel: string): string {
  return rel === "" ? WORKSPACE_ROOT : `${WORKSPACE_ROOT}/${rel}`;
}

function toFileInfo(absPath: string, entry: { kind: "file" | "directory" | "symlink"; size: number; mtime_ms: number }): FileInfo {
  return {
    name: posix.basename(absPath) || "/",
    path: absPath,
    kind: entry.kind,
    size: entry.size,
    mtimeMs: entry.mtime_ms,
  };
}

class KelsonBinaryReader implements BinaryReader {
  private closed = false;

  constructor(
    private readonly client: KelsonHttpClient,
    private readonly workspaceId: string,
    private readonly pinnedVersion: string,
    private readonly resolvedRelPath: string,
    private readonly pinnedInfo: FileInfo,
  ) {}

  async info(context: Context): Promise<Result<FileInfo, FileError>> {
    const ab = abortFileResult<FileInfo>(context.abortSignal, this.pinnedInfo.path);
    if (ab) return ab;
    if (this.closed) return err(new FileError("invalid", "Binary reader is closed", this.pinnedInfo.path));
    return ok({ ...this.pinnedInfo });
  }

  async read(offset: number, length: number, context: Context): Promise<Result<Uint8Array, FileError>> {
    const ab = abortFileResult<Uint8Array>(context.abortSignal, this.pinnedInfo.path);
    if (ab) return ab;
    if (this.closed) return err(new FileError("invalid", "Binary reader is closed", this.pinnedInfo.path));
    if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 0) {
      return err(
        new FileError("invalid", "Offset and length must be non-negative safe integers", this.pinnedInfo.path),
      );
    }
    if (length === 0) return ok(new Uint8Array(0));
    try {
      const params = new URLSearchParams({
        path: this.resolvedRelPath,
        at: this.pinnedVersion,
        offset: String(offset),
        length: String(length),
      });
      const res = await this.client.requestBytes(
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/read?${params.toString()}`,
        context.abortSignal,
        this.pinnedInfo.path,
      );
      const after = abortFileResult<Uint8Array>(context.abortSignal, this.pinnedInfo.path);
      if (after) return after;
      return ok(res.bytes);
    } catch (error) {
      return err(toFileError(error, this.pinnedInfo.path));
    }
  }

  async scanLines(
    options: { startLine: number; endLine?: number },
    context: Context,
  ): Promise<Result<LineScan, FileError>> {
    const ab = abortFileResult<LineScan>(context.abortSignal, this.pinnedInfo.path);
    if (ab) return ab;
    if (this.closed) return err(new FileError("invalid", "Binary reader is closed", this.pinnedInfo.path));

    let scanner: LineScanner;
    try {
      scanner = new LineScanner(options.startLine, options.endLine);
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      return err(new FileError("invalid", msg, this.pinnedInfo.path));
    }

    let offset = 0;
    while (offset < this.pinnedInfo.size) {
      const chunkRes = await this.read(offset, SCAN_CHUNK_SIZE, context);
      if (!chunkRes.ok) return chunkRes;
      if (chunkRes.value.length === 0) break;
      scanner.push(chunkRes.value);
      offset += chunkRes.value.length;
    }
    return ok(scanner.finish());
  }

  async close(_context: Context): Promise<void> {
    this.closed = true;
  }
}

class KelsonTextLineReader implements TextLineReader {
  private readonly decoder = new StreamDecoder();
  private offset = 0;
  private buffered = "";
  private ended = false;
  private closed = false;

  constructor(
    private readonly reader: BinaryReader,
    private readonly absPath: string,
  ) {}

  async readLine(context: Context): Promise<Result<TextLine | undefined, FileError>> {
    const ab = abortFileResult<TextLine | undefined>(context.abortSignal, this.absPath);
    if (ab) return ab;
    if (this.closed) return err(new FileError("invalid", "Text line reader is closed", this.absPath));

    let newline = this.buffered.indexOf("\n");
    while (newline === -1 && !this.ended) {
      const chunkRes = await this.reader.read(this.offset, SCAN_CHUNK_SIZE, context);
      if (!chunkRes.ok) return chunkRes;
      const chunk = chunkRes.value;
      this.offset += chunk.length;
      this.ended = chunk.length === 0;
      const text = this.ended ? this.decoder.decode() : this.decoder.decode(chunk);
      const found = text.indexOf("\n");
      if (found !== -1) newline = this.buffered.length + found;
      this.buffered += text;
    }
    if (newline !== -1) {
      const text = this.buffered.slice(0, newline);
      this.buffered = this.buffered.slice(newline + 1);
      return ok({ text, terminated: true });
    }
    if (this.buffered.length === 0) return ok(undefined);
    const text = this.buffered;
    this.buffered = "";
    return ok({ text, terminated: false });
  }

  async close(context: Context): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.buffered = "";
    await this.reader.close(context);
  }
}

class KelsonDirReader implements DirReader {
  private cursor = 0;
  private closed = false;

  constructor(
    private readonly client: KelsonHttpClient,
    private readonly workspaceId: string,
    private readonly branch: string,
    private readonly dirAbsPath: string,
    private readonly dirRelPath: string,
    private readonly entryNames: string[],
  ) {}

  async next(
    maxEntries: number,
    context: Context,
  ): Promise<Result<{ entries: FileInfo[]; done: boolean }, FileError>> {
    const ab = abortFileResult<{ entries: FileInfo[]; done: boolean }>(context.abortSignal, this.dirAbsPath);
    if (ab) return ab;
    if (this.closed) return err(new FileError("invalid", "Directory reader is closed", this.dirAbsPath));
    if (!Number.isSafeInteger(maxEntries) || maxEntries <= 0) {
      return err(new FileError("invalid", "maxEntries must be a positive safe integer", this.dirAbsPath));
    }

    const entries: FileInfo[] = [];
    while (entries.length < maxEntries && this.cursor < this.entryNames.length) {
      const loopAb = abortFileResult<{ entries: FileInfo[]; done: boolean }>(context.abortSignal, this.dirAbsPath);
      if (loopAb) return loopAb;
      const name = this.entryNames[this.cursor++]!;
      const childRel = this.dirRelPath === "" ? name : `${this.dirRelPath}/${name}`;
      const childAbs = toAbsPath(childRel);
      try {
        const params = new URLSearchParams({
          path: childRel,
          branch: this.branch,
          follow_symlinks: "false",
        });
        const stat = await this.client.requestJson<FsStatResponse>(
          "GET",
          `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/stat?${params.toString()}`,
          undefined,
          context.abortSignal,
          childAbs,
        );
        entries.push(toFileInfo(childAbs, stat));
      } catch (error) {
        if (error instanceof FileError && error.code === "not_found") {
          continue;
        }
        return err(toFileError(error, childAbs));
      }
    }
    return ok({ entries, done: this.cursor >= this.entryNames.length });
  }

  async close(_context: Context): Promise<void> {
    this.closed = true;
  }
}

interface WatchEntry {
  absPath: string;
  sig: string;
}

function isExcluded(relFromTarget: string, exclude?: WatchTarget["exclude"]): boolean {
  if (!exclude || relFromTarget === "") return false;
  const segments = relFromTarget.split("/");
  for (const seg of segments) {
    if (exclude.hidden && seg.startsWith(".")) return true;
    if (exclude.names && exclude.names.includes(seg)) return true;
  }
  return false;
}

function entrySignature(e: FsEntryResponse): string {
  if (e.kind === "file") return `f:${e.blob_hash ?? ""}:${e.size}:${e.mtime_ms}`;
  if (e.kind === "symlink") return `l:${e.symlink_target ?? ""}:${e.mtime_ms}`;
  return "d";
}

class KelsonSseWatcher implements FileWatcher {
  readonly mode = "native" as const;
  private stopped = false;
  private readonly streamAbort = new AbortController();
  private fallbackTimer: ReturnType<typeof setInterval> | undefined;
  private reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  private reconnectAttempt = 0;
  private inFlight: Promise<void> | undefined;
  private readonly pendingEvents: Array<{ head?: string; generation?: number; force?: boolean }> = [];
  private lastGeneration: number;
  private lastEventId: string | undefined;
  private snapshot: Map<string, string>;

  constructor(
    private readonly env: KelsonExecutionEnv,
    private readonly targets: readonly WatchTarget[],
    private readonly onChange: (change: FileChange) => void,
    private readonly onStop: () => void,
    initialGeneration: number,
    initialSnapshot: Map<string, string>,
    private readonly pollMs: number,
    initialResponse: Response,
    private readonly watchUrl: string,
  ) {
    this.lastGeneration = initialGeneration;
    this.snapshot = initialSnapshot;
    void this.consumeStream(initialResponse);
  }

  triggerCheck(force = false): Promise<void> {
    if (this.stopped) return Promise.resolve();
    this.enqueueEvent(undefined, undefined, force);
    return this.drainQueue();
  }

  private enqueueEvent(head?: string, generation?: number, force = false): void {
    if (this.stopped) return;
    if (generation !== undefined && generation < this.lastGeneration) {
      return;
    }
    // Coalesce duplicate unforced poll events and bound queue depth to prevent unbounded growth.
    if (!head && !force) {
      const hasPoll = this.pendingEvents.some((ev) => !ev.head && !ev.force);
      if (hasPoll) return;
    }
    if (this.pendingEvents.length >= 64) {
      const latest = this.pendingEvents[this.pendingEvents.length - 1];
      if (latest) {
        if (force || latest.force) {
          this.pendingEvents.length = 0;
          this.pendingEvents.push({ head: undefined, generation: undefined, force: true });
        } else {
          this.pendingEvents.shift();
          this.pendingEvents.push({ head, generation, force });
        }
      }
    } else {
      this.pendingEvents.push({ head, generation, force });
    }
    void this.drainQueue();
  }

  private drainQueue(): Promise<void> {
    if (this.stopped) return Promise.resolve();
    if (this.inFlight) return this.inFlight;
    this.inFlight = (async () => {
      try {
        while (!this.stopped && this.pendingEvents.length > 0) {
          const ev = this.pendingEvents.shift()!;
          await this.runCheck(ev.head, ev.generation, ev.force ?? false);
        }
      } finally {
        this.inFlight = undefined;
        if (!this.stopped && this.pendingEvents.length > 0) {
          void this.drainQueue();
        }
      }
    })();
    return this.inFlight;
  }

  private startFallbackPolling(): void {
    if (this.stopped || this.fallbackTimer) return;
    this.fallbackTimer = setInterval(() => {
      this.enqueueEvent(undefined, undefined, false);
    }, this.pollMs);
    this.fallbackTimer.unref?.();
  }

  private stopFallbackPolling(): void {
    if (this.fallbackTimer) {
      clearInterval(this.fallbackTimer);
      this.fallbackTimer = undefined;
    }
  }

  private scheduleReconnect(): void {
    if (this.stopped || this.reconnectTimer) return;
    const delayMs = Math.min(5000, 250 * 2 ** Math.min(this.reconnectAttempt, 5));
    this.reconnectAttempt += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = undefined;
      void this.reconnect();
    }, delayMs);
    this.reconnectTimer.unref?.();
  }

  private async reconnect(): Promise<void> {
    if (this.stopped) return;
    try {
      const headers = this.env.client.authHeaders({ accept: "text/event-stream" });
      if (this.lastEventId) {
        headers["last-event-id"] = this.lastEventId;
      }
      const res = await fetch(this.watchUrl, {
        method: "GET",
        headers,
        signal: this.streamAbort.signal,
        redirect: "manual",
      });
      if (res.type === "opaqueredirect" || res.status < 200 || res.status >= 300 || !res.ok || !res.body) {
        await res.body?.cancel().catch(() => {});
        this.scheduleReconnect();
        return;
      }
      this.reconnectAttempt = 0;
      this.stopFallbackPolling();
      void this.consumeStream(res);
    } catch (error) {
      if (this.stopped || isAbortError(error)) return;
      this.scheduleReconnect();
    }
  }

  private async consumeStream(res: Response): Promise<void> {
    const body = res.body;
    if (!body) {
      this.startFallbackPolling();
      this.scheduleReconnect();
      return;
    }
    const reader = body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let completed = false;
    try {
      while (!this.stopped) {
        const { value, done } = await reader.read();
        if (done) {
          completed = true;
          break;
        }
        buffer += decoder.decode(value, { stream: true });
        buffer = buffer.replace(/\r\n/g, "\n");
        let sep = buffer.indexOf("\n\n");
        while (sep !== -1) {
          const frame = buffer.slice(0, sep);
          buffer = buffer.slice(sep + 2);
          this.handleSseFrame(frame);
          sep = buffer.indexOf("\n\n");
        }
      }
      if (buffer.trim()) {
        this.handleSseFrame(buffer);
      }
    } catch (error) {
      if (this.stopped || isAbortError(error)) {
        return;
      }
    } finally {
      if (!completed) {
        await reader.cancel().catch(() => {});
      }
      try {
        reader.releaseLock();
      } catch {
        // Ignore already-released reader.
      }
    }
    if (!this.stopped) {
      this.startFallbackPolling();
      this.scheduleReconnect();
    }
  }

  private handleSseFrame(frame: string): void {
    let eventName = "message";
    let eventId: string | undefined;
    const dataLines: string[] = [];
    for (const line of frame.split("\n")) {
      if (!line || line.startsWith(":")) continue;
      if (line.startsWith("event:")) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith("id:")) {
        eventId = line.slice(3).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).replace(/^ /, ""));
      }
    }
    if (eventId) {
      this.lastEventId = eventId;
    }
    if (eventName === "deleted") {
      this.stopped = true;
      this.streamAbort.abort();
      this.stopFallbackPolling();
      this.onStop();
      return;
    }
    if (eventName === "ready" && dataLines.length > 0) {
      try {
        const parsed = JSON.parse(dataLines.join("\n")) as { head?: string; generation?: number };
        if (parsed.generation !== undefined && parsed.generation > this.lastGeneration) {
          this.enqueueEvent(parsed.head, parsed.generation, true);
        }
      } catch {
        this.enqueueEvent(undefined, undefined, false);
      }
    } else if (eventName === "change" && dataLines.length > 0) {
      try {
        const parsed = JSON.parse(dataLines.join("\n")) as {
          head?: string;
          generation?: number;
          deleted?: boolean;
        };
        if (parsed.deleted) {
          this.stopped = true;
          this.streamAbort.abort();
          this.stopFallbackPolling();
          this.onStop();
          return;
        }
        this.enqueueEvent(parsed.head, parsed.generation, true);
      } catch {
        this.enqueueEvent(undefined, undefined, true);
      }
    } else if (eventName === "lagged" || eventName === "resync") {
      this.enqueueEvent(undefined, undefined, true);
    }
  }

  private async runCheck(pushedHead?: string, pushedGen?: number, force = false): Promise<void> {
    try {
      if (this.stopped) return;
      if (pushedGen !== undefined && pushedGen < this.lastGeneration) return;
      let targetHead = pushedHead;
      let targetGen = pushedGen;
      if (!targetHead) {
        const head = await this.env.fetchHead();
        if (this.stopped) return;
        targetHead = head.head;
        targetGen = head.generation;
      }
      if (targetGen !== undefined && targetGen < this.lastGeneration) return;
      if (!force && targetGen !== undefined && targetGen === this.lastGeneration) return;
      const next = await this.env.captureWatchSnapshot(this.targets, targetHead);
      if (this.stopped) return;
      if (targetGen !== undefined && targetGen >= this.lastGeneration) {
        this.lastGeneration = targetGen;
      }
      const changed: string[] = [];
      for (const [k, v] of next) {
        if (this.snapshot.get(k) !== v) changed.push(k);
      }
      for (const k of this.snapshot.keys()) {
        if (!next.has(k)) changed.push(k);
      }
      this.snapshot = next;
      if (changed.length > 0 && !this.stopped) {
        this.onChange({ kind: "paths", paths: changed.sort() });
      }
    } catch {
      // Transient snapshot errors are retried on the next event or fallback poll.
    }
  }

  async stop(_context: Context): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    this.pendingEvents.length = 0;
    this.streamAbort.abort();
    this.stopFallbackPolling();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = undefined;
    }
    this.onStop();
    if (this.inFlight) {
      await this.inFlight;
    }
  }

  get abortSignal(): AbortSignal {
    return this.streamAbort.signal;
  }
}

export class KelsonExecutionEnv implements ExecutionEnv {
  readonly id: string;
  readonly client: KelsonHttpClient;
  readonly workspaceId: string;
  readonly branch: string;
  cwd: string;

  private readonly pollMs: number;
  private readonly watchers = new Set<KelsonSseWatcher>();
  private readonly activeAbortControllers = new Set<AbortController>();
  private readonly createdTemps = new Set<string>();

  constructor(opts: KelsonEnvOptions) {
    this.client = new KelsonHttpClient(opts.baseUrl, opts.apiKey);
    this.workspaceId = opts.workspaceId;
    this.branch = opts.branch ?? "main";
    this.cwd = opts.cwd ?? DEFAULT_CWD;
    this.pollMs = opts.watchPollMs ?? WATCH_POLL_MS;
    this.id = `kelson:${this.client.baseUrl}:${this.workspaceId}:${this.branch}`;
  }

  static async create(
    baseUrl: string,
    options: {
      workspaceId?: string;
      branch?: string;
      cwd?: string;
      watchPollMs?: number;
      apiKey?: string;
    } = {},
  ): Promise<KelsonExecutionEnv> {
    const client = new KelsonHttpClient(baseUrl, options.apiKey);
    const created = await client.createWorkspace(options.workspaceId);
    const branch = options.branch ?? "main";
    if (branch !== "main") {
      await client.forkBranch(created.workspace_id, created.head, branch, created.branch);
    }
    const env = new KelsonExecutionEnv({
      baseUrl,
      workspaceId: created.workspace_id,
      branch,
      cwd: options.cwd ?? DEFAULT_CWD,
      watchPollMs: options.watchPollMs,
      apiKey: options.apiKey,
    });
    const relCwd = env.toRelPathAllowRoot(env.cwd);
    if (relCwd !== "") {
      await client.requestJson("POST", `/workspaces/${encodeURIComponent(env.workspaceId)}/fs/mkdir`, {
        path: relCwd,
        branch: env.branch,
        recursive: true,
      });
    }
    return env;
  }

  private resolveAbs(p: string): string {
    return posix.isAbsolute(p) ? posix.resolve(p) : posix.resolve(this.cwd, p);
  }

  private toRelPathAllowRoot(p: string): string {
    const abs = this.resolveAbs(p);
    if (abs === WORKSPACE_ROOT) return "";
    if (abs.startsWith(`${WORKSPACE_ROOT}/`)) return abs.slice(WORKSPACE_ROOT.length + 1);
    throw new FileError("invalid", `Path escapes workspace root ${WORKSPACE_ROOT}: ${p}`, abs);
  }

  private notifyWatchers(): void {
    for (const w of this.watchers) {
      void w.triggerCheck(true);
    }
  }

  async fetchHead(signal?: AbortSignal): Promise<HeadResponse> {
    const params = new URLSearchParams({ branch: this.branch });
    return await this.client.requestJson<HeadResponse>(
      "GET",
      `/workspaces/${encodeURIComponent(this.workspaceId)}/head?${params.toString()}`,
      undefined,
      signal,
    );
  }

  async captureWatchSnapshot(
    targets: readonly WatchTarget[],
    pinnedVersion: string,
    signal?: AbortSignal,
  ): Promise<Map<string, string>> {
    const map = new Map<string, string>();

    for (const target of targets) {
      const targetAbs = this.resolveAbs(target.path);
      const targetRel = this.toRelPathAllowRoot(target.path);
      const params = new URLSearchParams({
        path: targetRel,
        at: pinnedVersion,
      });
      const tree = await this.client.requestJson<FsTreeResponse>(
        "GET",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/tree?${params.toString()}`,
        undefined,
        signal,
        targetAbs,
      );

      if (!tree.root_exists) continue;

      if (tree.root_kind === "symlink") {
        const selfEntry = tree.entries[0];
        const ft = tree.follow_target;
        const followSig =
          ft && ft.exists
            ? `${ft.kind}:${ft.blob_hash ?? ""}:${ft.size ?? 0}:${ft.mtime_ms ?? 0}`
            : "missing";
        map.set(targetAbs, `ls:${selfEntry?.symlink_target ?? ""}=>${followSig}`);
        continue;
      }

      if (tree.root_kind === "file") {
        const selfEntry = tree.entries[0];
        if (selfEntry) map.set(targetAbs, entrySignature(selfEntry));
        continue;
      }

      // Directory target (non-recursive vs recursive)
      const rootPrefix = targetRel === "" ? "" : `${targetRel}/`;
      const visibleEntries: WatchEntry[] = [];
      const dirChildren = new Map<string, string[]>();
      dirChildren.set(targetAbs, []);

      for (const e of tree.entries) {
        const relSub = rootPrefix === "" ? e.path : e.path.startsWith(rootPrefix) ? e.path.slice(rootPrefix.length) : "";
        if (relSub === "") continue;
        if (isExcluded(relSub, target.exclude)) continue;
        const isDirect = !relSub.includes("/");
        if (!target.recursive && !isDirect) continue;

        const abs = toAbsPath(e.path);
        const parentAbs = posix.dirname(abs);
        if (!dirChildren.has(parentAbs)) dirChildren.set(parentAbs, []);
        dirChildren.get(parentAbs)!.push(e.name);

        if (e.kind === "directory") {
          if (!dirChildren.has(abs)) dirChildren.set(abs, []);
        } else {
          visibleEntries.push({ absPath: abs, sig: entrySignature(e) });
        }
      }

      for (const ve of visibleEntries) {
        map.set(ve.absPath, ve.sig);
      }
      for (const [dirAbs, names] of dirChildren) {
        names.sort();
        const sig = `d:${names.join("\0")}`;
        const prev = map.get(dirAbs);
        // Preserve longer child signature when overlapping non-recursive/recursive targets exist.
        if (prev === undefined || sig.length > prev.length || !prev.startsWith("d:")) {
          map.set(dirAbs, sig);
        }
      }
    }

    return map;
  }

  // ---------- FileSystem ----------

  async absolutePath(path: string, context: Context): Promise<Result<string, FileError>> {
    const ab = abortFileResult<string>(context.abortSignal, path);
    if (ab) return ab;
    return ok(this.resolveAbs(path));
  }

  async joinPath(parts: string[], context: Context): Promise<Result<string, FileError>> {
    const ab = abortFileResult<string>(context.abortSignal);
    if (ab) return ab;
    return ok(posix.join(...parts));
  }

  async readTextFile(path: string, context: Context): Promise<Result<string, FileError>> {
    const res = await this.readBinaryFile(path, context);
    if (!res.ok) return res;
    return ok(new TextDecoder().decode(res.value));
  }

  async openTextLineReader(path: string, context: Context): Promise<Result<TextLineReader, FileError>> {
    const abs = this.resolveAbs(path);
    const readerRes = await this.openBinaryReader(path, undefined, context);
    if (!readerRes.ok) return readerRes;
    return ok(new KelsonTextLineReader(readerRes.value, abs));
  }

  async readTextLines(
    path: string,
    options: { maxLines?: number } | undefined,
    context: Context,
  ): Promise<Result<string[], FileError>> {
    const readerRes = await this.openTextLineReader(path, context);
    if (!readerRes.ok) return readerRes;
    const reader = readerRes.value;
    const lines: string[] = [];
    const maxLines = options?.maxLines ?? Number.POSITIVE_INFINITY;
    try {
      while (lines.length < maxLines) {
        const lineRes = await reader.readLine(context);
        if (!lineRes.ok) return lineRes;
        if (lineRes.value === undefined) break;
        lines.push(lineRes.value.text);
      }
      return ok(lines);
    } finally {
      await reader.close(context);
    }
  }

  async readBinaryFile(path: string, context: Context): Promise<Result<Uint8Array, FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<Uint8Array>(context.abortSignal, abs);
    if (ab) return ab;
    try {
      const rel = this.toRelPathAllowRoot(path);
      const params = new URLSearchParams({ path: rel, branch: this.branch });
      const res = await this.client.requestBytes(
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/read?${params.toString()}`,
        context.abortSignal,
        abs,
      );
      const after = abortFileResult<Uint8Array>(context.abortSignal, abs);
      if (after) return after;
      return ok(res.bytes);
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  async openBinaryReader(
    path: string,
    options: { noFollow?: boolean } | undefined,
    context: Context,
  ): Promise<Result<BinaryReader, FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<BinaryReader>(context.abortSignal, abs);
    if (ab) return ab;
    try {
      const rel = this.toRelPathAllowRoot(path);
      const params = new URLSearchParams({
        path: rel,
        branch: this.branch,
        follow_symlinks: "true",
        no_follow_final: options?.noFollow ? "true" : "false",
      });
      const stat = await this.client.requestJson<FsStatResponse>(
        "GET",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/stat?${params.toString()}`,
        undefined,
        context.abortSignal,
        abs,
      );
      const after = abortFileResult<BinaryReader>(context.abortSignal, abs);
      if (after) return after;
      if (stat.kind === "directory") {
        return err(new FileError("is_directory", `Is a directory: ${abs}`, abs));
      }
      const info = toFileInfo(abs, stat);
      return ok(new KelsonBinaryReader(this.client, this.workspaceId, stat.version, stat.resolved_path, info));
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  async writeFile(path: string, content: string | Uint8Array, context: Context): Promise<Result<void, FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<void>(context.abortSignal, abs);
    if (ab) return ab;
    try {
      const rel = this.toRelPathAllowRoot(path);
      await this.client.requestJson(
        "POST",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/write`,
        {
          path: rel,
          branch: this.branch,
          content_b64: encodeBase64(content),
          mode: "overwrite",
        },
        context.abortSignal,
        abs,
      );
      this.notifyWatchers();
      const after = abortFileResult<void>(context.abortSignal, abs);
      return after ?? ok(undefined);
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  async appendFile(path: string, content: string | Uint8Array, context: Context): Promise<Result<void, FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<void>(context.abortSignal, abs);
    if (ab) return ab;
    try {
      const rel = this.toRelPathAllowRoot(path);
      await this.client.requestJson(
        "POST",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/write`,
        {
          path: rel,
          branch: this.branch,
          content_b64: encodeBase64(content),
          mode: "append",
        },
        context.abortSignal,
        abs,
      );
      this.notifyWatchers();
      const after = abortFileResult<void>(context.abortSignal, abs);
      return after ?? ok(undefined);
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  async truncateFile(path: string, size: number, context: Context): Promise<Result<void, FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<void>(context.abortSignal, abs);
    if (ab) return ab;
    if (!Number.isSafeInteger(size) || size < 0) {
      return err(new FileError("invalid", "File size must be a non-negative safe integer", abs));
    }
    try {
      const rel = this.toRelPathAllowRoot(path);
      await this.client.requestJson(
        "POST",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/truncate`,
        { path: rel, branch: this.branch, size },
        context.abortSignal,
        abs,
      );
      this.notifyWatchers();
      const after = abortFileResult<void>(context.abortSignal, abs);
      return after ?? ok(undefined);
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  async flushFile(path: string, context: Context): Promise<Result<void, FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<void>(context.abortSignal, abs);
    if (ab) return ab;
    try {
      const rel = this.toRelPathAllowRoot(path);
      await this.client.requestJson(
        "POST",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/flush`,
        { path: rel, branch: this.branch, kind: "file" },
        context.abortSignal,
        abs,
      );
      const after = abortFileResult<void>(context.abortSignal, abs);
      return after ?? ok(undefined);
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  async flushDir(path: string, context: Context): Promise<Result<void, FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<void>(context.abortSignal, abs);
    if (ab) return ab;
    try {
      const rel = this.toRelPathAllowRoot(path);
      await this.client.requestJson(
        "POST",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/flush`,
        { path: rel, branch: this.branch, kind: "dir" },
        context.abortSignal,
        abs,
      );
      const after = abortFileResult<void>(context.abortSignal, abs);
      return after ?? ok(undefined);
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  async renameFile(sourcePath: string, destinationPath: string, context: Context): Promise<Result<void, FileError>> {
    const srcAbs = this.resolveAbs(sourcePath);
    const dstAbs = this.resolveAbs(destinationPath);
    const ab = abortFileResult<void>(context.abortSignal, dstAbs);
    if (ab) return ab;
    try {
      const srcRel = this.toRelPathAllowRoot(sourcePath);
      const dstRel = this.toRelPathAllowRoot(destinationPath);
      await this.client.requestJson(
        "POST",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/rename`,
        { source: srcRel, destination: dstRel, branch: this.branch },
        context.abortSignal,
        srcAbs,
      );
      this.notifyWatchers();
      return ok(undefined);
    } catch (error) {
      return err(toFileError(error, srcAbs));
    }
  }

  async fileInfo(path: string, context: Context): Promise<Result<FileInfo, FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<FileInfo>(context.abortSignal, abs);
    if (ab) return ab;
    try {
      const rel = this.toRelPathAllowRoot(path);
      const params = new URLSearchParams({
        path: rel,
        branch: this.branch,
        follow_symlinks: "false",
      });
      const stat = await this.client.requestJson<FsStatResponse>(
        "GET",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/stat?${params.toString()}`,
        undefined,
        context.abortSignal,
        abs,
      );
      return ok(toFileInfo(abs, stat));
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  async listDir(path: string, context: Context): Promise<Result<FileInfo[], FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<FileInfo[]>(context.abortSignal, abs);
    if (ab) return ab;
    try {
      const rel = this.toRelPathAllowRoot(path);
      const params = new URLSearchParams({ path: rel, branch: this.branch });
      const res = await this.client.requestJson<FsListDirResponse>(
        "GET",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/listdir?${params.toString()}`,
        undefined,
        context.abortSignal,
        abs,
      );
      return ok(res.entries.map((e) => toFileInfo(toAbsPath(e.path), e)));
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  async openDirReader(path: string, context: Context): Promise<Result<DirReader, FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<DirReader>(context.abortSignal, abs);
    if (ab) return ab;
    try {
      const rel = this.toRelPathAllowRoot(path);
      const params = new URLSearchParams({ path: rel, branch: this.branch });
      const res = await this.client.requestJson<FsListDirResponse>(
        "GET",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/listdir?${params.toString()}`,
        undefined,
        context.abortSignal,
        abs,
      );
      const after = abortFileResult<DirReader>(context.abortSignal, abs);
      if (after) return after;
      return ok(
        new KelsonDirReader(
          this.client,
          this.workspaceId,
          this.branch,
          abs,
          res.path,
          res.entries.map((e) => e.name),
        ),
      );
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  async watch(
    targets: readonly WatchTarget[],
    onChange: (change: FileChange) => void,
    context: Context,
  ): Promise<Result<FileWatcher, FileError>> {
    const ab = abortFileResult<FileWatcher>(context.abortSignal);
    if (ab) return ab;
    try {
      const head = await this.fetchHead(context.abortSignal);
      const initial = await this.captureWatchSnapshot(targets, head.head, context.abortSignal);
      const after = abortFileResult<FileWatcher>(context.abortSignal);
      if (after) return after;

      const streamAbort = new AbortController();
      const onParentAbort = () => streamAbort.abort();
      if (context.abortSignal) {
        context.abortSignal.addEventListener("abort", onParentAbort, { once: true });
      }
      const params = new URLSearchParams({ branch: this.branch });
      const watchUrl = `${this.client.baseUrl}/workspaces/${encodeURIComponent(this.workspaceId)}/fs/watch?${params.toString()}`;
      let sseRes: Response;
      try {
        sseRes = await fetch(watchUrl, {
          method: "GET",
          headers: this.client.authHeaders({ accept: "text/event-stream" }),
          signal: streamAbort.signal,
          redirect: "manual",
        });
      } finally {
        if (context.abortSignal) {
          context.abortSignal.removeEventListener("abort", onParentAbort);
        }
      }
      if (sseRes.type === "opaqueredirect" || sseRes.status < 200 || sseRes.status >= 300 || !sseRes.ok) {
        await sseRes.body?.cancel().catch(() => {});
        if (sseRes.type === "opaqueredirect" || (sseRes.status >= 300 && sseRes.status < 400)) {
          const statusLabel =
            sseRes.type === "opaqueredirect" ? "opaque redirect" : `HTTP ${sseRes.status} redirect`;
          throw new FileError("unknown", `unexpected ${statusLabel} blocked on SSE watch`);
        }
        if (sseRes.status === 401 || sseRes.status === 403) {
          throw new FileError("permission_denied", `unauthorized (HTTP ${sseRes.status}) on SSE watch`);
        }
        throw new FileError("unknown", `SSE watch HTTP ${sseRes.status}`);
      }
      const afterOpen = abortFileResult<FileWatcher>(context.abortSignal);
      if (afterOpen) {
        streamAbort.abort();
        await sseRes.body?.cancel().catch(() => {});
        return afterOpen;
      }

      const watcher = new KelsonSseWatcher(
        this,
        targets,
        onChange,
        () => {
          streamAbort.abort();
          this.watchers.delete(watcher);
        },
        head.generation,
        initial,
        this.pollMs,
        sseRes,
        watchUrl,
      );
      this.watchers.add(watcher);
      return ok(watcher);
    } catch (error) {
      return err(toFileError(error));
    }
  }

  async canonicalPath(path: string, context: Context): Promise<Result<string, FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<string>(context.abortSignal, abs);
    if (ab) return ab;
    try {
      const rel = this.toRelPathAllowRoot(path);
      const params = new URLSearchParams({ path: rel, branch: this.branch });
      const res = await this.client.requestJson<{ version: string; resolved_path: string }>(
        "GET",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/canonical?${params.toString()}`,
        undefined,
        context.abortSignal,
        abs,
      );
      return ok(toAbsPath(res.resolved_path));
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  async exists(path: string, context: Context): Promise<Result<boolean, FileError>> {
    const res = await this.fileInfo(path, context);
    if (res.ok) return ok(true);
    if (res.error.code === "not_found") return ok(false);
    return res;
  }

  async createDir(
    path: string,
    options: { recursive?: boolean } | undefined,
    context: Context,
  ): Promise<Result<void, FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<void>(context.abortSignal, abs);
    if (ab) return ab;
    try {
      const rel = this.toRelPathAllowRoot(path);
      await this.client.requestJson(
        "POST",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/mkdir`,
        { path: rel, branch: this.branch, recursive: options?.recursive ?? false },
        context.abortSignal,
        abs,
      );
      this.notifyWatchers();
      return ok(undefined);
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  async remove(
    path: string,
    options: { recursive?: boolean; force?: boolean } | undefined,
    context: Context,
  ): Promise<Result<void, FileError>> {
    const abs = this.resolveAbs(path);
    const ab = abortFileResult<void>(context.abortSignal, abs);
    if (ab) return ab;
    try {
      const rel = this.toRelPathAllowRoot(path);
      await this.client.requestJson(
        "POST",
        `/workspaces/${encodeURIComponent(this.workspaceId)}/fs/remove`,
        {
          path: rel,
          branch: this.branch,
          recursive: options?.recursive ?? false,
          force: options?.force ?? false,
        },
        context.abortSignal,
        abs,
      );
      this.notifyWatchers();
      return ok(undefined);
    } catch (error) {
      return err(toFileError(error, abs));
    }
  }

  private buildTempPath(
    prefix: string | undefined,
    suffix: string | undefined,
  ): Result<string, FileError> {
    for (const [label, value] of [
      ["prefix", prefix],
      ["suffix", suffix],
    ] as const) {
      if (
        value !== undefined &&
        (value.includes("/") || value.includes("\\") || value.includes("\0") || value.includes(".."))
      ) {
        return err(
          new FileError(
            "invalid",
            `Invalid temp ${label}: must not contain '/', '\\', NUL, or '..'`,
            TMP_ROOT,
          ),
        );
      }
    }
    const name = `${prefix ?? "tmp-"}${randomUUID().slice(0, 12)}${suffix ?? ""}`;
    if (name === "." || name === "..") {
      return err(new FileError("invalid", "Invalid temp entry name", TMP_ROOT));
    }
    const abs = `${TMP_ROOT}/${name}`;
    const resolved = posix.resolve(abs);
    if (posix.dirname(resolved) !== TMP_ROOT) {
      return err(new FileError("invalid", `Temp path escapes ${TMP_ROOT}: ${abs}`, abs));
    }
    return ok(resolved);
  }

  async createTempDir(prefix: string | undefined, context: Context): Promise<Result<string, FileError>> {
    const ab = abortFileResult<string>(context.abortSignal, TMP_ROOT);
    if (ab) return ab;
    const pathRes = this.buildTempPath(prefix, undefined);
    if (!pathRes.ok) return pathRes;
    const abs = pathRes.value;
    const res = await this.createDir(abs, { recursive: true }, context);
    if (!res.ok) return res;
    this.createdTemps.add(abs);
    return ok(abs);
  }

  async createTempFile(
    options: { prefix?: string; suffix?: string } | undefined,
    context: Context,
  ): Promise<Result<string, FileError>> {
    const ab = abortFileResult<string>(context.abortSignal, TMP_ROOT);
    if (ab) return ab;
    const pathRes = this.buildTempPath(options?.prefix, options?.suffix);
    if (!pathRes.ok) return pathRes;
    const abs = pathRes.value;
    const res = await this.writeFile(abs, "", context);
    if (!res.ok) return res;
    this.createdTemps.add(abs);
    return ok(abs);
  }

  // ---------- Shell ----------

  async exec(
    command: string | readonly string[],
    options: ShellExecOptions | undefined,
    context: Context,
  ): Promise<Result<ShellExecResult, ExecutionError>> {
    const signal = context.abortSignal;
    if (signal?.aborted) {
      return err(new ExecutionError("aborted", "aborted"));
    }

    let cwdRel: string;
    try {
      cwdRel = this.toRelPathAllowRoot(options?.cwd ?? this.cwd);
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      return err(new ExecutionError("spawn_error", msg));
    }

    const body: Record<string, unknown> = {
      workspace_id: this.workspaceId,
      branch: this.branch,
      cwd: cwdRel,
      env: options?.env ?? {},
      inherit_env: options?.inheritEnv ?? false,
      commit: true,
    };
    if (typeof command === "string") {
      body.command = command;
    } else {
      if (command.length === 0) {
        return err(new ExecutionError("spawn_error", "argv must not be empty"));
      }
      body.argv = [...command];
    }
    if (options?.timeout !== undefined) {
      body.timeout_ms = Math.max(1, Math.round(options.timeout * 1000));
    }

    const controller = new AbortController();
    const onParentAbort = () => controller.abort();
    if (signal) {
      signal.addEventListener("abort", onParentAbort, { once: true });
    }
    this.activeAbortControllers.add(controller);

    const stdoutDecoder = new StreamDecoder();
    const stderrDecoder = new StreamDecoder();
    const spill = options?.spill;
    const spillChunks: Uint8Array[] = [];
    let seenBytes = 0;
    let seenNewlines = 0;
    let lastWasNewline = true;
    let shouldSpill = false;

    let callbackError: ExecutionError | undefined;
    const emit = (text: string, stream: "stdout" | "stderr"): void => {
      if (text === "" || options?.onOutput === undefined || callbackError !== undefined) return;
      try {
        options.onOutput(text, context, { stream });
      } catch (error) {
        const cause = error instanceof Error ? error : new Error(String(error));
        callbackError = new ExecutionError("callback_error", cause.message, cause);
        controller.abort();
      }
    };

    try {
      const res = await this.client.execStream(body, controller.signal, {
        onChunk: (stream, bytes) => {
          if (spill !== undefined && bytes.length > 0) {
            spillChunks.push(bytes);
            seenBytes += bytes.length;
            for (let i = 0; i < bytes.length; i++) {
              if (bytes[i] === 0x0a) seenNewlines++;
            }
            lastWasNewline = bytes[bytes.length - 1] === 0x0a;
            const totalLines = seenNewlines + (lastWasNewline ? 0 : 1);
            if (seenBytes > spill.afterBytes || totalLines > spill.afterLines) {
              shouldSpill = true;
            }
          }
          const dec = stream === "stdout" ? stdoutDecoder : stderrDecoder;
          emit(dec.decode(bytes), stream);
        },
      });
      if (res.committed_version) {
        this.notifyWatchers();
      }

      if (!callbackError) {
        emit(stdoutDecoder.decode(), "stdout");
        emit(stderrDecoder.decode(), "stderr");
      }

      if (callbackError) return err(callbackError);

      let spillPath: string | undefined;
      if (shouldSpill) {
        const total = spillChunks.reduce((acc, c) => acc + c.length, 0);
        const merged = new Uint8Array(total);
        let pos = 0;
        for (const c of spillChunks) {
          merged.set(c, pos);
          pos += c.length;
        }
        const tmpRes = await this.createTempFile({ prefix: "pi-output-", suffix: ".log" }, context);
        if (tmpRes.ok) {
          const writeRes = await this.writeFile(tmpRes.value, merged, context);
          if (writeRes.ok) spillPath = tmpRes.value;
        }
      }

      if (res.status === "spawn_error") {
        return err(new ExecutionError("spawn_error", res.error ?? "spawn error"));
      }
      if (res.status === "timeout") {
        const ex = new ExecutionError("timeout", `timeout:${options?.timeout}`);
        if (spillPath) ex.spillPath = spillPath;
        return err(ex);
      }
      if (signal?.aborted) {
        const ex = new ExecutionError("aborted", "aborted");
        if (spillPath) ex.spillPath = spillPath;
        return err(ex);
      }

      const out: ShellExecResult = { exitCode: res.exit_code ?? -1 };
      if (spillPath) out.spillPath = spillPath;
      return ok(out);
    } catch (error) {
      if (callbackError) return err(callbackError);
      if (isAbortError(error) || signal?.aborted) {
        return err(new ExecutionError("aborted", "aborted"));
      }
      if (error instanceof ExecutionError) return err(error);
      const cause = error instanceof Error ? error : new Error(String(error));
      return err(new ExecutionError("unknown", cause.message, cause));
    } finally {
      this.activeAbortControllers.delete(controller);
      if (signal) signal.removeEventListener("abort", onParentAbort);
    }
  }

  async cleanup(context: Context): Promise<void> {
    for (const c of this.activeAbortControllers) {
      c.abort();
    }
    this.activeAbortControllers.clear();

    const activeWatchers = [...this.watchers];
    for (const w of activeWatchers) {
      await w.stop(context);
    }

    const temps = [...this.createdTemps];
    this.createdTemps.clear();
    const cleanupContext: Context = { ...context, abortSignal: undefined };
    for (const t of temps) {
      await this.remove(t, { recursive: true, force: true }, cleanupContext);
    }
  }
}
