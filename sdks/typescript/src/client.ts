import {
  type ArchiveImportResponse,
  type AuditRecord,
  type AuditVerifyResponse,
  type BatchOp,
  type BranchRef,
  type CommitSummary,
  type CommitWriteResponse,
  type CompareBranchesResponse,
  type ComputeAttachOptions,
  type ComputeAttachResponse,
  type ComputeLeasesResponse,
  type ComputeReleaseResponse,
  type ComputeRunOptions,
  type ComputeRunResponse,
  type DeleteResponse,
  type ExecChunk,
  type ExecOptions,
  type ExecResult,
  type FanoutBranchesResponse,
  type FanoutOptions,
  type FsBatchResponse,
  type FsListEntry,
  type FsStatResponse,
  type FsWriteResponse,
  type GrepMatch,
  type GrepOptions,
  type HealthResponse,
  KelsonApiError,
  type KelsonClientOptions,
  type MergeOptions,
  type MergeResponse,
  type PreviewSessionResponse,
  type ProcessLogsResponse,
  type ProcessSummary,
  type PtyTicketOptions,
  type PtyTicketResponse,
  type SessionSummary,
  type SseEvent,
  type StagedDiscardResponse,
  type StagedReportResponse,
  type StartProcessOptions,
  type StopProcessResponse,
  type TextEdit,
  type WatchEvent,
  type WatchOptions,
  type WorkspacePolicyResponse,
  type WorkspaceRollbackOptions,
  type WorkspaceRollbackResponse,
  type WorkspaceSummary,
} from "./types.js";

export function validateIdentifier(field: string, raw: string, allowSlash = false): void {
  if (!raw) throw new Error(`${field} cannot be empty`);
  if (raw === "." || raw === "..") throw new Error(`${field} cannot be '.' or '..'`);
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code === 0 || code === 92 || code < 0x20 || code === 0x7f) {
      throw new Error(`${field} contains forbidden characters`);
    }
  }
  if (raw.startsWith("/") || raw.endsWith("/")) {
    throw new Error(`${field} cannot start or end with '/'`);
  }
  if (allowSlash) {
    for (const seg of raw.split("/")) {
      if (!seg || seg === "." || seg === "..") {
        throw new Error(`${field} contains an invalid path segment`);
      }
    }
  } else if (raw.includes("/")) {
    throw new Error(`${field} cannot contain '/'`);
  }
}

export function base64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    const slice = bytes.subarray(i, i + chunk);
    bin += String.fromCharCode(...slice);
  }
  return btoa(bin);
}

function decodeChunks(chunks: ExecChunk[]): { stdout: string; stderr: string } {
  const decoder = new TextDecoder("utf-8");
  const outParts: Uint8Array[] = [];
  const errParts: Uint8Array[] = [];
  let outLen = 0;
  let errLen = 0;
  for (const c of chunks) {
    const data = base64ToBytes(c.data_b64);
    if (c.stream === "stderr") {
      errParts.push(data);
      errLen += data.length;
    } else {
      outParts.push(data);
      outLen += data.length;
    }
  }
  const concat = (parts: Uint8Array[], total: number): Uint8Array => {
    const merged = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      merged.set(p, off);
      off += p.length;
    }
    return merged;
  };
  return {
    stdout: decoder.decode(concat(outParts, outLen)),
    stderr: decoder.decode(concat(errParts, errLen)),
  };
}

function buildUrl(
  baseUrl: string,
  path: string,
  params?: Record<string, string | number | boolean | undefined>,
): string {
  const qs = new URLSearchParams();
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined) qs.set(k, String(v));
    }
  }
  const q = qs.toString();
  return q ? `${baseUrl}${path}?${q}` : `${baseUrl}${path}`;
}

async function parseErrorResponse(resp: Response): Promise<KelsonApiError> {
  if (resp.type === "opaqueredirect") {
    await resp.body?.cancel().catch(() => {});
    return new KelsonApiError(resp.status, "redirect_blocked", "unexpected HTTP redirect blocked");
  }
  const text = await resp.text().catch(() => "");
  const isRedirect = resp.status >= 300 && resp.status < 400;
  let code = isRedirect ? "redirect_blocked" : "http_error";
  let message =
    text ||
    (isRedirect
      ? `unexpected HTTP ${resp.status} redirect blocked${resp.statusText ? ` (${resp.statusText})` : ""}`
      : resp.statusText || "request failed");
  try {
    const parsed = JSON.parse(text) as { code?: unknown; error?: unknown };
    if (parsed && typeof parsed === "object") {
      if (typeof parsed.code === "string") code = parsed.code;
      if (typeof parsed.error === "string") message = parsed.error;
    }
  } catch {
    // Plain-text error body.
  }
  return new KelsonApiError(resp.status, code, message);
}

async function* consumeSseStream(resp: Response): AsyncGenerator<SseEvent, void, unknown> {
  if (!resp.body) return;
  const reader = resp.body.getReader();
  const streamDecoder = new TextDecoder("utf-8");
  let buffer = "";
  let eventName = "message";
  let eventId: string | undefined;
  let dataLines: string[] = [];

  const flush = (): SseEvent | null => {
    if (dataLines.length === 0) {
      eventName = "message";
      eventId = undefined;
      return null;
    }
    const rawData = dataLines.join("\n");
    dataLines = [];
    let parsed: Record<string, unknown> | string = rawData;
    try {
      const val: unknown = JSON.parse(rawData);
      if (val && typeof val === "object") {
        parsed = val as Record<string, unknown>;
      }
    } catch {
      // Keep raw text payload.
    }
    const ev: SseEvent = { event: eventName, id: eventId, data: parsed };
    eventName = "message";
    eventId = undefined;
    return ev;
  };

  let completed = false;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        completed = true;
        break;
      }
      buffer += streamDecoder.decode(value, { stream: true });
      let nlIdx = buffer.indexOf("\n");
      while (nlIdx !== -1) {
        const line = buffer.slice(0, nlIdx).replace(/\r$/, "");
        buffer = buffer.slice(nlIdx + 1);
        if (line.startsWith(":")) {
          // Keep-alive comment.
        } else if (line === "") {
          const ev = flush();
          if (ev) yield ev;
        } else if (line.startsWith("event:")) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith("id:")) {
          eventId = line.slice(3).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).replace(/^ /, ""));
        }
        nlIdx = buffer.indexOf("\n");
      }
    }
    buffer += streamDecoder.decode();
    if (buffer.length > 0) {
      const line = buffer.replace(/\r$/, "");
      if (line.startsWith("event:")) eventName = line.slice(6).trim();
      else if (line.startsWith("id:")) eventId = line.slice(3).trim();
      else if (line.startsWith("data:")) dataLines.push(line.slice(5).replace(/^ /, ""));
    }
    const trailing = flush();
    if (trailing) yield trailing;
  } finally {
    if (!completed) {
      await reader.cancel().catch(() => {});
    }
    reader.releaseLock();
  }
}

const DEFAULT_BASE_URL = "http://127.0.0.1:8080";
const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_EXEC_TIMEOUT_MS = 135_000;

function readEnv(name: string): string | undefined {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const raw = proc?.env?.[name]?.trim();
  return raw ? raw : undefined;
}

function isAbortSignal(value: unknown): value is AbortSignal {
  if (!value || typeof value !== "object") return false;
  if (typeof AbortSignal !== "undefined" && value instanceof AbortSignal) return true;
  return (
    "aborted" in value &&
    typeof (value as { aborted?: unknown }).aborted === "boolean" &&
    !("workspaceId" in value) &&
    !("branch" in value)
  );
}

function composeAbortSignal(
  signal: AbortSignal | undefined,
  timeoutMs: number,
): { signal?: AbortSignal; cleanup?: () => void } {
  if (
    !(timeoutMs > 0) ||
    typeof AbortSignal === "undefined" ||
    typeof AbortSignal.timeout !== "function"
  ) {
    return { signal };
  }
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  if (!signal) {
    return { signal: timeoutSignal };
  }
  if (typeof AbortSignal.any === "function") {
    return { signal: AbortSignal.any([signal, timeoutSignal]) };
  }
  const ac = new AbortController();
  const onAbort = () => ac.abort(signal.aborted ? signal.reason : timeoutSignal.reason);
  if (signal.aborted || timeoutSignal.aborted) {
    onAbort();
    return { signal: ac.signal };
  }
  signal.addEventListener("abort", onAbort, { once: true });
  timeoutSignal.addEventListener("abort", onAbort, { once: true });
  return {
    signal: ac.signal,
    cleanup: () => {
      signal.removeEventListener("abort", onAbort);
      timeoutSignal.removeEventListener("abort", onAbort);
    },
  };
}

export class KelsonClient {
  readonly baseUrl: string;
  readonly apiKey?: string;
  readonly timeoutMs: number;
  private readonly fetchImpl: typeof globalThis.fetch;

  constructor(options?: KelsonClientOptions | string) {
    if (options === undefined) {
      this.baseUrl = (readEnv("KELSON_URL") ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
      this.apiKey = readEnv("KELSON_API_KEY");
      this.timeoutMs = DEFAULT_TIMEOUT_MS;
      this.fetchImpl = globalThis.fetch.bind(globalThis);
    } else if (typeof options === "string") {
      const resolvedUrl = options.trim() || readEnv("KELSON_URL") || DEFAULT_BASE_URL;
      this.baseUrl = resolvedUrl.replace(/\/+$/, "");
      this.apiKey = readEnv("KELSON_API_KEY");
      this.timeoutMs = DEFAULT_TIMEOUT_MS;
      this.fetchImpl = globalThis.fetch.bind(globalThis);
    } else {
      const resolvedUrl =
        options.baseUrl !== undefined && options.baseUrl.trim()
          ? options.baseUrl.trim()
          : (readEnv("KELSON_URL") ?? DEFAULT_BASE_URL);
      this.baseUrl = resolvedUrl.replace(/\/+$/, "");
      this.apiKey =
        options.apiKey !== undefined ? options.apiKey.trim() || undefined : readEnv("KELSON_API_KEY");
      this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
      this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
    }
  }

  static fromEnv(options?: Omit<KelsonClientOptions, "baseUrl" | "apiKey">): KelsonClient {
    return new KelsonClient(options);
  }

  authHeaders(): Record<string, string> {
    return this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {};
  }

  async requestRaw(
    method: string,
    path: string,
    options?: {
      params?: Record<string, string | number | boolean | undefined>;
      body?: BodyInit | null;
      contentType?: string;
      accept?: string;
      headers?: Record<string, string>;
      signal?: AbortSignal;
      timeoutMs?: number;
    },
  ): Promise<Response> {
    const url = buildUrl(this.baseUrl, path, options?.params);
    const headers: Record<string, string> = {
      Accept: options?.accept ?? "application/json",
      ...this.authHeaders(),
      ...(options?.headers ?? {}),
    };
    if (options?.contentType) {
      headers["Content-Type"] = options.contentType;
    }
    const effectiveTimeoutMs = options?.timeoutMs !== undefined ? options.timeoutMs : this.timeoutMs;
    const { signal, cleanup } = composeAbortSignal(options?.signal, effectiveTimeoutMs);
    try {
      const resp = await this.fetchImpl(url, {
        method,
        headers,
        body: options?.body,
        signal,
        redirect: "manual",
      });
      if (resp.type === "opaqueredirect" || resp.status < 200 || resp.status >= 300 || !resp.ok) {
        throw await parseErrorResponse(resp);
      }
      return resp;
    } finally {
      cleanup?.();
    }
  }

  async requestJson<T>(
    method: string,
    path: string,
    options?: {
      params?: Record<string, string | number | boolean | undefined>;
      body?: unknown;
      signal?: AbortSignal;
      timeoutMs?: number;
    },
  ): Promise<T> {
    const hasBody = options?.body !== undefined;
    const resp = await this.requestRaw(method, path, {
      params: options?.params,
      body: hasBody ? JSON.stringify(options?.body) : undefined,
      contentType: hasBody ? "application/json" : undefined,
      accept: "application/json",
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });
    const text = await resp.text();
    return (text ? JSON.parse(text) : {}) as T;
  }

  async health(signal?: AbortSignal): Promise<HealthResponse> {
    return this.requestJson<HealthResponse>("GET", "/health", { signal });
  }

  async metrics(signal?: AbortSignal): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>("GET", "/metrics", { signal });
  }

  async stats(signal?: AbortSignal): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>("GET", "/stats", { signal });
  }

  async openapi(signal?: AbortSignal): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>("GET", "/openapi.json", { signal });
  }

  async listWorkspaces(signal?: AbortSignal): Promise<WorkspaceSummary[]> {
    const data = await this.requestJson<{ workspaces?: WorkspaceSummary[] }>("GET", "/workspaces", {
      signal,
    });
    return data.workspaces ?? [];
  }

  async createWorkspace(workspaceId?: string, signal?: AbortSignal): Promise<Workspace> {
    if (workspaceId !== undefined) {
      validateIdentifier("workspace_id", workspaceId, false);
    }
    const body = workspaceId ? { workspace_id: workspaceId } : {};
    const data = await this.requestJson<{ workspace_id: string; branch?: string }>(
      "POST",
      "/workspaces",
      { body, signal },
    );
    return new Workspace(this, data.workspace_id, data.branch ?? "main");
  }

  async deleteWorkspace(workspaceId: string, signal?: AbortSignal): Promise<DeleteResponse> {
    validateIdentifier("workspace_id", workspaceId, false);
    return this.requestJson<DeleteResponse>(
      "DELETE",
      `/workspaces/${encodeURIComponent(workspaceId)}`,
      { signal },
    );
  }

  workspace(workspaceId: string, branch = "main"): Workspace {
    validateIdentifier("workspace_id", workspaceId, false);
    validateIdentifier("branch", branch, true);
    return new Workspace(this, workspaceId, branch);
  }

  async listSessions(limit = 50, signal?: AbortSignal): Promise<SessionSummary[]> {
    const data = await this.requestJson<{ sessions?: SessionSummary[] }>("GET", "/sessions", {
      params: { limit },
      signal,
    });
    return data.sessions ?? [];
  }

  async listAudit(limit = 100, signal?: AbortSignal): Promise<AuditRecord[]> {
    const data = await this.requestJson<{ records?: AuditRecord[] }>("GET", "/audit", {
      params: { limit },
      signal,
    });
    return data.records ?? [];
  }

  async auditVerify(signal?: AbortSignal): Promise<AuditVerifyResponse> {
    return this.requestJson<AuditVerifyResponse>("GET", "/audit/verify", { signal });
  }

  async listLeases(signal?: AbortSignal): Promise<ComputeLeasesResponse> {
    return this.requestJson<ComputeLeasesResponse>("GET", "/compute/leases", { signal });
  }

  async evictLease(workspaceId: string, branch?: string, signal?: AbortSignal): Promise<number> {
    validateIdentifier("workspace_id", workspaceId, false);
    if (branch !== undefined) {
      validateIdentifier("branch", branch, true);
    }
    const data = await this.requestJson<{ evicted?: number }>(
      "DELETE",
      `/compute/leases/${encodeURIComponent(workspaceId)}`,
      { params: { branch }, signal },
    );
    return data.evicted ?? 0;
  }

  async listProcesses(workspaceId?: string, signal?: AbortSignal): Promise<ProcessSummary[]> {
    if (workspaceId !== undefined) {
      validateIdentifier("workspace_id", workspaceId, false);
    }
    const data = await this.requestJson<{ processes?: ProcessSummary[] }>(
      "GET",
      "/compute/processes",
      { params: { workspace_id: workspaceId }, signal },
    );
    return data.processes ?? [];
  }

  async processLogs(procId: string, signal?: AbortSignal): Promise<ProcessLogsResponse> {
    validateIdentifier("proc_id", procId, false);
    return this.requestJson<ProcessLogsResponse>(
      "GET",
      `/compute/processes/${encodeURIComponent(procId)}/logs`,
      { signal },
    );
  }

  async *followProcessLogs(
    procId: string,
    signal?: AbortSignal,
  ): AsyncGenerator<SseEvent, void, unknown> {
    validateIdentifier("proc_id", procId, false);
    const resp = await this.requestRaw(
      "GET",
      `/compute/processes/${encodeURIComponent(procId)}/logs`,
      {
        params: { follow: true },
        accept: "text/event-stream",
        signal,
        timeoutMs: 0,
      },
    );
    yield* consumeSseStream(resp);
  }

  async stopProcess(
    procId: string,
    commit = true,
    signal?: AbortSignal,
  ): Promise<StopProcessResponse> {
    validateIdentifier("proc_id", procId, false);
    return this.requestJson<StopProcessResponse>(
      "DELETE",
      `/compute/processes/${encodeURIComponent(procId)}`,
      { params: { commit }, signal },
    );
  }

  async createPreviewSession(
    procId: string,
    port: number,
    signal?: AbortSignal,
  ): Promise<PreviewSessionResponse> {
    validateIdentifier("proc_id", procId, false);
    return this.requestJson<PreviewSessionResponse>(
      "POST",
      `/compute/processes/${encodeURIComponent(procId)}/preview-session`,
      { body: { port }, signal },
    );
  }

  async createPtyTicket(signal?: AbortSignal): Promise<PtyTicketResponse>;
  async createPtyTicket(
    options?: PtyTicketOptions,
    signal?: AbortSignal,
  ): Promise<PtyTicketResponse>;
  async createPtyTicket(
    optionsOrSignal?: PtyTicketOptions | AbortSignal,
    signal?: AbortSignal,
  ): Promise<PtyTicketResponse> {
    let workspaceId: string | undefined;
    let branch: string | undefined;
    let effectiveSignal: AbortSignal | undefined = signal;
    if (isAbortSignal(optionsOrSignal)) {
      effectiveSignal = optionsOrSignal;
    } else if (optionsOrSignal) {
      workspaceId = optionsOrSignal.workspaceId;
      branch = optionsOrSignal.branch;
      effectiveSignal = optionsOrSignal.signal ?? signal;
    }
    const body: Record<string, string> = {};
    if (workspaceId !== undefined && workspaceId.trim()) {
      const ws = workspaceId.trim();
      validateIdentifier("workspace_id", ws, false);
      body["workspace_id"] = ws;
    }
    if (branch !== undefined && branch.trim()) {
      const br = branch.trim();
      validateIdentifier("branch", br, true);
      body["branch"] = br;
    }
    return this.requestJson<PtyTicketResponse>("POST", "/compute/pty/ticket", {
      body,
      signal: effectiveSignal,
    });
  }

  async rollback(
    workspaceId: string,
    targetCommit: string,
    options?: WorkspaceRollbackOptions,
  ): Promise<WorkspaceRollbackResponse> {
    validateIdentifier("workspace_id", workspaceId, false);
    if (!targetCommit.trim()) {
      throw new Error("target_commit cannot be empty");
    }
    const body: Record<string, unknown> = { target_commit: targetCommit };
    if (options?.branch !== undefined) {
      validateIdentifier("branch", options.branch, true);
      body["branch"] = options.branch;
    }
    if (options?.expectedHead !== undefined) {
      body["expected_head"] = options.expectedHead;
    }
    return this.requestJson<WorkspaceRollbackResponse>(
      "POST",
      `/workspaces/${encodeURIComponent(workspaceId)}/rollback`,
      { body, signal: options?.signal },
    );
  }

  async attach(
    workspaceId: string,
    options?: ComputeAttachOptions,
  ): Promise<ComputeAttachResponse> {
    validateIdentifier("workspace_id", workspaceId, false);
    const branch = options?.branch ?? "main";
    validateIdentifier("branch", branch, true);
    const body: Record<string, unknown> = {
      workspace_id: workspaceId,
      branch,
      approved: options?.approved ?? false,
    };
    if (options?.image !== undefined) body["image"] = options.image;
    if (options?.vcpu !== undefined) body["vcpu"] = options.vcpu;
    if (options?.memoryMib !== undefined) body["memory_mib"] = options.memoryMib;
    if (options?.network !== undefined) body["network"] = options.network;
    if (options?.allowedHosts !== undefined) body["allowed_hosts"] = options.allowedHosts;
    if (options?.specHint !== undefined) body["spec_hint"] = options.specHint;
    if (options?.gpuCount !== undefined) body["gpu_count"] = options.gpuCount;
    if (options?.shmSizeMib !== undefined) body["shm_size_mib"] = options.shmSizeMib;
    if (options?.cacheMounts !== undefined) body["cache_mounts"] = options.cacheMounts;
    const timeoutMs =
      this.timeoutMs === 0 ? 0 : Math.max(this.timeoutMs, DEFAULT_EXEC_TIMEOUT_MS);
    return this.requestJson<ComputeAttachResponse>("POST", "/compute/attach", {
      body,
      signal: options?.signal,
      timeoutMs,
    });
  }

  async release(
    attachmentId: string,
    signal?: AbortSignal,
  ): Promise<ComputeReleaseResponse> {
    validateIdentifier("attachment_id", attachmentId, false);
    return this.requestJson<ComputeReleaseResponse>("POST", "/compute/release", {
      body: { attachment_id: attachmentId },
      signal,
    });
  }

  async stagedDiff(attachmentId: string, signal?: AbortSignal): Promise<StagedReportResponse> {
    validateIdentifier("attachment_id", attachmentId, false);
    return this.requestJson<StagedReportResponse>(
      "GET",
      `/compute/staged/${encodeURIComponent(attachmentId)}`,
      { signal },
    );
  }

  async stagedCommit(
    attachmentId: string,
    message?: string,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    validateIdentifier("attachment_id", attachmentId, false);
    const body: Record<string, unknown> = message !== undefined ? { message } : {};
    return this.requestJson<Record<string, unknown>>(
      "POST",
      `/compute/staged/${encodeURIComponent(attachmentId)}/commit`,
      { body, signal },
    );
  }

  async stagedDiscard(
    attachmentId: string,
    signal?: AbortSignal,
  ): Promise<StagedDiscardResponse> {
    validateIdentifier("attachment_id", attachmentId, false);
    return this.requestJson<StagedDiscardResponse>(
      "POST",
      `/compute/staged/${encodeURIComponent(attachmentId)}/discard`,
      { body: {}, signal },
    );
  }
}

export class Workspace {
  readonly client: KelsonClient;
  readonly workspaceId: string;
  readonly branch: string;

  constructor(client: KelsonClient, workspaceId: string, branch = "main") {
    validateIdentifier("workspace_id", workspaceId, false);
    validateIdentifier("branch", branch, true);
    this.client = client;
    this.workspaceId = workspaceId;
    this.branch = branch;
  }

  private wsPath(suffix: string): string {
    validateIdentifier("workspace_id", this.workspaceId, false);
    return `/workspaces/${encodeURIComponent(this.workspaceId)}${suffix}`;
  }

  async head(signal?: AbortSignal): Promise<BranchRef> {
    return this.client.requestJson<BranchRef>("GET", this.wsPath("/head"), {
      params: { branch: this.branch },
      signal,
    });
  }

  async branches(signal?: AbortSignal): Promise<BranchRef[]> {
    const data = await this.client.requestJson<{ branches?: BranchRef[] }>(
      "GET",
      this.wsPath("/branches"),
      { signal },
    );
    return data.branches ?? [];
  }

  async deleteBranch(branch: string, signal?: AbortSignal): Promise<DeleteResponse> {
    validateIdentifier("branch", branch, true);
    const enc = branch
      .split("/")
      .map((s) => encodeURIComponent(s))
      .join("/");
    return this.client.requestJson<DeleteResponse>("DELETE", this.wsPath(`/branches/${enc}`), {
      signal,
    });
  }

  async log(limit = 20, at?: string, signal?: AbortSignal): Promise<CommitSummary[]> {
    const data = await this.client.requestJson<{ commits?: CommitSummary[] }>(
      "GET",
      this.wsPath("/log"),
      {
        params: {
          branch: at ? undefined : this.branch,
          at,
          limit,
        },
        signal,
      },
    );
    return data.commits ?? [];
  }

  async list(dir = "", recursive = true, at?: string, signal?: AbortSignal): Promise<string[]> {
    return this.client.requestJson<string[]>("GET", this.wsPath("/list"), {
      params: {
        dir,
        branch: at ? undefined : this.branch,
        at,
        recursive,
      },
      signal,
    });
  }

  async glob(pattern: string, at?: string, signal?: AbortSignal): Promise<string[]> {
    const data = await this.client.requestJson<{ matches?: string[] }>(
      "GET",
      this.wsPath("/glob"),
      {
        params: {
          pattern,
          branch: at ? undefined : this.branch,
          at,
        },
        signal,
      },
    );
    return data.matches ?? [];
  }

  async read(path: string, at?: string, signal?: AbortSignal): Promise<string> {
    const data = await this.client.requestJson<{ content: string }>("GET", this.wsPath("/file"), {
      params: {
        path,
        branch: at ? undefined : this.branch,
        at,
      },
      signal,
    });
    return data.content;
  }

  async readBytes(
    path: string,
    options?: { at?: string; offset?: number; length?: number; signal?: AbortSignal },
  ): Promise<Uint8Array> {
    const resp = await this.client.requestRaw("GET", this.wsPath("/fs/read"), {
      params: {
        path,
        branch: options?.at ? undefined : this.branch,
        at: options?.at,
        offset: options?.offset,
        length: options?.length,
      },
      accept: "application/octet-stream",
      signal: options?.signal,
    });
    return new Uint8Array(await resp.arrayBuffer());
  }

  async write(
    path: string,
    content: string,
    options?: { message?: string; executable?: boolean; signal?: AbortSignal },
  ): Promise<CommitWriteResponse> {
    return this.client.requestJson<CommitWriteResponse>("PUT", this.wsPath("/file"), {
      body: {
        path,
        content,
        branch: this.branch,
        message: options?.message,
        executable: options?.executable ?? false,
      },
      signal: options?.signal,
    });
  }

  async writeBytes(
    path: string,
    bytes: Uint8Array,
    options?: { executable?: boolean; message?: string; signal?: AbortSignal },
  ): Promise<FsWriteResponse> {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const resp = await this.client.requestRaw("PUT", this.wsPath("/fs/blob"), {
      params: {
        path,
        branch: this.branch,
        executable: options?.executable ?? false,
        message: options?.message,
      },
      body: copy.buffer,
      contentType: "application/octet-stream",
      accept: "application/json",
      signal: options?.signal,
    });
    return (await resp.json()) as FsWriteResponse;
  }

  async edit(
    path: string,
    edits: TextEdit[],
    options?: { message?: string; signal?: AbortSignal },
  ): Promise<CommitWriteResponse> {
    return this.client.requestJson<CommitWriteResponse>("POST", this.wsPath("/edit"), {
      body: {
        path,
        edits,
        branch: this.branch,
        message: options?.message,
      },
      signal: options?.signal,
    });
  }

  async stat(
    path: string,
    options?: { at?: string; followSymlinks?: boolean; signal?: AbortSignal },
  ): Promise<FsStatResponse> {
    return this.client.requestJson<FsStatResponse>("GET", this.wsPath("/fs/stat"), {
      params: {
        path,
        branch: options?.at ? undefined : this.branch,
        at: options?.at,
        follow_symlinks: options?.followSymlinks,
      },
      signal: options?.signal,
    });
  }

  async listdir(
    path = "",
    options?: { at?: string; signal?: AbortSignal },
  ): Promise<FsListEntry[]> {
    const data = await this.client.requestJson<{ entries?: FsListEntry[] }>(
      "GET",
      this.wsPath("/fs/listdir"),
      {
        params: {
          path,
          branch: options?.at ? undefined : this.branch,
          at: options?.at,
        },
        signal: options?.signal,
      },
    );
    return data.entries ?? [];
  }

  async mkdir(
    path: string,
    recursive = true,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    return this.client.requestJson<Record<string, unknown>>("POST", this.wsPath("/fs/mkdir"), {
      body: { path, branch: this.branch, recursive },
      signal,
    });
  }

  async rename(
    source: string,
    destination: string,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    return this.client.requestJson<Record<string, unknown>>("POST", this.wsPath("/fs/rename"), {
      body: { source, destination, branch: this.branch },
      signal,
    });
  }

  async remove(
    path: string,
    options?: { recursive?: boolean; force?: boolean; signal?: AbortSignal },
  ): Promise<Record<string, unknown>> {
    return this.client.requestJson<Record<string, unknown>>("POST", this.wsPath("/fs/remove"), {
      body: {
        path,
        branch: this.branch,
        recursive: options?.recursive ?? false,
        force: options?.force ?? false,
      },
      signal: options?.signal,
    });
  }

  async batch(ops: BatchOp[], message?: string, signal?: AbortSignal): Promise<FsBatchResponse> {
    return this.client.requestJson<FsBatchResponse>("POST", this.wsPath("/fs/batch"), {
      body: { branch: this.branch, message, ops },
      signal,
    });
  }

  async grep(pattern: string, options?: GrepOptions, signal?: AbortSignal): Promise<GrepMatch[]> {
    const body: Record<string, unknown> = {
      pattern,
      smart_case: options?.smartCase ?? false,
      case_insensitive: options?.caseInsensitive ?? false,
    };
    if (options?.paths) body["paths"] = options.paths;
    if (options?.maxMatches !== undefined) body["max_matches"] = options.maxMatches;
    if (options?.at) {
      body["at"] = options.at;
    } else {
      body["branch"] = this.branch;
    }
    const data = await this.client.requestJson<{ matches?: GrepMatch[] }>(
      "POST",
      this.wsPath("/grep"),
      { body, signal },
    );
    return data.matches ?? [];
  }

  async diff(fromVersion: string, toVersion: string, signal?: AbortSignal): Promise<string> {
    const data = await this.client.requestJson<{ unified_diff?: string }>(
      "GET",
      this.wsPath("/diff"),
      { params: { from: fromVersion, to: toVersion }, signal },
    );
    return data.unified_diff ?? "";
  }

  async patch(fromVersion: string, toVersion: string, signal?: AbortSignal): Promise<string> {
    const resp = await this.client.requestRaw("GET", this.wsPath("/patch"), {
      params: { from: fromVersion, to: toVersion },
      accept: "text/x-diff, text/plain",
      signal,
    });
    return resp.text();
  }

  async importArchive(
    tarBytes: Uint8Array,
    message?: string,
    signal?: AbortSignal,
  ): Promise<ArchiveImportResponse> {
    const copy = new Uint8Array(tarBytes.byteLength);
    copy.set(tarBytes);
    const timeoutMs = this.client.timeoutMs === 0 ? 0 : Math.max(this.client.timeoutMs, 120_000);
    const resp = await this.client.requestRaw("POST", this.wsPath("/import"), {
      params: { branch: this.branch, message },
      body: copy.buffer,
      contentType: "application/octet-stream",
      accept: "application/json",
      signal,
      timeoutMs,
    });
    return (await resp.json()) as ArchiveImportResponse;
  }

  async exportArchive(options?: {
    format?: "tar.gz" | "tar";
    at?: string;
    signal?: AbortSignal;
  }): Promise<Uint8Array> {
    const timeoutMs = this.client.timeoutMs === 0 ? 0 : Math.max(this.client.timeoutMs, 120_000);
    const resp = await this.client.requestRaw("GET", this.wsPath("/export"), {
      params: {
        format: options?.format ?? "tar.gz",
        branch: options?.at ? undefined : this.branch,
        at: options?.at,
      },
      accept: "application/gzip, application/x-tar, application/octet-stream",
      signal: options?.signal,
      timeoutMs,
    });
    return new Uint8Array(await resp.arrayBuffer());
  }

  async forkBranch(newBranch: string, asOf?: string, signal?: AbortSignal): Promise<Workspace> {
    validateIdentifier("new_branch", newBranch, true);
    const version = asOf ?? (await this.head(signal)).head;
    await this.client.requestJson("POST", this.wsPath("/fork"), {
      body: { branch: this.branch, as_of: version, new_branch: newBranch },
      signal,
    });
    return new Workspace(this.client, this.workspaceId, newBranch);
  }

  async forkWorkspace(
    dstWorkspaceId?: string,
    asOf?: string,
    signal?: AbortSignal,
  ): Promise<Workspace> {
    if (dstWorkspaceId !== undefined) {
      validateIdentifier("dst_workspace_id", dstWorkspaceId, false);
    }
    const version = asOf ?? (await this.head(signal)).head;
    const data = await this.client.requestJson<{ workspace_id: string }>(
      "POST",
      this.wsPath("/fork"),
      { body: { branch: this.branch, as_of: version, dst_workspace_id: dstWorkspaceId }, signal },
    );
    return new Workspace(this.client, data.workspace_id, "main");
  }

  async forkMany(
    count: number,
    options?: {
      prefix?: string;
      asOf?: string;
      mode?: "branch" | "workspace";
      signal?: AbortSignal;
    },
  ): Promise<Workspace[]> {
    if (count <= 0) return [];
    const version = options?.asOf ?? (await this.head(options?.signal)).head;
    const prefix = options?.prefix ?? "rollout";
    const mode = options?.mode ?? "branch";
    const tasks: Promise<Workspace>[] = [];
    for (let i = 0; i < count; i++) {
      tasks.push(
        mode === "branch"
          ? this.forkBranch(`${prefix}-${i}`, version, options?.signal)
          : this.forkWorkspace(undefined, version, options?.signal),
      );
    }
    return Promise.all(tasks);
  }

  async merge(
    base: string | null | undefined,
    theirs: string,
    ours?: string,
    signal?: AbortSignal,
  ): Promise<MergeResponse>;
  async merge(options: MergeOptions): Promise<MergeResponse>;
  async merge(
    baseOrOptions: string | null | undefined | MergeOptions,
    theirs?: string,
    ours?: string,
    signal?: AbortSignal,
  ): Promise<MergeResponse> {
    let resolvedBase: string | undefined;
    let resolvedTheirs: string;
    let resolvedOurs: string;
    let resolvedSignal: AbortSignal | undefined;

    if (baseOrOptions !== null && typeof baseOrOptions === "object") {
      resolvedBase = baseOrOptions.base || undefined;
      resolvedTheirs = baseOrOptions.theirs;
      resolvedOurs = baseOrOptions.ours ?? this.branch;
      resolvedSignal = baseOrOptions.signal;
    } else {
      resolvedBase = baseOrOptions || undefined;
      if (!theirs) {
        throw new Error("theirs branch is required");
      }
      resolvedTheirs = theirs;
      resolvedOurs = ours ?? this.branch;
      resolvedSignal = signal;
    }

    validateIdentifier("theirs", resolvedTheirs, true);
    const body: Record<string, unknown> = {
      ours: resolvedOurs,
      theirs: resolvedTheirs,
    };
    if (resolvedBase) {
      body["base"] = resolvedBase;
    }
    return this.client.requestJson<MergeResponse>("POST", this.wsPath("/merge"), {
      body,
      signal: resolvedSignal,
    });
  }

  async fanout(
    count: number,
    prefix: string,
    options?: FanoutOptions,
  ): Promise<FanoutBranchesResponse> {
    if (!Number.isInteger(count) || count < 1) {
      throw new Error("count must be an integer >= 1");
    }
    validateIdentifier("prefix", prefix, true);
    const sourceBranch = options?.sourceBranch ?? this.branch;
    validateIdentifier("source_branch", sourceBranch, true);
    const body: Record<string, unknown> = {
      source_branch: sourceBranch,
      count,
      prefix,
    };
    if (options?.asOf !== undefined) {
      body["as_of"] = options.asOf;
    }
    return this.client.requestJson<FanoutBranchesResponse>("POST", this.wsPath("/fanout"), {
      body,
      signal: options?.signal,
    });
  }

  async compare(
    head: string,
    baseOrOptions?: string | { base?: string; signal?: AbortSignal },
    signal?: AbortSignal,
  ): Promise<CompareBranchesResponse> {
    validateIdentifier("head", head, true);
    let baseBranch = this.branch;
    let effectiveSignal = signal;
    if (typeof baseOrOptions === "string") {
      if (baseOrOptions) baseBranch = baseOrOptions;
    } else if (baseOrOptions) {
      if (baseOrOptions.base) baseBranch = baseOrOptions.base;
      effectiveSignal = baseOrOptions.signal ?? signal;
    }
    validateIdentifier("base", baseBranch, true);
    return this.client.requestJson<CompareBranchesResponse>("GET", this.wsPath("/compare"), {
      params: { base: baseBranch, head },
      signal: effectiveSignal,
    });
  }

  async getPolicy(signal?: AbortSignal): Promise<WorkspacePolicyResponse> {
    return this.client.requestJson<WorkspacePolicyResponse>("GET", this.wsPath("/policy"), {
      signal,
    });
  }

  async setPolicy(
    scratchPrefixes: string[],
    signal?: AbortSignal,
  ): Promise<WorkspacePolicyResponse> {
    return this.client.requestJson<WorkspacePolicyResponse>("PATCH", this.wsPath("/policy"), {
      body: { scratch_prefixes: scratchPrefixes },
      signal,
    });
  }

  async rollback(
    targetCommit: string,
    options?: Omit<WorkspaceRollbackOptions, "branch">,
  ): Promise<WorkspaceRollbackResponse> {
    return this.client.rollback(this.workspaceId, targetCommit, {
      branch: this.branch,
      expectedHead: options?.expectedHead,
      signal: options?.signal,
    });
  }

  private buildExecBody(options: ExecOptions): Record<string, unknown> {
    if (!options.command && !options.argv) {
      throw new Error("either command or argv must be provided");
    }
    const body: Record<string, unknown> = {
      workspace_id: this.workspaceId,
      branch: this.branch,
      inherit_env: options.inheritEnv ?? false,
      commit: options.commit ?? true,
      approved: options.approved ?? false,
    };
    if (options.argv) body["argv"] = options.argv;
    else if (options.command) body["command"] = options.command;
    if (options.cwd !== undefined) body["cwd"] = options.cwd;
    if (options.env !== undefined) body["env"] = options.env;
    if (options.timeoutMs !== undefined) body["timeout_ms"] = options.timeoutMs;
    if (options.warmLeaseMs !== undefined) body["warm_lease_ms"] = options.warmLeaseMs;
    if (options.image !== undefined) body["image"] = options.image;
    if (options.vcpu !== undefined) body["vcpu"] = options.vcpu;
    if (options.memoryMib !== undefined) body["memory_mib"] = options.memoryMib;
    if (options.network !== undefined) body["network"] = options.network;
    if (options.allowedHosts !== undefined) body["allowed_hosts"] = options.allowedHosts;
    if (options.specHint !== undefined) body["spec_hint"] = options.specHint;
    if (options.gpuCount !== undefined) body["gpu_count"] = options.gpuCount;
    if (options.shmSizeMib !== undefined) body["shm_size_mib"] = options.shmSizeMib;
    if (options.cacheMounts !== undefined) body["cache_mounts"] = options.cacheMounts;
    return body;
  }

  private resolveExecTimeoutMs(options: ExecOptions): number {
    if (options.timeoutMs !== undefined) {
      return Math.max(this.client.timeoutMs, options.timeoutMs + 15_000);
    }
    if (this.client.timeoutMs === 0) {
      return 0;
    }
    return Math.max(this.client.timeoutMs, DEFAULT_EXEC_TIMEOUT_MS);
  }

  async exec(options: ExecOptions): Promise<ExecResult> {
    const body = this.buildExecBody(options);
    const timeoutMs = this.resolveExecTimeoutMs(options);
    const data = await this.client.requestJson<{
      status?: string;
      exit_code?: number | null;
      error?: string | null;
      chunks?: ExecChunk[];
      duration_ms?: number;
      attach_ms?: number;
      warm_lease_hit?: boolean;
      committed_version?: string | null;
      handoff_h1_ms?: number | null;
      handoff_h2_ms?: number | null;
      unified_diff?: string | null;
      scratch_warning?: string | null;
    }>("POST", "/compute/exec", { body, signal: options.signal, timeoutMs });

    const { stdout, stderr } = decodeChunks(data.chunks ?? []);
    const status = data.status ?? "unknown";
    const exitCode = data.exit_code ?? null;
    return {
      status,
      exitCode,
      stdout,
      stderr,
      durationMs: data.duration_ms ?? 0,
      attachMs: data.attach_ms ?? 0,
      warmLeaseHit: Boolean(data.warm_lease_hit),
      committedVersion: data.committed_version ?? null,
      handoffH1Ms: data.handoff_h1_ms ?? null,
      handoffH2Ms: data.handoff_h2_ms ?? null,
      error: data.error ?? null,
      unifiedDiff: data.unified_diff ?? null,
      scratchWarning: data.scratch_warning ?? null,
      ok: status === "exited" && exitCode === 0,
    };
  }

  async *execStream(options: ExecOptions): AsyncGenerator<SseEvent, void, unknown> {
    const body = this.buildExecBody(options);
    const resp = await this.client.requestRaw("POST", "/compute/exec/stream", {
      body: JSON.stringify(body),
      contentType: "application/json",
      accept: "text/event-stream",
      signal: options.signal,
      timeoutMs: 0,
    });
    yield* consumeSseStream(resp);
  }

  async attach(options?: Omit<ComputeAttachOptions, "branch">): Promise<ComputeAttachResponse> {
    return this.client.attach(this.workspaceId, {
      ...options,
      branch: this.branch,
    });
  }

  async release(attachmentId: string, signal?: AbortSignal): Promise<ComputeReleaseResponse> {
    return this.client.release(attachmentId, signal);
  }

  async runStaged(options: ComputeRunOptions): Promise<ComputeRunResponse> {
    if (!options.cmd.trim()) {
      throw new Error("cmd must be provided");
    }
    const body: Record<string, unknown> = {
      workspace_id: this.workspaceId,
      branch: this.branch,
      cmd: options.cmd,
      commit: options.commit ?? false,
      approved: options.approved ?? false,
    };
    if (options.keepStaged !== undefined) body["keep_staged"] = options.keepStaged;
    if (options.attachmentId !== undefined) body["attachment_id"] = options.attachmentId;
    if (options.image !== undefined) body["image"] = options.image;
    if (options.network !== undefined) body["network"] = options.network;
    if (options.allowedHosts !== undefined) body["allowed_hosts"] = options.allowedHosts;
    if (options.gpuType !== undefined) body["gpu_type"] = options.gpuType;
    if (options.gpuCount !== undefined) body["gpu_count"] = options.gpuCount;
    if (options.shmSizeMib !== undefined) body["shm_size_mib"] = options.shmSizeMib;
    if (options.cacheMounts !== undefined) body["cache_mounts"] = options.cacheMounts;
    const timeoutMs =
      this.client.timeoutMs === 0 ? 0 : Math.max(this.client.timeoutMs, DEFAULT_EXEC_TIMEOUT_MS);
    return this.client.requestJson<ComputeRunResponse>("POST", "/compute/run", {
      body,
      signal: options.signal,
      timeoutMs,
    });
  }

  async startProcess(options: StartProcessOptions): Promise<ProcessSummary> {
    if (!options.command && !options.argv) {
      throw new Error("either command or argv must be provided");
    }
    const body: Record<string, unknown> = {
      workspace_id: this.workspaceId,
      branch: this.branch,
      inherit_env: options.inheritEnv ?? false,
    };
    if (options.argv) body["argv"] = options.argv;
    else if (options.command) body["command"] = options.command;
    if (options.cwd !== undefined) body["cwd"] = options.cwd;
    if (options.env !== undefined) body["env"] = options.env;
    if (options.exposePorts !== undefined) body["expose_ports"] = options.exposePorts;
    if (options.network !== undefined) body["network"] = options.network;
    if (options.allowedHosts !== undefined) body["allowed_hosts"] = options.allowedHosts;
    if (options.specHint !== undefined) body["spec_hint"] = options.specHint;
    if (options.image !== undefined) body["image"] = options.image;
    if (options.vcpu !== undefined) body["vcpu"] = options.vcpu;
    if (options.memoryMib !== undefined) body["memory_mib"] = options.memoryMib;
    if (options.gpuType !== undefined) body["gpu_type"] = options.gpuType;
    if (options.gpuCount !== undefined) body["gpu_count"] = options.gpuCount;
    if (options.shmSizeMib !== undefined) body["shm_size_mib"] = options.shmSizeMib;
    if (options.approved !== undefined) body["approved"] = options.approved;
    return this.client.requestJson<ProcessSummary>("POST", "/compute/processes", {
      body,
      signal: options.signal,
    });
  }

  async createPtyTicket(signal?: AbortSignal): Promise<PtyTicketResponse> {
    return this.client.createPtyTicket({
      workspaceId: this.workspaceId,
      branch: this.branch,
      signal,
    });
  }

  ptyWsUrl(options?: {
    cols?: number;
    rows?: number;
    shell?: string;
    commit?: boolean;
  }): string {
    validateIdentifier("workspace_id", this.workspaceId, false);
    validateIdentifier("branch", this.branch, true);
    const base = this.client.baseUrl;
    const wsBase = base.startsWith("https://")
      ? `wss://${base.slice("https://".length)}`
      : base.startsWith("http://")
        ? `ws://${base.slice("http://".length)}`
        : base;
    const qs = new URLSearchParams({
      workspace_id: this.workspaceId,
      branch: this.branch,
      cols: String(options?.cols ?? 100),
      rows: String(options?.rows ?? 30),
      commit: String(options?.commit ?? true),
    });
    if (options?.shell) qs.set("shell", options.shell);
    return `${wsBase}/compute/pty?${qs.toString()}`;
  }

  async *watch(options?: WatchOptions): AsyncGenerator<WatchEvent, void, unknown> {
    const headers: Record<string, string> = {};
    if (options?.lastEventId !== undefined) {
      headers["Last-Event-ID"] = options.lastEventId;
    }
    const resp = await this.client.requestRaw("GET", this.wsPath("/fs/watch"), {
      params: {
        branch: this.branch,
        since_generation: options?.sinceGeneration,
      },
      accept: "text/event-stream",
      headers,
      signal: options?.signal,
      timeoutMs: 0,
    });
    for await (const frame of consumeSseStream(resp)) {
      const obj = typeof frame.data === "object" ? frame.data : undefined;
      yield {
        event: frame.event,
        id: frame.id,
        workspaceId: typeof obj?.["workspace_id"] === "string" ? obj["workspace_id"] : undefined,
        branch: typeof obj?.["branch"] === "string" ? obj["branch"] : undefined,
        head: typeof obj?.["head"] === "string" ? obj["head"] : undefined,
        generation: typeof obj?.["generation"] === "number" ? obj["generation"] : undefined,
        deleted: typeof obj?.["deleted"] === "boolean" ? obj["deleted"] : undefined,
        raw: frame.data,
      };
    }
  }
}
