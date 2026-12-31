import { ExecutionError, FileError, type FileErrorCode } from "@earendil-works/pi-durable/env";

export interface KelsonErrorBody {
  error?: string;
  code?: string;
}

export interface FsStatResponse {
  version: string;
  generation: number;
  path: string;
  resolved_path: string;
  kind: "file" | "directory" | "symlink";
  size: number;
  mtime_ms: number;
  blob_hash?: string | null;
  symlink_target?: string | null;
}

export interface FsEntryResponse {
  name: string;
  path: string;
  kind: "file" | "directory" | "symlink";
  size: number;
  mtime_ms: number;
  blob_hash?: string;
  symlink_target?: string;
}

export interface FsListDirResponse {
  version: string;
  generation: number;
  path: string;
  entries: FsEntryResponse[];
}

export interface FsFollowTarget {
  exists: boolean;
  kind?: "file" | "directory" | "symlink";
  path?: string;
  size?: number;
  mtime_ms?: number;
  blob_hash?: string | null;
  symlink_target?: string | null;
}

export interface FsTreeResponse {
  version: string;
  generation: number;
  root_exists: boolean;
  root_kind: "file" | "directory" | "symlink" | null;
  root_path: string;
  follow_target: FsFollowTarget | null;
  entries: FsEntryResponse[];
}

export interface HeadResponse {
  workspace_id: string;
  branch: string;
  head: string;
  generation: number;
  fence_token: number;
  updated_at: string;
}

export interface ComputeExecChunk {
  stream: "stdout" | "stderr";
  data_b64: string;
}

export interface ComputeExecResponse {
  status: "exited" | "timeout" | "spawn_error";
  exit_code?: number;
  error?: string;
  chunks: ComputeExecChunk[];
  committed_version?: string | null;
  duration_ms?: number;
  attach_ms?: number;
  warm_lease_hit?: boolean;
  handoff_h1_ms?: number | null;
  handoff_h2_ms?: number | null;
}

export function isAbortError(error: unknown): boolean {
  return (
    (error instanceof DOMException && error.name === "AbortError") ||
    (error instanceof Error && error.name === "AbortError")
  );
}

function mapFileErrorCode(status: number, code?: string): FileErrorCode {
  if (status === 401 || status === 403) return "permission_denied";
  switch (code) {
    case "aborted":
    case "not_found":
    case "permission_denied":
    case "not_directory":
    case "is_directory":
    case "invalid":
    case "not_supported":
      return code;
    default:
      return "unknown";
  }
}

function isRedirectResponse(res: Response): boolean {
  return res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400);
}

function isNonSuccessResponse(res: Response): boolean {
  return res.type === "opaqueredirect" || res.status < 200 || res.status >= 300 || !res.ok;
}

function formatRedirectError(res: Response, operation: string): string {
  const statusLabel = res.type === "opaqueredirect" ? "opaque redirect" : `HTTP ${res.status} redirect`;
  return `unexpected ${statusLabel} blocked on ${operation}`;
}

export interface ExecStreamHandlers {
  onChunk?: (stream: "stdout" | "stderr", bytes: Uint8Array) => void;
}

export class KelsonHttpClient {
  readonly baseUrl: string;
  readonly apiKey?: string;

  constructor(baseUrl: string, apiKey?: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.apiKey = apiKey || undefined;
  }

  authHeaders(extra?: Record<string, string>): Record<string, string> {
    const out: Record<string, string> = {};
    if (this.apiKey) out["authorization"] = `Bearer ${this.apiKey}`;
    if (extra) Object.assign(out, extra);
    return out;
  }

  async requestJson<T>(
    method: string,
    path: string,
    body?: unknown,
    signal?: AbortSignal,
    fallbackPath?: string,
  ): Promise<T> {
    if (signal?.aborted) {
      throw new FileError("aborted", "aborted", fallbackPath);
    }
    const headers = this.authHeaders(
      body !== undefined ? { "content-type": "application/json" } : undefined,
    );
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: Object.keys(headers).length > 0 ? headers : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal,
      redirect: "manual",
    });
    if (isNonSuccessResponse(res)) {
      if (isRedirectResponse(res)) {
        await res.body?.cancel().catch(() => {});
        throw new FileError("unknown", formatRedirectError(res, `${method} ${path}`), fallbackPath);
      }
      let parsed: KelsonErrorBody = {};
      try {
        parsed = (await res.json()) as KelsonErrorBody;
      } catch {
        // Ignore JSON parse failures on unexpected bodies.
      }
      const code = mapFileErrorCode(res.status, parsed.code);
      const message =
        res.status === 401 || res.status === 403
          ? `unauthorized (HTTP ${res.status}): ${parsed.error ?? `${method} ${path}`}`
          : (parsed.error ?? `HTTP ${res.status} on ${method} ${path}`);
      throw new FileError(code, message, fallbackPath);
    }
    return (await res.json()) as T;
  }

  async requestBytes(
    path: string,
    signal?: AbortSignal,
    fallbackPath?: string,
  ): Promise<{ bytes: Uint8Array; version: string; size: number; mtimeMs: number; resolvedPath: string }> {
    if (signal?.aborted) {
      throw new FileError("aborted", "aborted", fallbackPath);
    }
    const headers = this.authHeaders();
    const res = await fetch(`${this.baseUrl}${path}`, {
      method: "GET",
      headers: Object.keys(headers).length > 0 ? headers : undefined,
      signal,
      redirect: "manual",
    });
    if (isNonSuccessResponse(res)) {
      if (isRedirectResponse(res)) {
        await res.body?.cancel().catch(() => {});
        throw new FileError("unknown", formatRedirectError(res, `GET ${path}`), fallbackPath);
      }
      let parsed: KelsonErrorBody = {};
      try {
        parsed = (await res.json()) as KelsonErrorBody;
      } catch {
        // Ignore JSON parse failures.
      }
      const code = mapFileErrorCode(res.status, parsed.code);
      const message =
        res.status === 401 || res.status === 403
          ? `unauthorized (HTTP ${res.status}): ${parsed.error ?? `GET ${path}`}`
          : (parsed.error ?? `HTTP ${res.status} on GET ${path}`);
      throw new FileError(code, message, fallbackPath);
    }
    const buf = new Uint8Array(await res.arrayBuffer());
    const rawResolved = res.headers.get("x-kelson-resolved-path") ?? "";
    let resolvedPath = rawResolved;
    try {
      resolvedPath = decodeURIComponent(rawResolved);
    } catch {
      resolvedPath = rawResolved;
    }
    return {
      bytes: buf,
      version: res.headers.get("x-kelson-version") ?? "",
      size: Number(res.headers.get("x-kelson-size") ?? buf.length),
      mtimeMs: Number(res.headers.get("x-kelson-mtime-ms") ?? 0),
      resolvedPath,
    };
  }

  async exec(body: Record<string, unknown>, signal?: AbortSignal): Promise<ComputeExecResponse> {
    if (signal?.aborted) {
      throw new ExecutionError("aborted", "aborted");
    }
    const res = await fetch(`${this.baseUrl}/compute/exec`, {
      method: "POST",
      headers: this.authHeaders({ "content-type": "application/json" }),
      body: JSON.stringify(body),
      signal,
      redirect: "manual",
    });
    if (isNonSuccessResponse(res)) {
      if (isRedirectResponse(res)) {
        await res.body?.cancel().catch(() => {});
        throw new ExecutionError("unknown", formatRedirectError(res, "POST /compute/exec"));
      }
      let parsed: KelsonErrorBody = {};
      try {
        parsed = (await res.json()) as KelsonErrorBody;
      } catch {
        // Ignore JSON parse failures.
      }
      const message =
        res.status === 401 || res.status === 403
          ? `unauthorized (HTTP ${res.status}): ${parsed.error ?? "POST /compute/exec"}`
          : (parsed.error ?? `HTTP ${res.status} on POST /compute/exec`);
      throw new ExecutionError("unknown", message);
    }
    return (await res.json()) as ComputeExecResponse;
  }

  async execStream(
    body: Record<string, unknown>,
    signal?: AbortSignal,
    handlers?: ExecStreamHandlers,
  ): Promise<ComputeExecResponse> {
    if (signal?.aborted) {
      throw new ExecutionError("aborted", "aborted");
    }
    const res = await fetch(`${this.baseUrl}/compute/exec/stream`, {
      method: "POST",
      headers: this.authHeaders({
        "content-type": "application/json",
        accept: "text/event-stream",
      }),
      body: JSON.stringify(body),
      signal,
      redirect: "manual",
    });
    if (isNonSuccessResponse(res)) {
      if (isRedirectResponse(res)) {
        await res.body?.cancel().catch(() => {});
        throw new ExecutionError("unknown", formatRedirectError(res, "POST /compute/exec/stream"));
      }
      let parsed: KelsonErrorBody = {};
      try {
        parsed = (await res.json()) as KelsonErrorBody;
      } catch {
        // Ignore JSON parse failures.
      }
      await res.body?.cancel().catch(() => {});
      const message =
        res.status === 401 || res.status === 403
          ? `unauthorized (HTTP ${res.status}): ${parsed.error ?? "POST /compute/exec/stream"}`
          : (parsed.error ?? `HTTP ${res.status} on POST /compute/exec/stream`);
      throw new ExecutionError("unknown", message);
    }
    if (!res.body) {
      throw new ExecutionError("unknown", "missing response body on /compute/exec/stream");
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    let eventName = "message";
    let dataLines: string[] = [];
    const chunks: ComputeExecChunk[] = [];
    let exitPayload: Record<string, unknown> | undefined;
    let completed = false;

    const flushFrame = (): void => {
      if (dataLines.length === 0) {
        eventName = "message";
        return;
      }
      const raw = dataLines.join("\n");
      dataLines = [];
      let parsed: Record<string, unknown> = {};
      try {
        const val: unknown = JSON.parse(raw);
        if (val && typeof val === "object") parsed = val as Record<string, unknown>;
      } catch {
        // Ignore malformed event data.
      }
      if (eventName === "stdout" || eventName === "stderr") {
        const b64 = typeof parsed["data_b64"] === "string" ? parsed["data_b64"] : "";
        if (b64) {
          chunks.push({ stream: eventName, data_b64: b64 });
          handlers?.onChunk?.(eventName, new Uint8Array(Buffer.from(b64, "base64")));
        }
      } else if (eventName === "exit") {
        exitPayload = parsed;
      }
      eventName = "message";
    };

    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) {
          completed = true;
          break;
        }
        buffer += decoder.decode(value, { stream: true });
        let nlIdx = buffer.indexOf("\n");
        while (nlIdx !== -1) {
          const line = buffer.slice(0, nlIdx).replace(/\r$/, "");
          buffer = buffer.slice(nlIdx + 1);
          if (line.startsWith(":")) {
            // Keep-alive comment.
          } else if (line === "") {
            flushFrame();
          } else if (line.startsWith("event:")) {
            eventName = line.slice(6).trim();
          } else if (line.startsWith("data:")) {
            dataLines.push(line.slice(5).replace(/^ /, ""));
          }
          nlIdx = buffer.indexOf("\n");
        }
      }
      buffer += decoder.decode();
      if (buffer.length > 0) {
        const line = buffer.replace(/\r$/, "");
        if (line.startsWith("event:")) eventName = line.slice(6).trim();
        else if (line.startsWith("data:")) dataLines.push(line.slice(5).replace(/^ /, ""));
      }
      flushFrame();
    } finally {
      if (!completed) {
        await reader.cancel().catch(() => {});
      }
      reader.releaseLock();
    }

    if (!exitPayload) {
      throw new ExecutionError("unknown", "exec stream closed without exit event");
    }
    const rawStatus = typeof exitPayload["status"] === "string" ? exitPayload["status"] : "error";
    const status: ComputeExecResponse["status"] =
      rawStatus === "exited" || rawStatus === "timeout" || rawStatus === "spawn_error"
        ? rawStatus
        : "spawn_error";
    return {
      status,
      exit_code: typeof exitPayload["exit_code"] === "number" ? exitPayload["exit_code"] : undefined,
      error: typeof exitPayload["error"] === "string" ? exitPayload["error"] : undefined,
      chunks,
      committed_version:
        typeof exitPayload["committed_version"] === "string"
          ? exitPayload["committed_version"]
          : null,
      duration_ms: typeof exitPayload["duration_ms"] === "number" ? exitPayload["duration_ms"] : undefined,
      attach_ms: typeof exitPayload["attach_ms"] === "number" ? exitPayload["attach_ms"] : undefined,
      warm_lease_hit: Boolean(exitPayload["warm_lease_hit"]),
      handoff_h1_ms:
        typeof exitPayload["handoff_h1_ms"] === "number" ? exitPayload["handoff_h1_ms"] : null,
      handoff_h2_ms:
        typeof exitPayload["handoff_h2_ms"] === "number" ? exitPayload["handoff_h2_ms"] : null,
    };
  }

  async createWorkspace(workspaceId?: string): Promise<{ workspace_id: string; branch: string; head: string }> {
    return await this.requestJson("POST", "/workspaces", workspaceId ? { workspace_id: workspaceId } : {});
  }

  async forkBranch(
    workspaceId: string,
    asOf: string,
    newBranch: string,
    sourceBranch?: string,
  ): Promise<{ workspace_id: string; branch: string; head: string; generation: number }> {
    const body: Record<string, unknown> = { as_of: asOf, new_branch: newBranch };
    if (sourceBranch) body["branch"] = sourceBranch;
    return await this.requestJson("POST", `/workspaces/${encodeURIComponent(workspaceId)}/fork`, body);
  }

  async getHealth(): Promise<{
    status: string;
    kvm_available?: boolean;
    head_store?: string;
    object_store?: string;
    compute_backend?: string;
    warm_lease_ms?: number;
    auth_enabled?: boolean;
  }> {
    return await this.requestJson("GET", "/health");
  }

  async getMetrics(): Promise<{
    offline_ops: number;
    compute_execs: number;
    read_without_vm_ratio: number;
    attach_p50_ms: number;
    attach_p99_ms: number;
    handoff_h1_p50_ms: number;
    handoff_h2_p50_ms: number;
    warm_lease_hits?: number;
    warm_lease_misses?: number;
    warm_lease_evictions?: number;
    active_warm_leases?: number;
  }> {
    return await this.requestJson("GET", "/metrics");
  }

  async listLeases(): Promise<{
    leases: Array<{
      workspace_id: string;
      branch: string;
      attachment_id: string;
      base_version: string;
      idle_ms: number;
      exec_count: number;
      ttl_ms: number;
    }>;
    default_ttl_ms: number;
    active_count: number;
  }> {
    return await this.requestJson("GET", "/compute/leases");
  }

  async evictLease(workspaceId: string, branch?: string): Promise<{ evicted: number }> {
    const qs = branch ? `?branch=${encodeURIComponent(branch)}` : "";
    return await this.requestJson("DELETE", `/compute/leases/${encodeURIComponent(workspaceId)}${qs}`);
  }
}
