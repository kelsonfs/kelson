/**
 * Mastra 1.x `WorkspaceFilesystem` + `WorkspaceSandbox` adapters (`@kelsonfs/sdk/mastra`).
 *
 * Matches `mastra-ai/mastra` `packages/core/src/workspace/{filesystem/filesystem.ts,sandbox/sandbox.ts}`:
 * - Zero-VM `KelsonMastraFilesystem` including `walk()` and `grep()` with 0-based UTF-16 columns
 * - On-demand `KelsonMastraSandbox` with `nativePipefail`, `supportsCheckpoints`, `snapshot()`,
 *   and O(1) branch `clone()`.
 */

import { bytesToBase64, type Workspace } from "./client.js";
import { type BatchOp, KelsonApiError } from "./types.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8");

function normRel(path: string): string {
  const cleaned = path.replace(/\\/g, "/").trim().replace(/^\/+/, "").replace(/\/+$/, "");
  return cleaned === "." ? "" : cleaned;
}

function toBytes(content: string | Uint8Array): Uint8Array {
  return typeof content === "string" ? encoder.encode(content) : content;
}

function isNotFound(err: unknown): boolean {
  return err instanceof KelsonApiError && (err.statusCode === 404 || err.code === "not_found");
}

function compileJsRegex(pattern: string, caseSensitive: boolean): RegExp | null {
  let jsPattern = pattern;
  let flags = caseSensitive ? "" : "i";
  // Translate common leading Rust inline flags like (?i), (?m), (?s), (?im) for JS RegExp column lookup.
  const inlineMatch = /^\(\?([ims]+)\)/.exec(jsPattern);
  if (inlineMatch) {
    const inlineFlags = inlineMatch[1] ?? "";
    jsPattern = jsPattern.slice(inlineMatch[0].length);
    if (inlineFlags.includes("i") && !flags.includes("i")) flags += "i";
    if (inlineFlags.includes("m") && !flags.includes("m")) flags += "m";
    if (inlineFlags.includes("s") && !flags.includes("s")) flags += "s";
  }
  try {
    return new RegExp(jsPattern, flags);
  } catch {
    return null;
  }
}

export interface MastraFileStat {
  name: string;
  path: string;
  type: "file" | "directory";
  size: number;
  createdAt: Date;
  modifiedAt: Date;
}

export interface MastraFileEntry {
  name: string;
  type: "file" | "directory";
  size?: number;
  isSymlink?: boolean;
  symlinkTarget?: string;
}

export interface MastraWalkEntry extends MastraFileEntry {
  path: string;
}

export interface MastraGrepResult {
  path: string;
  matches: Array<{
    line: number;
    column: number;
    text: string;
  }>;
}

export class KelsonMastraFilesystem {
  readonly id: string;
  readonly name: string;
  readonly provider = "kelson";
  private readonly ws: Workspace;

  constructor(workspace: Workspace, options?: { id?: string; name?: string }) {
    this.ws = workspace;
    this.id = options?.id ?? `kelson-fs:${workspace.workspaceId}:${workspace.branch}`;
    this.name = options?.name ?? "Kelson Filesystem";
  }

  async realpath(path: string): Promise<string> {
    const rel = normRel(path);
    const st = await this.ws.stat(rel, { followSymlinks: true });
    return `/${st.resolved_path}`.replace(/\/+$/, "") || "/";
  }

  async readFile(path: string, options?: { encoding?: string }): Promise<string | Uint8Array> {
    const bytes = await this.ws.readBytes(normRel(path));
    if (options?.encoding) {
      return decoder.decode(bytes);
    }
    return bytes;
  }

  async writeFile(
    path: string,
    content: string | Uint8Array,
    options?: { recursive?: boolean; overwrite?: boolean },
  ): Promise<void> {
    const rel = normRel(path);
    if (options?.overwrite === false && (await this.exists(rel))) {
      throw new Error(`File already exists: ${path}`);
    }
    await this.ws.writeBytes(rel, toBytes(content));
  }

  async appendFile(path: string, content: string | Uint8Array): Promise<void> {
    const rel = normRel(path);
    let existing: Uint8Array = new Uint8Array(0);
    try {
      existing = await this.ws.readBytes(rel);
    } catch (err) {
      if (!isNotFound(err)) throw err;
    }
    const extra = toBytes(content);
    const merged = new Uint8Array(existing.length + extra.length);
    merged.set(existing, 0);
    merged.set(extra, existing.length);
    await this.ws.writeBytes(rel, merged);
  }

  async deleteFile(path: string, options?: { recursive?: boolean; force?: boolean }): Promise<void> {
    await this.ws.remove(normRel(path), {
      recursive: options?.recursive ?? false,
      force: options?.force ?? false,
    });
  }

  async exists(path: string): Promise<boolean> {
    try {
      await this.ws.stat(normRel(path));
      return true;
    } catch (err) {
      if (isNotFound(err)) return false;
      throw err;
    }
  }

  async stat(path: string): Promise<MastraFileStat> {
    const rel = normRel(path);
    const s = await this.ws.stat(rel, { followSymlinks: true });
    const name = rel ? (rel.split("/").pop() ?? rel) : "";
    const ts = new Date(s.mtime_ms || 0);
    return {
      name,
      path: `/${s.resolved_path}`.replace(/\/+$/, "") || "/",
      type: s.kind === "directory" ? "directory" : "file",
      size: s.size,
      createdAt: ts,
      modifiedAt: ts,
    };
  }

  async readdir(
    path = "",
    options?: { recursive?: boolean; extension?: string | string[] },
  ): Promise<MastraFileEntry[]> {
    const rel = normRel(path);
    const exts = options?.extension
      ? Array.isArray(options.extension)
        ? options.extension
        : [options.extension]
      : null;
    if (options?.recursive) {
      const files = await this.ws.list(rel, true);
      const out: MastraFileEntry[] = [];
      for (const f of files) {
        const isDir = f.endsWith("/");
        const name = isDir ? f.replace(/\/+$/, "") : f;
        if (!name) continue;
        if (exts) {
          if (isDir) continue;
          if (!exts.some((ext) => name.endsWith(ext))) continue;
        }
        out.push({ name, type: isDir ? "directory" : "file" });
      }
      return out;
    }
    const entries = await this.ws.listdir(rel);
    return entries
      .filter((e) => {
        if (!exts) return true;
        if (e.kind === "directory") return false;
        return exts.some((ext) => e.name.endsWith(ext));
      })
      .map((e) => ({
        name: e.name,
        type: e.kind === "directory" ? "directory" : "file",
        size: e.size,
        isSymlink: e.kind === "symlink",
        symlinkTarget: e.symlink_target ?? undefined,
      }));
  }

  async mkdir(path: string, options?: { recursive?: boolean }): Promise<void> {
    await this.ws.mkdir(normRel(path), options?.recursive ?? true);
  }

  async rmdir(path: string, options?: { recursive?: boolean; force?: boolean }): Promise<void> {
    await this.ws.remove(normRel(path), {
      recursive: options?.recursive ?? true,
      force: options?.force ?? false,
    });
  }

  async copyFile(
    source: string,
    destination: string,
    options?: { overwrite?: boolean },
  ): Promise<void> {
    const dst = normRel(destination);
    if (options?.overwrite === false && (await this.exists(dst))) {
      throw new Error(`Destination already exists: ${destination}`);
    }
    const data = await this.ws.readBytes(normRel(source));
    await this.ws.writeBytes(dst, data);
  }

  async moveFile(source: string, destination: string): Promise<void> {
    await this.ws.rename(normRel(source), normRel(destination));
  }

  async walk(
    root = "",
    options?: { maxDepth?: number; includeHidden?: boolean; skipDirectoryNames?: string[] },
  ): Promise<MastraWalkEntry[]> {
    const rootRel = normRel(root);
    const skip = new Set(options?.skipDirectoryNames ?? []);
    const includeHidden = options?.includeHidden ?? false;
    const files = await this.ws.list(rootRel, true);
    const out: MastraWalkEntry[] = [];
    for (const full of files) {
      const isDir = full.endsWith("/");
      const cleanFull = isDir ? full.replace(/\/+$/, "") : full;
      if (!cleanFull) continue;
      if (rootRel && cleanFull === rootRel) continue;
      const rel =
        rootRel && cleanFull.startsWith(`${rootRel}/`)
          ? cleanFull.slice(rootRel.length + 1)
          : cleanFull;
      if (!rel) continue;
      const parts = rel.split("/");
      if (options?.maxDepth !== undefined && parts.length > options.maxDepth) continue;
      if (!includeHidden && parts.some((p) => p.startsWith("."))) continue;
      const dirParts = isDir ? parts : parts.slice(0, -1);
      if (dirParts.some((p) => skip.has(p))) continue;
      out.push({
        path: rel,
        name: parts[parts.length - 1] ?? rel,
        type: isDir ? "directory" : "file",
      });
    }
    return out;
  }

  async grep(options: {
    pattern: string;
    path?: string;
    paths?: string[];
    caseSensitive?: boolean;
    includeHidden?: boolean;
    maxCountPerFile?: number;
    maxTotalMatches?: number;
  }): Promise<MastraGrepResult[]> {
    const MAX_SERVER_GREP_MATCHES = 5000;
    if (
      (options.maxTotalMatches !== undefined && options.maxTotalMatches <= 0) ||
      (options.maxCountPerFile !== undefined && options.maxCountPerFile <= 0)
    ) {
      return [];
    }

    const rootRel = normRel(options.path ?? "");
    const includeHidden = options.includeHidden ?? false;

    let explicitPaths: string[] | undefined;
    if (options.paths !== undefined) {
      explicitPaths = options.paths
        .map((p) => normRel(p))
        .filter((p) => {
          if (!p) return false;
          if (rootRel && p !== rootRel && !p.startsWith(`${rootRel}/`)) return false;
          if (!includeHidden && p.split("/").some((seg) => seg.startsWith("."))) return false;
          return true;
        });
      if (explicitPaths.length === 0) return [];
    } else if (rootRel || !includeHidden) {
      const listed = await this.ws.list(rootRel, true);
      let candidates = listed.filter((p) => p.length > 0 && !p.endsWith("/"));
      if (listed.length === 0 && rootRel) {
        try {
          const st = await this.ws.stat(rootRel, { followSymlinks: true });
          if (st.kind === "file") {
            candidates = [rootRel];
          }
        } catch (err) {
          if (!isNotFound(err)) throw err;
        }
      }
      explicitPaths = candidates.filter((p) => {
        if (rootRel && p !== rootRel && !p.startsWith(`${rootRel}/`)) return false;
        if (!includeHidden && p.split("/").some((seg) => seg.startsWith("."))) return false;
        return true;
      });
      if (explicitPaths.length === 0) return [];
    }

    const re = compileJsRegex(options.pattern, options.caseSensitive !== false);
    const serverMaxMatches =
      options.maxCountPerFile !== undefined || options.maxTotalMatches === undefined
        ? MAX_SERVER_GREP_MATCHES
        : Math.min(MAX_SERVER_GREP_MATCHES, Math.max(1, Math.floor(options.maxTotalMatches)));

    const rawMatches = await this.ws.grep(options.pattern, {
      caseInsensitive: options.caseSensitive === false,
      ...(explicitPaths !== undefined ? { paths: explicitPaths } : {}),
      maxMatches: serverMaxMatches,
    });

    const grouped = new Map<string, Array<{ line: number; column: number; text: string }>>();
    let totalMatches = 0;
    for (const m of rawMatches) {
      if (rootRel && m.path !== rootRel && !m.path.startsWith(`${rootRel}/`)) continue;
      if (!includeHidden && m.path.split("/").some((seg) => seg.startsWith("."))) continue;
      const rel =
        rootRel && m.path.startsWith(`${rootRel}/`) ? m.path.slice(rootRel.length + 1) : m.path;
      const list = grouped.get(rel) ?? [];
      if (options.maxCountPerFile !== undefined && list.length >= options.maxCountPerFile) continue;
      if (options.maxTotalMatches !== undefined && totalMatches >= options.maxTotalMatches) break;
      const idx = re ? m.text.search(re) : -1;
      list.push({
        line: m.line,
        // JS String.search returns a 0-based UTF-16 code unit column offset as required by Mastra.
        column: idx >= 0 ? idx : 0,
        text: m.text,
      });
      grouped.set(rel, list);
      totalMatches++;
    }

    return Array.from(grouped.entries()).map(([path, matches]) => ({ path, matches }));
  }
}

export interface MastraCommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  executionTimeMs: number;
}

export interface MastraSandboxFileInput {
  path: string;
  content: string | Uint8Array;
  mode?: number;
}

export class KelsonMastraSandbox {
  readonly id: string;
  readonly name: string;
  readonly provider = "kelson";
  // kelson-compute executes string commands via POSIX `sh -c`, which does not guarantee `set -o pipefail`.
  readonly nativePipefail = false;
  readonly supportsCheckpoints = true;

  private ws: Workspace;
  private ready = false;
  private envOverlay: Record<string, string | undefined> = {};
  private lastCheckpoint?: string;
  private readonly image?: string;
  private readonly network?: string;
  private readonly allowedHosts?: string[];

  constructor(
    workspace: Workspace,
    options?: {
      id?: string;
      name?: string;
      env?: Record<string, string | undefined>;
      image?: string;
      network?: string;
      allowedHosts?: string[];
    },
  ) {
    this.ws = workspace;
    this.id = options?.id ?? `kelson-sb:${workspace.workspaceId}:${workspace.branch}`;
    this.name = options?.name ?? "Kelson Sandbox";
    this.envOverlay = { ...(options?.env ?? {}) };
    this.image = options?.image;
    this.network = options?.network;
    this.allowedHosts = options?.allowedHosts;
  }

  get sandboxId(): string | undefined {
    return this.ready ? `${this.ws.workspaceId}@${this.ws.branch}` : undefined;
  }

  async start(): Promise<void> {
    await this.ws.head();
    this.ready = true;
  }

  async stop(): Promise<void> {
    this.ready = false;
  }

  async destroy(): Promise<void> {
    this.ready = false;
  }

  async isReady(): Promise<boolean> {
    return this.ready;
  }

  async getInfo(): Promise<{ id: string; provider: string; status: string; checkpoint?: string }> {
    return {
      id: this.id,
      provider: this.provider,
      status: this.ready ? "running" : "stopped",
      checkpoint: this.lastCheckpoint,
    };
  }

  async snapshot(): Promise<void> {
    const h = await this.ws.head();
    this.lastCheckpoint = h.head;
  }

  getInstructions(): string {
    return `Kelson sandbox bound to workspace ${this.ws.workspaceId} branch ${this.ws.branch}. Filesystem mutations persist automatically as versioned commits.`;
  }

  setEnv(update: (env: Record<string, string | undefined>) => Record<string, string | undefined>): void {
    this.envOverlay = update({ ...this.envOverlay });
  }

  async clone(options?: { id?: string; env?: Record<string, string>; branch?: string }): Promise<KelsonMastraSandbox> {
    const targetBranch = options?.branch ?? `clone-${globalThis.crypto.randomUUID()}`;
    const forked = await this.ws.forkBranch(targetBranch, this.lastCheckpoint);
    const child = new KelsonMastraSandbox(forked, {
      id: options?.id,
      env: { ...this.envOverlay, ...(options?.env ?? {}) },
      image: this.image,
      network: this.network,
      allowedHosts: this.allowedHosts,
    });
    return child;
  }

  async writeFiles(files: MastraSandboxFileInput[]): Promise<void> {
    if (files.length === 0) return;
    const ops: BatchOp[] = files.map((f) => {
      const bytes = toBytes(f.content);
      return {
        op: "write",
        path: normRel(f.path),
        content_b64: bytesToBase64(bytes),
        executable: f.mode !== undefined ? (f.mode & 0o111) !== 0 : false,
      };
    });
    await this.ws.batch(ops, "mastra writeFiles");
  }

  async executeCommand(
    command: string,
    args?: string[],
    options?: { cwd?: string; env?: Record<string, string>; timeout?: number; abortSignal?: AbortSignal },
  ): Promise<MastraCommandResult> {
    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries(this.envOverlay)) {
      if (v !== undefined) env[k] = v;
    }
    if (options?.env) Object.assign(env, options.env);

    const execOpts = {
      cwd: options?.cwd,
      env: Object.keys(env).length > 0 ? env : undefined,
      timeoutMs: options?.timeout,
      commit: true,
      image: this.image,
      network: this.network,
      allowedHosts: this.allowedHosts,
      signal: options?.abortSignal,
    };

    const res =
      args && args.length > 0
        ? await this.ws.exec({ argv: [command, ...args], ...execOpts })
        : await this.ws.exec({ command, ...execOpts });

    return {
      exitCode: res.exitCode ?? -1,
      stdout: res.stdout,
      stderr: res.stderr,
      executionTimeMs: res.durationMs,
    };
  }
}
