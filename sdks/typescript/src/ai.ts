/**
 * Vercel AI SDK v5/v6/v7 adapter for Kelson (`@kelsonfs/sdk/ai`).
 *
 * Provides:
 * - `createKelsonTools(workspace)` returning AI SDK-compatible tool objects with
 *   JSON Schema 7 `inputSchema`, `replay` hints (`'safe' | 'never'`), and `execute`.
 * - `createKelsonSandboxSession(workspace)` matching Vercel AI SDK v7 `SandboxSession`.
 */

import type { Workspace } from "./client.js";
import {
  type BranchRef,
  type CommitSummary,
  type CommitWriteResponse,
  type ExecResult,
  type GrepMatch,
  KelsonApiError,
  type MergeResponse,
} from "./types.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8");

const VERCEL_AI_SCHEMA = Symbol.for("vercel.ai.schema");

export type SchemaValidationResult<T> =
  | { success: true; value: T }
  | { success: false; error: Error };

export interface JsonSchemaWrapper<T = unknown> {
  readonly [VERCEL_AI_SCHEMA]: true;
  readonly _type?: T;
  readonly jsonSchema: Record<string, unknown>;
  readonly validate: (value: unknown) => SchemaValidationResult<T>;
}

function matchesJsonType(value: unknown, expectedType: string): boolean {
  switch (expectedType) {
    case "string":
      return typeof value === "string";
    case "boolean":
      return typeof value === "boolean";
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "array":
      return Array.isArray(value);
    case "object":
      return value !== null && typeof value === "object" && !Array.isArray(value);
    case "null":
      return value === null;
    default:
      return true;
  }
}

function wrapSchema<T>(jsonSchema: Record<string, unknown>): JsonSchemaWrapper<T> {
  return {
    [VERCEL_AI_SCHEMA]: true,
    jsonSchema,
    validate(value: unknown): SchemaValidationResult<T> {
      if (jsonSchema["type"] === "object") {
        if (value === null || typeof value !== "object" || Array.isArray(value)) {
          return { success: false, error: new Error("Expected an object") };
        }
        const obj = value as Record<string, unknown>;
        const required = Array.isArray(jsonSchema["required"])
          ? (jsonSchema["required"] as string[])
          : [];
        for (const key of required) {
          if (!(key in obj) || obj[key] === undefined) {
            return { success: false, error: new Error(`Missing required property: ${key}`) };
          }
        }
        const properties =
          jsonSchema["properties"] && typeof jsonSchema["properties"] === "object"
            ? (jsonSchema["properties"] as Record<string, Record<string, unknown>>)
            : {};
        const allowExtra = jsonSchema["additionalProperties"] !== false;
        for (const [key, propVal] of Object.entries(obj)) {
          if (propVal === undefined) continue;
          const propSchema = properties[key];
          if (!propSchema) {
            if (!allowExtra) {
              return { success: false, error: new Error(`Unexpected property: ${key}`) };
            }
            continue;
          }
          const expectedType = propSchema["type"];
          if (typeof expectedType === "string" && !matchesJsonType(propVal, expectedType)) {
            return {
              success: false,
              error: new Error(`Property '${key}' must be of type ${expectedType}`),
            };
          }
        }
      }
      return { success: true, value: value as T };
    },
  };
}

export interface KelsonAiTool<TArgs = Record<string, unknown>, TOut = unknown> {
  description: string;
  inputSchema: JsonSchemaWrapper<TArgs>;
  replay: "safe" | "never";
  execute: (args: TArgs, options?: { abortSignal?: AbortSignal }) => Promise<TOut>;
}

export interface KelsonAiToolsOptions {
  commit?: boolean;
  network?: "none" | "egress_allowlist" | "full" | string;
  allowedHosts?: string[];
  image?: string;
}

export type KelsonAiToolSet = {
  workspace_read: KelsonAiTool<{ path: string; at?: string }, { path: string; content: string }>;
  workspace_list: KelsonAiTool<{ dir?: string; recursive?: boolean }, { files: string[] }>;
  workspace_glob: KelsonAiTool<{ pattern: string }, { matches: string[] }>;
  workspace_grep: KelsonAiTool<
    { pattern: string; smart_case?: boolean; case_insensitive?: boolean },
    { matches: GrepMatch[] }
  >;
  workspace_write: KelsonAiTool<
    { path: string; content: string; message?: string },
    CommitWriteResponse
  >;
  workspace_edit: KelsonAiTool<
    { path: string; old_text: string; new_text: string },
    CommitWriteResponse
  >;
  workspace_remove: KelsonAiTool<
    { path: string; recursive?: boolean; force?: boolean },
    Record<string, unknown>
  >;
  workspace_rename: KelsonAiTool<
    { source: string; destination: string },
    Record<string, unknown>
  >;
  workspace_mkdir: KelsonAiTool<
    { path: string; recursive?: boolean },
    Record<string, unknown>
  >;
  workspace_branches: KelsonAiTool<Record<string, never>, { branches: BranchRef[] }>;
  workspace_log: KelsonAiTool<{ limit?: number; at?: string }, { commits: CommitSummary[] }>;
  workspace_diff: KelsonAiTool<{ from: string; to: string }, { unified_diff: string }>;
  workspace_patch: KelsonAiTool<{ from: string; to: string }, { patch: string }>;
  workspace_fork: KelsonAiTool<
    { new_branch: string; as_of?: string },
    { workspace_id: string; branch: string }
  >;
  workspace_merge: KelsonAiTool<{ theirs: string; base?: string }, MergeResponse>;
  compute_exec: KelsonAiTool<
    { command: string; commit?: boolean; timeout_ms?: number },
    ExecResult
  >;
};

export function createKelsonTools(
  ws: Workspace,
  options?: KelsonAiToolsOptions,
): KelsonAiToolSet {
  const defaultCommit = options?.commit ?? true;
  return {
    workspace_read: {
      description: "Read a file from the Kelson workspace without booting a VM.",
      replay: "safe",
      inputSchema: wrapSchema<{ path: string; at?: string }>({
        type: "object",
        properties: {
          path: { type: "string" },
          at: { type: "string" },
        },
        required: ["path"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) => ({
        path: args.path,
        content: await ws.read(args.path, args.at, execOpts?.abortSignal),
      }),
    },
    workspace_list: {
      description: "List workspace files without booting a VM.",
      replay: "safe",
      inputSchema: wrapSchema<{ dir?: string; recursive?: boolean }>({
        type: "object",
        properties: {
          dir: { type: "string" },
          recursive: { type: "boolean" },
        },
        additionalProperties: false,
      }),
      execute: async (args, execOpts) => ({
        files: await ws.list(args.dir ?? "", args.recursive ?? true, undefined, execOpts?.abortSignal),
      }),
    },
    workspace_glob: {
      description: "Match workspace file paths using glob syntax without booting a VM.",
      replay: "safe",
      inputSchema: wrapSchema<{ pattern: string }>({
        type: "object",
        properties: { pattern: { type: "string" } },
        required: ["pattern"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) => ({
        matches: await ws.glob(args.pattern, undefined, execOpts?.abortSignal),
      }),
    },
    workspace_grep: {
      description: "Regex search across workspace files without booting a VM.",
      replay: "safe",
      inputSchema: wrapSchema<{
        pattern: string;
        smart_case?: boolean;
        case_insensitive?: boolean;
      }>({
        type: "object",
        properties: {
          pattern: { type: "string" },
          smart_case: { type: "boolean" },
          case_insensitive: { type: "boolean" },
        },
        required: ["pattern"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) => ({
        matches: await ws.grep(
          args.pattern,
          {
            smartCase: args.smart_case,
            caseInsensitive: args.case_insensitive,
          },
          execOpts?.abortSignal,
        ),
      }),
    },
    workspace_write: {
      description: "Write and commit a file directly to the workspace without booting a VM.",
      replay: "never",
      inputSchema: wrapSchema<{ path: string; content: string; message?: string }>({
        type: "object",
        properties: {
          path: { type: "string" },
          content: { type: "string" },
          message: { type: "string" },
        },
        required: ["path", "content"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) =>
        ws.write(args.path, args.content, {
          message: args.message,
          signal: execOpts?.abortSignal,
        }),
    },
    workspace_edit: {
      description: "Apply an exact text replacement commit without booting a VM.",
      replay: "never",
      inputSchema: wrapSchema<{ path: string; old_text: string; new_text: string }>({
        type: "object",
        properties: {
          path: { type: "string" },
          old_text: { type: "string" },
          new_text: { type: "string" },
        },
        required: ["path", "old_text", "new_text"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) =>
        ws.edit(args.path, [{ old_text: args.old_text, new_text: args.new_text }], {
          signal: execOpts?.abortSignal,
        }),
    },
    workspace_remove: {
      description: "Remove a file or directory from the workspace without booting a VM.",
      replay: "never",
      inputSchema: wrapSchema<{ path: string; recursive?: boolean; force?: boolean }>({
        type: "object",
        properties: {
          path: { type: "string" },
          recursive: { type: "boolean" },
          force: { type: "boolean" },
        },
        required: ["path"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) =>
        ws.remove(args.path, {
          recursive: args.recursive ?? false,
          force: args.force ?? false,
          signal: execOpts?.abortSignal,
        }),
    },
    workspace_rename: {
      description: "Rename or move a file or directory within the workspace without booting a VM.",
      replay: "never",
      inputSchema: wrapSchema<{ source: string; destination: string }>({
        type: "object",
        properties: {
          source: { type: "string" },
          destination: { type: "string" },
        },
        required: ["source", "destination"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) =>
        ws.rename(args.source, args.destination, execOpts?.abortSignal),
    },
    workspace_mkdir: {
      description: "Create a directory in the workspace without booting a VM.",
      replay: "never",
      inputSchema: wrapSchema<{ path: string; recursive?: boolean }>({
        type: "object",
        properties: {
          path: { type: "string" },
          recursive: { type: "boolean" },
        },
        required: ["path"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) =>
        ws.mkdir(args.path, args.recursive ?? true, execOpts?.abortSignal),
    },
    workspace_branches: {
      description: "List branches in the workspace without booting a VM.",
      replay: "safe",
      inputSchema: wrapSchema<Record<string, never>>({
        type: "object",
        properties: {},
        additionalProperties: false,
      }),
      execute: async (_args, execOpts) => ({
        branches: await ws.branches(execOpts?.abortSignal),
      }),
    },
    workspace_log: {
      description: "List commit history for the current workspace branch without booting a VM.",
      replay: "safe",
      inputSchema: wrapSchema<{ limit?: number; at?: string }>({
        type: "object",
        properties: {
          limit: { type: "number" },
          at: { type: "string" },
        },
        additionalProperties: false,
      }),
      execute: async (args, execOpts) => ({
        commits: await ws.log(args.limit ?? 20, args.at, execOpts?.abortSignal),
      }),
    },
    workspace_diff: {
      description: "Return unified diff between two commits without booting a VM.",
      replay: "safe",
      inputSchema: wrapSchema<{ from: string; to: string }>({
        type: "object",
        properties: {
          from: { type: "string" },
          to: { type: "string" },
        },
        required: ["from", "to"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) => ({
        unified_diff: await ws.diff(args.from, args.to, execOpts?.abortSignal),
      }),
    },
    workspace_patch: {
      description: "Generate a git-apply compatible patch between two commits.",
      replay: "safe",
      inputSchema: wrapSchema<{ from: string; to: string }>({
        type: "object",
        properties: {
          from: { type: "string" },
          to: { type: "string" },
        },
        required: ["from", "to"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) => ({
        patch: await ws.patch(args.from, args.to, execOpts?.abortSignal),
      }),
    },
    workspace_fork: {
      description: "Create an O(1) forked branch from the current head or specified commit.",
      replay: "never",
      inputSchema: wrapSchema<{ new_branch: string; as_of?: string }>({
        type: "object",
        properties: {
          new_branch: { type: "string" },
          as_of: { type: "string" },
        },
        required: ["new_branch"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) => {
        const forked = await ws.forkBranch(args.new_branch, args.as_of, execOpts?.abortSignal);
        return { workspace_id: forked.workspaceId, branch: forked.branch };
      },
    },
    workspace_merge: {
      description:
        "Three-way merge another branch into the current branch (auto-computes LCA when base is omitted).",
      replay: "never",
      inputSchema: wrapSchema<{ theirs: string; base?: string }>({
        type: "object",
        properties: {
          base: { type: "string" },
          theirs: { type: "string" },
        },
        required: ["theirs"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) =>
        ws.merge({ base: args.base, theirs: args.theirs, signal: execOpts?.abortSignal }),
    },
    compute_exec: {
      description: "Run a shell command in an attached Kelson sandbox (commits mutations by default).",
      replay: "never",
      inputSchema: wrapSchema<{ command: string; commit?: boolean; timeout_ms?: number }>({
        type: "object",
        properties: {
          command: { type: "string" },
          commit: { type: "boolean" },
          timeout_ms: { type: "number" },
        },
        required: ["command"],
        additionalProperties: false,
      }),
      execute: async (args, execOpts) =>
        ws.exec({
          command: args.command,
          commit: args.commit ?? defaultCommit,
          timeoutMs: args.timeout_ms,
          network: options?.network,
          allowedHosts: options?.allowedHosts,
          image: options?.image,
          signal: execOpts?.abortSignal,
        }),
    },
  };
}

export interface VercelSandboxSession {
  readonly description: string;
  readFile(options: { path: string; abortSignal?: AbortSignal }): Promise<ReadableStream<Uint8Array> | null>;
  readBinaryFile(options: { path: string; abortSignal?: AbortSignal }): Promise<Uint8Array | null>;
  readTextFile(options: {
    path: string;
    encoding?: string;
    startLine?: number;
    endLine?: number;
    abortSignal?: AbortSignal;
  }): Promise<string | null>;
  writeFile(options: {
    path: string;
    content: ReadableStream<Uint8Array>;
    abortSignal?: AbortSignal;
  }): Promise<void>;
  writeBinaryFile(options: {
    path: string;
    content: Uint8Array;
    abortSignal?: AbortSignal;
  }): Promise<void>;
  writeTextFile(options: {
    path: string;
    content: string;
    encoding?: string;
    abortSignal?: AbortSignal;
  }): Promise<void>;
  stat(options: { path: string; abortSignal?: AbortSignal }): Promise<{ type: "file" | "directory" | "other"; size: number } | null>;
  listDirectory(options: {
    path: string;
    abortSignal?: AbortSignal;
  }): Promise<Array<{ name: string; type: "file" | "directory" | "symlink" | "other" }> | null>;
  deleteFile(options: { path: string; abortSignal?: AbortSignal }): Promise<boolean>;
  run(options: {
    command: string;
    workingDirectory?: string;
    env?: Record<string, string>;
    abortSignal?: AbortSignal;
    maxOutputLength?: number;
  }): Promise<{
    exitCode: number;
    stdout: string;
    stderr: string;
    stdoutLength?: number;
    stderrLength?: number;
  }>;
}

async function readAllStream(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function normPath(path: string): string {
  const clean = path.replace(/\\/g, "/").replace(/^\/+/, "");
  return clean === "." ? "" : clean;
}

function isNotFound(err: unknown): boolean {
  return err instanceof KelsonApiError && (err.statusCode === 404 || err.code === "not_found");
}

export function createKelsonSandboxSession(
  ws: Workspace,
  options?: KelsonAiToolsOptions,
): VercelSandboxSession {
  const defaultCommit = options?.commit ?? true;

  return {
    description: `Kelson versioned workspace ${ws.workspaceId} (branch ${ws.branch})`,

    async readBinaryFile({ path, abortSignal }) {
      try {
        return await ws.readBytes(normPath(path), { signal: abortSignal });
      } catch (err) {
        if (isNotFound(err)) return null;
        throw err;
      }
    },

    async readFile({ path, abortSignal }) {
      const bytes = await this.readBinaryFile({ path, abortSignal });
      if (bytes === null) return null;
      return new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(bytes);
          controller.close();
        },
      });
    },

    async readTextFile({ path, startLine, endLine, abortSignal }) {
      const bytes = await this.readBinaryFile({ path, abortSignal });
      if (bytes === null) return null;
      const text = decoder.decode(bytes);
      if (startLine === undefined && endLine === undefined) return text;
      const lines = text.split(/(?<=\n)/);
      const start = Math.max(1, startLine ?? 1) - 1;
      const end = endLine === undefined ? lines.length : Math.min(lines.length, Math.max(start, endLine));
      return lines.slice(start, end).join("");
    },

    async writeBinaryFile({ path, content, abortSignal }) {
      await ws.writeBytes(normPath(path), content, { signal: abortSignal });
    },

    async writeFile({ path, content, abortSignal }) {
      const bytes = await readAllStream(content);
      await ws.writeBytes(normPath(path), bytes, { signal: abortSignal });
    },

    async writeTextFile({ path, content, abortSignal }) {
      await ws.writeBytes(normPath(path), encoder.encode(content), { signal: abortSignal });
    },

    async stat({ path, abortSignal }) {
      try {
        const s = await ws.stat(normPath(path), { followSymlinks: true, signal: abortSignal });
        const type = s.kind === "file" ? "file" : s.kind === "directory" ? "directory" : "other";
        return { type, size: s.size };
      } catch (err) {
        if (isNotFound(err)) return null;
        throw err;
      }
    },

    async listDirectory({ path, abortSignal }) {
      try {
        const entries = await ws.listdir(normPath(path), { signal: abortSignal });
        return entries.map((e) => ({
          name: e.name,
          type:
            e.kind === "file"
              ? "file"
              : e.kind === "directory"
                ? "directory"
                : e.kind === "symlink"
                  ? "symlink"
                  : "other",
        }));
      } catch (err) {
        if (isNotFound(err)) return null;
        throw err;
      }
    },

    async deleteFile({ path, abortSignal }) {
      const rel = normPath(path);
      try {
        const st = await ws.stat(rel, { followSymlinks: false, signal: abortSignal });
        if (st.kind === "directory") {
          throw new KelsonApiError(400, "is_directory", `cannot delete directory with deleteFile: ${path}`);
        }
      } catch (err) {
        if (isNotFound(err)) return false;
        throw err;
      }
      await ws.remove(rel, { recursive: false, force: false, signal: abortSignal });
      return true;
    },

    async run({ command, workingDirectory, env, abortSignal, maxOutputLength }) {
      const res = await ws.exec({
        command,
        cwd: workingDirectory,
        env,
        commit: defaultCommit,
        network: options?.network,
        allowedHosts: options?.allowedHosts,
        image: options?.image,
        signal: abortSignal,
      });
      const exitCode = res.exitCode ?? -1;
      if (maxOutputLength !== undefined && maxOutputLength > 0) {
        return {
          exitCode,
          stdout: res.stdout.slice(0, maxOutputLength),
          stderr: res.stderr.slice(0, maxOutputLength),
          stdoutLength: res.stdout.length,
          stderrLength: res.stderr.length,
        };
      }
      return { exitCode, stdout: res.stdout, stderr: res.stderr };
    },
  };
}
