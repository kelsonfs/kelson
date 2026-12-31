export class KelsonApiError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(`HTTP ${statusCode} (${code}): ${message}`);
    this.name = "KelsonApiError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export interface HealthResponse {
  status: string;
  kvm_available?: boolean;
  head_store?: string;
  object_store?: string;
  compute_backend?: string;
  warm_lease_ms?: number;
  auth_enabled: boolean;
}

export interface BranchRef {
  workspace_id: string;
  branch: string;
  head: string;
  generation: number;
  fence_token: number;
  updated_at: string;
}

export interface WorkspaceSummary {
  workspace_id: string;
  branches: BranchRef[];
}

export interface CommitSummary {
  id: string;
  workspace_id: string;
  parents: string[];
  tree_hash: string;
  message: string;
  created_at: string;
}

export interface DeleteResponse {
  deleted: boolean;
  branches_removed?: number;
}

export interface CommitWriteResponse {
  workspace_id: string;
  branch: string;
  commit: string;
  tree_hash: string;
  generation: number;
}

export interface FsWriteResponse {
  version: string;
  generation: number;
  resolved_path: string;
}

export interface FsStatResponse {
  version: string;
  generation: number;
  path: string;
  resolved_path: string;
  kind: "file" | "directory" | "symlink";
  size: number;
  mtime_ms: number;
  blob_hash: string | null;
  symlink_target: string | null;
}

export interface FsListEntry {
  name: string;
  path: string;
  kind: "file" | "directory" | "symlink";
  size: number;
  mtime_ms: number;
  blob_hash: string | null;
  symlink_target: string | null;
}

export interface TextEdit {
  old_text: string;
  new_text: string;
}

export interface GrepMatch {
  path: string;
  line: number;
  text: string;
}

export interface GrepOptions {
  smartCase?: boolean;
  caseInsensitive?: boolean;
  paths?: string[];
  maxMatches?: number;
  at?: string;
}

export type BatchOp =
  | {
      op: "write";
      path: string;
      content?: string;
      content_b64?: string;
      executable?: boolean;
    }
  | { op: "delete"; path: string; recursive?: boolean; force?: boolean }
  | { op: "mkdir"; path: string; recursive?: boolean }
  | { op: "rename"; source: string; destination: string }
  | { op: "symlink"; path: string; target: string };

export interface FsBatchResponse {
  workspace_id: string;
  branch: string;
  version: string;
  generation: number;
  ops_applied: number;
}

export interface ArchiveImportResponse {
  workspace_id: string;
  branch: string;
  version: string;
  generation: number;
  files_imported: number;
  symlinks_imported: number;
  dirs_imported: number;
  scratch_skipped: number;
}

export interface MergeConflict {
  path: string;
  reason: string;
}

export interface MergeOptions {
  theirs: string;
  base?: string;
  ours?: string;
  signal?: AbortSignal;
}

export interface MergeResponse {
  commit: string;
  clean: boolean;
  conflicts: MergeConflict[];
}

export interface ExecChunk {
  stream: "stdout" | "stderr" | string;
  data_b64: string;
}

export interface ReadOnlyMount {
  host_path: string;
  guest_path: string;
}

export interface ExecOptions {
  command?: string;
  argv?: string[];
  cwd?: string;
  env?: Record<string, string>;
  inheritEnv?: boolean;
  timeoutMs?: number;
  commit?: boolean;
  approved?: boolean;
  warmLeaseMs?: number;
  image?: string;
  vcpu?: number;
  memoryMib?: number;
  network?: "none" | "egress_allowlist" | "full" | string;
  allowedHosts?: string[];
  specHint?: "small" | "large" | "gpu" | string;
  gpuCount?: number;
  shmSizeMib?: number;
  cacheMounts?: ReadOnlyMount[];
  signal?: AbortSignal;
}

export interface ExecResult {
  status: string;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  attachMs: number;
  warmLeaseHit: boolean;
  committedVersion: string | null;
  handoffH1Ms: number | null;
  handoffH2Ms: number | null;
  error: string | null;
  unifiedDiff?: string | null;
  scratchWarning?: string | null;
  ok: boolean;
}

export interface ComputeAttachOptions {
  branch?: string;
  image?: string;
  vcpu?: number;
  memoryMib?: number;
  network?: "none" | "egress_allowlist" | "full" | string;
  allowedHosts?: string[];
  specHint?: "small" | "large" | "gpu" | string;
  gpuCount?: number;
  shmSizeMib?: number;
  cacheMounts?: ReadOnlyMount[];
  approved?: boolean;
  signal?: AbortSignal;
}

export interface ComputeAttachResponse {
  attachment_id: string;
  workspace_id: string;
  branch: string;
  base_version: string;
  attach_ms: number;
  main_diverged?: boolean;
  isolated_from_checkpoint?: string | null;
  spec?: Record<string, unknown>;
}

export interface ComputeReleaseResponse {
  released: boolean;
  attachment_id: string;
}

export interface ComputeRunOptions {
  cmd: string;
  commit?: boolean;
  keepStaged?: boolean;
  gpuType?: string;
  gpuCount?: number;
  shmSizeMib?: number;
  cacheMounts?: ReadOnlyMount[];
  approved?: boolean;
  attachmentId?: string;
  image?: string;
  network?: "none" | "egress_allowlist" | "full" | string;
  allowedHosts?: string[];
  signal?: AbortSignal;
}

export interface ComputeRunResponse {
  attachment_id: string;
  attach_ms: number;
  exit_code: number;
  stdout: string;
  stderr: string;
  staged_changes: number;
  unified_diff: string;
  committed_version: string | null;
  handoff_h1_ms: number | null;
  handoff_h2_ms: number | null;
  scratch_warning?: string | null;
}

export interface StagedChange {
  path: string;
  kind: string;
}

export interface StagedReportResponse {
  changes: StagedChange[];
  unified_diff: string;
}

export interface StagedDiscardResponse {
  discarded: boolean;
  attachment_id: string;
}

export interface SseEvent {
  event: string;
  id?: string;
  data: Record<string, unknown> | string;
}

export interface StartProcessOptions {
  command?: string;
  argv?: string[];
  cwd?: string;
  env?: Record<string, string>;
  inheritEnv?: boolean;
  exposePorts?: number[];
  network?: "none" | "egress_allowlist" | "full" | string;
  allowedHosts?: string[];
  specHint?: "small" | "large" | "gpu" | string;
  image?: string;
  vcpu?: number;
  memoryMib?: number;
  gpuType?: string;
  gpuCount?: number;
  shmSizeMib?: number;
  approved?: boolean;
  signal?: AbortSignal;
}

export interface ProcessSummary {
  proc_id: string;
  workspace_id: string;
  branch: string;
  attachment_id: string;
  command: string;
  pid: number | null;
  status: string;
  exit_code: number | null;
  expose_ports: number[];
  preview_urls: Record<string, string>;
  started_at: string;
  ended_at: string | null;
}

export interface ProcessLogEntry {
  seq: number;
  stream: string;
  data_b64: string;
  text: string;
}

export interface ProcessLogsResponse {
  proc_id: string;
  status: string;
  exit_code: number | null;
  truncated: boolean;
  entries: ProcessLogEntry[];
}

export interface StopProcessResponse {
  proc_id: string;
  stopped: boolean;
  exit_code: number | null;
  committed_version: string | null;
  handoff_h1_ms: number | null;
  handoff_h2_ms: number | null;
}

export interface PreviewSessionResponse {
  proc_id: string;
  port: number;
  preview_url: string;
  expires_in_secs: number;
}

export interface PtyTicketOptions {
  workspaceId?: string;
  branch?: string;
  signal?: AbortSignal;
}

export interface PtyTicketResponse {
  ticket: string;
  subprotocol: string;
  expires_in_secs: number;
}

export interface WatchEvent {
  event: string;
  id?: string;
  workspaceId?: string;
  branch?: string;
  head?: string;
  generation?: number;
  deleted?: boolean;
  raw: unknown;
}

export interface WatchOptions {
  lastEventId?: string;
  sinceGeneration?: number;
  signal?: AbortSignal;
}

export interface KelsonClientOptions {
  baseUrl?: string;
  apiKey?: string;
  /** Default per-request timeout in milliseconds (default: 30_000; 0 disables). */
  timeoutMs?: number;
  fetch?: typeof globalThis.fetch;
}

export interface SessionSummary {
  session_id: string;
  parent_session_id: string | null;
  forked_at_entry_id: string | null;
  entry_count: number;
  created_at: string;
}

export interface AuditRecord {
  seq: number;
  session_id: string | null;
  entry_id: string | null;
  action: string;
  workspace_id: string | null;
  version_id: string | null;
  actor: string;
  detail_json: string;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface AuditVerifyResponse {
  valid: boolean;
  count: number;
  last_hash?: string | null;
  error?: string | null;
}

export interface ComputeLease {
  workspace_id: string;
  branch: string;
  attachment_id: string;
  base_version: string;
  idle_ms: number;
  exec_count: number;
  ttl_ms: number;
  remaining_ttl_ms: number;
}

export interface ManualAttachment {
  attachment_id: string;
  workspace_id: string;
  branch: string;
  owner?: string | null;
  idle_ms: number;
  ttl_ms: number;
  remaining_ttl_ms: number;
}

export interface ComputeLeasesResponse {
  leases: ComputeLease[];
  manual_attachments: ManualAttachment[];
  default_ttl_ms: number;
  manual_attach_ttl_ms: number;
  active_count: number;
  backend: string;
}

export interface FanoutOptions {
  sourceBranch?: string;
  asOf?: string;
  signal?: AbortSignal;
}

export interface FanoutBranchItem {
  branch: string;
  head_version_id: string;
}

export interface FanoutBranchesResponse {
  workspace_id: string;
  source_branch: string;
  source_version_id: string;
  branches: FanoutBranchItem[];
}

export interface CompareBranchesResponse {
  workspace_id: string;
  base_branch: string;
  head_branch: string;
  base_version_id: string;
  head_version_id: string;
  lca_version_id?: string | null;
  added: string[];
  modified: string[];
  deleted: string[];
  unified_diff: string;
  total_changed_files: number;
  can_fast_forward: boolean;
  has_conflicts_preview?: boolean;
}

export interface WorkspacePolicyResponse {
  workspace_id: string;
  scratch_prefixes: string[];
  is_default: boolean;
}

export interface WorkspaceRollbackOptions {
  branch?: string;
  expectedHead?: string;
  signal?: AbortSignal;
}

export interface WorkspaceRollbackResponse {
  workspace_id: string;
  branch: string;
  previous_head: string;
  new_head: string;
}
