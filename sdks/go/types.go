// Package kelson provides a zero-dependency Go HTTP + SSE client for Kelson.
package kelson

import (
	"encoding/json"
	"fmt"
)

// APIError represents a structured HTTP error returned by `kelson serve`.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("HTTP %d (%s): %s", e.StatusCode, e.Code, e.Message)
}

// StringPtr returns a pointer to s (useful for BatchOp empty writes).
func StringPtr(s string) *string { return &s }

// Uint64Ptr returns a pointer to v (useful for ExecOptions.WarmLeaseMs = 0).
func Uint64Ptr(v uint64) *uint64 { return &v }

// BoolPtr returns a pointer to v.
func BoolPtr(v bool) *bool { return &v }

// HealthResponse mirrors `GET /health` (metadata fields are omitted when unauthenticated).
type HealthResponse struct {
	Status         string  `json:"status"`
	KvmAvailable   *bool   `json:"kvm_available,omitempty"`
	HeadStore      *string `json:"head_store,omitempty"`
	ObjectStore    *string `json:"object_store,omitempty"`
	ComputeBackend *string `json:"compute_backend,omitempty"`
	WarmLeaseMs    *uint64 `json:"warm_lease_ms,omitempty"`
	AuthEnabled    bool    `json:"auth_enabled"`
}

// BranchRef mirrors a branch head pointer.
type BranchRef struct {
	WorkspaceID string `json:"workspace_id"`
	Branch      string `json:"branch"`
	Head        string `json:"head"`
	Generation  uint64 `json:"generation"`
	FenceToken  uint64 `json:"fence_token"`
	UpdatedAt   string `json:"updated_at"`
}

// WorkspaceSummary mirrors an item from `GET /workspaces`.
type WorkspaceSummary struct {
	WorkspaceID string      `json:"workspace_id"`
	Branches    []BranchRef `json:"branches"`
}

// CommitSummary mirrors an item from `GET /workspaces/{ws}/log`.
type CommitSummary struct {
	ID          string   `json:"id"`
	WorkspaceID string   `json:"workspace_id"`
	Parents     []string `json:"parents"`
	TreeHash    string   `json:"tree_hash"`
	Message     string   `json:"message"`
	CreatedAt   string   `json:"created_at"`
}

// DeleteResponse mirrors workspace/branch deletion results.
type DeleteResponse struct {
	Deleted         bool `json:"deleted"`
	BranchesRemoved *int `json:"branches_removed,omitempty"`
}

// ReadFileResponse mirrors `GET /workspaces/{ws}/file`.
type ReadFileResponse struct {
	WorkspaceID string `json:"workspace_id"`
	Version     string `json:"version"`
	Path        string `json:"path"`
	Content     string `json:"content"`
}

// CommitWriteResponse mirrors write/edit commit results.
type CommitWriteResponse struct {
	WorkspaceID string `json:"workspace_id"`
	Branch      string `json:"branch"`
	Commit      string `json:"commit"`
	TreeHash    string `json:"tree_hash"`
	Generation  uint64 `json:"generation"`
}

// FsWriteResponse mirrors `PUT /workspaces/{ws}/fs/blob`.
type FsWriteResponse struct {
	Version      string `json:"version"`
	Generation   uint64 `json:"generation"`
	ResolvedPath string `json:"resolved_path"`
}

// TextEdit represents one exact replacement inside Edit.
type TextEdit struct {
	OldText string `json:"old_text"`
	NewText string `json:"new_text"`
}

// GrepMatch represents a single search hit.
type GrepMatch struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// GrepOptions configures `POST /workspaces/{ws}/grep`.
type GrepOptions struct {
	Pattern         string   `json:"pattern"`
	Branch          string   `json:"branch,omitempty"`
	At              string   `json:"at,omitempty"`
	Paths           []string `json:"paths,omitempty"`
	MaxMatches      int      `json:"max_matches,omitempty"`
	SmartCase       bool     `json:"smart_case,omitempty"`
	CaseInsensitive bool     `json:"case_insensitive,omitempty"`
}

// BatchOp mirrors a single operation inside `POST /workspaces/{ws}/fs/batch`.
type BatchOp struct {
	Op          string  `json:"op"`
	Path        string  `json:"path,omitempty"`
	Content     *string `json:"content,omitempty"`
	ContentB64  *string `json:"content_b64,omitempty"`
	Executable  *bool   `json:"executable,omitempty"`
	Recursive   *bool   `json:"recursive,omitempty"`
	Force       *bool   `json:"force,omitempty"`
	Source      string  `json:"source,omitempty"`
	Destination string  `json:"destination,omitempty"`
	Target      string  `json:"target,omitempty"`
}

// FsBatchResponse mirrors `POST /workspaces/{ws}/fs/batch`.
type FsBatchResponse struct {
	WorkspaceID string `json:"workspace_id"`
	Branch      string `json:"branch"`
	Version     string `json:"version"`
	Generation  uint64 `json:"generation"`
	OpsApplied  int    `json:"ops_applied"`
}

// ArchiveImportResponse mirrors `POST /workspaces/{ws}/import`.
type ArchiveImportResponse struct {
	WorkspaceID      string `json:"workspace_id"`
	Branch           string `json:"branch"`
	Version          string `json:"version"`
	Generation       uint64 `json:"generation"`
	FilesImported    int    `json:"files_imported"`
	SymlinksImported int    `json:"symlinks_imported"`
	DirsImported     int    `json:"dirs_imported"`
	ScratchSkipped   int    `json:"scratch_skipped"`
}

// MergeConflict describes a conflicting file in a three-way merge.
type MergeConflict struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// MergeRequest mirrors `POST /workspaces/{ws}/merge`.
// When Base is empty, it is omitted from JSON so the server auto-computes the LCA.
type MergeRequest struct {
	Base   string `json:"base,omitempty"`
	Ours   string `json:"ours"`
	Theirs string `json:"theirs"`
}

// MergeResponse mirrors `POST /workspaces/{ws}/merge`.
type MergeResponse struct {
	Commit    string          `json:"commit"`
	Clean     bool            `json:"clean"`
	Conflicts []MergeConflict `json:"conflicts"`
}

// ExecChunk represents a single stdout/stderr chunk in `ComputeExecResponse`.
type ExecChunk struct {
	Stream  string `json:"stream"`
	DataB64 string `json:"data_b64"`
}

// ReadOnlyMount binds a host directory read-only into a sandbox container.
type ReadOnlyMount struct {
	HostPath  string `json:"host_path"`
	GuestPath string `json:"guest_path"`
}

// ExecOptions configures `Workspace.Exec` and `Workspace.ExecStream`.
type ExecOptions struct {
	Command      string
	Argv         []string
	Cwd          string
	Env          map[string]string
	InheritEnv   *bool
	TimeoutMs    uint64
	Commit       *bool
	Approved     bool
	WarmLeaseMs  *uint64
	Image        string
	Vcpu         uint32
	MemoryMib    uint32
	Network      string
	AllowedHosts []string
	SpecHint     string
	GpuCount     uint32
	ShmSizeMib   uint32
	CacheMounts  []ReadOnlyMount
}

// ExecResult contains decoded command output and metrics returned by `/compute/exec`.
type ExecResult struct {
	Status           string   `json:"status"`
	ExitCode         *int     `json:"exit_code,omitempty"`
	Error            string   `json:"error,omitempty"`
	Stdout           string   `json:"-"`
	Stderr           string   `json:"-"`
	CommittedVersion string   `json:"committed_version,omitempty"`
	DurationMs       float64  `json:"duration_ms"`
	AttachMs         float64  `json:"attach_ms"`
	WarmLeaseHit     bool     `json:"warm_lease_hit"`
	HandoffH1Ms      *float64 `json:"handoff_h1_ms,omitempty"`
	HandoffH2Ms      *float64 `json:"handoff_h2_ms,omitempty"`
	UnifiedDiff      string   `json:"unified_diff,omitempty"`
	ScratchWarning   string   `json:"scratch_warning,omitempty"`
}

// OK reports whether execution exited normally with code 0.
func (r *ExecResult) OK() bool {
	return r.Status == "exited" && r.ExitCode != nil && *r.ExitCode == 0
}

// ComputeAttachOptions configures `Client.Attach` / `Workspace.Attach` (`POST /compute/attach`).
type ComputeAttachOptions struct {
	Branch       string
	Image        string
	Vcpu         uint32
	MemoryMib    uint32
	Network      string
	AllowedHosts []string
	SpecHint     string
	GpuCount     uint32
	ShmSizeMib   uint32
	CacheMounts  []ReadOnlyMount
	Approved     bool
}

// ComputeAttachResponse mirrors `POST /compute/attach`.
type ComputeAttachResponse struct {
	AttachmentID           string         `json:"attachment_id"`
	WorkspaceID            string         `json:"workspace_id"`
	Branch                 string         `json:"branch"`
	BaseVersion            string         `json:"base_version"`
	AttachMs               float64        `json:"attach_ms"`
	MainDiverged           bool           `json:"main_diverged"`
	IsolatedFromCheckpoint *string        `json:"isolated_from_checkpoint,omitempty"`
	Spec                   map[string]any `json:"spec,omitempty"`
}

// ComputeReleaseResponse mirrors `POST /compute/release`.
type ComputeReleaseResponse struct {
	Released     bool   `json:"released"`
	AttachmentID string `json:"attachment_id"`
}

// ComputeRunOptions configures `Workspace.RunStaged` (`POST /compute/run`).
type ComputeRunOptions struct {
	Cmd          string
	Commit       *bool
	KeepStaged   *bool
	GpuType      string
	GpuCount     uint32
	ShmSizeMib   uint32
	CacheMounts  []ReadOnlyMount
	Approved     bool
	AttachmentID string
	Image        string
	Network      string
	AllowedHosts []string
}

// ComputeRunResponse mirrors `ComputeRunResponse`.
type ComputeRunResponse struct {
	AttachmentID     string   `json:"attachment_id"`
	AttachMs         float64  `json:"attach_ms"`
	ExitCode         int      `json:"exit_code"`
	Stdout           string   `json:"stdout"`
	Stderr           string   `json:"stderr"`
	StagedChanges    int      `json:"staged_changes"`
	UnifiedDiff      string   `json:"unified_diff"`
	CommittedVersion *string  `json:"committed_version,omitempty"`
	HandoffH1Ms      *float64 `json:"handoff_h1_ms,omitempty"`
	HandoffH2Ms      *float64 `json:"handoff_h2_ms,omitempty"`
	ScratchWarning   *string  `json:"scratch_warning,omitempty"`
}

// StagedChange describes one pending file change in a staged attachment.
type StagedChange struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
}

// StagedReportResponse mirrors `GET /compute/staged/{att_id}`.
type StagedReportResponse struct {
	Changes     []StagedChange `json:"changes"`
	UnifiedDiff string         `json:"unified_diff"`
}

// StagedDiscardResponse mirrors `POST /compute/staged/{att_id}/discard`.
type StagedDiscardResponse struct {
	Discarded    bool   `json:"discarded"`
	AttachmentID string `json:"attachment_id"`
}

// WorkspaceRollbackResponse mirrors `POST /workspaces/{ws}/rollback`.
type WorkspaceRollbackResponse struct {
	WorkspaceID  string `json:"workspace_id"`
	Branch       string `json:"branch"`
	PreviousHead string `json:"previous_head"`
	NewHead      string `json:"new_head"`
}

// SSEEvent represents a generic Server-Sent Event frame.
type SSEEvent struct {
	Event string
	ID    string
	Raw   json.RawMessage
}

// StartProcessOptions configures `Workspace.StartProcess`.
type StartProcessOptions struct {
	Command      string
	Argv         []string
	Cwd          string
	Env          map[string]string
	InheritEnv   *bool
	ExposePorts  []uint16
	Network      string
	AllowedHosts []string
	SpecHint     string
	Image        string
	Vcpu         uint32
	MemoryMib    uint32
	GpuType      string
	GpuCount     uint32
	ShmSizeMib   uint32
	Approved     bool
}

// ProcessSummary mirrors `ProcessSummaryDto`.
type ProcessSummary struct {
	ProcID       string            `json:"proc_id"`
	WorkspaceID  string            `json:"workspace_id"`
	Branch       string            `json:"branch"`
	AttachmentID string            `json:"attachment_id"`
	Command      string            `json:"command"`
	PID          *uint32           `json:"pid,omitempty"`
	Status       string            `json:"status"`
	ExitCode     *int              `json:"exit_code,omitempty"`
	ExposePorts  []uint16          `json:"expose_ports"`
	PreviewURLs  map[string]string `json:"preview_urls"`
	StartedAt    string            `json:"started_at"`
	EndedAt      *string           `json:"ended_at,omitempty"`
}

// ProcessLogEntry mirrors `ProcessLogEntryDto`.
type ProcessLogEntry struct {
	Seq     uint64 `json:"seq"`
	Stream  string `json:"stream"`
	DataB64 string `json:"data_b64"`
	Text    string `json:"text"`
}

// ProcessLogsResponse mirrors `GET /compute/processes/{proc_id}/logs`.
type ProcessLogsResponse struct {
	ProcID    string            `json:"proc_id"`
	Status    string            `json:"status"`
	ExitCode  *int              `json:"exit_code,omitempty"`
	Truncated bool              `json:"truncated"`
	Entries   []ProcessLogEntry `json:"entries"`
}

// StopProcessResponse mirrors `DELETE /compute/processes/{proc_id}`.
type StopProcessResponse struct {
	ProcID           string   `json:"proc_id"`
	Stopped          bool     `json:"stopped"`
	ExitCode         *int     `json:"exit_code,omitempty"`
	CommittedVersion *string  `json:"committed_version,omitempty"`
	HandoffH1Ms      *float64 `json:"handoff_h1_ms,omitempty"`
	HandoffH2Ms      *float64 `json:"handoff_h2_ms,omitempty"`
}

// PreviewSessionResponse mirrors `POST /compute/processes/{proc_id}/preview-session`.
type PreviewSessionResponse struct {
	ProcID        string `json:"proc_id"`
	Port          uint16 `json:"port"`
	PreviewURL    string `json:"preview_url"`
	ExpiresInSecs uint64 `json:"expires_in_secs"`
}

// PtyTicketResponse mirrors `POST /compute/pty/ticket`.
type PtyTicketResponse struct {
	Ticket        string `json:"ticket"`
	Subprotocol   string `json:"subprotocol"`
	ExpiresInSecs uint64 `json:"expires_in_secs"`
}

// WatchOptions configures SSE change streams.
type WatchOptions struct {
	LastEventID     string
	SinceGeneration *uint64
}

// WatchEvent represents one server-sent event from `/workspaces/{ws}/fs/watch`.
type WatchEvent struct {
	Event       string
	ID          string
	WorkspaceID string
	Branch      string
	Head        string
	Generation  uint64
	Deleted     *bool
	Raw         json.RawMessage
}

// SessionSummary mirrors an item from `GET /sessions`.
type SessionSummary struct {
	SessionID       string  `json:"session_id"`
	ParentSessionID *string `json:"parent_session_id,omitempty"`
	ForkedAtEntryID *string `json:"forked_at_entry_id,omitempty"`
	EntryCount      int64   `json:"entry_count"`
	CreatedAt       string  `json:"created_at"`
}

// AuditRecord mirrors an item from `GET /audit`.
type AuditRecord struct {
	Seq         int64   `json:"seq"`
	SessionID   *string `json:"session_id,omitempty"`
	EntryID     *string `json:"entry_id,omitempty"`
	Action      string  `json:"action"`
	WorkspaceID *string `json:"workspace_id,omitempty"`
	VersionID   *string `json:"version_id,omitempty"`
	Actor       string  `json:"actor"`
	DetailJSON  string  `json:"detail_json"`
	PrevHash    string  `json:"prev_hash"`
	EntryHash   string  `json:"entry_hash"`
	CreatedAt   string  `json:"created_at"`
}

// AuditVerifyResponse mirrors `GET /audit/verify`.
type AuditVerifyResponse struct {
	Valid    bool    `json:"valid"`
	Count    int     `json:"count"`
	LastHash *string `json:"last_hash,omitempty"`
	Error    *string `json:"error,omitempty"`
}

// FsListEntry mirrors an entry returned by `GET /workspaces/{ws}/fs/listdir`.
type FsListEntry struct {
	Name          string  `json:"name"`
	Path          string  `json:"path"`
	Kind          string  `json:"kind"`
	Size          uint64  `json:"size"`
	MtimeMs       int64   `json:"mtime_ms"`
	BlobHash      *string `json:"blob_hash,omitempty"`
	SymlinkTarget *string `json:"symlink_target,omitempty"`
}

// ComputeLease mirrors a warm compute lease returned by `GET /compute/leases`.
type ComputeLease struct {
	WorkspaceID    string `json:"workspace_id"`
	Branch         string `json:"branch"`
	AttachmentID   string `json:"attachment_id"`
	BaseVersion    string `json:"base_version"`
	IdleMs         uint64 `json:"idle_ms"`
	ExecCount      uint64 `json:"exec_count"`
	TTLMs          uint64 `json:"ttl_ms"`
	RemainingTTLMs uint64 `json:"remaining_ttl_ms"`
}

// ManualAttachment mirrors a manual attachment returned by `GET /compute/leases`.
type ManualAttachment struct {
	AttachmentID   string  `json:"attachment_id"`
	WorkspaceID    string  `json:"workspace_id"`
	Branch         string  `json:"branch"`
	Owner          *string `json:"owner,omitempty"`
	IdleMs         uint64  `json:"idle_ms"`
	TTLMs          uint64  `json:"ttl_ms"`
	RemainingTTLMs uint64  `json:"remaining_ttl_ms"`
}

// ComputeLeasesResponse mirrors `GET /compute/leases`.
type ComputeLeasesResponse struct {
	Leases            []ComputeLease     `json:"leases"`
	ManualAttachments []ManualAttachment `json:"manual_attachments"`
	DefaultTTLMs      uint64             `json:"default_ttl_ms"`
	ManualAttachTTLMs uint64             `json:"manual_attach_ttl_ms"`
	ActiveCount       int                `json:"active_count"`
	Backend           string             `json:"backend"`
}

// FanoutBranchItem mirrors a branch entry returned by `POST /workspaces/{ws}/fanout`.
type FanoutBranchItem struct {
	Branch        string `json:"branch"`
	HeadVersionID string `json:"head_version_id"`
}

// FanoutBranchesResponse mirrors `POST /workspaces/{ws}/fanout`.
type FanoutBranchesResponse struct {
	WorkspaceID     string             `json:"workspace_id"`
	SourceBranch    string             `json:"source_branch"`
	SourceVersionID string             `json:"source_version_id"`
	Branches        []FanoutBranchItem `json:"branches"`
}

// CompareBranchesResponse mirrors `GET /workspaces/{ws}/compare`.
type CompareBranchesResponse struct {
	WorkspaceID       string   `json:"workspace_id"`
	BaseBranch        string   `json:"base_branch"`
	HeadBranch        string   `json:"head_branch"`
	BaseVersionID     string   `json:"base_version_id"`
	HeadVersionID     string   `json:"head_version_id"`
	LcaVersionID      *string  `json:"lca_version_id,omitempty"`
	Added             []string `json:"added"`
	Modified          []string `json:"modified"`
	Deleted           []string `json:"deleted"`
	UnifiedDiff         string   `json:"unified_diff"`
	TotalChangedFiles   int      `json:"total_changed_files"`
	CanFastForward      bool     `json:"can_fast_forward"`
	HasConflictsPreview bool     `json:"has_conflicts_preview"`
}

// WorkspacePolicyResponse mirrors `GET`/`PATCH /workspaces/{ws}/policy`.
type WorkspacePolicyResponse struct {
	WorkspaceID     string   `json:"workspace_id"`
	ScratchPrefixes []string `json:"scratch_prefixes"`
	IsDefault       bool     `json:"is_default"`
}
