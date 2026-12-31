package kelson

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Workspace targets a single (workspace_id, branch) ref.
type Workspace struct {
	client      *Client
	WorkspaceID string
	Branch      string
}

func (w *Workspace) validateSelf() error {
	if err := validateIdentifier("workspace_id", w.WorkspaceID, false); err != nil {
		return err
	}
	return validateIdentifier("branch", w.Branch, true)
}

func (w *Workspace) wsPath(suffix string) string {
	return "/workspaces/" + url.PathEscape(w.WorkspaceID) + suffix
}

func (w *Workspace) Head(ctx context.Context) (*BranchRef, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	q := url.Values{"branch": {w.Branch}}
	var out BranchRef
	if err := w.client.doJSON(ctx, http.MethodGet, w.wsPath("/head"), q, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (w *Workspace) Branches(ctx context.Context) ([]BranchRef, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	var resp struct {
		Branches []BranchRef `json:"branches"`
	}
	if err := w.client.doJSON(ctx, http.MethodGet, w.wsPath("/branches"), nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Branches, nil
}

func (w *Workspace) DeleteBranch(ctx context.Context, branch string) (*DeleteResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	if err := validateIdentifier("branch", branch, true); err != nil {
		return nil, err
	}
	parts := strings.Split(branch, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	var out DeleteResponse
	if err := w.client.doJSON(ctx, http.MethodDelete, w.wsPath("/branches/"+strings.Join(parts, "/")), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (w *Workspace) Log(ctx context.Context, limit int) ([]CommitSummary, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	q := url.Values{"branch": {w.Branch}}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var resp struct {
		Commits []CommitSummary `json:"commits"`
	}
	if err := w.client.doJSON(ctx, http.MethodGet, w.wsPath("/log"), q, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Commits, nil
}

func (w *Workspace) List(ctx context.Context, dir string, recursive bool) ([]string, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	q := url.Values{
		"dir":       {dir},
		"branch":    {w.Branch},
		"recursive": {strconv.FormatBool(recursive)},
	}
	var files []string
	if err := w.client.doJSON(ctx, http.MethodGet, w.wsPath("/list"), q, nil, &files); err != nil {
		return nil, err
	}
	return files, nil
}

func (w *Workspace) Glob(ctx context.Context, pattern string) ([]string, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	q := url.Values{"pattern": {pattern}, "branch": {w.Branch}}
	var resp struct {
		Matches []string `json:"matches"`
	}
	if err := w.client.doJSON(ctx, http.MethodGet, w.wsPath("/glob"), q, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Matches, nil
}

func (w *Workspace) Read(ctx context.Context, path, at string) (*ReadFileResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	q := url.Values{"path": {path}}
	if at != "" {
		q.Set("at", at)
	} else {
		q.Set("branch", w.Branch)
	}
	var out ReadFileResponse
	if err := w.client.doJSON(ctx, http.MethodGet, w.wsPath("/file"), q, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (w *Workspace) ReadBytes(ctx context.Context, path, at string) ([]byte, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	q := url.Values{"path": {path}}
	if at != "" {
		q.Set("at", at)
	} else {
		q.Set("branch", w.Branch)
	}
	resp, err := w.client.doRaw(ctx, http.MethodGet, w.wsPath("/fs/read"), q, nil, "", "application/octet-stream", nil)
	if err != nil {
		return nil, err
	}
	defer drainAndClose(resp.Body)
	return io.ReadAll(resp.Body)
}

func (w *Workspace) Write(ctx context.Context, path, content, message string, executable bool) (*CommitWriteResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	body := map[string]any{
		"path":       path,
		"content":    content,
		"branch":     w.Branch,
		"executable": executable,
	}
	if message != "" {
		body["message"] = message
	}
	var out CommitWriteResponse
	if err := w.client.doJSON(ctx, http.MethodPut, w.wsPath("/file"), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (w *Workspace) WriteBytes(ctx context.Context, path string, data []byte, executable bool, message string) (*FsWriteResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	q := url.Values{
		"path":       {path},
		"branch":     {w.Branch},
		"executable": {strconv.FormatBool(executable)},
	}
	if message != "" {
		q.Set("message", message)
	}
	resp, err := w.client.doRaw(ctx, http.MethodPut, w.wsPath("/fs/blob"), q, bytes.NewReader(data), "application/octet-stream", "application/json", nil)
	if err != nil {
		return nil, err
	}
	defer drainAndClose(resp.Body)
	var out FsWriteResponse
	if err := decodeJSONReader(resp.Body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (w *Workspace) Edit(ctx context.Context, path string, edits []TextEdit, message string) (*CommitWriteResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	body := map[string]any{
		"path":   path,
		"edits":  edits,
		"branch": w.Branch,
	}
	if message != "" {
		body["message"] = message
	}
	var out CommitWriteResponse
	if err := w.client.doJSON(ctx, http.MethodPost, w.wsPath("/edit"), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (w *Workspace) Grep(ctx context.Context, opts GrepOptions) ([]GrepMatch, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	if opts.Branch == "" && opts.At == "" {
		opts.Branch = w.Branch
	}
	var resp struct {
		Matches []GrepMatch `json:"matches"`
	}
	if err := w.client.doJSON(ctx, http.MethodPost, w.wsPath("/grep"), nil, opts, &resp); err != nil {
		return nil, err
	}
	return resp.Matches, nil
}

func (w *Workspace) Stat(ctx context.Context, path string) (map[string]any, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	q := url.Values{"path": {path}, "branch": {w.Branch}}
	var out map[string]any
	if err := w.client.doJSON(ctx, http.MethodGet, w.wsPath("/fs/stat"), q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListDir returns direct children of a directory (`GET /workspaces/{ws}/fs/listdir`).
func (w *Workspace) ListDir(ctx context.Context, path, at string) ([]FsListEntry, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	q := url.Values{"path": {path}}
	if at != "" {
		q.Set("at", at)
	} else {
		q.Set("branch", w.Branch)
	}
	var resp struct {
		Entries []FsListEntry `json:"entries"`
	}
	if err := w.client.doJSON(ctx, http.MethodGet, w.wsPath("/fs/listdir"), q, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Entries, nil
}

func (w *Workspace) Mkdir(ctx context.Context, path string, recursive bool) error {
	if err := w.validateSelf(); err != nil {
		return err
	}
	body := map[string]any{"path": path, "branch": w.Branch, "recursive": recursive}
	return w.client.doJSON(ctx, http.MethodPost, w.wsPath("/fs/mkdir"), nil, body, nil)
}

func (w *Workspace) Rename(ctx context.Context, source, destination string) error {
	if err := w.validateSelf(); err != nil {
		return err
	}
	body := map[string]any{"source": source, "destination": destination, "branch": w.Branch}
	return w.client.doJSON(ctx, http.MethodPost, w.wsPath("/fs/rename"), nil, body, nil)
}

func (w *Workspace) Remove(ctx context.Context, path string, recursive, force bool) error {
	if err := w.validateSelf(); err != nil {
		return err
	}
	body := map[string]any{"path": path, "branch": w.Branch, "recursive": recursive, "force": force}
	return w.client.doJSON(ctx, http.MethodPost, w.wsPath("/fs/remove"), nil, body, nil)
}

func (w *Workspace) Batch(ctx context.Context, ops []BatchOp, message string) (*FsBatchResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	body := map[string]any{"branch": w.Branch, "ops": ops}
	if message != "" {
		body["message"] = message
	}
	var out FsBatchResponse
	if err := w.client.doJSON(ctx, http.MethodPost, w.wsPath("/fs/batch"), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (w *Workspace) Diff(ctx context.Context, fromVersion, toVersion string) (string, error) {
	if err := w.validateSelf(); err != nil {
		return "", err
	}
	q := url.Values{"from": {fromVersion}, "to": {toVersion}}
	var resp struct {
		UnifiedDiff string `json:"unified_diff"`
	}
	if err := w.client.doJSON(ctx, http.MethodGet, w.wsPath("/diff"), q, nil, &resp); err != nil {
		return "", err
	}
	return resp.UnifiedDiff, nil
}

func (w *Workspace) Patch(ctx context.Context, fromVersion, toVersion string) (string, error) {
	if err := w.validateSelf(); err != nil {
		return "", err
	}
	q := url.Values{"from": {fromVersion}, "to": {toVersion}}
	resp, err := w.client.doRaw(ctx, http.MethodGet, w.wsPath("/patch"), q, nil, "", "text/x-diff, text/plain", nil)
	if err != nil {
		return "", err
	}
	defer drainAndClose(resp.Body)
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (w *Workspace) ForkBranch(ctx context.Context, newBranch, asOf string) (*Workspace, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	if err := validateIdentifier("new_branch", newBranch, true); err != nil {
		return nil, err
	}
	version := asOf
	if version == "" {
		h, err := w.Head(ctx)
		if err != nil {
			return nil, err
		}
		version = h.Head
	}
	body := map[string]any{"branch": w.Branch, "as_of": version, "new_branch": newBranch}
	if err := w.client.doJSON(ctx, http.MethodPost, w.wsPath("/fork"), nil, body, nil); err != nil {
		return nil, err
	}
	return w.client.Workspace(w.WorkspaceID, newBranch), nil
}

func (w *Workspace) ForkWorkspace(ctx context.Context, dstWorkspaceID, asOf string) (*Workspace, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	if dstWorkspaceID != "" {
		if err := validateIdentifier("dst_workspace_id", dstWorkspaceID, false); err != nil {
			return nil, err
		}
	}
	version := asOf
	if version == "" {
		h, err := w.Head(ctx)
		if err != nil {
			return nil, err
		}
		version = h.Head
	}
	body := map[string]any{"branch": w.Branch, "as_of": version}
	if dstWorkspaceID != "" {
		body["dst_workspace_id"] = dstWorkspaceID
	}
	var resp struct {
		WorkspaceID string `json:"workspace_id"`
	}
	if err := w.client.doJSON(ctx, http.MethodPost, w.wsPath("/fork"), nil, body, &resp); err != nil {
		return nil, err
	}
	return w.client.Workspace(resp.WorkspaceID, "main"), nil
}

// Merge performs a three-way merge of theirs into this branch.
// Pass an empty base ("") to let the server auto-compute the lowest common ancestor.
func (w *Workspace) Merge(ctx context.Context, base, theirs string) (*MergeResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	if err := validateIdentifier("theirs", theirs, true); err != nil {
		return nil, err
	}
	body := MergeRequest{Base: base, Ours: w.Branch, Theirs: theirs}
	var out MergeResponse
	if err := w.client.doJSON(ctx, http.MethodPost, w.wsPath("/merge"), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// MergeAuto merges theirs into this branch with server-computed LCA (omitting base).
func (w *Workspace) MergeAuto(ctx context.Context, theirs string) (*MergeResponse, error) {
	return w.Merge(ctx, "", theirs)
}

// Fanout atomically creates count O(1) branches (`{prefix}-1`..`{prefix}-{count}`).
// When sourceBranch is empty, this workspace's branch is used.
func (w *Workspace) Fanout(ctx context.Context, count int, prefix, sourceBranch, asOf string) (*FanoutBranchesResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	if count < 1 {
		return nil, errors.New("kelson: count must be >= 1")
	}
	if err := validateIdentifier("prefix", prefix, true); err != nil {
		return nil, err
	}
	src := sourceBranch
	if src == "" {
		src = w.Branch
	} else if err := validateIdentifier("source_branch", src, true); err != nil {
		return nil, err
	}
	body := map[string]any{
		"source_branch": src,
		"count":         count,
		"prefix":        prefix,
	}
	if asOf != "" {
		body["as_of"] = asOf
	}
	var out FanoutBranchesResponse
	if err := w.client.doJSON(ctx, http.MethodPost, w.wsPath("/fanout"), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Compare compares head against base (defaults to this workspace's branch when base is empty).
func (w *Workspace) Compare(ctx context.Context, head, base string) (*CompareBranchesResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	if err := validateIdentifier("head", head, true); err != nil {
		return nil, err
	}
	baseBranch := base
	if baseBranch == "" {
		baseBranch = w.Branch
	} else if err := validateIdentifier("base", baseBranch, true); err != nil {
		return nil, err
	}
	q := url.Values{"base": {baseBranch}, "head": {head}}
	var out CompareBranchesResponse
	if err := w.client.doJSON(ctx, http.MethodGet, w.wsPath("/compare"), q, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetPolicy fetches the effective per-workspace SubtreePolicy (`GET /workspaces/{ws}/policy`).
func (w *Workspace) GetPolicy(ctx context.Context) (*WorkspacePolicyResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	var out WorkspacePolicyResponse
	if err := w.client.doJSON(ctx, http.MethodGet, w.wsPath("/policy"), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetPolicy updates per-workspace scratch subtree prefixes (`PATCH /workspaces/{ws}/policy`).
func (w *Workspace) SetPolicy(ctx context.Context, scratchPrefixes []string) (*WorkspacePolicyResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	prefixes := scratchPrefixes
	if prefixes == nil {
		prefixes = []string{}
	}
	body := map[string]any{"scratch_prefixes": prefixes}
	var out WorkspacePolicyResponse
	if err := w.client.doJSON(ctx, http.MethodPatch, w.wsPath("/policy"), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Rollback atomically resets this workspace's branch head to targetCommit.
func (w *Workspace) Rollback(ctx context.Context, targetCommit, expectedHead string) (*WorkspaceRollbackResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	return w.client.Rollback(ctx, w.WorkspaceID, targetCommit, w.Branch, expectedHead)
}

func (w *Workspace) ImportArchive(ctx context.Context, tarBytes []byte, message string) (*ArchiveImportResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	q := url.Values{"branch": {w.Branch}}
	if message != "" {
		q.Set("message", message)
	}
	timeout := w.client.effectiveTimeout(120 * time.Second)
	resp, err := w.client.doRawWithTimeout(ctx, timeout, http.MethodPost, w.wsPath("/import"), q, bytes.NewReader(tarBytes), "application/octet-stream", "application/json", nil)
	if err != nil {
		return nil, err
	}
	defer drainAndClose(resp.Body)
	var out ArchiveImportResponse
	if err := decodeJSONReader(resp.Body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (w *Workspace) ExportArchive(ctx context.Context, format, at string) ([]byte, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	if format == "" {
		format = "tar.gz"
	}
	q := url.Values{"format": {format}}
	if at != "" {
		q.Set("at", at)
	} else {
		q.Set("branch", w.Branch)
	}
	timeout := w.client.effectiveTimeout(120 * time.Second)
	resp, err := w.client.doRawWithTimeout(ctx, timeout, http.MethodGet, w.wsPath("/export"), q, nil, "", "application/gzip, application/x-tar, application/octet-stream", nil)
	if err != nil {
		return nil, err
	}
	defer drainAndClose(resp.Body)
	return io.ReadAll(resp.Body)
}

func (w *Workspace) buildExecBody(opts ExecOptions) (map[string]any, time.Duration, error) {
	if err := w.validateSelf(); err != nil {
		return nil, 0, err
	}
	if opts.Command == "" && len(opts.Argv) == 0 {
		return nil, 0, errors.New("kelson: either Command or Argv must be provided")
	}
	inheritEnv := false
	if opts.InheritEnv != nil {
		inheritEnv = *opts.InheritEnv
	}
	commit := true
	if opts.Commit != nil {
		commit = *opts.Commit
	}
	body := map[string]any{
		"workspace_id": w.WorkspaceID,
		"branch":       w.Branch,
		"inherit_env":  inheritEnv,
		"commit":       commit,
		"approved":     opts.Approved,
	}
	if len(opts.Argv) > 0 {
		body["argv"] = opts.Argv
	} else {
		body["command"] = opts.Command
	}
	if opts.Cwd != "" {
		body["cwd"] = opts.Cwd
	}
	if len(opts.Env) > 0 {
		body["env"] = opts.Env
	}
	minTimeout := 135 * time.Second
	if opts.TimeoutMs > 0 {
		body["timeout_ms"] = opts.TimeoutMs
		cmdTimeout := time.Duration(opts.TimeoutMs)*time.Millisecond + 15*time.Second
		if cmdTimeout > minTimeout {
			minTimeout = cmdTimeout
		}
	}
	timeout := w.client.effectiveTimeout(minTimeout)
	if opts.WarmLeaseMs != nil {
		body["warm_lease_ms"] = *opts.WarmLeaseMs
	}
	if opts.Image != "" {
		body["image"] = opts.Image
	}
	if opts.Vcpu > 0 {
		body["vcpu"] = opts.Vcpu
	}
	if opts.MemoryMib > 0 {
		body["memory_mib"] = opts.MemoryMib
	}
	if opts.Network != "" {
		body["network"] = opts.Network
	}
	if len(opts.AllowedHosts) > 0 {
		body["allowed_hosts"] = opts.AllowedHosts
	}
	if opts.SpecHint != "" {
		body["spec_hint"] = opts.SpecHint
	}
	if opts.GpuCount > 0 {
		body["gpu_count"] = opts.GpuCount
	}
	if opts.ShmSizeMib > 0 {
		body["shm_size_mib"] = opts.ShmSizeMib
	}
	if len(opts.CacheMounts) > 0 {
		body["cache_mounts"] = opts.CacheMounts
	}
	return body, timeout, nil
}

func (w *Workspace) Exec(ctx context.Context, opts ExecOptions) (*ExecResult, error) {
	body, timeout, err := w.buildExecBody(opts)
	if err != nil {
		return nil, err
	}
	var raw struct {
		ExecResult
		Chunks []ExecChunk `json:"chunks"`
	}
	if err := w.client.doJSONWithTimeout(ctx, timeout, http.MethodPost, "/compute/exec", nil, body, &raw); err != nil {
		return nil, err
	}
	var outBuf, errBuf bytes.Buffer
	for _, ch := range raw.Chunks {
		b, err := base64.StdEncoding.DecodeString(ch.DataB64)
		if err != nil {
			continue
		}
		if ch.Stream == "stderr" {
			errBuf.Write(b)
		} else {
			outBuf.Write(b)
		}
	}
	res := raw.ExecResult
	res.Stdout = outBuf.String()
	res.Stderr = errBuf.String()
	return &res, nil
}

// ExecStream streams SSE frames (`start`, `stdout`, `stderr`, `exit`) from `/compute/exec/stream`.
func (w *Workspace) ExecStream(ctx context.Context, opts ExecOptions) (*SSEStream, error) {
	body, _, err := w.buildExecBody(opts)
	if err != nil {
		return nil, err
	}
	encoded, err := jsonMarshal(body)
	if err != nil {
		return nil, err
	}
	sseClient := *w.client.httpClient
	sseClient.Timeout = 0
	reqClient := *w.client
	reqClient.httpClient = &sseClient
	resp, err := reqClient.doRaw(ctx, http.MethodPost, "/compute/exec/stream", nil, bytes.NewReader(encoded), "application/json", "text/event-stream", nil)
	if err != nil {
		return nil, err
	}
	return newSSEStream(resp), nil
}

// Attach opens a manual compute attachment for this workspace/branch (`POST /compute/attach`).
func (w *Workspace) Attach(ctx context.Context, opts ComputeAttachOptions) (*ComputeAttachResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	if opts.Branch == "" {
		opts.Branch = w.Branch
	}
	return w.client.Attach(ctx, w.WorkspaceID, opts)
}

// Release tears down a manual compute attachment (`POST /compute/release`).
func (w *Workspace) Release(ctx context.Context, attachmentID string) (*ComputeReleaseResponse, error) {
	return w.client.Release(ctx, attachmentID)
}

// RunStaged executes a command via `POST /compute/run` for staged inspection/commit/discard.
func (w *Workspace) RunStaged(ctx context.Context, opts ComputeRunOptions) (*ComputeRunResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.Cmd) == "" {
		return nil, errors.New("kelson: Cmd must be provided")
	}
	commit := false
	if opts.Commit != nil {
		commit = *opts.Commit
	}
	body := map[string]any{
		"workspace_id": w.WorkspaceID,
		"branch":       w.Branch,
		"cmd":          opts.Cmd,
		"commit":       commit,
		"approved":     opts.Approved,
	}
	if opts.KeepStaged != nil {
		body["keep_staged"] = *opts.KeepStaged
	}
	if opts.GpuType != "" {
		body["gpu_type"] = opts.GpuType
	}
	if opts.GpuCount > 0 {
		body["gpu_count"] = opts.GpuCount
	}
	if opts.ShmSizeMib > 0 {
		body["shm_size_mib"] = opts.ShmSizeMib
	}
	if len(opts.CacheMounts) > 0 {
		body["cache_mounts"] = opts.CacheMounts
	}
	if opts.AttachmentID != "" {
		body["attachment_id"] = opts.AttachmentID
	}
	if opts.Image != "" {
		body["image"] = opts.Image
	}
	if opts.Network != "" {
		body["network"] = opts.Network
	}
	if len(opts.AllowedHosts) > 0 {
		body["allowed_hosts"] = opts.AllowedHosts
	}
	timeout := w.client.effectiveTimeout(135 * time.Second)
	var out ComputeRunResponse
	if err := w.client.doJSONWithTimeout(ctx, timeout, http.MethodPost, "/compute/run", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StartProcess starts a managed background process in this workspace.
func (w *Workspace) StartProcess(ctx context.Context, opts StartProcessOptions) (*ProcessSummary, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	if opts.Command == "" && len(opts.Argv) == 0 {
		return nil, errors.New("kelson: either Command or Argv must be provided")
	}
	inheritEnv := false
	if opts.InheritEnv != nil {
		inheritEnv = *opts.InheritEnv
	}
	body := map[string]any{
		"workspace_id": w.WorkspaceID,
		"branch":       w.Branch,
		"inherit_env":  inheritEnv,
	}
	if len(opts.Argv) > 0 {
		body["argv"] = opts.Argv
	} else {
		body["command"] = opts.Command
	}
	if opts.Cwd != "" {
		body["cwd"] = opts.Cwd
	}
	if len(opts.Env) > 0 {
		body["env"] = opts.Env
	}
	if len(opts.ExposePorts) > 0 {
		body["expose_ports"] = opts.ExposePorts
	}
	if opts.Network != "" {
		body["network"] = opts.Network
	}
	if len(opts.AllowedHosts) > 0 {
		body["allowed_hosts"] = opts.AllowedHosts
	}
	if opts.SpecHint != "" {
		body["spec_hint"] = opts.SpecHint
	}
	if opts.Image != "" {
		body["image"] = opts.Image
	}
	if opts.Vcpu > 0 {
		body["vcpu"] = opts.Vcpu
	}
	if opts.MemoryMib > 0 {
		body["memory_mib"] = opts.MemoryMib
	}
	if opts.GpuType != "" {
		body["gpu_type"] = opts.GpuType
	}
	if opts.GpuCount > 0 {
		body["gpu_count"] = opts.GpuCount
	}
	if opts.ShmSizeMib > 0 {
		body["shm_size_mib"] = opts.ShmSizeMib
	}
	if opts.Approved {
		body["approved"] = true
	}
	var out ProcessSummary
	if err := w.client.doJSON(ctx, http.MethodPost, "/compute/processes", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreatePtyTicket issues a single-use PTY ticket scoped to this workspace and branch.
func (w *Workspace) CreatePtyTicket(ctx context.Context) (*PtyTicketResponse, error) {
	if err := w.validateSelf(); err != nil {
		return nil, err
	}
	return w.client.CreatePtyTicketFor(ctx, w.WorkspaceID, w.Branch)
}

// PtyWSURL builds the WebSocket URL for `/compute/pty` targeting this workspace.
func (w *Workspace) PtyWSURL(cols, rows uint16, shell string, commit bool) (string, error) {
	if err := w.validateSelf(); err != nil {
		return "", err
	}
	base := w.client.baseURL
	var wsBase string
	switch {
	case strings.HasPrefix(base, "https://"):
		wsBase = "wss://" + strings.TrimPrefix(base, "https://")
	case strings.HasPrefix(base, "http://"):
		wsBase = "ws://" + strings.TrimPrefix(base, "http://")
	case strings.HasPrefix(base, "ws://"), strings.HasPrefix(base, "wss://"):
		wsBase = base
	default:
		return "", errors.New("kelson: unsupported base URL scheme: " + base)
	}
	q := url.Values{
		"workspace_id": {w.WorkspaceID},
		"branch":       {w.Branch},
		"cols":         {strconv.Itoa(int(cols))},
		"rows":         {strconv.Itoa(int(rows))},
		"commit":       {strconv.FormatBool(commit)},
	}
	if shell != "" {
		q.Set("shell", shell)
	}
	return wsBase + "/compute/pty?" + q.Encode(), nil
}

func jsonMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}
