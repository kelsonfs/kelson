package kelson

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const defaultBaseURL = "http://127.0.0.1:8080"

// Option configures a Kelson Client.
type Option func(*Client)

// WithAPIKey sets the Bearer token sent on all authenticated endpoints.
// Passing an empty string explicitly clears any KELSON_API_KEY discovered from the environment.
func WithAPIKey(key string) Option {
	return func(c *Client) {
		c.apiKey = strings.TrimSpace(key)
		c.hasAPIKey = true
	}
}

func noRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// WithHTTPClient replaces the underlying *http.Client (cloned so options never mutate caller state).
// When hc.CheckRedirect is nil, redirects are disabled by default on the clone to prevent leaking
// Authorization headers across redirects; an explicit CheckRedirect callback is preserved.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			cloned := *hc
			if cloned.CheckRedirect == nil {
				cloned.CheckRedirect = noRedirect
			}
			c.httpClient = &cloned
		}
	}
}

// WithTimeout configures the default request timeout without mutating any caller-supplied *http.Client.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		c.timeout = d
		c.hasTimeout = true
	}
}

// Client talks to a running `kelson serve` HTTP server.
type Client struct {
	baseURL    string
	apiKey     string
	hasAPIKey  bool
	httpClient *http.Client
	timeout    time.Duration
	hasTimeout bool
}

// NewClient creates a new Kelson Client targeting baseURL.
// When baseURL is empty, KELSON_URL is read from the environment (fallback http://127.0.0.1:8080).
// Unless WithAPIKey is supplied, KELSON_API_KEY is auto-discovered from the environment.
func NewClient(baseURL string, opts ...Option) *Client {
	resolvedURL := strings.TrimSpace(baseURL)
	if resolvedURL == "" {
		resolvedURL = strings.TrimSpace(os.Getenv("KELSON_URL"))
	}
	if resolvedURL == "" {
		resolvedURL = defaultBaseURL
	}
	c := &Client{
		baseURL: strings.TrimRight(resolvedURL, "/"),
		httpClient: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: noRedirect,
		},
	}
	for _, opt := range opts {
		opt(c)
	}
	if !c.hasAPIKey {
		if envKey := strings.TrimSpace(os.Getenv("KELSON_API_KEY")); envKey != "" {
			c.apiKey = envKey
		}
	}
	if c.httpClient.CheckRedirect == nil || c.hasTimeout {
		cloned := *c.httpClient
		if cloned.CheckRedirect == nil {
			cloned.CheckRedirect = noRedirect
		}
		if c.hasTimeout {
			cloned.Timeout = c.timeout
		}
		c.httpClient = &cloned
	}
	return c
}

// NewClientFromEnv creates a Kelson Client configured from KELSON_URL and KELSON_API_KEY.
func NewClientFromEnv(opts ...Option) *Client {
	return NewClient("", opts...)
}

// BaseURL returns the normalized base URL configured on the client.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// APIKey returns the Bearer token configured on the client (empty if unauthenticated).
func (c *Client) APIKey() string {
	return c.apiKey
}

// validateIdentifier rejects unsafe workspace IDs, branch names, and resource IDs before URL building.
func validateIdentifier(field, raw string, allowSlash bool) error {
	if raw == "" {
		return fmt.Errorf("kelson: %s cannot be empty", field)
	}
	if raw == "." || raw == ".." {
		return fmt.Errorf("kelson: %s cannot be '.' or '..'", field)
	}
	for _, r := range raw {
		if r == 0 || r == '\\' || r < 0x20 || r == 0x7f {
			return fmt.Errorf("kelson: %s contains forbidden characters", field)
		}
	}
	if strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, "/") {
		return fmt.Errorf("kelson: %s cannot start or end with '/'", field)
	}
	if allowSlash {
		for _, seg := range strings.Split(raw, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return fmt.Errorf("kelson: %s contains an invalid path segment", field)
			}
		}
	} else if strings.Contains(raw, "/") {
		return fmt.Errorf("kelson: %s cannot contain '/'", field)
	}
	return nil
}

func (c *Client) clientWithTimeout(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		return c.httpClient
	}
	cloned := *c.httpClient
	cloned.Timeout = timeout
	return &cloned
}

// effectiveTimeout returns 0 whenever the client's HTTP timeout is explicitly disabled
// (via WithTimeout(0) or WithHTTPClient(&http.Client{Timeout: 0})); otherwise it returns
// max(c.httpClient.Timeout, minTimeout).
func (c *Client) effectiveTimeout(minTimeout time.Duration) time.Duration {
	if c.httpClient.Timeout == 0 {
		return 0
	}
	if c.httpClient.Timeout > minTimeout {
		return c.httpClient.Timeout
	}
	return minTimeout
}

func (c *Client) buildURL(path string, query url.Values) string {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	return u
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, body)
	_ = body.Close()
}

func (c *Client) doRaw(
	ctx context.Context,
	method string,
	path string,
	query url.Values,
	body io.Reader,
	contentType string,
	accept string,
	extraHeaders map[string]string,
) (*http.Response, error) {
	return c.doRawWithTimeout(ctx, 0, method, path, query, body, contentType, accept, extraHeaders)
}

func (c *Client) doRawWithTimeout(
	ctx context.Context,
	timeout time.Duration,
	method string,
	path string,
	query url.Values,
	body io.Reader,
	contentType string,
	accept string,
	extraHeaders map[string]string,
) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.buildURL(path, query), body)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := c.clientWithTimeout(timeout).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer drainAndClose(resp.Body)
		raw, _ := io.ReadAll(resp.Body)
		msg := strings.TrimSpace(string(raw))
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		apiErr := &APIError{
			StatusCode: resp.StatusCode,
			Code:       "http_error",
			Message:    msg,
		}
		var parsed struct {
			Code  string `json:"code"`
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &parsed) == nil {
			if parsed.Code != "" {
				apiErr.Code = parsed.Code
			}
			if parsed.Error != "" {
				apiErr.Message = parsed.Error
			}
		}
		return nil, apiErr
	}
	return resp, nil
}

func (c *Client) doJSON(
	ctx context.Context,
	method string,
	path string,
	query url.Values,
	reqBody any,
	out any,
) error {
	return c.doJSONWithTimeout(ctx, 0, method, path, query, reqBody, out)
}

func (c *Client) doJSONWithTimeout(
	ctx context.Context,
	timeout time.Duration,
	method string,
	path string,
	query url.Values,
	reqBody any,
	out any,
) error {
	var body io.Reader
	ct := ""
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(encoded)
		ct = "application/json"
	}
	resp, err := c.doRawWithTimeout(ctx, timeout, method, path, query, body, ct, "application/json", nil)
	if err != nil {
		return err
	}
	defer drainAndClose(resp.Body)
	if out == nil {
		return nil
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func (c *Client) Health(ctx context.Context) (*HealthResponse, error) {
	var out HealthResponse
	if err := c.doJSON(ctx, http.MethodGet, "/health", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Metrics(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/metrics", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Stats returns storage and workspace statistics (`GET /stats`).
func (c *Client) Stats(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/stats", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) OpenAPI(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/openapi.json", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) ListWorkspaces(ctx context.Context) ([]WorkspaceSummary, error) {
	var resp struct {
		Workspaces []WorkspaceSummary `json:"workspaces"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/workspaces", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Workspaces, nil
}

func (c *Client) CreateWorkspace(ctx context.Context, workspaceID string) (*Workspace, error) {
	body := map[string]any{}
	if workspaceID != "" {
		if err := validateIdentifier("workspace_id", workspaceID, false); err != nil {
			return nil, err
		}
		body["workspace_id"] = workspaceID
	}
	var resp struct {
		WorkspaceID string `json:"workspace_id"`
		Branch      string `json:"branch"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/workspaces", nil, body, &resp); err != nil {
		return nil, err
	}
	br := resp.Branch
	if br == "" {
		br = "main"
	}
	return c.Workspace(resp.WorkspaceID, br), nil
}

func (c *Client) DeleteWorkspace(ctx context.Context, workspaceID string) (*DeleteResponse, error) {
	if err := validateIdentifier("workspace_id", workspaceID, false); err != nil {
		return nil, err
	}
	var out DeleteResponse
	path := fmt.Sprintf("/workspaces/%s", url.PathEscape(workspaceID))
	if err := c.doJSON(ctx, http.MethodDelete, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Workspace(workspaceID, branch string) *Workspace {
	if branch == "" {
		branch = "main"
	}
	return &Workspace{
		client:      c,
		WorkspaceID: workspaceID,
		Branch:      branch,
	}
}

func (c *Client) ListSessions(ctx context.Context, limit int) ([]SessionSummary, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var resp struct {
		Sessions []SessionSummary `json:"sessions"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/sessions", q, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Sessions, nil
}

func (c *Client) ListAudit(ctx context.Context, limit int) ([]AuditRecord, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var resp struct {
		Records []AuditRecord `json:"records"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/audit", q, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Records, nil
}

// AuditVerify verifies the server's append-only BLAKE3 audit hash chain (`GET /audit/verify`).
func (c *Client) AuditVerify(ctx context.Context) (*AuditVerifyResponse, error) {
	var out AuditVerifyResponse
	if err := c.doJSON(ctx, http.MethodGet, "/audit/verify", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListLeases lists active warm compute leases and manual attachments (`GET /compute/leases`).
func (c *Client) ListLeases(ctx context.Context) (*ComputeLeasesResponse, error) {
	var out ComputeLeasesResponse
	if err := c.doJSON(ctx, http.MethodGet, "/compute/leases", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// EvictLease evicts warm compute leases for a workspace (and optional branch).
func (c *Client) EvictLease(ctx context.Context, workspaceID, branch string) (int, error) {
	if err := validateIdentifier("workspace_id", workspaceID, false); err != nil {
		return 0, err
	}
	q := url.Values{}
	if branch != "" {
		if err := validateIdentifier("branch", branch, true); err != nil {
			return 0, err
		}
		q.Set("branch", branch)
	}
	path := fmt.Sprintf("/compute/leases/%s", url.PathEscape(workspaceID))
	var resp struct {
		Evicted int `json:"evicted"`
	}
	if err := c.doJSON(ctx, http.MethodDelete, path, q, nil, &resp); err != nil {
		return 0, err
	}
	return resp.Evicted, nil
}

func (c *Client) ListProcesses(ctx context.Context, workspaceID string) ([]ProcessSummary, error) {
	q := url.Values{}
	if workspaceID != "" {
		if err := validateIdentifier("workspace_id", workspaceID, false); err != nil {
			return nil, err
		}
		q.Set("workspace_id", workspaceID)
	}
	var resp struct {
		Processes []ProcessSummary `json:"processes"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/compute/processes", q, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Processes, nil
}

func (c *Client) ProcessLogs(ctx context.Context, procID string) (*ProcessLogsResponse, error) {
	if err := validateIdentifier("proc_id", procID, false); err != nil {
		return nil, err
	}
	var out ProcessLogsResponse
	path := fmt.Sprintf("/compute/processes/%s/logs", url.PathEscape(procID))
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) FollowProcessLogs(ctx context.Context, procID string) (*SSEStream, error) {
	if err := validateIdentifier("proc_id", procID, false); err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/compute/processes/%s/logs", url.PathEscape(procID))
	q := url.Values{"follow": {"true"}}
	sseClient := *c.httpClient
	sseClient.Timeout = 0
	reqClient := *c
	reqClient.httpClient = &sseClient
	resp, err := reqClient.doRaw(ctx, http.MethodGet, path, q, nil, "", "text/event-stream", nil)
	if err != nil {
		return nil, err
	}
	return newSSEStream(resp), nil
}

func (c *Client) StopProcess(ctx context.Context, procID string, commit bool) (*StopProcessResponse, error) {
	if err := validateIdentifier("proc_id", procID, false); err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/compute/processes/%s", url.PathEscape(procID))
	q := url.Values{"commit": {strconv.FormatBool(commit)}}
	var out StopProcessResponse
	if err := c.doJSON(ctx, http.MethodDelete, path, q, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) CreatePreviewSession(ctx context.Context, procID string, port uint16) (*PreviewSessionResponse, error) {
	if err := validateIdentifier("proc_id", procID, false); err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/compute/processes/%s/preview-session", url.PathEscape(procID))
	var out PreviewSessionResponse
	if err := c.doJSON(ctx, http.MethodPost, path, nil, map[string]any{"port": port}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreatePtyTicketFor issues a single-use WebSocket ticket for `/compute/pty`,
// optionally scoped to `(workspaceID, branch)` for least-privilege access and multi-node routing.
func (c *Client) CreatePtyTicketFor(ctx context.Context, workspaceID, branch string) (*PtyTicketResponse, error) {
	body := map[string]any{}
	if ws := strings.TrimSpace(workspaceID); ws != "" {
		if err := validateIdentifier("workspace_id", ws, false); err != nil {
			return nil, err
		}
		body["workspace_id"] = ws
	}
	if br := strings.TrimSpace(branch); br != "" {
		if err := validateIdentifier("branch", br, true); err != nil {
			return nil, err
		}
		body["branch"] = br
	}
	var out PtyTicketResponse
	if err := c.doJSON(ctx, http.MethodPost, "/compute/pty/ticket", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) CreatePtyTicket(ctx context.Context) (*PtyTicketResponse, error) {
	return c.CreatePtyTicketFor(ctx, "", "")
}

// Rollback atomically resets a branch head to targetCommit (`POST /workspaces/{ws}/rollback`).
func (c *Client) Rollback(ctx context.Context, workspaceID, targetCommit, branch, expectedHead string) (*WorkspaceRollbackResponse, error) {
	if err := validateIdentifier("workspace_id", workspaceID, false); err != nil {
		return nil, err
	}
	if strings.TrimSpace(targetCommit) == "" {
		return nil, fmt.Errorf("kelson: target_commit cannot be empty")
	}
	body := map[string]any{
		"target_commit": targetCommit,
	}
	if branch != "" {
		if err := validateIdentifier("branch", branch, true); err != nil {
			return nil, err
		}
		body["branch"] = branch
	}
	if expectedHead != "" {
		body["expected_head"] = expectedHead
	}
	path := fmt.Sprintf("/workspaces/%s/rollback", url.PathEscape(workspaceID))
	var out WorkspaceRollbackResponse
	if err := c.doJSON(ctx, http.MethodPost, path, nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Attach opens a manual compute attachment (`POST /compute/attach`).
func (c *Client) Attach(ctx context.Context, workspaceID string, opts ComputeAttachOptions) (*ComputeAttachResponse, error) {
	if err := validateIdentifier("workspace_id", workspaceID, false); err != nil {
		return nil, err
	}
	branch := opts.Branch
	if branch == "" {
		branch = "main"
	}
	if err := validateIdentifier("branch", branch, true); err != nil {
		return nil, err
	}
	body := map[string]any{
		"workspace_id": workspaceID,
		"branch":       branch,
		"approved":     opts.Approved,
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
	timeout := c.effectiveTimeout(135 * time.Second)
	var out ComputeAttachResponse
	if err := c.doJSONWithTimeout(ctx, timeout, http.MethodPost, "/compute/attach", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Release tears down a manual compute attachment (`POST /compute/release`).
func (c *Client) Release(ctx context.Context, attachmentID string) (*ComputeReleaseResponse, error) {
	if err := validateIdentifier("attachment_id", attachmentID, false); err != nil {
		return nil, err
	}
	var out ComputeReleaseResponse
	if err := c.doJSON(ctx, http.MethodPost, "/compute/release", nil, map[string]any{"attachment_id": attachmentID}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StagedDiff inspects staged changes and unified diff (`GET /compute/staged/{att_id}`).
func (c *Client) StagedDiff(ctx context.Context, attachmentID string) (*StagedReportResponse, error) {
	if err := validateIdentifier("attachment_id", attachmentID, false); err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/compute/staged/%s", url.PathEscape(attachmentID))
	var out StagedReportResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StagedCommit commits staged changes for an attachment (`POST /compute/staged/{att_id}/commit`).
func (c *Client) StagedCommit(ctx context.Context, attachmentID, message string) (map[string]any, error) {
	if err := validateIdentifier("attachment_id", attachmentID, false); err != nil {
		return nil, err
	}
	body := map[string]any{}
	if message != "" {
		body["message"] = message
	}
	path := fmt.Sprintf("/compute/staged/%s/commit", url.PathEscape(attachmentID))
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodPost, path, nil, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// StagedDiscard discards staged changes for an attachment (`POST /compute/staged/{att_id}/discard`).
func (c *Client) StagedDiscard(ctx context.Context, attachmentID string) (*StagedDiscardResponse, error) {
	if err := validateIdentifier("attachment_id", attachmentID, false); err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/compute/staged/%s/discard", url.PathEscape(attachmentID))
	var out StagedDiscardResponse
	if err := c.doJSON(ctx, http.MethodPost, path, nil, map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
