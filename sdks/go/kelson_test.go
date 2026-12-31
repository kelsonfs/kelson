package kelson_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	kelson "github.com/kelsonfs/kelson/sdks/go"
)

func findKelsonBin(t *testing.T) string {
	t.Helper()
	if env := os.Getenv("KELSON_BIN"); env != "" {
		return env
	}
	for _, rel := range []string{"../../target/debug/kelson", "../../target/release/kelson"} {
		abs, err := filepath.Abs(rel)
		if err == nil {
			if _, stErr := os.Stat(abs); stErr == nil {
				return abs
			}
		}
	}
	t.Fatal("could not locate compiled kelson binary; build target/debug/kelson or set KELSON_BIN")
	return ""
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func cleanEnv() []string {
	drop := map[string]bool{
		"KELSON_PG_URL":          true,
		"KELSON_S3_ENDPOINT":     true,
		"KELSON_S3_BUCKET":       true,
		"KELSON_S3_REGION":       true,
		"KELSON_S3_ACCESS_KEY":   true,
		"KELSON_S3_SECRET_KEY":   true,
		"KELSON_API_KEY":         true,
		"KELSON_COMPUTE_BACKEND": true,
		"KELSON_WARM_LEASE_MS":   true,
	}
	var out []string
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if !drop[key] {
			out = append(out, kv)
		}
	}
	return out
}

func startServer(t *testing.T, apiKey string) (string, func()) {
	t.Helper()
	dir := t.TempDir()
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	args := []string{"--data-dir", dir}
	if apiKey != "" {
		args = append(args, "--api-key", apiKey)
	}
	args = append(args, "serve", "--addr", addr, "--compute-backend", "local", "--warm-lease-ms", "5000")
	cmd := exec.Command(findKelsonBin(t), args...)
	cmd.Env = cleanEnv()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start kelson serve: %v", err)
	}
	baseURL := "http://" + addr
	c := kelson.NewClient(baseURL, kelson.WithAPIKey(apiKey), kelson.WithTimeout(2*time.Second))
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if h, err := c.Health(context.Background()); err == nil && h.Status == "ok" {
			return baseURL, func() {
				_ = cmd.Process.Signal(os.Interrupt)
				_ = cmd.Wait()
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	t.Fatalf("timed out waiting for kelson serve at %s", baseURL)
	return "", nil
}

func TestGoSdkLiveE2E(t *testing.T) {
	baseURL, stop := startServer(t, "")
	defer stop()
	authURL, stopAuth := startServer(t, "go-secret-token")
	defer stopAuth()

	ctx := context.Background()
	client := kelson.NewClient(baseURL)

	spec, err := client.OpenAPI(ctx)
	if err != nil {
		t.Fatalf("OpenAPI: %v", err)
	}
	if spec["openapi"] != "3.1.0" {
		t.Fatalf("unexpected openapi version: %v", spec["openapi"])
	}

	ws, err := client.CreateWorkspace(ctx, "go-sdk-e2e")
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	all, err := client.ListWorkspaces(ctx)
	if err != nil || len(all) == 0 {
		t.Fatalf("ListWorkspaces: %v (len=%d)", err, len(all))
	}

	w1, err := ws.Write(ctx, "main.go", "package main\nconst V = 1\n", "init", false)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	e1, err := ws.Edit(ctx, "main.go", []kelson.TextEdit{{OldText: "1", NewText: "2"}}, "bump")
	if err != nil {
		t.Fatalf("Edit: %v", err)
	}
	patch, err := ws.Patch(ctx, w1.Commit, e1.Commit)
	if err != nil || !strings.Contains(patch, "const V = 2") {
		t.Fatalf("Patch unexpected: err=%v patch=%s", err, patch)
	}

	rawBlob := []byte{0, 1, 2, 250, 255}
	if _, err := ws.WriteBytes(ctx, "bin/raw.bin", rawBlob, false, "blob"); err != nil {
		t.Fatalf("WriteBytes: %v", err)
	}
	gotBlob, err := ws.ReadBytes(ctx, "bin/raw.bin", "")
	if err != nil || !bytes.Equal(gotBlob, rawBlob) {
		t.Fatalf("ReadBytes mismatch: err=%v got=%v", err, gotBlob)
	}

	rec := true
	batchRes, err := ws.Batch(ctx, []kelson.BatchOp{
		{Op: "mkdir", Path: "notes", Recursive: &rec},
		{Op: "write", Path: "notes/a.txt", Content: kelson.StringPtr("alpha\n")},
		{Op: "write", Path: "notes/empty.txt", Content: kelson.StringPtr("")},
	}, "batch")
	if err != nil || batchRes.OpsApplied != 3 {
		t.Fatalf("Batch failed: err=%v res=%+v", err, batchRes)
	}
	emptyContent, err := ws.Read(ctx, "notes/empty.txt", "")
	if err != nil || emptyContent.Content != "" {
		t.Fatalf("empty write mismatch: err=%v content=%q", err, emptyContent.Content)
	}
	matches, err := ws.Glob(ctx, "notes/*.txt")
	if err != nil || len(matches) != 2 {
		t.Fatalf("Glob failed: err=%v matches=%v", err, matches)
	}
	grepHits, err := ws.Grep(ctx, kelson.GrepOptions{Pattern: "alpha"})
	if err != nil || len(grepHits) != 1 {
		t.Fatalf("Grep failed: err=%v hits=%v", err, grepHits)
	}
	if _, err := ws.Stat(ctx, "notes/a.txt"); err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if err := ws.Rename(ctx, "notes/a.txt", "notes/b.txt"); err != nil {
		t.Fatalf("Rename failed: %v", err)
	}
	if err := ws.Mkdir(ctx, "tmp", true); err != nil {
		t.Fatalf("Mkdir failed: %v", err)
	}
	if err := ws.Remove(ctx, "tmp", true, true); err != nil {
		t.Fatalf("Remove failed: %v", err)
	}

	headBefore, err := ws.Head(ctx)
	if err != nil {
		t.Fatalf("Head: %v", err)
	}
	feat, err := ws.ForkBranch(ctx, "feat/go", headBefore.Head)
	if err != nil {
		t.Fatalf("ForkBranch: %v", err)
	}
	run1, err := feat.Exec(ctx, kelson.ExecOptions{Command: "printf 'go-ok\\n' > exec.txt"})
	if err != nil || !run1.OK() || run1.CommittedVersion == "" {
		t.Fatalf("Exec 1 failed: err=%v res=%+v", err, run1)
	}
	run2, err := feat.Exec(ctx, kelson.ExecOptions{Command: "cat exec.txt"})
	if err != nil || !run2.OK() || run2.Stdout != "go-ok\n" || !run2.WarmLeaseHit {
		t.Fatalf("Exec 2 failed: err=%v res=%+v", err, run2)
	}
	// WarmLeaseMs: 0 must be transmitted cleanly (cold attach, no warm check-in).
	runNoWarm, err := feat.Exec(ctx, kelson.ExecOptions{Command: "echo cold", WarmLeaseMs: kelson.Uint64Ptr(0)})
	if err != nil || !runNoWarm.OK() {
		t.Fatalf("Exec WarmLeaseMs=0 failed: err=%v res=%+v", err, runNoWarm)
	}
	merged, err := ws.Merge(ctx, headBefore.Head, "feat/go")
	if err != nil || !merged.Clean {
		t.Fatalf("Merge failed: err=%v merged=%+v", err, merged)
	}
	if _, err := ws.DeleteBranch(ctx, "feat/go"); err != nil {
		t.Fatalf("DeleteBranch: %v", err)
	}
	if logs, err := ws.Log(ctx, 5); err != nil || len(logs) == 0 {
		t.Fatalf("Log failed: err=%v len=%d", err, len(logs))
	}

	// Archive round-trip.
	tarGz, err := ws.ExportArchive(ctx, "tar.gz", "")
	if err != nil {
		t.Fatalf("ExportArchive: %v", err)
	}
	clone, err := client.CreateWorkspace(ctx, "go-sdk-clone")
	if err != nil {
		t.Fatalf("CreateWorkspace clone: %v", err)
	}
	imp, err := clone.ImportArchive(ctx, tarGz, "restore")
	if err != nil || imp.FilesImported < 3 {
		t.Fatalf("ImportArchive failed: err=%v imp=%+v", err, imp)
	}
	if _, err := client.DeleteWorkspace(ctx, "go-sdk-clone"); err != nil {
		t.Fatalf("DeleteWorkspace clone: %v", err)
	}

	// SSE Last-Event-ID replay.
	wctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	stream, err := ws.Watch(wctx, kelson.WatchOptions{LastEventID: strconv.FormatUint(headBefore.Generation, 10)})
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	defer stream.Close()
	sawChange := false
	for {
		ev, err := stream.Next()
		if err != nil {
			break
		}
		if ev.Event == "change" {
			sawChange = true
			break
		}
	}
	if !sawChange {
		t.Fatal("expected replayed SSE change event via Last-Event-ID")
	}

	// Wave 4: ExecStream, processes, preview session, PTY ticket, and identifier validation.
	es, err := ws.ExecStream(ctx, kelson.ExecOptions{Command: "printf 'go-stream\\n'"})
	if err != nil {
		t.Fatalf("ExecStream: %v", err)
	}
	defer es.Close()
	sawOut, sawExit := false, false
	for {
		ev, err := es.Next()
		if err != nil {
			break
		}
		if ev.Event == "stdout" && strings.Contains(string(ev.Raw), "go-stream") {
			sawOut = true
		}
		if ev.Event == "exit" {
			sawExit = true
		}
	}
	if !sawOut || !sawExit {
		t.Fatalf("ExecStream incomplete: sawOut=%v sawExit=%v", sawOut, sawExit)
	}

	proc, err := ws.StartProcess(ctx, kelson.StartProcessOptions{
		Command:     "printf 'go-proc\\n'; sleep 10",
		ExposePorts: []uint16{8091},
	})
	if err != nil {
		t.Fatalf("StartProcess: %v", err)
	}
	procs, err := client.ListProcesses(ctx, ws.WorkspaceID)
	if err != nil || len(procs) == 0 {
		t.Fatalf("ListProcesses failed: err=%v len=%d", err, len(procs))
	}
	time.Sleep(150 * time.Millisecond)
	pLogs, err := client.ProcessLogs(ctx, proc.ProcID)
	if err != nil || len(pLogs.Entries) == 0 {
		t.Fatalf("ProcessLogs failed: err=%v entries=%d", err, len(pLogs.Entries))
	}
	prev, err := client.CreatePreviewSession(ctx, proc.ProcID, 8091)
	if err != nil || prev.Port != 8091 {
		t.Fatalf("CreatePreviewSession failed: err=%v prev=%+v", err, prev)
	}
	stopped, err := client.StopProcess(ctx, proc.ProcID, false)
	if err != nil || !stopped.Stopped {
		t.Fatalf("StopProcess failed: err=%v stopped=%+v", err, stopped)
	}
	ticket, err := client.CreatePtyTicket(ctx)
	if err != nil || !strings.HasPrefix(ticket.Subprotocol, "kelson-ticket.") {
		t.Fatalf("CreatePtyTicket failed: err=%v ticket=%+v", err, ticket)
	}
	scopedTicket, err := ws.CreatePtyTicket(ctx)
	if err != nil || !strings.HasPrefix(scopedTicket.Subprotocol, "kelson-ticket.") {
		t.Fatalf("ws.CreatePtyTicket failed: err=%v ticket=%+v", err, scopedTicket)
	}
	auditRes, err := client.AuditVerify(ctx)
	if err != nil || !auditRes.Valid {
		t.Fatalf("AuditVerify failed: err=%v res=%+v", err, auditRes)
	}
	if wsURL, err := ws.PtyWSURL(80, 24, "", true); err != nil || !strings.Contains(wsURL, "/compute/pty?") {
		t.Fatalf("PtyWSURL failed: err=%v url=%s", err, wsURL)
	}
	if _, err := client.DeleteWorkspace(ctx, "../evil"); err == nil {
		t.Fatal("expected validateIdentifier error for traversal workspace_id")
	}

	// Bearer auth check + redacted unauth /health.
	unauth := kelson.NewClient(authURL)
	hUnauth, err := unauth.Health(ctx)
	if err != nil || !hUnauth.AuthEnabled || hUnauth.ComputeBackend != nil {
		t.Fatalf("expected redacted unauth /health, got err=%v health=%+v", err, hUnauth)
	}
	_, err = unauth.ListWorkspaces(ctx)
	var apiErr *kelson.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 401 {
		t.Fatalf("expected HTTP 401, got %v", err)
	}
	authed := kelson.NewClient(authURL, kelson.WithAPIKey("go-secret-token"))
	if _, err := authed.ListWorkspaces(ctx); err != nil {
		t.Fatalf("authed ListWorkspaces failed: %v", err)
	}
	hAuth, err := authed.Health(ctx)
	if err != nil || hAuth.ComputeBackend == nil {
		t.Fatalf("expected full authed /health, got err=%v health=%+v", err, hAuth)
	}
}

func TestWithTimeoutDoesNotMutateCallerClient(t *testing.T) {
	orig := &http.Client{Timeout: 7 * time.Second}
	_ = kelson.NewClient("http://127.0.0.1:8080", kelson.WithHTTPClient(orig), kelson.WithTimeout(2*time.Second))
	if orig.Timeout != 7*time.Second {
		t.Fatalf("WithTimeout mutated caller http.Client: got %v, want 7s", orig.Timeout)
	}
	_ = kelson.NewClient("http://127.0.0.1:8080", kelson.WithTimeout(3*time.Second), kelson.WithHTTPClient(orig))
	if orig.Timeout != 7*time.Second {
		t.Fatalf("WithTimeout mutated caller http.Client regardless of option order: got %v", orig.Timeout)
	}
}

func TestMergeOptionalBaseWireFormat(t *testing.T) {
	var captured []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode merge body: %v", err)
		}
		captured = append(captured, body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"commit":"c1","clean":true,"conflicts":[]}`))
	}))
	defer srv.Close()

	client := kelson.NewClient(srv.URL)
	ws := client.Workspace("ws-merge", "main")
	ctx := context.Background()

	if _, err := ws.Merge(ctx, "base-1", "feat-a"); err != nil {
		t.Fatalf("Merge with explicit base: %v", err)
	}
	if _, err := ws.Merge(ctx, "", "feat-b"); err != nil {
		t.Fatalf("Merge with empty base: %v", err)
	}
	if _, err := ws.MergeAuto(ctx, "feat-c"); err != nil {
		t.Fatalf("MergeAuto: %v", err)
	}

	if len(captured) != 3 {
		t.Fatalf("expected 3 merge calls, got %d", len(captured))
	}
	if captured[0]["base"] != "base-1" || captured[0]["ours"] != "main" || captured[0]["theirs"] != "feat-a" {
		t.Fatalf("unexpected explicit base payload: %#v", captured[0])
	}
	if _, hasBase := captured[1]["base"]; hasBase {
		t.Fatalf("expected base omitted for empty string, got %#v", captured[1])
	}
	if _, hasBase := captured[2]["base"]; hasBase {
		t.Fatalf("expected base omitted for MergeAuto, got %#v", captured[2])
	}
	if captured[2]["theirs"] != "feat-c" || captured[2]["ours"] != "main" {
		t.Fatalf("unexpected MergeAuto payload: %#v", captured[2])
	}
}

func TestWaveAPtyTicketEnvAuditAndExecTimeout(t *testing.T) {
	var mu sync.Mutex
	var ptyBodies []map[string]any
	var lastAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/compute/pty/ticket":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode pty body: %v", err)
			}
			mu.Lock()
			ptyBodies = append(ptyBodies, body)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"ticket":"tk-go","subprotocol":"kelson-ticket.tk-go","expires_in_secs":60}`))
		case "/audit/verify":
			_, _ = w.Write([]byte(`{"valid":true,"count":5,"last_hash":"blake3-go"}`))
		case "/health":
			time.Sleep(100 * time.Millisecond)
			_, _ = w.Write([]byte(`{"status":"ok","auth_enabled":false}`))
		case "/compute/exec":
			time.Sleep(80 * time.Millisecond)
			_, _ = w.Write([]byte(`{"status":"exited","exit_code":0,"chunks":[],"duration_ms":80,"attach_ms":1,"warm_lease_hit":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Env auto-discovery via NewClientFromEnv and NewClient("")
	t.Setenv("KELSON_URL", srv.URL+"/")
	t.Setenv("KELSON_API_KEY", "go-env-secret")

	envClient := kelson.NewClientFromEnv()
	if envClient.BaseURL() != srv.URL {
		t.Fatalf("expected BaseURL=%s, got %s", srv.URL, envClient.BaseURL())
	}
	if envClient.APIKey() != "go-env-secret" {
		t.Fatalf("expected APIKey=go-env-secret, got %q", envClient.APIKey())
	}

	ctx := context.Background()
	av, err := envClient.AuditVerify(ctx)
	if err != nil || !av.Valid || av.Count != 5 || av.LastHash == nil || *av.LastHash != "blake3-go" {
		t.Fatalf("AuditVerify unexpected: err=%v res=%+v", err, av)
	}
	mu.Lock()
	gotAuth := lastAuth
	mu.Unlock()
	if gotAuth != "Bearer go-env-secret" {
		t.Fatalf("expected Bearer auth from env, got %q", gotAuth)
	}

	// Explicit WithAPIKey("") overrides env key
	noAuth := kelson.NewClient("", kelson.WithAPIKey(""))
	if noAuth.APIKey() != "" {
		t.Fatalf("expected empty APIKey override, got %q", noAuth.APIKey())
	}

	// PTY ticket scoping wire format
	if _, err := envClient.CreatePtyTicket(ctx); err != nil {
		t.Fatalf("CreatePtyTicket: %v", err)
	}
	if _, err := envClient.CreatePtyTicketFor(ctx, "ws-1", "feat/pty"); err != nil {
		t.Fatalf("CreatePtyTicketFor: %v", err)
	}
	ws := envClient.Workspace("ws-2", "dev/main")
	if _, err := ws.CreatePtyTicket(ctx); err != nil {
		t.Fatalf("ws.CreatePtyTicket: %v", err)
	}
	mu.Lock()
	gotPtyBodies := append([]map[string]any(nil), ptyBodies...)
	mu.Unlock()
	if len(gotPtyBodies) != 3 {
		t.Fatalf("expected 3 pty ticket requests, got %d", len(gotPtyBodies))
	}
	if len(gotPtyBodies[0]) != 0 {
		t.Fatalf("expected empty body for unscoped ticket, got %#v", gotPtyBodies[0])
	}
	if gotPtyBodies[1]["workspace_id"] != "ws-1" || gotPtyBodies[1]["branch"] != "feat/pty" {
		t.Fatalf("unexpected CreatePtyTicketFor body: %#v", gotPtyBodies[1])
	}
	if gotPtyBodies[2]["workspace_id"] != "ws-2" || gotPtyBodies[2]["branch"] != "dev/main" {
		t.Fatalf("unexpected ws.CreatePtyTicket body: %#v", gotPtyBodies[2])
	}

	// Exec timeout >= 135s even when client timeout is short (35ms)
	shortClient := kelson.NewClient(srv.URL, kelson.WithTimeout(35*time.Millisecond), kelson.WithAPIKey(""))
	if _, err := shortClient.Health(ctx); err == nil {
		t.Fatal("expected short-timeout Health to fail")
	}
	execRes, err := shortClient.Workspace("ws-to", "main").Exec(ctx, kelson.ExecOptions{Command: "echo ok"})
	if err != nil || !execRes.OK() {
		t.Fatalf("expected Exec to use >= 135s timeout and succeed, got err=%v res=%+v", err, execRes)
	}
}

func TestRound2ParityAndZeroTimeoutExec(t *testing.T) {
	var seen []string
	var lastFanoutBody map[string]any
	var lastPolicyBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/stats":
			_, _ = w.Write([]byte(`{"workspaces":3,"blobs":42}`))
		case r.Method == http.MethodGet && r.URL.Path == "/compute/leases":
			_, _ = w.Write([]byte(`{"leases":[],"manual_attachments":[],"default_ttl_ms":10000,"manual_attach_ttl_ms":60000,"active_count":0,"backend":"local"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/compute/leases/ws-r2":
			_, _ = w.Write([]byte(`{"evicted":2}`))
		case r.Method == http.MethodGet && r.URL.Path == "/workspaces/ws-r2/fs/listdir":
			_, _ = w.Write([]byte(`{"version":"v1","generation":1,"path":"src","entries":[{"name":"main.go","path":"src/main.go","kind":"file","size":12,"mtime_ms":100}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/workspaces/ws-r2/fanout":
			_ = json.NewDecoder(r.Body).Decode(&lastFanoutBody)
			_, _ = w.Write([]byte(`{"workspace_id":"ws-r2","source_branch":"main","source_version_id":"v1","branches":[{"branch":"exp-1","head_version_id":"v1"},{"branch":"exp-2","head_version_id":"v1"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/workspaces/ws-r2/compare":
			_, _ = w.Write([]byte(`{"workspace_id":"ws-r2","base_branch":"main","head_branch":"exp-1","base_version_id":"v1","head_version_id":"v2","lca_version_id":"v1","added":["a.go"],"modified":["b.go"],"deleted":[],"unified_diff":"--- a/b.go\n+++ b/b.go\n","total_changed_files":2,"can_fast_forward":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/workspaces/ws-r2/policy":
			_, _ = w.Write([]byte(`{"workspace_id":"ws-r2","scratch_prefixes":["node_modules",".venv","target"],"is_default":true}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/workspaces/ws-r2/policy":
			_ = json.NewDecoder(r.Body).Decode(&lastPolicyBody)
			_, _ = w.Write([]byte(`{"workspace_id":"ws-r2","scratch_prefixes":["node_modules",".next"],"is_default":false}`))
		case r.Method == http.MethodPost && r.URL.Path == "/compute/exec":
			_, _ = w.Write([]byte(`{"status":"exited","exit_code":0,"chunks":[],"duration_ms":1,"attach_ms":0.2,"warm_lease_hit":false}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	client := kelson.NewClient(srv.URL, kelson.WithAPIKey(""), kelson.WithTimeout(0))

	st, err := client.Stats(ctx)
	if err != nil || st["workspaces"] != float64(3) {
		t.Fatalf("Stats unexpected: err=%v st=%#v", err, st)
	}
	leases, err := client.ListLeases(ctx)
	if err != nil || leases.Backend != "local" || leases.ActiveCount != 0 {
		t.Fatalf("ListLeases unexpected: err=%v leases=%+v", err, leases)
	}
	evicted, err := client.EvictLease(ctx, "ws-r2", "main")
	if err != nil || evicted != 2 {
		t.Fatalf("EvictLease unexpected: err=%v evicted=%d", err, evicted)
	}

	ws := client.Workspace("ws-r2", "main")
	entries, err := ws.ListDir(ctx, "src", "")
	if err != nil || len(entries) != 1 || entries[0].Name != "main.go" {
		t.Fatalf("ListDir unexpected: err=%v entries=%+v", err, entries)
	}
	if _, err := ws.Fanout(ctx, 0, "exp", "", ""); err == nil {
		t.Fatal("expected error for count=0")
	}
	fan, err := ws.Fanout(ctx, 2, "exp", "", "v0")
	if err != nil || len(fan.Branches) != 2 || fan.Branches[0].Branch != "exp-1" {
		t.Fatalf("Fanout unexpected: err=%v fan=%+v", err, fan)
	}
	if lastFanoutBody["source_branch"] != "main" || lastFanoutBody["as_of"] != "v0" {
		t.Fatalf("unexpected fanout body: %#v", lastFanoutBody)
	}

	cmp, err := ws.Compare(ctx, "exp-1", "")
	if err != nil || cmp.TotalChangedFiles != 2 || !cmp.CanFastForward {
		t.Fatalf("Compare unexpected: err=%v cmp=%+v", err, cmp)
	}
	pol, err := ws.GetPolicy(ctx)
	if err != nil || !pol.IsDefault || len(pol.ScratchPrefixes) != 3 {
		t.Fatalf("GetPolicy unexpected: err=%v pol=%+v", err, pol)
	}
	updated, err := ws.SetPolicy(ctx, []string{"node_modules", ".next"})
	if err != nil || updated.IsDefault || len(updated.ScratchPrefixes) != 2 {
		t.Fatalf("SetPolicy unexpected: err=%v updated=%+v", err, updated)
	}

	// Verify WithTimeout(0) Exec works without overriding to 135s.
	execRes, err := ws.Exec(ctx, kelson.ExecOptions{Command: "echo ok"})
	if err != nil || !execRes.OK() {
		t.Fatalf("WithTimeout(0) Exec unexpected: err=%v res=%+v", err, execRes)
	}

	wantPaths := []string{
		"GET /stats",
		"GET /compute/leases",
		"DELETE /compute/leases/ws-r2?branch=main",
		"GET /workspaces/ws-r2/fs/listdir?branch=main&path=src",
		"POST /workspaces/ws-r2/fanout",
		"GET /workspaces/ws-r2/compare?base=main&head=exp-1",
		"GET /workspaces/ws-r2/policy",
		"PATCH /workspaces/ws-r2/policy",
		"POST /compute/exec",
	}
	if len(seen) != len(wantPaths) {
		t.Fatalf("unexpected request count: got %v, want %v", seen, wantPaths)
	}
	for i, w := range wantPaths {
		if seen[i] != w {
			t.Fatalf("request[%d]: got %q, want %q", i, seen[i], w)
		}
	}
}

type deadlineRecordingTransport struct {
	base         http.RoundTripper
	hasDeadlines []bool
	deadlines    []time.Duration
}

func (d *deadlineRecordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	dl, ok := req.Context().Deadline()
	d.hasDeadlines = append(d.hasDeadlines, ok)
	if ok {
		d.deadlines = append(d.deadlines, time.Until(dl))
	} else {
		d.deadlines = append(d.deadlines, 0)
	}
	return d.base.RoundTrip(req)
}

func TestZeroTimeoutPreservedAcrossAllLongOps(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/workspaces/ws-to0/import":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"workspace_id":"ws-to0","branch":"main","version":"v1","files_imported":1,"bytes_imported":5}`))
		case r.Method == http.MethodGet && r.URL.Path == "/workspaces/ws-to0/export":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("tarbytes"))
		case r.Method == http.MethodPost && r.URL.Path == "/compute/attach":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"attachment_id":"att-1","workspace_id":"ws-to0","branch":"main","backend":"local","base_version":"v1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/compute/run":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"attachment_id":"att-1","exit_code":0,"stdout":"ok","stderr":"","duration_ms":1,"staged":false}`))
		case r.Method == http.MethodPost && r.URL.Path == "/compute/exec":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"exited","exit_code":0,"chunks":[],"duration_ms":1,"attach_ms":0.2,"warm_lease_hit":false}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	runAllFive := func(t *testing.T, client *kelson.Client) {
		t.Helper()
		ctx := context.Background()
		ws := client.Workspace("ws-to0", "main")
		if _, err := ws.ImportArchive(ctx, []byte("tar"), "imp"); err != nil {
			t.Fatalf("ImportArchive: %v", err)
		}
		if _, err := ws.ExportArchive(ctx, "tar.gz", ""); err != nil {
			t.Fatalf("ExportArchive: %v", err)
		}
		if _, err := ws.Attach(ctx, kelson.ComputeAttachOptions{}); err != nil {
			t.Fatalf("Attach: %v", err)
		}
		if _, err := ws.RunStaged(ctx, kelson.ComputeRunOptions{Cmd: "echo ok"}); err != nil {
			t.Fatalf("RunStaged: %v", err)
		}
		if _, err := ws.Exec(ctx, kelson.ExecOptions{Command: "echo ok", TimeoutMs: 180000}); err != nil {
			t.Fatalf("Exec: %v", err)
		}
	}

	// Case 1: WithTimeout(0) overriding a positive http.Client timeout.
	rt1 := &deadlineRecordingTransport{base: srv.Client().Transport}
	c1 := kelson.NewClient(
		srv.URL,
		kelson.WithAPIKey(""),
		kelson.WithHTTPClient(&http.Client{Timeout: 10 * time.Second, Transport: rt1}),
		kelson.WithTimeout(0),
	)
	runAllFive(t, c1)
	if len(rt1.hasDeadlines) != 5 {
		t.Fatalf("case 1: expected 5 requests, got %d", len(rt1.hasDeadlines))
	}
	for i, has := range rt1.hasDeadlines {
		if has {
			t.Fatalf("case 1 (WithTimeout(0)): op %d unexpectedly imposed deadline %v", i, rt1.deadlines[i])
		}
	}

	// Case 2: WithHTTPClient(&http.Client{Timeout: 0}) without WithTimeout.
	rt2 := &deadlineRecordingTransport{base: srv.Client().Transport}
	c2 := kelson.NewClient(
		srv.URL,
		kelson.WithAPIKey(""),
		kelson.WithHTTPClient(&http.Client{Timeout: 0, Transport: rt2}),
	)
	runAllFive(t, c2)
	if len(rt2.hasDeadlines) != 5 {
		t.Fatalf("case 2: expected 5 requests, got %d", len(rt2.hasDeadlines))
	}
	for i, has := range rt2.hasDeadlines {
		if has {
			t.Fatalf("case 2 (WithHTTPClient Timeout=0): op %d unexpectedly imposed deadline %v", i, rt2.deadlines[i])
		}
	}

	// Case 3: Positive timeout (30s) still gets bumped to >=120s (archive) / >=135s (compute) / >=195s (exec 180s+15s).
	rt3 := &deadlineRecordingTransport{base: srv.Client().Transport}
	c3 := kelson.NewClient(
		srv.URL,
		kelson.WithAPIKey(""),
		kelson.WithHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: rt3}),
	)
	runAllFive(t, c3)
	wantMins := []time.Duration{
		110 * time.Second, // ImportArchive (120s)
		110 * time.Second, // ExportArchive (120s)
		125 * time.Second, // Attach (135s)
		125 * time.Second, // RunStaged (135s)
		185 * time.Second, // Exec (180s + 15s = 195s)
	}
	for i, wantMin := range wantMins {
		if !rt3.hasDeadlines[i] || rt3.deadlines[i] < wantMin {
			t.Fatalf("case 3 (positive timeout): op %d expected deadline >= %v, got has=%v dl=%v", i, wantMin, rt3.hasDeadlines[i], rt3.deadlines[i])
		}
	}
}
