package kelson_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	kelson "github.com/kelsonfs/kelson/sdks/go"
)

func TestWave2RollbackStagedAndGpuPayloads(t *testing.T) {
	type call struct {
		method string
		path   string
		body   map[string]any
	}
	var calls []call

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		calls = append(calls, call{method: r.Method, path: r.URL.Path, body: body})
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/workspaces/ws-w2/rollback":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"workspace_id":  "ws-w2",
				"branch":        body["branch"],
				"previous_head": "v2",
				"new_head":      body["target_commit"],
			})
		case r.Method == http.MethodPost && r.URL.Path == "/compute/run":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"attachment_id":   "att-go-1",
				"attach_ms":       9.0,
				"exit_code":       0,
				"stdout":          "ok\n",
				"stderr":          "",
				"staged_changes":  1,
				"unified_diff":    "--- a/a.py\n+++ b/a.py\n",
				"scratch_warning": "scratch cap exceeded",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/compute/staged/att-go-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"changes":      []map[string]any{{"path": "a.py", "kind": "modified"}},
				"unified_diff": "--- a/a.py\n+++ b/a.py\n",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/compute/staged/att-go-1/commit":
			_ = json.NewEncoder(w).Encode(map[string]any{"commit": "c-go-1", "changed_files": 1})
		case r.Method == http.MethodPost && r.URL.Path == "/compute/staged/att-go-1/discard":
			_ = json.NewEncoder(w).Encode(map[string]any{"discarded": true, "attachment_id": "att-go-1"})
		case r.Method == http.MethodPost && r.URL.Path == "/compute/exec":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":          "exited",
				"exit_code":       0,
				"chunks":          []any{},
				"duration_ms":     2.0,
				"attach_ms":       1.0,
				"warm_lease_hit":  false,
				"unified_diff":    "--- a/b.py\n+++ b/b.py\n",
				"scratch_warning": "scratch skipped",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/compute/processes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proc_id":       "proc-go-1",
				"workspace_id":  "ws-w2",
				"branch":        "main",
				"attachment_id": "att-p1",
				"command":       "vllm serve",
				"status":        "running",
				"expose_ports":  []int{8000},
				"preview_urls":  map[string]string{},
				"started_at":    "2026-12-29T00:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	client := kelson.NewClient(srv.URL, kelson.WithAPIKey(""))
	ws := client.Workspace("ws-w2", "main")

	rb, err := client.Rollback(ctx, "ws-w2", "v1", "main", "v2")
	if err != nil || rb.NewHead != "v1" {
		t.Fatalf("Rollback failed: %v %+v", err, rb)
	}
	rbWs, err := ws.Rollback(ctx, "v0", "")
	if err != nil || rbWs.NewHead != "v0" {
		t.Fatalf("Workspace.Rollback failed: %v %+v", err, rbWs)
	}
	run, err := ws.RunStaged(ctx, kelson.ComputeRunOptions{
		Cmd:          "python3 train.py",
		GpuType:      "L40S",
		GpuCount:     2,
		ShmSizeMib:   8192,
		CacheMounts:  []kelson.ReadOnlyMount{{HostPath: "/models", GuestPath: "/mnt/models"}},
		Approved:     true,
		AttachmentID: "att-go-1",
		Image:        "pytorch/pytorch:2.6.0-cuda12.6-cudnn9-runtime",
		Network:      "egress_allowlist",
		AllowedHosts: []string{"huggingface"},
	})
	if err != nil || run.AttachmentID != "att-go-1" || run.ScratchWarning == nil || *run.ScratchWarning != "scratch cap exceeded" {
		t.Fatalf("RunStaged failed: %v %+v", err, run)
	}
	diff, err := client.StagedDiff(ctx, "att-go-1")
	if err != nil || len(diff.Changes) != 1 {
		t.Fatalf("StagedDiff failed: %v %+v", err, diff)
	}
	committed, err := client.StagedCommit(ctx, "att-go-1", "save")
	if err != nil || committed["commit"] != "c-go-1" {
		t.Fatalf("StagedCommit failed: %v %+v", err, committed)
	}
	discarded, err := client.StagedDiscard(ctx, "att-go-1")
	if err != nil || !discarded.Discarded {
		t.Fatalf("StagedDiscard failed: %v %+v", err, discarded)
	}
	execRes, err := ws.Exec(ctx, kelson.ExecOptions{
		Command:     "nvidia-smi",
		SpecHint:    "gpu",
		Approved:    true,
		GpuCount:    1,
		ShmSizeMib:  4096,
		CacheMounts: []kelson.ReadOnlyMount{{HostPath: "/hf", GuestPath: "/cache/hf"}},
	})
	if err != nil || execRes.UnifiedDiff == "" || execRes.ScratchWarning != "scratch skipped" {
		t.Fatalf("Exec failed: %v %+v", err, execRes)
	}
	proc, err := ws.StartProcess(ctx, kelson.StartProcessOptions{
		Command:     "vllm serve",
		ExposePorts: []uint16{8000},
		SpecHint:    "gpu",
		Image:       "vllm/vllm-openai:latest",
		Vcpu:        8,
		MemoryMib:   32768,
		GpuType:     "H100",
		GpuCount:    1,
		ShmSizeMib:  8192,
		Approved:    true,
	})
	if err != nil || proc.ProcID != "proc-go-1" {
		t.Fatalf("StartProcess failed: %v %+v", err, proc)
	}

	if calls[0].body["expected_head"] != "v2" || calls[0].body["target_commit"] != "v1" {
		t.Fatalf("unexpected rollback body: %+v", calls[0].body)
	}
	if calls[2].body["gpu_count"].(float64) != 2 || calls[2].body["shm_size_mib"].(float64) != 8192 {
		t.Fatalf("unexpected run_staged body: %+v", calls[2].body)
	}
	if calls[4].body["message"] != "save" {
		t.Fatalf("unexpected staged_commit body: %+v", calls[4].body)
	}
	if calls[6].body["gpu_count"].(float64) != 1 || calls[6].body["shm_size_mib"].(float64) != 4096 {
		t.Fatalf("unexpected exec body: %+v", calls[6].body)
	}
	if calls[7].body["gpu_type"] != "H100" || calls[7].body["vcpu"].(float64) != 8 || calls[7].body["memory_mib"].(float64) != 32768 {
		t.Fatalf("unexpected start_process body: %+v", calls[7].body)
	}
}

func TestAttachReleaseAndKeepStaged(t *testing.T) {
	type call struct {
		path string
		body map[string]any
	}
	var calls []call

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		calls = append(calls, call{path: r.URL.Path, body: body})
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/compute/attach":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"attachment_id": "att-go-manual",
				"workspace_id":  body["workspace_id"],
				"branch":        body["branch"],
				"base_version":  "v1",
				"attach_ms":     1.1,
			})
		case "/compute/run":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"attachment_id":  "att-go-kept",
				"attach_ms":      1.0,
				"exit_code":      0,
				"stdout":         "ok",
				"stderr":         "",
				"staged_changes": 1,
				"unified_diff":   "+ok",
			})
		case "/compute/release":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"released":      true,
				"attachment_id": body["attachment_id"],
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := kelson.NewClient(srv.URL)
	ws := client.Workspace("ws-go-att", "main")
	ctx := context.Background()

	att, err := ws.Attach(ctx, kelson.ComputeAttachOptions{
		Image:        "golang:1.25",
		Network:      "egress_allowlist",
		AllowedHosts: []string{"proxy.golang.org"},
	})
	if err != nil || att.AttachmentID != "att-go-manual" {
		t.Fatalf("Attach failed: %v %+v", err, att)
	}

	keep := true
	run, err := ws.RunStaged(ctx, kelson.ComputeRunOptions{
		Cmd:        "go test ./...",
		KeepStaged: &keep,
	})
	if err != nil || run.AttachmentID != "att-go-kept" {
		t.Fatalf("RunStaged failed: %v %+v", err, run)
	}

	rel, err := ws.Release(ctx, "att-go-manual")
	if err != nil || !rel.Released {
		t.Fatalf("Release failed: %v %+v", err, rel)
	}

	if calls[0].path != "/compute/attach" || calls[0].body["image"] != "golang:1.25" {
		t.Fatalf("unexpected attach call: %+v", calls[0])
	}
	if calls[1].path != "/compute/run" || calls[1].body["keep_staged"] != true {
		t.Fatalf("unexpected run_staged call: %+v", calls[1])
	}
	if calls[2].path != "/compute/release" || calls[2].body["attachment_id"] != "att-go-manual" {
		t.Fatalf("unexpected release call: %+v", calls[2])
	}
}
