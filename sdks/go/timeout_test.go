package kelson

import (
	"testing"
	"time"
)

func TestBuildExecBodyRespectsExplicitZeroTimeout(t *testing.T) {
	noTimeoutClient := NewClient("http://127.0.0.1:8080", WithAPIKey(""), WithTimeout(0))
	ws := noTimeoutClient.Workspace("ws-zero", "main")
	_, timeout, err := ws.buildExecBody(ExecOptions{Command: "echo hi"})
	if err != nil {
		t.Fatalf("buildExecBody failed: %v", err)
	}
	if timeout != 0 {
		t.Fatalf("expected WithTimeout(0) to keep Exec timeout=0, got %v", timeout)
	}
	if noTimeoutClient.httpClient.Timeout != 0 {
		t.Fatalf("expected httpClient.Timeout=0, got %v", noTimeoutClient.httpClient.Timeout)
	}

	defaultClient := NewClient("http://127.0.0.1:8080", WithAPIKey(""))
	_, defaultTimeout, err := defaultClient.Workspace("ws-def", "main").buildExecBody(ExecOptions{Command: "echo hi"})
	if err != nil {
		t.Fatalf("buildExecBody default failed: %v", err)
	}
	if defaultTimeout != 135*time.Second {
		t.Fatalf("expected default Exec timeout=135s, got %v", defaultTimeout)
	}
}
