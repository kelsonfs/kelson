package kelson_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	kelson "github.com/kelsonfs/kelson/sdks/go"
)

func TestRedirectBlockedHTTPStoHTTPNoBearerLeak(t *testing.T) {
	var targetHits atomic.Int32
	var leakedAuth atomic.Value

	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if auth := r.Header.Get("Authorization"); auth != "" {
			leakedAuth.Store(auth)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer httpTarget.Close()

	httpsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", httpTarget.URL+r.URL.RequestURI())
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer httpsOrigin.Close()

	// httpsOrigin.Client() has CheckRedirect == nil; NewClient must clone it and disable redirects.
	hc := httpsOrigin.Client()
	if hc.CheckRedirect != nil {
		t.Fatalf("expected test server http.Client.CheckRedirect to be nil")
	}

	client := kelson.NewClient(
		httpsOrigin.URL,
		kelson.WithAPIKey("super-secret-bearer-token"),
		kelson.WithHTTPClient(hc),
	)
	if hc.CheckRedirect != nil {
		t.Fatalf("NewClient mutated caller *http.Client.CheckRedirect")
	}

	ctx := context.Background()

	// GET request: must not follow HTTPS->HTTP 307 redirect and must return *APIError(307).
	if _, err := client.Health(ctx); err == nil {
		t.Fatalf("expected Health to fail on 307 redirect, got nil")
	} else {
		var apiErr *kelson.APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *kelson.APIError, got %T: %v", err, err)
		}
		if apiErr.StatusCode != http.StatusTemporaryRedirect {
			t.Fatalf("expected status 307, got %d (%v)", apiErr.StatusCode, apiErr)
		}
	}

	// POST request with JSON body: must not replay body or leak Authorization on 307.
	if _, err := client.CreateWorkspace(ctx, "ws-redir"); err == nil {
		t.Fatalf("expected CreateWorkspace to fail on 307 redirect, got nil")
	} else {
		var apiErr *kelson.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTemporaryRedirect {
			t.Fatalf("expected *kelson.APIError(307), got %T: %v", err, err)
		}
	}

	// SSE stream request (Watch): must inherit CheckRedirect and reject 307.
	if _, err := client.Workspace("ws-redir", "main").Watch(ctx, kelson.WatchOptions{}); err == nil {
		t.Fatalf("expected Watch to fail on 307 redirect, got nil")
	} else {
		var apiErr *kelson.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTemporaryRedirect {
			t.Fatalf("expected *kelson.APIError(307) on Watch, got %T: %v", err, err)
		}
	}

	if hits := targetHits.Load(); hits != 0 {
		t.Fatalf("redirect target was contacted %d times (leaked auth=%v)", hits, leakedAuth.Load())
	}
}

func TestDefaultClientBlocksRedirect(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer target.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target.URL+"/health")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	client := kelson.NewClient(origin.URL, kelson.WithAPIKey("default-client-secret"))
	_, err := client.Health(context.Background())
	var apiErr *kelson.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *kelson.APIError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("expected status 307, got %d", apiErr.StatusCode)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("expected default client not to follow redirect, got %d target hits", targetHits.Load())
	}
}

func TestNon2xx3xxResponsesReturnAPIError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "300 Multiple Choices", status: http.StatusMultipleChoices, body: "<html>choices</html>"},
		{name: "301 Moved Permanently", status: http.StatusMovedPermanently, body: ""},
		{name: "302 Found", status: http.StatusFound, body: ""},
		{name: "304 Not Modified", status: http.StatusNotModified, body: ""},
		{name: "307 Temporary Redirect", status: http.StatusTemporaryRedirect, body: ""},
		{name: "308 Permanent Redirect", status: http.StatusPermanentRedirect, body: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status != http.StatusNotModified {
					w.Header().Set("Location", "http://127.0.0.1:1/never-follow")
				}
				w.WriteHeader(tc.status)
				if tc.body != "" {
					_, _ = w.Write([]byte(tc.body))
				}
			}))
			defer srv.Close()

			client := kelson.NewClient(srv.URL, kelson.WithAPIKey(""))
			_, err := client.Health(context.Background())
			if err == nil {
				t.Fatalf("expected error for HTTP %d, got nil", tc.status)
			}
			var apiErr *kelson.APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("expected *kelson.APIError for HTTP %d, got %T: %v", tc.status, err, err)
			}
			if apiErr.StatusCode != tc.status {
				t.Fatalf("expected StatusCode=%d, got %d", tc.status, apiErr.StatusCode)
			}
		})
	}
}

func TestWithHTTPClientNilCheckRedirectDoesNotMutateCallerAndBlocksRedirects(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer target.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target.URL+"/health")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	callerHC := &http.Client{Timeout: 5 * time.Second}
	client := kelson.NewClient(
		origin.URL,
		kelson.WithAPIKey("token"),
		kelson.WithHTTPClient(callerHC),
		kelson.WithTimeout(2*time.Second),
	)

	if callerHC.CheckRedirect != nil {
		t.Fatalf("WithHTTPClient mutated callerHC.CheckRedirect")
	}
	if callerHC.Timeout != 5*time.Second {
		t.Fatalf("WithTimeout mutated callerHC.Timeout: got %v, want 5s", callerHC.Timeout)
	}

	_, err := client.Health(context.Background())
	var apiErr *kelson.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("expected *kelson.APIError(307), got %T: %v", err, err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("expected redirect not to be followed, got %d hits", targetHits.Load())
	}
}

func TestWithHTTPClientPreservesExplicitCheckRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"followed","auth_enabled":false}`))
	}))
	defer target.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target.URL+"/health")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	var customCalled atomic.Int32
	customPolicy := func(req *http.Request, via []*http.Request) error {
		customCalled.Add(1)
		return nil
	}
	callerHC := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: customPolicy,
	}

	client := kelson.NewClient(
		origin.URL,
		kelson.WithAPIKey(""),
		kelson.WithHTTPClient(callerHC),
	)

	health, err := client.Health(context.Background())
	if err != nil {
		t.Fatalf("expected explicit CheckRedirect to allow redirect, got err: %v", err)
	}
	if health.Status != "followed" {
		t.Fatalf("expected status=followed, got %q", health.Status)
	}
	if customCalled.Load() != 1 {
		t.Fatalf("expected custom CheckRedirect to be called once, got %d", customCalled.Load())
	}
}
