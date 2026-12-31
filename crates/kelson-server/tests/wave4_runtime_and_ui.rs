use futures_util::{SinkExt, StreamExt};
use kelson_server::{
    http,
    state::{AppConfig, AppState},
};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::{
    Message,
    client::IntoClientRequest,
    http::{HeaderValue, header},
};
use tokio_util::sync::CancellationToken;

struct TestServer {
    addr: SocketAddr,
    base_url: String,
    state: AppState,
    _tmp: TempDir,
    shutdown_ct: CancellationToken,
}

impl TestServer {
    async fn start(api_key: Option<&str>) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = AppState::open_with_config_async(AppConfig {
            data_dir: tmp.path().to_path_buf(),
            api_key: api_key.map(String::from),
            warm_lease_ms: Some(0),
            ..Default::default()
        })
        .await
        .expect("open state");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        state.set_bound_port(addr.port());
        let shutdown_ct = CancellationToken::new();
        let ct = shutdown_ct.clone();
        let app = http::router_with_shutdown(state.clone(), ct.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    ct.cancelled().await;
                })
                .await;
        });
        Self {
            addr,
            base_url: format!("http://{addr}"),
            state,
            _tmp: tmp,
            shutdown_ct,
        }
    }

    async fn shutdown(self) {
        self.shutdown_ct.cancel();
        self.state.shutdown().await;
    }
}

fn free_ephemeral_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("local_addr").port()
}

async fn create_ws(client: &reqwest::Client, base_url: &str, api_key: Option<&str>) -> String {
    let mut req = client
        .post(format!("{base_url}/workspaces"))
        .json(&json!({}));
    if let Some(k) = api_key {
        req = req.bearer_auth(k);
    }
    let body: Value = req
        .send()
        .await
        .expect("create ws")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    body["workspace_id"].as_str().expect("ws id").to_string()
}

#[tokio::test]
async fn wave4_streaming_exec_sse_and_commit() {
    let server = TestServer::start(None).await;
    let client = reqwest::Client::new();
    let ws = create_ws(&client, &server.base_url, None).await;

    let body = serde_json::to_string(&json!({
        "workspace_id": ws,
        "command": "echo FIRST_LINE; sleep 0.35; echo ERR_LINE >&2; echo saved-via-sse > streamed.txt; echo LAST_LINE",
        "commit": true
    }))
    .unwrap();

    // Use raw TCP so SSE events are observed immediately as they flush over the wire.
    let mut stream = TcpStream::connect(server.addr).await.expect("tcp connect");
    let raw_req = format!(
        "POST /compute/exec/stream HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        server.addr,
        body.len(),
        body
    );
    stream.write_all(raw_req.as_bytes()).await.expect("write");

    let start = Instant::now();
    let mut buf = [0u8; 4096];
    let mut collected = String::new();
    let mut first_stdout_elapsed: Option<Duration> = None;

    loop {
        let n = stream.read(&mut buf).await.expect("read");
        if n == 0 {
            break;
        }
        collected.push_str(&String::from_utf8_lossy(&buf[..n]));
        if first_stdout_elapsed.is_none() && collected.contains("FIRST_LINE") {
            first_stdout_elapsed = Some(start.elapsed());
        }
    }
    let total_elapsed = start.elapsed();

    let first = first_stdout_elapsed.expect("FIRST_LINE streamed");
    assert!(
        first < total_elapsed.saturating_sub(Duration::from_millis(120)),
        "expected FIRST_LINE to arrive incrementally before command finished: first={first:?}, total={total_elapsed:?}"
    );
    assert!(
        collected.contains("event: start"),
        "missing start event: {collected}"
    );
    assert!(
        collected.contains("event: stdout"),
        "missing stdout event: {collected}"
    );
    assert!(
        collected.contains("event: stderr"),
        "missing stderr event: {collected}"
    );
    assert!(
        collected.contains("ERR_LINE"),
        "missing stderr payload: {collected}"
    );
    assert!(
        collected.contains("LAST_LINE"),
        "missing LAST_LINE: {collected}"
    );
    assert!(
        collected.contains("event: exit"),
        "missing exit event: {collected}"
    );

    let exit_line = collected
        .lines()
        .skip_while(|l| !l.starts_with("event: exit"))
        .find_map(|l| l.strip_prefix("data:").map(str::trim))
        .expect("exit data line");
    let exit_json: Value = serde_json::from_str(exit_line).expect("exit json");
    assert_eq!(exit_json["status"], "exited");
    assert_eq!(exit_json["exit_code"], 0);
    assert!(exit_json["committed_version"].as_str().is_some());

    let file_json: Value = client
        .get(format!(
            "{}/workspaces/{ws}/file?path=streamed.txt",
            server.base_url
        ))
        .send()
        .await
        .expect("read file")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(file_json["content"], "saved-via-sse\n");

    server.shutdown().await;
}

#[tokio::test]
async fn wave4_background_process_logs_and_preview_proxy() {
    let secret = "wave4-proc-secret";
    let server = TestServer::start(Some(secret)).await;
    let client = reqwest::Client::new();
    let ws = create_ws(&client, &server.base_url, Some(secret)).await;

    // Write a workspace file and a tiny Python HTTP server that also echoes Authorization presence.
    client
        .put(format!("{}/workspaces/{ws}/file", server.base_url))
        .bearer_auth(secret)
        .json(&json!({
            "path": "hello.txt",
            "content": "preview works!"
        }))
        .send()
        .await
        .expect("write hello")
        .error_for_status()
        .expect("200");
    client
        .put(format!("{}/workspaces/{ws}/file", server.base_url))
        .bearer_auth(secret)
        .json(&json!({
            "path": "srv.py",
            "content": concat!(
                "import http.server, sys\n",
                "port = int(sys.argv[1])\n",
                "class H(http.server.BaseHTTPRequestHandler):\n",
                "    def do_GET(self):\n",
                "        if self.path.startswith('/authcheck'):\n",
                "            body = (self.headers.get('Authorization') or 'STRIPPED').encode()\n",
                "        elif self.path.startswith('/hello.txt'):\n",
                "            body = open('hello.txt','rb').read()\n",
                "        else:\n",
                "            body = b'ok'\n",
                "        self.send_response(200)\n",
                "        self.send_header('Content-Length', str(len(body)))\n",
                "        self.end_headers()\n",
                "        self.wfile.write(body)\n",
                "    def log_message(self, fmt, *args):\n",
                "        print('REQ', fmt % args, flush=True)\n",
                "print('SERVER_READY', flush=True)\n",
                "http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()\n",
            )
        }))
        .send()
        .await
        .expect("write srv.py")
        .error_for_status()
        .expect("200");

    let port = free_ephemeral_port();
    let other_port = if port < 65000 { port + 1 } else { port - 1 };

    let proc_info: Value = client
        .post(format!("{}/compute/processes", server.base_url))
        .bearer_auth(secret)
        .json(&json!({
            "workspace_id": ws,
            "command": format!("python3 srv.py {port}"),
            "expose_ports": [port]
        }))
        .send()
        .await
        .expect("start proc")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let proc_id = proc_info["proc_id"].as_str().expect("proc_id").to_string();
    assert_eq!(proc_info["status"], "running");
    assert_eq!(
        proc_info["preview_urls"][port.to_string()].as_str(),
        Some(format!("/preview/{proc_id}/{port}/").as_str())
    );

    // Wait for upstream server to listen and serve hello.txt through the preview proxy.
    let mut hello_body = String::new();
    for _ in 0..40 {
        if let Ok(resp) = client
            .get(format!(
                "{}/preview/{proc_id}/{port}/hello.txt",
                server.base_url
            ))
            .bearer_auth(secret)
            .send()
            .await
            && resp.status().is_success()
        {
            hello_body = resp.text().await.unwrap_or_default();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(hello_body, "preview works!");

    // Verify Kelson's Bearer Authorization header is stripped before forwarding upstream,
    // and that preview responses carry a sandbox CSP header.
    let authcheck_resp = client
        .get(format!(
            "{}/preview/{proc_id}/{port}/authcheck",
            server.base_url
        ))
        .bearer_auth(secret)
        .send()
        .await
        .expect("authcheck")
        .error_for_status()
        .expect("200");
    assert_eq!(
        authcheck_resp
            .headers()
            .get(reqwest::header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("sandbox allow-scripts allow-forms allow-downloads")
    );
    let authcheck_body = authcheck_resp.text().await.expect("text");
    assert_eq!(authcheck_body, "STRIPPED");

    // Verify scoped preview-session cookie flow (including bare path redirect without trailing slash).
    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let sess_resp = client
        .post(format!(
            "{}/compute/processes/{proc_id}/preview-session",
            server.base_url
        ))
        .bearer_auth(secret)
        .json(&json!({ "port": port }))
        .send()
        .await
        .expect("preview session")
        .error_for_status()
        .expect("200");
    let set_cookie = sess_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("set-cookie header")
        .to_string();
    assert!(set_cookie.contains("HttpOnly"), "cookie={set_cookie}");
    assert!(
        set_cookie.contains(&format!("Path=/preview/{proc_id}/{port};")),
        "cookie={set_cookie}"
    );
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let bare_redir = no_redirect
        .get(format!("{}/preview/{proc_id}/{port}", server.base_url))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .expect("bare preview");
    assert_eq!(bare_redir.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
    let cookie_hello = client
        .get(format!(
            "{}/preview/{proc_id}/{port}/hello.txt",
            server.base_url
        ))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .expect("cookie hello")
        .error_for_status()
        .expect("200")
        .text()
        .await
        .expect("text");
    assert_eq!(cookie_hello, "preview works!");

    // SSRF guard: undeclared port MUST be rejected with 403 Forbidden.
    let blocked = client
        .get(format!(
            "{}/preview/{proc_id}/{other_port}/",
            server.base_url
        ))
        .bearer_auth(secret)
        .send()
        .await
        .expect("blocked preview");
    assert_eq!(blocked.status(), reqwest::StatusCode::FORBIDDEN);
    let blocked_json: Value = blocked.json().await.expect("json");
    assert_eq!(blocked_json["code"], "port_not_exposed");

    // List processes and read buffered logs.
    let list_json: Value = client
        .get(format!(
            "{}/compute/processes?workspace_id={ws}",
            server.base_url
        ))
        .bearer_auth(secret)
        .send()
        .await
        .expect("list")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert!(
        list_json["processes"]
            .as_array()
            .expect("array")
            .iter()
            .any(|p| p["proc_id"] == proc_id)
    );

    let logs_json: Value = client
        .get(format!(
            "{}/compute/processes/{proc_id}/logs",
            server.base_url
        ))
        .bearer_auth(secret)
        .send()
        .await
        .expect("logs")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let combined_logs: String = logs_json["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|e| e["text"].as_str())
        .collect();
    assert!(
        combined_logs.contains("SERVER_READY"),
        "expected SERVER_READY in logs: {combined_logs}"
    );

    // Stop process and verify cleanup.
    let stop_json: Value = client
        .delete(format!(
            "{}/compute/processes/{proc_id}?commit=true",
            server.base_url
        ))
        .bearer_auth(secret)
        .send()
        .await
        .expect("stop")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(stop_json["stopped"], true);

    let list_after: Value = client
        .get(format!("{}/compute/processes", server.base_url))
        .bearer_auth(secret)
        .send()
        .await
        .expect("list after")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert!(
        list_after["processes"]
            .as_array()
            .expect("array")
            .is_empty()
    );
    assert!(
        TcpStream::connect(("127.0.0.1", port)).await.is_err(),
        "preview port should no longer be listening after stop"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn wave4_pty_websocket_auth_origin_and_commit() {
    let secret = "wave4-secret";
    let server = TestServer::start(Some(secret)).await;
    let client = reqwest::Client::new();
    let ws_id = create_ws(&client, &server.base_url, Some(secret)).await;

    // 1. Unauthenticated request rejected with 401.
    let unauth = client
        .get(format!(
            "{}/compute/pty?workspace_id={ws_id}",
            server.base_url
        ))
        .send()
        .await
        .expect("unauth pty");
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 1b. Legacy master-key subprotocol `kelson-auth.<secret>` is rejected with 401.
    let legacy_ws_url = format!("ws://{}/compute/pty?workspace_id={ws_id}", server.addr);
    let mut legacy_req = legacy_ws_url.clone().into_client_request().expect("ws req");
    legacy_req.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_str(&format!("kelson-auth.{secret}")).unwrap(),
    );
    assert!(
        tokio_tungstenite::connect_async(legacy_req).await.is_err(),
        "legacy kelson-auth.<secret> must be rejected"
    );

    // 2. Untrusted Origin rejected with 403.
    let bad_origin = client
        .get(format!(
            "{}/compute/pty?workspace_id={ws_id}",
            server.base_url
        ))
        .bearer_auth(secret)
        .header("Origin", "https://evil.example")
        .send()
        .await
        .expect("bad origin pty");
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // 3. Mint single-use PTY ticket and connect with `kelson-pty, kelson-ticket.<ticket>`.
    let ticket_json: Value = client
        .post(format!("{}/compute/pty/ticket", server.base_url))
        .bearer_auth(secret)
        .send()
        .await
        .expect("mint pty ticket")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let subproto = ticket_json["subprotocol"].as_str().expect("subprotocol");

    let ws_url = format!(
        "ws://{}/compute/pty?workspace_id={ws_id}&branch=main&cols=80&rows=24&commit=true",
        server.addr
    );
    let mut req = ws_url.into_client_request().expect("ws req");
    req.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_str(&server.base_url).unwrap(),
    );
    req.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_str(&format!("kelson-pty, {subproto}")).unwrap(),
    );

    let (mut socket, resp) = tokio_tungstenite::connect_async(req)
        .await
        .expect("connect pty ws");
    assert_eq!(
        resp.headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("kelson-pty")
    );

    // 3b. Replaying the consumed single-use ticket must be rejected.
    let mut replay_req = legacy_ws_url.into_client_request().expect("ws req");
    replay_req.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_str(&format!("kelson-pty, {subproto}")).unwrap(),
    );
    assert!(
        tokio_tungstenite::connect_async(replay_req).await.is_err(),
        "single-use PTY ticket replay must fail"
    );

    let first_msg = socket.next().await.expect("ready msg").expect("ok");
    let ready: Value = serde_json::from_str(first_msg.to_text().expect("text")).expect("json");
    assert_eq!(ready["type"], "ready");

    socket
        .send(Message::Text(
            json!({"type": "resize", "cols": 100, "rows": 30})
                .to_string()
                .into(),
        ))
        .await
        .expect("resize");
    socket
        .send(Message::Text(
            json!({"type": "input", "data": "echo PTY_MARKER && echo persisted > from_pty.txt && exit\n"})
                .to_string()
                .into(),
        ))
        .await
        .expect("input");

    let mut output_bytes = Vec::new();
    let mut exit_payload: Option<Value> = None;
    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            msg = socket.next() => {
                match msg {
                    Some(Ok(Message::Binary(b))) => output_bytes.extend_from_slice(&b),
                    Some(Ok(Message::Text(t))) => {
                        if let Ok(v) = serde_json::from_str::<Value>(t.as_str())
                            && v["type"] == "exit"
                        {
                            exit_payload = Some(v);
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(e)) => panic!("pty ws error: {e}"),
                }
            }
            _ = &mut deadline => panic!("timed out waiting for PTY exit; output={}", String::from_utf8_lossy(&output_bytes)),
        }
    }

    let out_text = String::from_utf8_lossy(&output_bytes);
    assert!(
        out_text.contains("PTY_MARKER"),
        "missing PTY_MARKER in PTY output: {out_text}"
    );
    let exit = exit_payload.expect("exit frame");
    assert_eq!(exit["exit_code"], 0);
    assert!(exit["committed_version"].as_str().is_some());

    let file_json: Value = client
        .get(format!(
            "{}/workspaces/{ws_id}/file?path=from_pty.txt",
            server.base_url
        ))
        .bearer_auth(secret)
        .send()
        .await
        .expect("read from_pty.txt")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(file_json["content"], "persisted\n");

    server.shutdown().await;
}

#[tokio::test]
async fn wave4_embedded_web_ui_and_auth_boundary() {
    let secret = "wave4-ui-secret";
    let server = TestServer::start(Some(secret)).await;
    let client = reqwest::Client::new();

    for path in ["/", "/ui"] {
        let resp = client
            .get(format!("{}{path}", server.base_url))
            .send()
            .await
            .expect("get ui");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains("text/html"), "unexpected content-type: {ct}");
        let html = resp.text().await.expect("html");
        assert!(html.contains("Kelson Console"));
        assert!(html.contains("/compute/exec/stream"));
        assert!(html.contains("/compute/pty"));
        assert!(html.contains("viewBox=\"0 0 32 32\""));
        assert!(html.contains("M4.1 11.15L11.05 12.25L9.95 13.95Z"));
        assert!(html.contains("data:image/svg+xml"));
        assert!(html.contains("id=\"healthDot\""));
        assert!(!html.contains("innerHTML"));
        assert!(!html.contains("outerHTML"));
        assert!(!html.contains("eval("));
    }

    // Protected API routes must still enforce Bearer auth.
    let unauth_ws = client
        .get(format!("{}/workspaces", server.base_url))
        .send()
        .await
        .expect("unauth workspaces");
    assert_eq!(unauth_ws.status(), reqwest::StatusCode::UNAUTHORIZED);

    server.shutdown().await;
}
