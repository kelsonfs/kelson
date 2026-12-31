# kelson-client

Async Rust HTTP + SSE client SDK for [`kelson serve`](https://github.com/kelsonfs/kelson).

Provides typed wrappers over `kelson-api-types` for zero-VM workspace reads/writes/diffs/grep, atomic file batches, O(1) CoW branch forks and three-way merges, on-demand compute execution, Bearer authentication, and SSE change streams with `Last-Event-ID` catch-up.

## Usage

```toml
[dependencies]
kelson-client = "0.1"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

```rust,no_run
use kelson_client::KelsonClient;

# async fn example() -> kelson_client::Result<()> {
let client = KelsonClient::new("http://127.0.0.1:8080");
let health = client.health().await?;
println!("status={}", health.status);
# Ok(())
# }
```

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)) at your option.
