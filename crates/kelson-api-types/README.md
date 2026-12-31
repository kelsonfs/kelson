# kelson-api-types

Shared REST API, OpenAPI 3.1 (`utoipa`), and SSE wire types for [Kelson](https://github.com/kelsonfs/kelson) versioned agent workspaces and on-demand compute.

Used by `kelson-server` to generate `/openapi.json` (`docs/openapi.json`) and as the canonical DTO contract across the Rust (`kelson-client`), Python (`kelson-sdk`), TypeScript (`@kelsonfs/sdk`), and Go SDKs.

## Usage

```toml
[dependencies]
kelson-api-types = "0.1"
```

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)) at your option.
