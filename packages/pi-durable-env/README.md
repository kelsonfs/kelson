# `@kelsonfs/pi-durable-env`

Optional TypeScript `ExecutionEnv` adapter implementing `@earendil-works/pi-durable` over a running [Kelson](https://github.com/kelsonfs/kelson) server (`kelson serve`).

Exports `KelsonExecutionEnv` (with native `KelsonSseWatcher` SSE catch-up), `KelsonEnvOptions`, and `KelsonHttpClient`.

## Install

```bash
npm install @kelsonfs/pi-durable-env
```

## Usage

```ts
import { KelsonExecutionEnv } from "@kelsonfs/pi-durable-env";

const env = new KelsonExecutionEnv({
  baseUrl: "http://127.0.0.1:8080",
  workspaceId: "my-workspace",
  apiKey: process.env.KELSON_API_KEY,
});
```

## Development & Tests

```bash
npm ci
npm run typecheck
npm run build
npm test
```

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)) at your option.
