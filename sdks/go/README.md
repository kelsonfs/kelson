# Kelson Go SDK

Zero-dependency Go (`net/http` + `context.Context`) client for [Kelson](https://github.com/kelsonfs/kelson).

## Installation

```bash
go get github.com/kelsonfs/kelson/sdks/go@latest
```

## Usage

```go
package main

import (
	"context"
	"fmt"
	"os"

	kelson "github.com/kelsonfs/kelson/sdks/go"
)

func main() {
	ctx := context.Background()
	client := kelson.NewClient(
		"http://127.0.0.1:8080",
		kelson.WithAPIKey(os.Getenv("KELSON_API_KEY")),
	)

	ws, err := client.CreateWorkspace(ctx, "demo")
	if err != nil {
		panic(err)
	}

	// Zero-VM workspace write and search
	if _, err := ws.Write(ctx, "hello.txt", "world\n", "init", false); err != nil {
		panic(err)
	}

	// O(1) branch fork + on-demand compute execution
	feat, err := ws.ForkBranch(ctx, "feat/run", "")
	if err != nil {
		panic(err)
	}
	res, err := feat.Exec(ctx, kelson.ExecOptions{Command: "cat hello.txt"})
	if err != nil {
		panic(err)
	}
	fmt.Print(res.Stdout)

	// Three-way merge (pass empty base "" or call MergeAuto for server-computed LCA)
	if _, err := ws.MergeAuto(ctx, "feat/run"); err != nil {
		panic(err)
	}
}
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
