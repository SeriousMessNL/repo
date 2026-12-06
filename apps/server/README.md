# Citrine server

An independent Go module using the standard library. Requires Go 1.22 or newer.

Run from this directory:

```powershell
go run ./cmd/citrine-server
```

Visit `http://127.0.0.1:8080/health` for `{"status":"ok"}`. Press Ctrl+C for graceful shutdown.

Set `CITRINE_HTTP_ADDR` to override the default address:

```powershell
$env:CITRINE_HTTP_ADDR = '0.0.0.0:8080'
go run ./cmd/citrine-server
```

## Checks and builds

```powershell
go test ./...
go vet ./...
go build -o bin/citrine-server.exe ./cmd/citrine-server
```

Use `bin/citrine-server` for the output name on Linux and macOS.

## Layout

- `cmd/citrine-server`: executable startup and HTTP server lifecycle.
- `internal/api`: routing and HTTP handlers.
- `internal/config`: environment configuration.
- `internal/service`: server business logic.
- `internal/storage`: database access.
- `migrations`: future database migrations.
- `../../api/openapi.yaml`: client/server API contract.

`citrine/server` is a local module name. If this module is published separately, replace it and its imports with the repository's module path. No `go.work` or `go.sum` is needed for this single module with standard-library dependencies.

This starter has a liveness endpoint only. Database and account features can be added when their requirements are defined. The desktop app is not yet connected to the server.
