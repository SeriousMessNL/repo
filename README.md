# Citrine

A Tauri 2 desktop app with React, TypeScript, Vite, and a Rust backend.

The Go server lives in `apps/server` as an independent module. See its [README](apps/server/README.md) for run and build commands. Its HTTP contract is in `api/openapi.yaml`.

To start the server from the repository root (requires Go 1.22 or newer):

```powershell
go -C apps/server run ./cmd/citrine-server
```

## Development

Run these commands from the repository root.

```powershell
pnpm.cmd -r install
pnpm.cmd tauri dev
```

The second command starts Vite and opens the desktop app with hot reload. On this machine, use `pnpm.cmd` because PowerShell blocks the `pnpm.ps1` wrapper.

## Checks and builds

```powershell
pnpm.cmd build
cargo check --workspace
pnpm.cmd tauri build
```

The frontend build goes to `apps/desktop/dist/`. Desktop builds and installers go to `target/release/` and its `bundle/` directory.

For a browser-only frontend preview, run `pnpm.cmd dev`. The sample Greet action calls Rust and requires the desktop app.

## Project layout

The root Cargo workspace owns the Rust lockfile and build profiles. The pnpm workspace owns the frontend lockfile and forwards root commands to the desktop package.

- `crates/citrine-core/`: application logic with no Tauri dependency.
- `Cargo.toml`: Rust workspace configuration.
- `pnpm-workspace.yaml`: frontend workspace configuration.

- `apps/desktop/src/App.tsx`: React starter UI and example Rust command call.
- `apps/desktop/src/App.css`: UI styles.
- `apps/desktop/src-tauri/src/lib.rs`: thin Rust commands and Tauri setup.
- `apps/desktop/src-tauri/tauri.conf.json`: app name, window, build, and bundle settings.
- `apps/desktop/src-tauri/capabilities/`: permissions exposed to the frontend.

The app identifier is `com.citrine.app`; change it before distribution if you have a preferred identifier. The starter includes Tauri's default icons.

Windows development requires Rust with the MSVC toolchain, Visual Studio C++ build tools, and WebView2. See the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) and [official project templates](https://v2.tauri.app/start/create-project/).

Add further logic crates under `crates/` as responsibilities emerge, and register them in the root Cargo workspace. The sample greeting lives in `citrine-core`; the desktop command calls it.
