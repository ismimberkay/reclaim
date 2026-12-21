# Contributing to Reclaim

Contributions are welcome, especially community application/mod recipes, Windows discovery improvements, localization updates (`TR`/`EN`), and test coverage.

## Prerequisites

- Windows 10 or Windows 11 (x64)
- Rust 1.94+ (`x86_64-pc-windows-msvc` toolchain) with `rustfmt` and `clippy`
- Node.js 20.19+ (or 22.12+) and `pnpm` 10.26+
- Microsoft Edge WebView2 Runtime

## Development Setup

```powershell
pnpm install
pnpm typecheck
pnpm test
pnpm build
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Run the desktop app in development mode:

```powershell
# Terminal 1
pnpm dev

# Terminal 2
cargo run -p reclaim --no-default-features
```

`--no-default-features` connects Tauri to `pnpm dev` (`http://127.0.0.1:1427`). Run `pnpm build` before `cargo build --release -p reclaim` so `dist/` is generated for embedded assets.

## Adding a Community Recipe

1. Add a JSON recipe file under `recipes/<recipe-id>.json`.
2. Use supported path tokens (`{USERPROFILE}`, `{APPDATA}`, `{LOCALAPPDATA}`, `{LOCALLOW}`, `{DOCUMENTS}`, `{PUBLIC_DOCUMENTS}`, `{DESKTOP}`, `{PICTURES}`, `{DOWNLOADS}`, `{VIDEOS}`, `{MUSIC}`, `{SAVED_GAMES}`, `{PROGRAMDATA}`, `{PROGRAMFILES}`, `{PROGRAMFILES_X86}`, `{STEAM_USERDATA}`, `{STEAM_LIBRARY:<appid>}`, `{EXISTING_DIR:<path>}`) instead of hardcoded paths.
3. Tag `os_compat` (`common`, `win10_only`, or `win11_only`), `requires_admin`, `sensitivity`, `process_names`, and `include`/`exclude` globs accurately.
4. Register the new recipe in `crates/reclaim-core/src/recipes.rs` (`BUILTIN_RECIPES`) so it is embedded in release builds and passes the disk-sync unit test.
5. Run `cargo test -p reclaim-core` to verify schema parsing and registration.

## Pull Request Checklist

- All Rust checks pass: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
- All frontend checks pass: `pnpm typecheck`, `pnpm test`, and `pnpm build`.
- Any new UI strings have 100% key parity across `src/i18n/en.json` and `src/i18n/tr.json`.
- No secrets, local paths, or personal machine identifiers appear in code, tests, or documentation.
- Security-sensitive changes (crypto, path validation, UAC elevation, registry/service/task restore) include targeted regression tests.
