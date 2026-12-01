# ACAP Desktop — Tauri v2 Native Shell (`src-tauri`)

This crate wraps `acap-desktop-core` in a native **Tauri v2** desktop application (`ao.hangalo.acap.desktop`) serving the offline React/Vite frontend from `../ui/dist`.

It is intentionally listed under `[workspace] exclude` in the root `Cargo.toml` so `cargo test --workspace --offline` builds and tests 100% of the pure-Rust core, CLI, FFI, and desktop backend (`acap-desktop-core`) without requiring Linux WebKitGTK system headers.

## System Prerequisites for Native Desktop Builds

- **Linux (Debian/Ubuntu):**
  ```bash
  sudo apt-get install libwebkit2gtk-4.1-dev build-essential curl wget file \
    libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev
  ```
- **Windows:** WebView2 Runtime (preinstalled on Windows 10/11) + MSVC Build Tools.
- **macOS:** Xcode Command Line Tools.

## Icons for Release Bundling

Binary icon files (`.png`, `.ico`, `.icns`) are intentionally omitted from Git until release packaging. Before building release installers (`cargo tauri build`), generate platform icons from the Hangalo ACAP master SVG via:

```bash
npx @tauri-apps/cli icon path/to/acap-icon.svg
```

and add the generated paths to `bundle.icon` in `tauri.conf.json`.
