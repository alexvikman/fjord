# Fjord

Fjord is a fast, native GPU-rendered terminal emulator and SSH client for **macOS** and **Windows**, built in Rust with **GPUI** (Metal on macOS, DirectX on Windows).

## Architecture

Fjord is organized as a Cargo workspace:

- `crates/fjord-term` — Terminal emulation powered by `alacritty_terminal` (VT100/xterm parsing, grid state, scrollback, colors, selection, and title events).
- `crates/fjord-ssh` — Session transports: local PTY sessions via `portable-pty` (zsh/bash on macOS, PowerShell/WSL on Windows) and native Rust SSH via `russh` with 1Password SSH agent support.
- `crates/fjord-vault` — Encrypted file-per-object vault (`Argon2id` + `XChaCha20-Poly1305`) designed for conflict-free folder syncing across macOS and Windows.
- `crates/fjord-app` — Native GPU-accelerated desktop interface built with GPUI.

## Building & Running

### Prerequisites

- Latest stable Rust toolchain (`rustup update stable`)
- **macOS:** Xcode (with Metal toolchain) or enable the `runtime-shaders` feature for Command Line Tools only
- **Windows:** Visual Studio Build Tools (MSVC) with Windows SDK

### Run locally

```bash
cargo run -p fjord-app
```

If building on macOS without the full Xcode Metal toolchain:

```bash
cargo run -p fjord-app --features runtime-shaders
```
