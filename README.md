# Fjord

Fjord is a fast, native GPU-rendered terminal emulator and SSH client for **macOS** and **Windows**, built in Rust with **GPUI** (Metal on macOS, DirectX on Windows).

## Architecture

Fjord is organized as a Cargo workspace:

- `crates/fjord-term` — Terminal emulation powered by `alacritty_terminal` (VT100/xterm parsing, grid state, scrollback, colors, selection, and title events).
- `crates/fjord-ssh` — Session transports: local PTY sessions via `portable-pty` (zsh/bash on macOS, PowerShell/WSL on Windows) and native Rust SSH via `russh` with 1Password SSH agent support.
- `crates/fjord-vault` — Encrypted file-per-object vault (`Argon2id` + `XChaCha20-Poly1305`) designed for conflict-free folder syncing across macOS and Windows.
- `crates/fjord-app` — Native GPU-accelerated desktop interface built with GPUI.

## Features

- **Native GPU UI**: Built with GPUI (Metal on macOS, DirectX on Windows) — fast startup, smooth scrolling, and low memory usage.
- **Local Terminal & Split Panes**: Powered by `alacritty_terminal` and `portable-pty` (`zsh`/`bash` on macOS, PowerShell/WSL on Windows) with tabs, recursive vertical/horizontal split panes (draggable resize handles, mixed local & SSH panes), scrollback search (`Cmd+F`) with regex & case toggles, clickable HTTP(S) URLs (`Cmd+Click` / `Ctrl+Click`), text selection, clipboard, and pixel-snapped crisp font rendering.
- **Native Rust SSH + 1Password SSH Agent**: Built-in `russh` client that speaks directly to 1Password's SSH agent on both macOS (`~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock`) and Windows (`\\.\pipe\openssh-ssh-agent`), triggering Touch ID / Windows Hello natively with no external bridge tools.
- **Encrypted File-Per-Object Vault & Conflict-Free Sync**: Saved hosts, groups, snippets, port forwards, and preferences are end-to-end encrypted (`Argon2id` + `XChaCha20-Poly1305` with UUID-bound AEAD associated data). Each object lives in its own `.fjord` file with atomic writes and live file watching so you can sync seamlessly via Dropbox, iCloud Drive, OneDrive, Syncthing, or Git without conflicts. Optional unlock key storage uses macOS Keychain and Windows Credential Manager.
- **Command Palette, Full SFTP, Snippets, Port Forwarding & SSH Config Import**: Press `Cmd+K` / `Ctrl+K` to jump to any saved host, snippet, or action; manage remote files over native SFTP (scrollable directory browser, download, multi-file upload & drag-and-drop, create folder, rename, confirmed delete); run encrypted snippets; manage live SSH port-forwarding tunnels; import hosts from `~/.ssh/config`; and use the right-click terminal context menu.
- **First-Run Setup, Settings & Theme Engine**: Clean onboarding screen on first launch, full Settings view (`Cmd+,` / `Ctrl+,`) with typography controls (font family, size, line height, weight, ligatures, live preview), built-in application layout themes (`Obsidian`, `Standard`, `Compact`, `Paper`, `Relaxed`, `Minimal`, `Noctis`), 12 curated terminal color schemes (`Pitch Black`, `Fjord Dark`, `Catppuccin Mocha/Latte`, `Gruvbox Dark`, `Nord`, `Tokyo Night`, `Dracula`, `One Dark`, `Solarized Dark`, `Noctis`, `Paper Light`), plus custom JSON color scheme support in `<config_dir>/Fjord/themes/`.

## Keyboard Shortcuts

| Action | macOS | Windows |
| --- | --- | --- |
| Command Palette | `Cmd+K` | `Ctrl+K` |
| Settings | `Cmd+,` | `Ctrl+,` |
| New Local Tab | `Cmd+T` | `Ctrl+Shift+T` |
| Quick Connect SSH | `Cmd+Shift+S` | `Ctrl+Shift+S` |
| Split Vertically (Right) | `Cmd+D` | `Ctrl+Shift+D` |
| Split Horizontally (Down) | `Cmd+Shift+D` | `Ctrl+Shift+E` |
| Split Right with SSH | `Cmd+Option+D` | `Ctrl+Alt+D` |
| Next / Previous Pane | `Cmd+Option+Arrows`, `Cmd+]` / `Cmd+[` | `Ctrl+Alt+Arrows`, `Alt+]` / `Alt+[` |
| Find in Terminal | `Cmd+F` | `Ctrl+Shift+F` |
| Open Link in Browser | `Cmd+Click` | `Ctrl+Click` |
| SFTP File Browser | `Cmd+Shift+F` | `Ctrl+Alt+F` |
| Snippets & Port Forwards | `Cmd+Shift+P` | `Ctrl+Shift+P` |
| Toggle Hosts Sidebar | `Cmd+B` | `Ctrl+B` |
| Close Active Pane / Tab | `Cmd+W` | `Ctrl+Shift+W` |
| Switch Tabs | `Cmd+1..9`, `Ctrl+Tab` | `Alt+1..9`, `Ctrl+Tab` |
| Copy / Paste | `Cmd+C` / `Cmd+V` | `Ctrl+Shift+C` / `Ctrl+Shift+V` |
| Zoom In / Out / Reset | `Cmd+=` / `Cmd+-` / `Cmd+0` | `Ctrl+=` / `Ctrl+-` / `Ctrl+0` |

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
