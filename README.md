# Fjord

Fjord is a fast, 100% native GPU-rendered terminal emulator and SSH client for **macOS** and **Windows**, built in Rust with **GPUI** (Metal + CoreText on macOS, Direct3D 11 + DirectWrite on Windows).

## Architecture

Fjord is organized as a Cargo workspace:

- `crates/fjord-term` — Terminal emulation powered by `alacritty_terminal` (VT100/xterm parsing, compact packed cell snapshots, scrollback search, `OSC 7`/`OSC 8`/`OSC 133` shell & hyperlink handling, `DEC 2026` synchronized output, `DEC 2031` color-scheme reporting, styled/colored underlines, extended `CSI u` keyboard & SGR mouse encoding, and bounded `APC G` inline graphics decoding).
- `crates/fjord-ssh` — Session transports: local PTY sessions via `portable-pty` (`zsh`/`bash` on macOS, PowerShell/WSL on Windows) and native Rust SSH/SFTP/port-forwarding via `russh` with 1Password SSH Agent support, per-host session multiplexing, Happy Eyeballs (RFC 8305) IPv6/IPv4 racing, and pipelined SFTP transfers.
- `crates/fjord-vault` — Encrypted file-per-object vault (`Argon2id` + `XChaCha20-Poly1305` with UUID-bound AEAD associated data) designed for conflict-free folder syncing across macOS and Windows.
- `crates/fjord-app` — Native GPU-accelerated desktop interface built with GPUI, including local IPC control, CLI subcommands, and `fjord://` URL handling.

## Features

- **100% Native GPU Rendering**: Built with GPUI using Metal and CoreText on macOS (with native `NSWindow` dark/light appearance sync for crisp continuous-corner window bezels) and Direct3D 11 + DirectWrite on Windows — fast startup, low memory footprint, and pixel-snapped crisp typography.
- **Modern Terminal Protocol Support**:
  - **Tabs & Recursive Split Panes**: Mix local shells and SSH sessions in the same tab with draggable split handles, **Pane Zoom** (`Cmd+Shift+Enter` / `Ctrl+Shift+Enter`), **Broadcast Input** to all panes in a tab (`Cmd+Shift+I` / `Ctrl+Shift+I`), **Multi-Window** (`Cmd+N` / `Ctrl+Shift+N`), inline tab renaming (double-click or `Cmd+Shift+R`), drag-and-drop tab reordering, host environment color tags, and immediate pane/tab close on interactive shell exit (`Ctrl+D` / `exit`).
  - **Progress Bars, Bell Badges & Background Notifications**: Supports `OSC 9;4` tab progress bars (normal, error, indeterminate, paused), inactive-tab bell indicators, and native OS desktop notifications (`OSC 9` / `OSC 777`) when Fjord is in the background.
  - **Scrollback Export**: Save full terminal scrollback transcripts to `.log`/`.txt` via `Cmd+Shift+E` / `Ctrl+Alt+E` or the right-click context menu.
  - **Mouse & Keyboard Protocols**: SGR (`DEC 1006`) and legacy X10 mouse reporting (hold `Shift` to bypass for local selection/context menu), plus extended `CSI u` keyboard reporting (`DISAMBIGUATE_ESC_CODES` / `REPORT_ALL_KEYS_AS_ESC`).
  - **Synchronized Output (`DEC 2026`)**: Eliminates tearing and partial frames in full-screen terminal applications, guarded by a 150 ms watchdog timer.
  - **Styled & Colored Underlines (`CSI 4:1..5 m`, `CSI 58 m`)**: Single, double, GPU-rendered curly undercurl, dotted, and dashed underlines with custom underline colors.
  - **Shell Integration (`OSC 7` & `OSC 133`)**: New local tabs and splits inherit the active pane's working directory; jump directly between previous and next shell prompts (`Cmd+Shift+Up/Down` or `Ctrl+Shift+Up/Down`).
  - **Hyperlinks (`OSC 8`) & URL Detection**: Hover with `Cmd` / `Ctrl` to underline and open `http://` / `https://` links in your default browser.
  - **Live Theme Notifications & Size Queries**: Responds to `DEC 2031` / `CSI ? 996 n` light/dark theme queries and `CSI 14t`/`16t`/`18t` pixel/cell dimension requests.
  - **GPU Inline Graphics (`APC G`)**: Bounded inline image protocol (`a=q/t/T/p/d`, chunked Base64, PNG/RGBA/RGB + zlib) rendered directly on the GPU with an LRU cache and automatic VRAM cleanup.
- **High-Performance SSH & 1Password SSH Agent**:
  - Speaks directly to 1Password's SSH agent on macOS (`~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock`) and Windows (`\\.\pipe\openssh-ssh-agent`), triggering Touch ID / Windows Hello natively with no external bridge tools.
  - Per-host SSH connection pooling/multiplexing (with 60 s idle TTL and automatic scrub on vault lock), Happy Eyeballs IPv6/IPv4 connection racing, cached per-host agent key prioritization, pipelined PTY + shell open, multi-hop **Jump Host / Bastion (`ProxyJump`)** tunneling in pure Rust (`direct-tcpip`), configurable **SSH Keepalive**, and one-key **Reconnect** (`R`) on connection failures.
- **Connection Manager, Encrypted Vault & Conflict-Free Sync**:
  - Dedicated **Connection Manager** (`Cmd+O` / `Ctrl+Shift+O`) for saved hosts, groups, tags, search, Quick Connect with Save to Connection Manager, and one-click Connect / Split / SFTP actions, plus a keyboard-navigable sidebar (`Cmd+B` auto-focuses search with `Up`/`Down`/`Enter` host launching).
  - End-to-end encrypted file-per-object vault (`Argon2id` + `XChaCha20-Poly1305`) with atomic writes and live file watching so you can sync via Dropbox, iCloud Drive, OneDrive, Syncthing, or Git without conflicts. Optional unlock key storage uses macOS Keychain and Windows Credential Manager.
- **Command Palette, Pipelined SFTP, Snippets, Port Forwarding & SSH Config Import**:
  - Press `Cmd+K` / `Ctrl+K` to jump to any host, snippet, or action.
  - Persistent pipelined SFTP browser (scrollable directory view, downloads, multi-file upload & drag-and-drop, create folder, rename, confirmed delete).
  - Encrypted snippets, live loopback SSH port-forwarding tunnels, `~/.ssh/config` import, and right-click terminal context menu.
- **First-Run Setup, Settings & Theme Engine**:
  - Guided onboarding on first launch, Settings view (`Cmd+,` / `Ctrl+,`) with explicit Save, **editable keyboard shortcuts** (Settings → Keybindings with live shortcut recording and one-click reset), configurable scrollback history and SSH keepalive, optional native OS close/quit confirmation (`Confirm before quitting`), typography controls (font family, size, line height, weight, ligatures, live preview), 7 application themes (`Obsidian` default, `Standard`, `Compact`, `Paper`, `Relaxed`, `Minimal`, `Noctis`), 12 terminal color schemes (`Pitch Black` default, `Fjord Dark`, `Catppuccin Mocha/Latte`, `Gruvbox Dark`, `Nord`, `Tokyo Night`, `Dracula`, `One Dark`, `Solarized Dark`, `Noctis`, `Paper Light`), plus custom JSON color schemes in `<config_dir>/Fjord/themes/`.
- **CLI, `fjord://` URL Scheme & Local IPC Control**:
  - Automate tabs, splits, SSH/SFTP sessions, and window focus from shell scripts, launchers, or OS automation tools without spawning duplicate windows.

## CLI & `fjord://` URL Automation

When Fjord is already running, CLI commands and `fjord://` URLs are dispatched directly to the active window over an authenticated local IPC channel (a user-private Unix domain socket with peer-UID verification on macOS/Unix, or a 256-bit token-authenticated loopback listener on Windows). If no instance is running, Fjord cold-launches directly into the requested action.

SSH and SFTP targets resolve automatically in order: **1) saved Vault host** (name, UUID, `user@host`, or hostname) → **2) `~/.ssh/config` alias** → **3) direct `user@host[:port]`**.

```bash
# Open a new local tab in a specific directory
fjord-app tab --cwd ~/Projects

# Split the active pane vertically (right) or horizontally (down)
fjord-app split --right
fjord-app split --down --cwd /tmp

# Connect via SSH in a new tab or split pane
fjord-app ssh prod
fjord-app ssh root@10.0.0.5:2222 --split right

# Open the SFTP file browser for a host
fjord-app sftp prod

# Bring Fjord to the foreground
fjord-app focus

# Dispatch fjord:// URLs directly
fjord-app open "fjord://ssh/prod?split=right"
fjord-app "fjord://tab?cwd=/tmp"
```

Supported `fjord://` URL forms:
- `fjord://tab[?cwd=/path]` / `fjord://new-tab[?cwd=/path]`
- `fjord://split[?direction=right|down&cwd=/path]`
- `fjord://ssh/<target>[?split=right|down]` / `fjord://connect/<target>[?split=right|down]`
- `fjord://sftp/<target>`
- `fjord://focus`

## Security Highlights

See [`SECURITY.md`](SECURITY.md) for the security model, threat boundaries, and vulnerability reporting.

- **No arbitrary command execution over URLs or IPC**: Only safe navigation and SSH/SFTP connection intents are accepted; control characters and unknown JSON fields are rejected.
- **Authenticated Local IPC**: `0o700` directory, `0o600` socket, symlink refusal, and `getpeereid` / `SO_PEERCRED` same-user checks on Unix/macOS; per-session 256-bit random token (constant-time verified) on Windows.
- **Hardened Terminal & Graphics Engine**: `OSC 52` clipboard reads disabled and writes size-capped; bracketed paste strips escape injection sequences; `OSC 8` restricted to `http://` and `https://`; `APC G` graphics strictly blocks local file/shared-memory media (`t=f/t/s`) and enforces dimension/memory caps.
- **Hardened SSH, SFTP & Vault**: Strict `known_hosts` verification (TOFU or Strict policy), symlink refusal (`O_NOFOLLOW`) on SFTP uploads/downloads, loopback-only port forwards, memory zeroization for passphrases/passwords, and AEAD-authenticated vault files resistant to tampering or file swapping.

## Keyboard Shortcuts

| Action | macOS | Windows |
| --- | --- | --- |
| Command Palette | `Cmd+K` | `Ctrl+K` |
| Connection Manager | `Cmd+O` | `Ctrl+Shift+O` |
| Settings | `Cmd+,` | `Ctrl+,` |
| New Local Tab | `Cmd+T` | `Ctrl+Shift+T` |
| New Window | `Cmd+N` | `Ctrl+Shift+N` |
| Quick Connect SSH | `Cmd+Shift+S` | `Ctrl+Shift+S` |
| Split Vertically (Right) | `Cmd+D` | `Ctrl+Shift+D` |
| Split Horizontally (Down) | `Cmd+Shift+D` | `Ctrl+Shift+E` |
| Split Right with SSH | `Cmd+Option+D` | `Ctrl+Alt+D` |
| Zoom / Unzoom Active Pane | `Cmd+Shift+Enter` | `Ctrl+Shift+Enter` |
| Toggle Broadcast Input (All Panes) | `Cmd+Shift+I` | `Ctrl+Shift+I` |
| Next / Previous Pane | `Cmd+Option+Arrows`, `Cmd+]` / `Cmd+[` | `Ctrl+Alt+Arrows`, `Alt+]` / `Alt+[` |
| Jump to Prev / Next Prompt (`OSC 133`) | `Cmd+Shift+Up` / `Cmd+Shift+Down` | `Ctrl+Shift+Up` / `Ctrl+Shift+Down` |
| Rename Active Tab | `Cmd+Shift+R` (or double-click tab) | `Ctrl+Alt+R` (or double-click tab) |
| Export Scrollback Log | `Cmd+Shift+E` | `Ctrl+Alt+E` |
| Find in Terminal | `Cmd+F` | `Ctrl+Shift+F` |
| Open Link in Browser | `Cmd+Click` | `Ctrl+Click` |
| Clear Terminal | `Cmd+Shift+K` | — |
| SFTP File Browser | `Cmd+Shift+F` | `Ctrl+Alt+F` |
| Snippets & Port Forwards | `Cmd+Shift+P` | `Ctrl+Shift+P` |
| Toggle Hosts Sidebar (auto-focus search) | `Cmd+B` | `Ctrl+B` |
| Close Active Pane / Tab | `Cmd+W` | `Ctrl+Shift+W` |
| Switch Tabs | `Cmd+1..9`, `Cmd+Shift+[/]`, `Ctrl+Tab` | `Alt+1..9`, `Ctrl+Tab` |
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

### Build release binary & run checks

```bash
# Enable local pre-commit secret scanning (gitleaks)
git config core.hooksPath .githooks

# Run the full local check suite (clippy, tests, cargo-deny, shellcheck, gitleaks)
./ci/check.sh

# Build optimized release binary
cargo build --release -p fjord-app
```

### Native Packaging (macOS `.app` & Windows)

- **macOS (`dist/Fjord.app` with icon & `fjord://` URL registration):**
  ```bash
  ./scripts/bundle-macos.sh             # Build release dist/Fjord.app
  ./scripts/bundle-macos.sh --install   # Install to /Applications/Fjord.app + ~/.local/bin/fjord
  ```
- **Windows (`dist/Fjord-Windows/fjord.exe` + per-user `fjord://` registration):**
  ```powershell
  .\scripts\package-windows.ps1 -RegisterUrlScheme
  ```

### Prebuilt Nightly Releases

Automated immutable nightly pre-releases (`nightly-YYYYMMDD-HHMMSS-<sha>`) for **macOS (Apple Silicon)** and **Windows (`x86_64`)** — complete with Ed25519-signed `SHA256SUMS.txt` + `SHA256SUMS.sig` and SLSA build provenance attestations — are published automatically on every green push to `main` under [GitHub Releases](https://github.com/alexvikman/fjord/releases) (automatically pruning older nightlies while keeping the latest two).
