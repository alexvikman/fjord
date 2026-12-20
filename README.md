# Fjord

Fjord is a fast, 100% native GPU-rendered terminal emulator and SSH client for **macOS** and **Windows**, built in Rust with **GPUI** (Metal + CoreText on macOS, Direct3D 11 + DirectWrite on Windows).

[![CI](https://github.com/alexvikman/fjord/actions/workflows/ci.yml/badge.svg)](https://github.com/alexvikman/fjord/actions/workflows/ci.yml)

## Installation

Download the latest **Stable** or **Nightly** installer from [GitHub Releases](https://github.com/alexvikman/fjord/releases):

- **macOS (Apple Silicon):** Open `Fjord-*-macos-arm64.dmg` and drag `Fjord.app` into `/Applications`.
- **Windows (`x86_64`):** Run `Fjord-*-windows-x86_64.msi` (or extract the portable `.zip`).
- **In-App Updates:** Open **Settings → Updates** to switch between **Stable** tagged releases and **Nightly** builds from `main`. Every update verifies Ed25519 signatures (`SHA256SUMS.sig`), SHA-256 checksums, and monotonic rollback protection before installing.

## Architecture

Fjord is organized as a Cargo workspace (with `#![forbid(unsafe_code)]` across `fjord-ssh`, `fjord-term`, and `fjord-vault`):

- `crates/fjord-term` — Terminal emulation powered by `alacritty_terminal` (VT100/xterm parsing, compact packed cell snapshots, scrollback search, `OSC 7`/`OSC 8`/`OSC 9;9`/`OSC 10/11/12`/`OSC 133`, `DEC 2026` synchronized output, `DEC 2031` color-scheme reporting, `DEC 2048` in-band resize, `XTGETTCAP`/`XTVERSION`, styled/colored underlines, extended `CSI u` keyboard & SGR mouse encoding, and bounded `APC G` inline graphics).
- `crates/fjord-ssh` — Session transports: local PTY sessions via `portable-pty` (`zsh`/`bash` on macOS, PowerShell/WSL on Windows) with live foreground process detection, plus native Rust SSH/SFTP/port-forwarding via `russh` with 1Password SSH Agent support, RFC 1928 SOCKS5 dynamic forwarding (`-D`), RFC 4253 §9 automatic session rekeying, RFC 4256 interactive MFA (`keyboard-interactive`), OpenSSH host certificate verification (`@cert-authority` / `@revoked`), opt-in `ForwardAgent`, per-host session multiplexing, Happy Eyeballs (RFC 8305) IPv6/IPv4 racing, and pipelined SFTP transfers.
- `crates/fjord-vault` — Encrypted file-per-object vault (`Argon2id` + `XChaCha20-Poly1305` with UUID-bound AEAD associated data) designed for conflict-free folder syncing across macOS and Windows.
- `crates/fjord-app` — Native GPU-accelerated desktop interface built with GPUI, including local IPC control, CLI subcommands, `fjord://` URL handling, and the signed Stable/Nightly updater.

## Features

- **100% Native GPU Rendering**: Built with GPUI using Metal + CoreText on macOS (with native `NSWindow` appearance sync) and Direct3D 11 + DirectWrite on Windows — fast startup, low memory footprint, and pixel-snapped crisp typography.
- **Rounded Terminal Cards, Live App Headers & Pill Tabs**:
  - Each terminal pane renders inside a rounded card with a dedicated header displaying an app icon, the **live foreground application** (`zsh`, `nvim`, `cargo test`, `docker compose`, `ssh`, `powershell`, etc.), shortened working directory or SSH target, quick split/close actions, and live busy/ready status indicators.
  - Clear active vs. inactive pane border contrast when split, draggable split dividers, **Pane Zoom** (`Cmd+Shift+Enter` / `Ctrl+Shift+Enter`), **Broadcast Input** (`Cmd+Shift+I` / `Ctrl+Shift+I`), **Multi-Window** (`Cmd+N` / `Ctrl+Shift+N`), rounded pill tabs with a right-click context menu (Rename Tab popup, Duplicate, Split, Close / Close Others / Close to Right), drag-and-drop tab reordering, full hover tooltips, a titlebar **Hosts** toggle, and **Settings** as a native workspace tab.
- **Modern Terminal Protocol Support**:
  - **Background Activity, Progress Bars & Notifications**: Inactive-tab output/command-finished badges (`OSC 133;D`), `OSC 9;4` progress bars (normal, error, indeterminate, paused), bell indicators, and native OS desktop notifications (`OSC 9` / `OSC 777`) when Fjord is in the background.
  - **Shell Integration & Working Directory Inheritance (`OSC 7`, `OSC 9;9`, `OSC 133`)**: New local tabs and split panes inherit the active pane's current working directory (configurable in Settings); jump directly between previous and next shell prompts (`Cmd+Shift+Up/Down` or `Ctrl+Shift+Up/Down`).
  - **Synchronized Output (`DEC 2026`) & Flicker-Free Redraws**: Eliminates tearing and cursor flicker in full-screen TUIs and high-output streams (`DECTCEM` coalescing + 150 ms watchdog).
  - **Mouse, Keyboard & Resize Protocols**: SGR (`DEC 1006`) and legacy X10 mouse reporting (`Shift` bypass for local selection), extended `CSI u` keyboard reporting, `DEC 2048` in-band resize notifications, `XTGETTCAP`, `XTVERSION`, `DEC 2031` light/dark theme reporting, and live `OSC 10/11/12` color palette sync.
  - **Styled Underlines, Hyperlinks & GPU Inline Graphics**: `CSI 4:1..5 m` / `CSI 58 m` curly undercurls and custom underline colors, `OSC 8` + URL detection with homograph/spoofing warnings, `Cmd`/`Ctrl+Click` to open links, scrollback export (`Cmd+Shift+E` / `Ctrl+Alt+E`), and bounded GPU `APC G` inline images.
- **High-Performance Native SSH, SFTP & Forwarding**:
  - Speaks directly to 1Password's SSH agent on macOS (`~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock`) and Windows (`\\.\pipe\openssh-ssh-agent`), triggering Touch ID / Windows Hello natively.
  - Per-host SSH connection multiplexing, Happy Eyeballs (RFC 8305) IPv6/IPv4 racing, multi-hop **Jump Host / Bastion (`ProxyJump`)** tunneling in pure Rust, interactive **MFA / PAM (`keyboard-interactive`, RFC 4256)** modal prompts, automatic **session rekeying (RFC 4253 §9)**, **local (`-L`) and SOCKS5 dynamic (`-D`, RFC 1928) port forwarding**, opt-in **SSH agent forwarding**, configurable keepalives, and one-key **Reconnect (`R`)**.
  - Persistent pipelined SFTP browser with downloads, multi-file upload & drag-and-drop, folder creation, rename, and confirmed delete.
- **Connection Manager, Encrypted Vault & Conflict-Free Sync**:
  - Dedicated **Connection Manager** (`Cmd+O` / `Ctrl+Shift+O`) and collapsible **Hosts** sidebar (`Cmd+B` / `Ctrl+B`) with groups, tags, instant search, `~/.ssh/config` import, and encrypted snippets.
  - End-to-end encrypted file-per-object vault (`Argon2id` + `XChaCha20-Poly1305`) with atomic writes, idle auto-lock, and live file watching for conflict-free syncing via Dropbox, iCloud Drive, OneDrive, Syncthing, or Git. Optional unlock key storage uses macOS Keychain and Windows Credential Manager.
- **Themes, Typography & Settings**:
  - Full-pane **Settings** tab (`Cmd+,` / `Ctrl+,`) with instant live preview, editable keyboard shortcuts (Settings → Keybindings), typography controls (`12.5 px`, `1.25×` line height, font family, weight, ligatures), 8 application themes (**Slate** default, `Minimal`, `Obsidian`, `Standard`, `Compact`, `Paper`, `Relaxed`, `Noctis`), 13 built-in terminal color schemes (**Slate Dark** default, `Pitch Black`, `Fjord Dark`, `Catppuccin Mocha/Latte`, `Gruvbox Dark`, `Nord`, `Tokyo Night`, `Dracula`, `One Dark`, `Solarized Dark`, `Noctis`, `Paper Light`), plus custom JSON schemes in `<config_dir>/Fjord/themes/`.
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

- **No arbitrary command execution over URLs or IPC**: Only safe navigation and SSH/SFTP intents are accepted; control characters, path traversal, and unknown JSON fields are rejected.
- **Authenticated Local IPC**: `0o700` directory, `0o600` socket, symlink refusal, and `getpeereid` / `SO_PEERCRED` same-user checks on Unix/macOS; per-session 256-bit random token (constant-time verified) on Windows.
- **Hardened Terminal & Paste Safety**: Multiline/control-character paste confirmation guard, macOS Secure Keyboard Entry during sensitive prompts (or always-on in Settings), `OSC 52` clipboard reads disabled and writes restricted to focused panes, `OSC 8` restricted to `http://`/`https://` with Punycode/spoofed-host warnings, `OSC 7`/`OSC 9;9` UNC/network path rejection, and bounded `APC G` graphics blocking local/shared-memory media.
- **Hardened SSH, SFTP & Vault**: Modern cipher/KEX allowlist (no SHA-1 or compression), interactive host-key verification prompt (TOFU or Strict policy), OpenSSH host certificate & revocation checking, symlink refusal (`O_NOFOLLOW`) on SFTP transfers, loopback-only port forwards, memory zeroization for passphrases/passwords, and AEAD-authenticated vault files resistant to tampering or file swapping.
- **Supply-Chain & Release Verification**: CI enforces `gitleaks`, `cargo-deny`, `cargo-vet`, `shellcheck`, pinned action SHAs, Ed25519-signed release checksums, and SLSA build provenance attestations.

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
| Rename Active Tab | `Cmd+Shift+R` (or right-click tab) | `Ctrl+Alt+R` (or right-click tab) |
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

- Pinned stable Rust toolchain (see `rust-toolchain.toml`)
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

# Run the full local check suite (clippy, tests, cargo-deny, cargo-vet, shellcheck, gitleaks)
./ci/check.sh

# Build optimized release binary
cargo build --release -p fjord-app
```

### Native Packaging (macOS `.app`/`.dmg` & Windows `.msi`)

- **macOS (`dist/Fjord.app` & `.dmg` with icon & `fjord://` URL registration):**
  ```bash
  ./scripts/bundle-macos.sh             # Build release dist/Fjord.app
  ./scripts/bundle-macos.sh --install   # Install to /Applications/Fjord.app + ~/.local/bin/fjord
  ```
- **Windows (`dist/Fjord-Windows/fjord.exe`, `.msi` installer, & `fjord://` registration):**
  ```powershell
  .\scripts\package-windows.ps1 -RegisterUrlScheme
  ```

## License

Fjord is licensed under the [MIT License](LICENSE).
