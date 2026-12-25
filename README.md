# Fjord

Fjord is a fast, 100% native GPU-rendered terminal emulator and SSH client for **macOS** and **Windows**, built in Rust with **GPUI** (Metal + CoreText on macOS, Direct3D 11 + DirectWrite on Windows).

[![CI](https://github.com/alexvikman/fjord/actions/workflows/ci.yml/badge.svg)](https://github.com/alexvikman/fjord/actions/workflows/ci.yml)

## Installation

Download the latest **Stable** or **Nightly** installer from [GitHub Releases](https://github.com/alexvikman/fjord/releases):

- **macOS (Apple Silicon):** Open `Fjord-*-macos-arm64.dmg` and drag `Fjord.app` into `/Applications`.
- **Windows (`x86_64`):** Run `Fjord-*-windows-x86_64.msi` (or extract the portable `.zip`).
- **In-App Updates:** Open **Settings → Updates** to switch between **Stable** tagged releases and **Nightly** builds from `main`. Every update verifies Ed25519 signatures (`SHA256SUMS.sig`), SHA-256 checksums, and rollback protection before installing.

## Features

- **Native GPU Performance**: Metal + CoreText on macOS and Direct3D 11 + DirectWrite on Windows for instant startup, low memory usage, and razor-sharp pixel-snapped typography.
- **Rounded Terminal Cards & Clean Tabs**:
  - Every pane lives inside a rounded card with a header showing an app icon, the **live running application** (`zsh`, `nvim`, `cargo test`, `docker compose`, `ssh`, `powershell`, etc.), current directory or SSH host, quick split/close actions, and live status indicators.
  - High-contrast active vs. inactive pane borders when split, draggable split dividers, **Pane Zoom** (`Cmd+Shift+Enter` / `Ctrl+Shift+Enter`), **Broadcast Input** (`Cmd+Shift+I` / `Ctrl+Shift+I`), and **Multi-Window** support.
  - Rounded pill tabs with native context menus on macOS (**Rename Tab…** popup, Duplicate, Split, Close / Close Others / Close to Right), drag-and-drop tab reordering, hold-`Cmd` tab number badges (`1..9` on macOS), hover tooltips, a titlebar **Hosts** button, and **Settings** as a native tab.
  - **Session & Multi-Display Window Restoration**: Remembers window bounds, monitor UUID, maximized/fullscreen state, open local tabs, split layouts, custom tab names, and working directories across restarts.
- **Built-in SSH, Standalone Dual-Pane SFTP & 1Password Agent**:
  - Native Rust SSH with direct **1Password SSH Agent** integration (triggers Touch ID on macOS and Windows Hello on Windows with no external bridges) and optional per-host SSH key pinning.
  - Multi-hop **Jump Hosts (`ProxyJump`)**, interactive **MFA / PAM** prompts, **local (`-L`) and SOCKS5 (`-D`) port forwarding**, opt-in **SSH agent forwarding**, automatic session rekeying, Happy Eyeballs IPv6/IPv4 racing, keepalives, and one-key **Reconnect (`R`)**.
  - Standalone **dual-pane SFTP file browser** tab (independent of SSH terminal sessions) with a background **Transfer Queue**, selectable **Activity Log**, interactive home-anchored breadcrumbs, type-ahead navigation, customizable columns and sorting (readable local-timezone or ISO dates, mixed or folders-first), binary-safe transfers, multi-file drag-and-drop uploads, remote file editing, native macOS context menus (including Quick Look, Open, and Open With), folder creation, rename, and confirmed delete.
- **Encrypted Connection Manager & Multi-Device Sync**:
  - Organize saved hosts, groups, tags, color labels, and snippets in the **Connection Manager** (`Cmd+O` / `Ctrl+Shift+O`) or collapsible **Hosts** sidebar (`Cmd+B` / `Ctrl+B`), or import existing hosts from `~/.ssh/config` via **Settings → Vault & Sync**.
  - **Clean Sync Model** built for Dropbox, iCloud Drive, OneDrive, Syncthing, or Git:
    - **Plaintext dotfiles** (`settings.json` for global preferences and `os/macos.json` / `os/windows.json` for OS-specific fonts and keybindings) load immediately on startup without unlocking the vault and never collide across operating systems.
    - **End-to-end encrypted vault** (`Argon2id` + `XChaCha20-Poly1305`, file-per-object) protects all sensitive data: `hosts/`, `groups/`, `snippets/`, `forwards/`, and per-machine encrypted session backups (`devices/<id>.fjord`, restorable from **Settings → Vault & Sync**).
  - Supports **Touch ID** (macOS) and **Windows Hello** (Windows) vault unlock alongside OS Keychain / Credential Manager storage and idle + restart auto-lock.
- **Modern Terminal Experience**:
  - **Built-in Windows PowerShell Shell Integration**: Replaces PowerShell's verbose default prompt with a clean two-line prompt (leaving custom prompts like Starship untouched) and reports live working directories automatically.
  - **Working Directory Inheritance & Prompt Navigation**: New local tabs and splits inherit the active pane's directory (`OSC 7` / `OSC 9;9`), and `OSC 133` marks let you jump between prompts (`Cmd+Shift+Up/Down` / `Ctrl+Shift+Up/Down`).
  - **Background Activity & Notifications**: Inactive-tab badges for new output, bells, completed commands, and `OSC 9;4` progress bars, plus native desktop notifications when Fjord is in the background.
  - **Flicker-Free Rendering & Full Protocol Support**: Synchronized output (`DEC 2026`), `DEC 2031` light/dark theme sync, `DEC 2048` in-band resize, live `OSC 10/11/12` palette queries, `CSI u` keyboard & SGR mouse reporting, curly undercurls, `Cmd`/`Ctrl+Click` hyperlinks (`OSC 8`), scrollback search & export, and GPU inline graphics (`APC G`).
- **Themes, Live Customization & Sandboxed Mods**:
  - Live-preview **Settings** tab (`Cmd+,` / `Ctrl+,`) with **per-surface themes** — pick independent UI themes for **Main Window**, **SFTP File Browser**, and **Settings / Connection Manager** (e.g. dark terminal with light SFTP and Settings), plus editable per-OS keyboard shortcuts, typography controls (`font family`, `size`, `line height`, `weight`, `ligatures`), 9 built-in UI themes (**Slate** default, `Minimal`, `Obsidian`, `Standard`, `Compact`, `Daylight`, `Paper`, `Relaxed`, `Noctis`), 13 built-in terminal color schemes (**Slate Dark** default), and synced custom JSON color schemes in `<vault_dir>/themes/`.
  - **Declarative Layout & Live GPU Mods**: Customize tab bar placement (`top`, `bottom`, `left`, `right`), tab height, vertical tab rail width, translucent terminal background opacity, optional custom layout trees (`<vault_dir>/layout.json`), and sandboxed **Rhai** UI/2D GPU canvas mods (`<vault_dir>/mods/*.{json,rhai,state.json}`) with automatic filesystem hot-reload, a **Built-In Mod Gallery**, portable SHA-256-verified `.fjordmod` import/export packages, automatic undo snapshots, and `--safe-mode` recovery.
  - **Built-In MCP Server (`fjord mcp`)**: Connect an AI assistant locally over `stdio` or token-authenticated loopback HTTP (`fjord mcp --http`) to customize themes, layouts, and sandboxed mods live with automatic undo history. Optional machine-local opt-in terminal & pane control requires per-session in-app approval for pre-existing panes while keeping vault secrets, SSH credentials, and OS keychain strictly isolated.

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

## CLI & `fjord://` URL Automation

When Fjord is already running, CLI commands and `fjord://` URLs dispatch directly to the active window over an authenticated local IPC channel. If no instance is running, Fjord cold-launches directly into the requested action.

SSH and SFTP targets resolve in order: **1) saved Vault host** → **2) `~/.ssh/config` alias** → **3) direct `user@host[:port]`**.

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

# Hot-reload synced settings, custom themes, layout.json, and live mods
fjord-app reload

# Start Fjord with live script mods & custom layout.json paused (safe recovery mode)
fjord-app --safe-mode

# Run Fjord's built-in MCP server (stdio or token-authenticated loopback HTTP)
fjord-app mcp
fjord-app mcp --http 127.0.0.1:3847
fjord-app mcp-config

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

## Security

See [`SECURITY.md`](SECURITY.md) for the security model, threat boundaries, and vulnerability reporting.

- **Hardened Terminal & Paste Safety**: Multiline/control-character paste confirmation, macOS Secure Keyboard Entry during sensitive prompts, focused-only `OSC 52` writes (reads disabled), `OSC 8` Punycode/spoofed-host warnings, `OSC 7`/`OSC 9;9` UNC/network path rejection, and bounded GPU inline graphics.
- **Hardened SSH, SFTP & Vault**: Modern cipher/KEX allowlist (no SHA-1 or compression), interactive host-key verification (TOFU or Strict), OpenSSH host certificate & revocation checking, symlink refusal (`O_NOFOLLOW`) on SFTP transfers and dotfiles, loopback-only port forwards, memory zeroization for secrets, and AEAD-authenticated `.fjord` vault files for hosts, snippets, forwards, and per-device session backups.
- **Authenticated Local IPC**: User-private Unix domain socket (`0o700`/`0o600`, peer-UID verified) on macOS/Unix, and 256-bit token-authenticated loopback IPC on Windows; no arbitrary command execution over IPC or URLs.
- **Supply-Chain & Signed Releases**: CI enforces `gitleaks`, `cargo-deny`, `cargo-vet`, `shellcheck`, pinned action SHAs, Ed25519-signed release checksums, and SLSA build provenance attestations.

## Development

### Workspace Architecture

Fjord is organized as a Cargo workspace with `#![forbid(unsafe_code)]` across `fjord-ssh`, `fjord-term`, and `fjord-vault`:

- `crates/fjord-term` — Terminal emulation (`alacritty_terminal`), packed cell snapshots, scrollback search, `OSC`/`DEC`/`CSI u`/`APC G` protocol handling.
- `crates/fjord-ssh` — Local PTY sessions (`portable-pty`) with foreground process detection & Windows PowerShell integration, plus native Rust SSH, SFTP, SOCKS5, MFA, and jump-host transports (`russh`).
- `crates/fjord-vault` — Encrypted file-per-object vault (`Argon2id` + `XChaCha20-Poly1305`) for hosts, groups, snippets, port forwards, and per-device backups with live folder watching, OS keychain integration, and plaintext sync-folder dotfiles (`settings.json` + `os/<os>.json`).
- `crates/fjord-app` — Native GPUI desktop application (organized into `workspace/`, `terminal_view/`, `sftp/`, `settings/`, and `connection_manager/`), native macOS menus, local IPC & `fjord://` URL handler, Touch ID / Windows Hello authentication, and signed Stable/Nightly updater.

### Prerequisites

- Pinned stable Rust toolchain (see `rust-toolchain.toml`)
- **macOS:** Xcode (with Metal toolchain), or use `--features runtime-shaders` with Command Line Tools only
- **Windows:** Visual Studio Build Tools (MSVC) with Windows SDK

### Build & Run Locally

```bash
# Run locally (add `--features runtime-shaders` on macOS without full Xcode)
cargo run -p fjord-app

# Enable local pre-commit secret scanning (gitleaks)
git config core.hooksPath .githooks

# Run the full local check suite (clippy, tests, cargo-deny, cargo-vet, shellcheck, gitleaks)
./ci/check.sh

# Build optimized release binary
cargo build --release -p fjord-app
```

### Native Packaging

- **macOS (`dist/Fjord.app` & `.dmg` with `fjord://` registration):**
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
