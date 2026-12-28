# Security

## Reporting a vulnerability

Please report security problems privately, not in a public issue:
[report a vulnerability](https://github.com/alexvikman/fjord/security/advisories/new)
(the repository's Security tab → "Report a vulnerability"). Only the
maintainer can read the report.

Say what you found, which Fjord version (`fjord-app --version`) and platform
it is about, and how to reproduce it if you can. Fjord has a single
maintainer; reports are handled on a best-effort basis, and fixes ship as a
normal release.

## Supported versions

Only the latest release gets fixes.

## What Fjord protects

- **Private SSH keys never enter Fjord.** Fjord talks directly to the
  1Password SSH Agent (Unix socket on macOS, Named Pipe on Windows), so keys
  stay inside 1Password and require Touch ID or Windows Hello.
- **Synced vault files are encrypted, tamper-checked, and auto-locked.**
  Every saved host, group, snippet, port forward, and per-device session backup
  (`devices/`, including saved window layouts, tab titles, and working
  directories) is encrypted with Argon2id + XChaCha20-Poly1305. The vault
  header (`vault.meta.json`) binds its `vault_id`, 256-bit random salt, and KDF
  parameters into its canary AEAD associated data (re-verified on every sync
  reload), while each `.fjord` object binds its collection and UUID into its
  AEAD associated data. A compromised sync folder (Dropbox, iCloud, OneDrive)
  cannot read, modify, or swap `.fjord` files undetected. An inactivity timer
  (coordinated across all open windows and wake-from-sleep) automatically locks
  every window's vault, wipes in-memory keys and cached SFTP session passwords,
  and clears pooled SSH sessions — and auto-lock also prevents silent keychain
  unlock across app restarts unless explicitly disabled. Disabling OS Keychain
  storage immediately deletes the saved unlock key from macOS Keychain /
  Windows Credential Manager.
- **Plaintext sync dotfiles are strictly separated from security policies.**
  Non-secret UI preferences (`settings.json`) and per-OS preferences
  (`os/<os>.json`) live in plaintext in the sync folder so themes, fonts, and
  keybindings load immediately at startup without unlocking the vault. Fjord
  refuses symlinks, caps file size at 64 KiB, restricts `default_shell` to a
  strict allowlist of known shell IDs (never executing arbitrary paths), and
  keeps all security & trust-policy settings (`vault_dir`, `remember_in_keychain`,
  `require_biometric_unlock`, `vault_auto_lock_mins`, `secure_keyboard_entry`,
  `host_key_policy`, `confirm_multiline_paste`, `update_channel`, and
  `auto_check_updates`) exclusively in machine-local `0600` `config.json`
  outside the sync folder.
- **Hostile terminal output, pastejacking, and spoofed links are contained.**
  `OSC 52` clipboard reads are blocked, `OSC 8` links only open `http://`
  and `https://` and warn on spoofed domains or Punycode/IDN lookalikes,
  multiline/control-character pastes show a confirmation preview, bracketed
  paste strips escape-injection sequences, `DEC 2026` sync output has a
  150 ms watchdog, and `APC G` inline graphics refuses
  local-file/shared-memory media (`t=f/t/s`) and enforces strict size/cache
  caps.
- **macOS Secure Keyboard Entry.** Optionally keeps macOS
  `EnableSecureEventInput` active while Fjord is focused — and turns it on
  automatically during passphrase/password entry — blocking other non-root
  apps from observing keystrokes.
- **Local IPC and `fjord://` URLs cannot run arbitrary commands.** URLs and
  CLI IPC only accept safe navigation and SSH/SFTP intents. On macOS/Unix,
  the IPC socket lives in a `0700` directory with `0600` permissions and
  verifies the peer UID (`getpeereid` / `SO_PEERCRED`); on Windows, it binds
  to `127.0.0.1` with a per-session 256-bit random token.
- **Built-in MCP server is opt-in, isolated, and human-in-the-loop.** Fjord's
  Model Context Protocol server (`fjord-app mcp`) is disabled by default and
  configured exclusively in machine-local `0600` `config.json` (never synced
  dotfiles). The private MCP listener (`mcp.sock` with `0700`/`0600`
  permissions, symlink refusal, kernel peer-UID & peer-PID verification with
  OS-derived parent-process lookup, and 5 s pre-auth hello timeout on Unix; a
  separate `127.0.0.1` listener with mutual SHA-256 challenge-response
  authentication and atomic `mcp.token` descriptor on Windows) only binds while
  MCP is enabled and is completely isolated from `fjord://` URLs and CLI IPC.
  Connected clients cannot browse the vault or open unshared SSH connections —
  they only see terminal panes explicitly shared by the user with a timed grant
  (tunnel-only `-N` SSH sessions do not expose exec/SFTP handles). Approval
  dialogs never steal OS window focus, are deferred while setup/MFA modals are
  active, enforce a 1 s anti-misclick grace period on both clicks and
  `Cmd/Ctrl+Enter` (never approving on bare Enter), display exact multiline
  commands and full scrollable diffs with visible control/hidden/bidi Unicode
  escapes, and mark `LOCAL` (with resolved CWD/path) vs `SSH` targets
  unmistakably. Optional local `sudo` password entry activates Secure Keyboard
  Entry, is restricted to standalone non-interpreter `sudo` invocations and
  privileged file edits (which refuse symlinks as `root`, stage to `0600`
  `O_CREAT|O_EXCL` temp files, install atomically with positional arguments,
  and probe `sudo -n true` beforehand so `NOPASSWD` hosts never receive the
  password over stdin, otherwise running a single `sudo -k -S -p '' --`
  invocation with `exec </dev/null` inside the privileged install script),
  and scrubs the password from output and `Debug` logs. Optional per-session
  read-only auto-approval (disabled for Windows local sessions) enforces strict
  per-command flag allowlists and a shell-agnostic safe character subset
  (no quotes, globs, escapes, or shell operators), normalizes paths and
  resolves local symlinks & remote SFTP `realpath` before sensitive-path
  matching, rejects UNC/device paths, and hard-denies local access to Fjord's
  config/vault/runtime directories (case-insensitively on macOS/Windows).
  Revoking a pane, closing/replacing a pane or window, or locking the vault
  immediately revokes grants, kills local child process groups (`killpg`), and
  closes active remote SSH exec channels (sending `SIGTERM` on servers that
  honor RFC 4254 signals).
- **SSH, SFTP, and port forwards are locked down.** Unseen SSH host keys
  prompt interactively with their SHA-256 fingerprint before being saved to
  `known_hosts` (or are rejected outright in Strict mode), `ProxyJump` depth
  is capped at 4 hops, SFTP refuses symlinks (`O_NOFOLLOW`) and
  path-traversal filenames, and local port forwards bind to loopback only.
- **Hardened releases.** Release bundles are built cache-free after full CI
  verification, support macOS Hardened Runtime signing & Apple notarization,
  and ship with Ed25519-signed `SHA256SUMS.txt` / `SHA256SUMS.sig` (with
  rollback-protected nightly sequence metadata) and SLSA build provenance
  attestations.

## What it does not protect against

- **Code you run in the terminal or on a remote host.** Local shells run
  unsandboxed with your full OS account rights, and an SSH server controls
  whatever runs on that remote host.
- **Your own OS account.** Malware running as your user can read your config,
  IPC socket/token, Keychain/Credential Manager, and agent socket. Fjord does
  not defend against programs running as you.
- **Plaintext settings dotfiles in a shared or untrusted sync folder.**
  Because `settings.json` and `os/<os>.json` are stored unencrypted in your
  sync folder for instant startup, anyone with read access to that folder can
  see your UI themes, fonts, keybindings, SFTP column preferences, allowlisted
  shell choice, and optional `default_ssh_user` (never saved hosts, hostnames,
  snippets, port forwards, or `devices/` session paths). Anyone with write
  access to the sync folder can modify those non-security UI preferences,
  though they cannot inject commands or arbitrary shell paths, weaken
  `host_key_policy` / Auto-Lock / biometrics / pastejacking protection /
  Secure Keyboard Entry / update channel, redirect `vault_dir`, or tamper with
  encrypted `.fjord` files.
- **Blindly trusting an unseen SSH host key.** Under interactive TOFU, Fjord
  shows the server's SHA-256 fingerprint before saving it, but verifying that
  fingerprint against your provider is up to you. Enable **Strict (Known
  Hosts Only)** in Settings → SSH & Agent if you require pre-verified keys.
- **A weak master passphrase.** Argon2id slows offline guessing, but a
  short or common passphrase on a publicly exposed vault folder can still be
  cracked.
