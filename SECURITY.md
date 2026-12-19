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
  Every saved host, group, snippet, and port forward is encrypted with
  Argon2id + XChaCha20-Poly1305, with its vault ID, collection, and UUID
  bound into the AEAD associated data. A compromised sync folder (Dropbox,
  iCloud, OneDrive) cannot read, modify, or swap `.fjord` files undetected.
  An inactivity timer automatically locks the vault, wipes in-memory keys,
  and clears pooled SSH sessions.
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
- **SSH, SFTP, and port forwards are locked down.** Unseen SSH host keys
  prompt interactively with their SHA-256 fingerprint before being saved to
  `known_hosts` (or are rejected outright in Strict mode), `ProxyJump` depth
  is capped at 4 hops, SFTP refuses symlinks (`O_NOFOLLOW`) and
  path-traversal filenames, and local port forwards bind to loopback only.
- **Hardened releases.** Release bundles are built cache-free after full CI
  verification, support macOS Hardened Runtime signing & Apple notarization,
  and ship with `SHA256SUMS.txt`.

## What it does not protect against

- **Code you run in the terminal or on a remote host.** Local shells run
  unsandboxed with your full OS account rights, and an SSH server controls
  whatever runs on that remote host.
- **Your own OS account.** Malware running as your user can read your config,
  IPC socket/token, Keychain/Credential Manager, and agent socket. Fjord does
  not defend against programs running as you.
- **Blindly trusting an unseen SSH host key.** Under interactive TOFU, Fjord
  shows the server's SHA-256 fingerprint before saving it, but verifying that
  fingerprint against your provider is up to you. Enable **Strict (Known
  Hosts Only)** in Settings → SSH & Agent if you require pre-verified keys.
- **A weak master passphrase.** Argon2id slows offline guessing, but a
  short or common passphrase on a publicly exposed vault folder can still be
  cracked.
