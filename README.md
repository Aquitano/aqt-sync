<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/assets/banner-compact-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/assets/banner-compact-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
  <img src="docs/assets/banner-light.svg" alt="aqt-sync. every file. only yours. self-hosted file sync with end-to-end encryption." width="100%">
</picture>

<p align="center">
  <a href="https://github.com/Aquitano/aqt-sync/actions/workflows/linux.yml"><img src="https://github.com/Aquitano/aqt-sync/actions/workflows/linux.yml/badge.svg" alt="linux"></a>
  <a href="https://github.com/Aquitano/aqt-sync/actions/workflows/windows.yml"><img src="https://github.com/Aquitano/aqt-sync/actions/workflows/windows.yml/badge.svg?event=pull_request" alt="windows"></a>
  <a href="https://github.com/Aquitano/aqt-sync/releases"><img src="https://img.shields.io/github/v/release/Aquitano/aqt-sync?color=1d1c19&amp;labelColor=544e42" alt="release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-1d1c19?labelColor=544e42" alt="license"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#self-hosting">Self-hosting</a> ·
  <a href="#documentation">Documentation</a>
</p>

The `aqt` CLI encrypts file contents and filenames on your machine before upload.
Your server stores ciphertext, public keys, encrypted key records, and operational
metadata such as sizes and timestamps. It never receives your passphrase or
plaintext decryption keys.

- **Push a file** and get a private ref or a public link (`aqt push`).
- **Sync a folder** two-way, git-style, with snapshots and conflict handling (`aqt sync`).
- **Back up Git history** to an encrypted `aqt::` remote (`git push origin main`).
- **Run the server** as one static Go binary with a SQLite data directory.

Encryption is XChaCha20-Poly1305. Argon2id turns your passphrase into a key that wraps a
random root key. The server stores that root key only in encrypted form. Unchanged
chunks are not re-sent, and a file that appears in several folders is stored once.

## How I use it

I use aqt as an encrypted offsite Git remote for my personal notes. Git handles the
history and merges; aqt encrypts the bundles before they reach my server. The
[restore drill](#self-hosting) checks recovery on a clean client profile.

## Install

macOS and Linux:

```sh
curl -fsSL https://web.sync.aquitano.me/install.sh | sh
```

Windows (PowerShell):

```powershell
iwr -useb https://web.sync.aquitano.me/install.ps1 | iex
```

Both scripts read the signed release manifest, check the archive against its declared
size and SHA-256, and install to `~/.local/bin` (`%LOCALAPPDATA%\Programs\aqt` on
Windows). Useful options:

| Option | Effect |
| --- | --- |
| `--server` / `-Server` | also install `aqt-server` |
| `--version=vX.Y.Z` / `-Version vX.Y.Z` | pin a release |
| `--join=URL` / `-Join URL` | name your server in the printed next steps |
| `AQT_INSTALL_DIR` | install somewhere else |

The install script trusts what the origin serves. Every later `aqt update` verifies the
manifest signature against keys compiled into the binary. To verify the first install too,
download from the [releases page](https://github.com/Aquitano/aqt-sync/releases) and
check the build provenance:

```sh
gh attestation verify aqt_<version>_<os>_<arch>.tar.gz --repo Aquitano/aqt-sync
```

### From source

Pure Go, no CGO. The Go version is in `go.mod`.

```sh
make build          # ./bin/aqt, ./bin/aqt-server, ./bin/git-remote-aqt
make test
```

A source build calls itself `dev` and is never replaced by `aqt update`.

## Quickstart

Create an account on the first machine, then attach every other machine to it:

```sh
aqt signup --server https://aqt.example.com --email you@example.com
aqt login  --server https://aqt.example.com --email you@example.com
```

The profile remembers the server, so later commands need no `--server`. Without one,
`signup` and `login` ask for it; `AQT_SERVER` sets it for scripts.

Push files. Private is the default; `--public` mints a shareable link:

```sh
aqt push secret.env
aqt push notes.md --public
aqt share secret.env --expire 24h
aqt ls -l
```

Most commands accept a unique name, an id, or a tracked path.

Track a folder and sync it two-way:

```sh
aqt init ~/vault
aqt sync ~/vault
aqt diff ~/vault                          # local edits as a unified diff
aqt sync ~/vault --conflicts=merge
aqt clone <folder-id> ~/vault             # restore on another machine
aqt clone --adopt <folder-id> ~/existing  # bind an existing directory, reusing files by hash
```

Store Git history as an encrypted remote:

```sh
aqt repo create vault-history
git remote add origin aqt::vault-history
git push -u origin main
```

`aqt --help` lists everything. A few more things worth knowing about:

- `aqt tui` opens a dashboard for the current folder. In Files, press `p` to
  preview the next sync, `s` to sync, or `?` for help. Status shows the last
  successful two-way sync and whether a snapshot covers the server version.
- `aqt snapshot list|diff|prune` manages folder snapshots. `aqt checkpoint
  <name>` takes one that retention never prunes, and `aqt restore <name>` brings it back.
  Use `aqt restore <name-or-id> --out <dir>` to write a plaintext copy elsewhere.
- `aqt watch` keeps a tracked folder in sync from file events in the foreground.
  `aqt agent start` runs it in the background.
- `aqt share <id> --with <email>` grants read-only access to another account. Verify
  their fingerprint out-of-band with `aqt contacts verify <email>`.
- `aqt update` installs a newer release after verifying its signed manifest.
  `aqt update policy notify` enables daily release checks and notices; installation
  stays explicit.
- Signup shows a recovery key once. Keep it offline: `aqt login --recovery-key` is
  the only way back in after a forgotten passphrase, and `aqt passphrase
  recovery-key` replaces it.
- `aqt account delete` erases the account and every byte under it. There is no undo,
  because the server holds no keys.

## Self-hosting

```sh
# Development: plain HTTP on :8080.
AQT_DATA_DIR=./aqt-data ./bin/aqt-server

# Production: TLS natively or behind a reverse proxy.
AQT_DATA_DIR=/var/lib/aqt-server AQT_ADDR=:443 \
  AQT_TLS_CERT=/etc/aqt/fullchain.pem AQT_TLS_KEY=/etc/aqt/privkey.pem \
  ./bin/aqt-server
```

The client refuses to send its token over plain HTTP to anything but loopback, so an
offsite server has to serve HTTPS. `GET /livez` and `GET /readyz` are the probes, and
`AQT_METRICS_ADDR` exposes Prometheus metrics on a private listener.

Server backups contain encrypted content, wrapped decryption keys, public keys, and
operational metadata.
See the [threat model](docs/threat-model.md) for what remains visible.
`make restore-drill` tests recovery against real binaries: back up a test server,
start a fresh server from the copy, recover from an email and a passphrase on a
clean client profile, and compare the restored files byte for byte.

## Documentation

| Document | Covers |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | Design, locked decisions, package layout |
| [docs/threat-model.md](docs/threat-model.md) | Key hierarchy, what the server can and cannot see |
| [docs/cli.md](docs/cli.md) | Exit codes, `--json` shapes, what scripts can rely on |
| [docs/deploy.md](docs/deploy.md) | Every environment variable, TLS, systemd, Docker, backup and restore |
| [docs/updates.md](docs/updates.md) | Signed manifest, signing-key custody, install and rollback |
| [docs/git-repositories.md](docs/git-repositories.md) | Encrypted Git remotes |
| [docs/compatibility.md](docs/compatibility.md) | Capability negotiation and format rollout |
| [docs/decisions.md](docs/decisions.md) | Design questions and how each was answered |
| [docs/protocol/](docs/protocol/) | Wire formats: HTTP API, folder sync, git remote |

## Contributing

Build, test, and commit conventions are in [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Copyright (C) 2026 Thomas Breindl. AGPL-3.0-or-later for the whole repository; full text
in [LICENSE](LICENSE).

Self-hosting a **modified** server entitles its users to your source. Set
`AQT_SOURCE_URL` to point the share page at it. Unmodified releases need nothing.
The browser decrypt page bundles libsodium, hash-wasm, and fzstd under their own MIT
and ISC terms, kept next to the assets in `internal/server/webassets/`.
