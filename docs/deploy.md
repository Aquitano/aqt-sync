# Operating aqt-server

`aqt-server` is a single static binary that serves the zero-knowledge sync API over
HTTP(S) and stores everything under one data directory. It performs no decryption,
merge, or filename inspection — the data directory is entirely ciphertext and opaque
metadata.

- [Install and run](#install-and-run)
- [Configuration](#configuration)
- [TLS](#tls)
- [systemd](#systemd)
- [Docker](#docker)
- [Backup and restore](#backup-and-restore)
- [Managing accounts](#managing-accounts)
- [Privacy boundary](#privacy-boundary)
- [Monitoring](#monitoring)
- [Health checks and upgrades](#health-checks-and-upgrades)

## Install and run

The install script fetches the release build of both binaries:

```
curl -fsSL https://web.sync.aquitano.me/install.sh | sh -s -- --server
AQT_DATA_DIR=./aqt-data ~/.local/bin/aqt-server     # plain HTTP on :8080
```

`aqt` is checked against the size and SHA-256 the release's `aqt-update.json`
declares; `aqt-server`, which that manifest does not cover, is checked against the
release's `checksums.txt`, and the install fails rather than proceeding unverified.
Neither check is a signature check — verifying Ed25519 in shell is not practical, so
the script trusts the origin it downloads from, and every later `aqt update` verifies
the manifest signature against keys compiled into the binary. `AQT_INSTALL_DIR` picks
another directory and `--version=vX.Y.Z` pins a release.

Building from a checkout works too — pure Go, no CGO:

```
go build -o aqt-server ./cmd/aqt-server
AQT_DATA_DIR=./aqt-data ./aqt-server        # plain HTTP on :8080
```

A binary built this way reports its version as `dev`; only the release workflow
stamps a real one.

The data directory holds a SQLite database plus `packs/` and `blobs/` subdirectories.
Point `AQT_DATA_DIR` at persistent storage; everything else the server needs is in
environment variables.

Clients refuse to send their bearer token over plain HTTP to any non-loopback host,
so a server reachable from other machines **must** serve HTTPS (see [TLS](#tls)).

To onboard someone, hand them the install line with your server in it; the next
steps it prints then name the server instead of a placeholder:

```
curl -fsSL https://web.sync.aquitano.me/install.sh | sh -s -- --join=https://aqt.example.com
```
Plain HTTP is fine for `localhost` and for a server that sits behind a
TLS-terminating reverse proxy on the same host.

## Configuration

Every knob is an environment variable. The zero value is the safe self-hosted
default: open registration, no quotas, loopback-only proxy trust, plain HTTP.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AQT_DATA_DIR` | `./aqt-data` | Data directory (SQLite + `packs/` + `blobs/`). Back this up. |
| `AQT_ADDR` | `127.0.0.1:8080` | Listen address. Use `:443` only with native TLS. |
| `AQT_DEBUG` | unset | Any non-empty value leaves Gin in debug mode instead of switching it to release mode. That adds the route table and Gin's own startup warnings to stderr, and a request dump to the stack trace the recovery handler prints on a panic. It turns on nothing else: `aqt-server` logs no requests in any mode. |
| `AQT_TLS_CERT` / `AQT_TLS_KEY` | unset | PEM certificate + private key for native TLS. Set both or neither. |
| `AQT_TLS_AUTOCERT_DOMAINS` | unset | Comma-separated hostnames for automatic Let's Encrypt certificates. |
| `AQT_TLS_AUTOCERT_CACHE` | `<data dir>/autocert` | Directory where autocert stores issued certificates. |
| `AQT_TLS_AUTOCERT_EMAIL` | unset | Optional ACME contact address. |
| `AQT_ALLOW_INSECURE_HTTP` | unset | Set to `1` to explicitly permit plain HTTP on a non-loopback listener (normally only behind a TLS proxy). |
| `AQT_REGISTRATION` | `open` | `open` or `invite`. Invite mode gates every signup on a token. |
| `AQT_INVITE_TOKENS` | unset | Comma-separated invite secrets (required in invite mode). |
| `AQT_QUOTA_BYTES` | `0` | Default per-owner physical storage cap across packs, resource blobs, retained snapshots, and attributable database growth. `0` = unlimited. Overridable per account with `aqt-server admin accounts quota`. |
| `AQT_MAX_RESOURCES` | `0` | Per-account live resource-row cap. `0` = unlimited. |
| `AQT_MAX_SNAPSHOTS` | `0` | Per-account retained snapshot-row cap. `0` = unlimited. |
| `AQT_MAX_OBJECTS` | `0` | Per-account packed object-row cap. `0` = unlimited. |
| `AQT_MAX_DEVICES` | `0` | Per-account device cap. `0` = unlimited. |
| `AQT_AUTH_RATE` | `0` | Authenticated requests/sec per device token. `0` = default (50). |
| `AQT_AUTH_BURST` | `0` | Authenticated burst per device token, a whole number. `0` = default (500). |
| `AQT_TRUSTED_PROXIES` | loopback | Comma-separated proxy IP addresses or CIDRs whose `X-Forwarded-*` is trusted. `none` trusts none. |
| `AQT_SNAPSHOT_INTERVAL` | `24h` | Scheduled snapshot cadence. `0` disables. |
| `AQT_SNAPSHOT_KEEP` | `30` | Scheduled snapshots retained per resource. `0` keeps all. Anchored snapshots (`aqt checkpoint`) are exempt and never pruned. |
| `AQT_GC_INTERVAL` | `6h` | Cadence of the scheduled maintenance pass: it fires due link lifecycle policies, and tidies packs after client prunes. It never decides on its own that an object is garbage. See [Reclaiming storage](#reclaiming-storage). `0` disables the pass, link expiry included. |
| `AQT_SHUTDOWN_GRACE` | `20s` | Shared deadline for HTTP, metrics, snapshot, and GC draining. Must be positive. |
| `AQT_METRICS_ADDR` | unset | Prometheus `/metrics` listen address (e.g. `127.0.0.1:9091`). Unset disables. See [Monitoring](#monitoring). |
| `AQT_SOURCE_URL` | upstream repo | Source link the share page offers. Must be absolute `http(s)`. See [Source offer](#source-offer). |

Notes:

- **Registration.** For a private single-user or family server, `open` is fine
  (signup is not an existence oracle — an unknown email gets an indistinguishable
  decoy). For anything internet-facing where you do not want strangers creating
  accounts, use `invite`:
  ```
  AQT_REGISTRATION=invite AQT_INVITE_TOKENS=$(openssl rand -hex 16)
  ```
  Clients pass the token with `aqt signup --invite <token>` or `AQT_INVITE_TOKEN`,
  or type it when signup asks for it.
- **Trusted proxies.** Behind a reverse proxy, `AQT_TRUSTED_PROXIES` must cover the
  proxy's address/CIDR (the loopback default already covers a proxy on the same
  host). Rate limits then key on the client the proxy names in `X-Forwarded-For`
  (the right-most hop outside the trusted list, so a value the client sent itself
  is ignored), and the share-page URL honors `X-Forwarded-Proto`. If the proxy is
  not trusted, every client behind it shares one rate-limit bucket, and one busy
  client can lock everyone out of login. The proxy must set `X-Forwarded-For`;
  `X-Real-IP` is not read. A forwarder on the same host that passes TCP through
  without rewriting HTTP (an SSH or stunnel tunnel, HAProxy in `mode tcp`) leaves
  the client's own `X-Forwarded-For` in place, so set `AQT_TRUSTED_PROXIES=none`
  there, or any client could pick its own bucket.
- <a id="source-offer"></a>**Source offer.** aqt is AGPL-3.0-or-later. The share page
  links to the upstream repository, which is accurate for a stock release. If you run
  a patched build that anyone else can reach, publish that build's source and point
  `AQT_SOURCE_URL` at it. The server refuses to start on a value that is not an
  absolute `http(s)` URL.
- **Quotas** are the main abuse control on a shared server; combine `AQT_QUOTA_BYTES`
  and the resource, snapshot, object, and device count caps with `invite` registration.
  Note that deleting content does not release quota on its own — see
  [Reclaiming storage](#reclaiming-storage).
- **Rate limiting.** A throttled request gets `429` with the wait in both the
  `Retry-After` header and a `retryAfterSeconds` body field, derived from one limiter
  result. If a proxy in front of the server strips or rewrites `Retry-After`, clients
  fall back to the body value and still back off correctly — but prefer configuring
  the proxy to pass the header through, since it is the authoritative one. Do not add
  a second rate limiter at the proxy that answers `429` without a `Retry-After`:
  clients then guess a floor of one second instead of the real refill time.

## TLS

Pick one of three approaches.

### 1. Native static certificates

Supply a certificate and key (for example from certbot, your CA, or an internal PKI):

```
AQT_ADDR=:443 \
AQT_TLS_CERT=/etc/aqt/fullchain.pem \
AQT_TLS_KEY=/etc/aqt/privkey.pem \
./aqt-server
```

The server negotiates TLS 1.2+ and loads the key pair at startup (a bad path fails
fast rather than on the first handshake). Reload after certificate renewal by
restarting the service.

### 2. Native Let's Encrypt (autocert)

For a public hostname that resolves to the server, let it obtain and renew
certificates automatically:

```
AQT_ADDR=:443 \
AQT_TLS_AUTOCERT_DOMAINS=aqt.example.com \
AQT_TLS_AUTOCERT_EMAIL=admin@example.com \
./aqt-server
```

Issuance uses the TLS-ALPN-01 challenge over port 443, so no separate port-80
listener is required — but the domain must resolve to this host and `:443` must be
reachable from the internet. Certificates are cached under
`AQT_TLS_AUTOCERT_CACHE` (default `<data dir>/autocert`); keep that directory on
persistent storage so restarts do not re-issue.

### 3. Reverse proxy

Terminate TLS at Caddy, nginx, or a load balancer and forward plain HTTP to the
server bound on loopback. A minimal Caddyfile for a host install:

```
aqt.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

(The committed `deploy/Caddyfile` targets the compose service `aqt-server:8080`
instead; see [Docker](#docker).)

Run the server with `AQT_ADDR=127.0.0.1:8080`. A proxy on the same host is
trusted by default; for one elsewhere, set `AQT_TRUSTED_PROXIES` to its address.
Caddy sets `X-Forwarded-For` on its own. An equivalent nginx location:

```
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    client_max_body_size 64m;   # resource blobs / packs can reach ~32-64 MiB
}
```

`DELETE /v1/account` carries a JSON body (the passphrase proof), which Caddy and
nginx forward as configured above. A proxy or CDN that drops bodies from `DELETE`
turns `aqt account delete` into a `400 passphrase proof is required`; if you put one
in front of the server, keep the body and its `Content-Type`.

## systemd

`deploy/aqt-server.service` runs the server as a locked-down dynamic user with a
managed state directory. Install it:

```
sudo cp aqt-server /usr/local/bin/
sudo cp deploy/aqt-server.service /etc/systemd/system/
# Put secrets and overrides here (AQT_REGISTRATION, AQT_INVITE_TOKENS, TLS paths, …):
sudo install -m 0640 /dev/null /etc/aqt-server.env
sudo systemctl daemon-reload
sudo systemctl enable --now aqt-server
```

The unit pins `AQT_ADDR=:443`, so `/etc/aqt-server.env` must carry TLS settings before
that last step — `AQT_TLS_CERT`/`AQT_TLS_KEY`, or `AQT_TLS_AUTOCERT_DOMAINS` — or an
`AQT_ADDR` override (plus `AQT_ALLOW_INSECURE_HTTP=1` when a reverse proxy terminates
TLS). Without one of those the server fails closed at startup and the unit
crash-loops.

The unit sets `AQT_DATA_DIR=/var/lib/aqt-server` (created and owned via
`StateDirectory`) and grants `CAP_NET_BIND_SERVICE` so it can bind `:443` without
root. If you use native static certificates, grant the service read access to them
with `ReadOnlyPaths=` in a drop-in, or copy them under the state directory.

On stop/restart, systemd sends `SIGTERM`; the server drains in-flight requests
(up to `AQT_SHUTDOWN_GRACE`) and closes the store cleanly before exiting.

Any failure to serve — a port already in use, a missing `CAP_NET_BIND_SERVICE`, a
bad TLS path, an unreadable data dir — exits non-zero, so `Restart=on-failure` sees
it and retries. A drain that does not finish inside `AQT_SHUTDOWN_GRACE` exits
non-zero too; systemd tracks a requested stop separately from the exit code, so that
reports the truth without resurrecting a `systemctl stop`.

## Docker

The repository `Dockerfile` builds a static binary into a distroless image:

```
docker build -t aqt-server .
docker run -d --name aqt-server \
  -p 8080:8080 \
  -v aqt-data:/data \
  -e AQT_REGISTRATION=invite -e AQT_INVITE_TOKENS=change-me \
  aqt-server
```

`AQT_DATA_DIR` defaults to `/data` in the image; mount a volume there. The image has
no shell, so define health checks in your orchestrator with `GET /livez` for liveness
and `GET /readyz` for readiness rather than a container `HEALTHCHECK`.

`deploy/docker-compose.yml` wires the server to a Caddy sidecar that terminates TLS
and auto-provisions a certificate. Before starting, copy `.env.example` to `.env`,
replace the invite token with a
cryptographically random value, and choose a per-account quota and device limit:

```
cd deploy
cp .env.example .env
# Edit .env, then protect it because it contains the invite token.
chmod 600 .env
docker compose up -d
```

The Compose stack deliberately refuses to start without all three values. Edit the
`Caddyfile` hostname and set `AQT_TRUSTED_PROXIES` to the compose network subnet
before exposing it; otherwise every client shares the Caddy container's rate-limit
bucket.

## Backup and restore

The data directory is the entire server state and is 100% ciphertext plus opaque
metadata, so it can be copied to any untrusted location.

### Taking a backup

- **Cold copy (simplest).** Stop the server, copy `AQT_DATA_DIR`, restart. SQLite is
  checkpointed on clean shutdown, so the copy is consistent:
  ```
  systemctl stop aqt-server
  cp -a /var/lib/aqt-server /backup/aqt-$(date +%F)
  systemctl start aqt-server
  ```
- **Online snapshot.** Take a filesystem/volume snapshot (LVM, ZFS, btrfs, cloud
  disk snapshot) of the whole data directory. This captures the SQLite database and
  the `packs/`/`blobs/` trees atomically.
- **Streaming.** The `packs/` and `blobs/` objects are content-addressed and
  write-once, so an `rsync` of them is safe to run live; pair it with a SQLite
  streaming backup (for example litestream) of the database file for near-continuous
  coverage. Restore then needs both halves from the same point in time, so prefer a
  filesystem snapshot unless you specifically need streaming.

### Restoring

1. Provision a new machine, install `aqt-server`, and place the backed-up data
   directory at `AQT_DATA_DIR`.
2. Start the server (with TLS as above).
3. On a client, `aqt login` (recovers the account from the email + passphrase and
   attaches this device), then `aqt clone <folder-id>` for each tracked folder, or
   `aqt pull` for individual files.

**Rollback guard.** If you restore an *older* snapshot than a client has already
seen, that client refuses to sync (it treats the regression as a hostile rollback
that would delete newer local files). Re-run the sync with `--accept-rollback` on
each client to reconcile from the restored state; one-sided differences surface as
conflicts to review. This is expected and protective — do not disable it globally.

### Proving it works

Run the drill after any change to the storage or restore path — a restore you have
never exercised is not a backup:

```
make restore-drill        # or: scripts/restore-drill.sh
```

It builds `aqt` and `aqt-server` plus the `git-remote-aqt` link, pushes a realistic
tree plus an encrypted Git remote, takes a cold backup, stands up a fresh server from
the copy, recovers on a clean client config from email + passphrase, clones and diffs
the folder, clones the Git remote, runs `git fsck`, and compares its branch/tag refs.
`go test ./cmd/aqt -run TestFullBackupRestoreDrill` is the in-process twin that runs
on every CI build.

## Managing accounts

`aqt-server admin` operates on the data directory. It reads `AQT_DATA_DIR` (or
`--data-dir`) and is safe to run against a live server — SQLite's WAL mode allows
concurrent access, and every policy change below is picked up without a restart.

There is deliberately **no admin HTTP API**. The trust boundary is filesystem
access to the data dir, which an operator already has; a remotely reachable
privileged endpoint would add attack surface without adding capability.

```console
aqt-server admin accounts list [--json]
aqt-server admin accounts show <email|handle> [--json]
aqt-server admin accounts quota <email|handle> <bytes|unlimited|default>
aqt-server admin accounts disable <email|handle>
aqt-server admin accounts enable <email|handle>
aqt-server admin accounts delete <email|handle> [--dry-run] [--yes]
```

An account is addressed by email, full owner handle, or an unambiguous handle
prefix. A prefix matching several accounts is refused rather than resolved — every
verb here is destructive or changes policy, so guessing is not acceptable.

### Per-account quotas

`AQT_QUOTA_BYTES` is the default, not the only setting. Three states are distinct:

- **a byte count** — this account's cap, whatever the server default is. Accepts
  suffixes: `500MB`, `20GB`, `1TB`.
- **`unlimited`** — exempt, and *stays* exempt when `AQT_QUOTA_BYTES` changes.
- **`default`** — clear the override; the account follows `AQT_QUOTA_BYTES` again.

Lowering a quota below what an account already stores is allowed and does not
delete anything; the account's next write is refused. `aqt usage` reports the cap
that actually applies, so a user with an override does not see one they are not
subject to.

### Reclaiming storage

The server never decides on its own that stored bytes are garbage. It holds
ciphertext and cannot see which chunks a resource references, so reachability is
computed by the account holder, who has the keys: `aqt prune` walks every resource
and snapshot, diffs the closure against the server's inventory, and deletes the
difference. `AQT_GC_INTERVAL` only tidies afterwards — it sweeps packs a prune
emptied and compacts the ones it left sparse. (It also fires due link lifecycle
policies, which is a server-side decision, but an expiring link unroots chunks
rather than deleting them.)

Two consequences for an operator:

- **Deleting a resource unroots it; it does not free storage.** `aqt rm`, an
  expired link, and snapshot retention all take effect immediately as far as access
  is concerned, but the bytes and the quota they occupy return at the account's next
  prune. (A reclaimed link's sealed blob is dropped immediately; its chunks, which
  another resource may still share, are not.)
- **You cannot reclaim on a user's behalf.** There is no operator-side sweep to run,
  because the reachability walk needs keys the server does not have. An account
  sitting at its quota with nothing to show for it needs `aqt prune` run by that
  account; `aqt-server admin accounts delete` is the only server-side way to release
  its storage, and it erases everything.

### Suspending an account

`disable` is the abuse-response tool. Every authenticated route answers `403` with
code `account_disabled` — deliberately not `401`, which would send the user into a
re-login loop that cannot succeed. Nothing is deleted and no key is destroyed, so
`enable` restores access with the account's existing device tokens.

The account's public links stop while it is suspended. Every route a link holder
reaches answers `404`, and the share page shows its not-found view, exactly as for a
link that never existed. A read refused this way spends none of a `--max-reads` or
`--burn` link's reads, so `enable` brings each link back with its reads intact. An
`--expire` clock keeps running while the account is suspended, so a link that expires
meanwhile is reclaimed as usual. Grants to other
accounts are not suspended: a grantee can still read what the account shared with
them.

A running server reads the flag on every authenticated request, so the suspension
applies from the next request even though `admin` is a separate process. Attaching
a device and recovery-key resets read the flag too, so they are refused at once.

### Deleting an account

`delete` erases the account, its devices, resources, snapshots, grants, objects,
packs, and every ciphertext file behind them. Grants *to* the account from other
owners go too: its published key is gone, so those wraps could never be opened
again.

The row deletions commit as one transaction — the account never half-exists — and
the files are removed afterwards, because a rollback cannot restore an unlinked
file and an orphaned file is the recoverable direction of that trade. Any file that
could not be removed is reported by path for manual cleanup.

**This is irreversible.** The server holds no keys, so nothing about the account can
be reconstructed. Run `--dry-run` first to see the scope, and take a data-dir backup
if the deletion might need undoing. `--yes` skips the prompt; without a terminal the
command refuses rather than let a prompt read EOF and be taken as consent.

Account holders can erase their own accounts with `aqt account delete`, which runs
the same erasure over `DELETE /v1/account`. That route requires the caller's
passphrase-derived verifier on top of a valid device token, so a leaked token is not
enough to destroy an account. Operators do not need this route and cannot use it:
the admin path is authorized by filesystem access instead, which is why it needs no
passphrase. Nothing here gates self-service deletion — an operator who needs to hold
an account (a legal hold, a billing dispute) suspends it with `disable`, which makes
every authenticated route including the deletion answer `403`. The deletion also
re-reads the flag in the transaction that erases, so a hold that lands while a
deletion request is in flight still holds.

## Privacy boundary

Resource content, filenames, directory structure, and snapshot labels are encrypted by
clients before upload. The server does not receive their plaintext or live content
keys. This is a content-confidentiality boundary, not a metadata-anonymity claim:
account emails, opaque owner handles, device labels, request timing and peer
addresses, public/private visibility, expiry/read-limit policy and counters,
resource/snapshot/device/object counts, storage usage, grant relationships, and other
lifecycle or relationship metadata can remain observable in live server state, logs,
metrics, and backups. Protect the data directory, backups, metrics listener, and
operator access accordingly.

## Monitoring

Set `AQT_METRICS_ADDR` to expose Prometheus metrics on a separate plain-HTTP
listener:

```
AQT_METRICS_ADDR=127.0.0.1:9091 ./aqt-server
```

```yaml
# prometheus.yml
scrape_configs:
  - job_name: aqt
    static_configs:
      - targets: ["127.0.0.1:9091"]
```

Bind it to loopback or a private interface, never to the public address: the
metrics carry no plaintext, names, or emails, but they do enumerate per-account
opaque owner handles with storage totals, which is operator data. There is no
auth on the endpoint; the binding is the access control.

What you get:

- `aqt_http_requests_total{method,route,status}` and
  `aqt_http_request_duration_seconds` — request rates, latencies, and error
  counts per route (expired-link `410`s and upgrade-required `426`s show up as
  status labels).
- `aqt_pack_bytes_received_total` / `aqt_pack_bytes_served_total` /
  `aqt_public_object_bytes_served_total` / `aqt_grant_object_bytes_served_total` —
  transfer volume, split by the path that served it.
- `aqt_grant_writes_total` — account-to-account grant upserts.
- `aqt_gc_runs_total{trigger}`, `aqt_gc_packs_deleted_total`,
  `aqt_gc_bytes_freed_total`, `aqt_gc_packs_repacked_total`,
  `aqt_gc_bytes_reclaimed_total` — reclamation activity.
- `aqt_accounts` and per-account gauges keyed by owner handle:
  `aqt_account_storage_bytes` (the quota counter), `aqt_account_objects`,
  `aqt_account_resources`, `aqt_account_snapshots`, `aqt_account_devices`.
- Standard Go runtime and process metrics.

Per-account gauges are computed from SQLite at scrape time, so they are exact
with no refresh lag, and no scrape touches the filesystem: every resource and
snapshot row records its own blob size. Rows written before that column existed are
sized once, at startup, by a one-shot backfill that stats each of them; on a data dir
carried forward from an older release the first start after this upgrade takes that
one pass, and every start after it has nothing to visit. Users can see their own
numbers without operator access via `aqt usage` (`GET /v1/account/usage`).

## Health checks and upgrades

- **Liveness.** `GET /livez` returns `200` without touching storage.
- **Readiness.** `GET /readyz` checks storage and returns `503` during shutdown or
  when storage is unavailable. Use it for traffic admission.
- **Which release is running.** `aqt-server --version` (also `version`, `-v`) reports
  it without starting the server, and it is the first line of the log on every start.
  A build that is not a tagged release is marked `(dev build)`, since its version
  comes from `git describe` and reads like a release at a glance. This matters most
  during a lockstep upgrade, where server and clients have to move together.
- **Upgrades.** Fetch the new binary (install script or a build from the checkout),
  replace it, and restart the service. `aqt update` is the client's self-update path
  and does not touch a server install. The graceful shutdown marks readiness false,
  stops new background work, and drains HTTP, metrics, snapshots, and GC, so a
  restart does not sever an upload mid-write. Storage formats are versioned; a newer
  server reads older data, migrating the data dir forward on the first start. Each
  migration step commits with its version bump in one transaction, so a crash, an OOM
  kill, or a full disk mid-upgrade leaves the dir on the old version and the next
  start simply retries. Downgrades are not supported: an older binary refuses a data
  dir a newer one has migrated rather than serving it against a schema it does not
  know. Take a backup before an upgrade if you need the option to roll back.
- **Scheduled jobs.** Snapshots and GC run on the server timers above; there is no
  external cron to configure. Set the intervals to `0` to disable either.
