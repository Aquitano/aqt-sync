# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

This release signs grants, and a device now refuses a synced folder that a hostile server
rolled back to an older state than the device has seen.

**Back up the server's data directory, upgrade the server, then upgrade every client in
one pass.** The new server applies migration 24 on first start, and v0.12.0 cannot run on
that database again. The update manifest, signature, and trust roots are unchanged.

The client capability goes from 5 to 7. Once the server is upgraded, a v0.12.0 client:

- **gets `426` for anything that involves a grant**: sharing with an account, listing or
  opening shares it received, `aqt share ls` when a resource has a grant,
  `aqt unshare --with`, and root-key rotation.
- **syncs a folder until an upgraded client creates or writes it.** From then on it gets
  `426` for that folder and for links to it.
- **keeps working with single files, links to them, and Git remotes.**

Shares between accounts made before this release stop opening until their owner shares
them again.

### Breaking Changes

- **Grants are signed, which raises the client capability to 6.** Grant writes, both grant
  listings (behind `aqt share ls`, `aqt unshare`, and `aqt shares`), reads through a
  grant, and root-key rotation answer `426` below capability 6. Grants made before this
  release carry no signature: recipients see them as `unsigned` and cannot open them, and
  a key rotation never re-wraps them. Their owner has to share them again.
- **Folder roots carry a write counter, which raises the client capability to 7.** A
  folder is marked `min_client: 7` when a client from this release creates it or first
  syncs a change to the server. From then on an older client is answered `426` for that
  folder, for its shares and links, and for snapshots taken after the mark. No client
  lowers the mark again. Links opened in a browser keep working, because the share page is
  upgraded with the server.
- **Opening a share from a sender you have not pinned needs a decision.** `aqt pull`,
  `cat`, `clone`, and `info` ask on a terminal. A script has to pass `--pin-owner` with
  the fingerprint of the sender's identity key, or pin the sender beforehand with
  `aqt contacts pin <email> --fingerprint <fingerprint>`. These commands take no `-y`.
- **`aqt unshare <id> --with <email>` always rotates the key.** On a public resource it
  now also makes the resource private and kills its links. On a folder that cannot rotate
  yet it fails and changes nothing until `aqt sync` re-seals the folder. The one exception
  is a public resource stored without an owner key, whose key cannot be rotated.
- **`aqt shares --json` can report `attribution` as `unsigned`.**

### Upgrading

1. **Back up the data directory, then upgrade the server.** It has to go first: a v0.12.0
   server accepts a new client's grant but silently drops the signature, so the share
   never opens, and its share page cannot open a folder marked `min_client: 7`.
2. **Upgrade every client, then restart the watch agents.** Once an upgraded device writes
   to a folder, a device still on v0.12.0 gets `426` for it. Its pending changes stay on
   disk and sync once it is upgraded. To keep every device syncing meanwhile, do not sync
   from an upgraded one until the last is done. `aqt update` leaves a running agent on the
   old binary and lists its folder; run `aqt agent stop` and `aqt agent start` there. An
   agent left on the old binary logs one `sync failed` line, and then keeps failing
   without another.
3. **Run `aqt login` once, with the upgraded client, on any account that has not logged in
   since v0.11.0.** Until it does, only people who already pinned that account can open its
   shares, and step 4 cannot share with it.
4. **Share your older grants again.** `aqt share ls` marks them `(unsigned)`, and `--json`
   names them in `unsigned`. `aqt share resign` lists all of them and shares them again
   after you confirm. Read the list first, because the server chooses what is on it. The
   command needs a terminal and covers only grantees pinned on that device; it names the
   others. `aqt share <id> --with <email>` signs a single grant again.
5. **Add `--pin-owner` to scripts** that read shares from senders you have not pinned.

### Security

- **A hostile server could roll a synced folder back and have every device delete its
  newer files.** The rollback guard compared the resource version, which is the server's
  own number: storing an old encrypted folder root again under a higher version passed it,
  and the sync applied that old state as remote changes.

  Each sync that writes now seals a write counter into the root. A device refuses a root
  whose counter is below the last one it synced, or equal to it over a different tree.
  `--accept-rollback` still reconciles from scratch when the rollback is your own.

  A folder has no counter until its first write from this release, so until then the
  server can still replay its older states. A device that has never synced a newer state
  cannot tell, and single files and Git remotes are not covered. The
  [threat model](docs/threat-model.md#still-open) lists these limits.

- **A hostile server could have a rotated key re-wrapped to any pinned contact.**
  `aqt unshare` and a revoke re-wrapped the new content key for every grantee the server
  listed that matched a local pin, so the server could list a contact on a resource that
  was never shared with them, and they received its key. Pin repair trusted the same
  listings to decide which resources to re-send.

  - Both now follow only grants this account signed over the key being replaced, and
    repair lists the resources it re-sends. A contact is not pinned when the server
    reports for it an account handle another pin already holds.
  - A revoke that left the key alone, on a public resource or a folder awaiting a re-sync,
    kept the revoked grant valid for that key, so the `aqt unshare` it recommended next
    re-wrapped to the revoked account. That is why a revoke now rotates or refuses. A
    revoke on a private resource the server reports without an owner key is refused too,
    instead of deleting the grant without rotating.
  - Every content-key rotation lists the grantees it re-wraps and the grants it leaves
    before asking, and afterwards names each grant it could not re-wrap. No later rotation
    repairs one of those; `aqt share <id> --with <email>` does.
  - `aqt unshare --dry-run` prints that list, and whether the resource goes private,
    without changing anything. `aqt tui` shows it before it asks to revoke a grant or make
    a resource private; its revoke dialog used to say nothing about a public resource
    going private.
  - The device that revoked a grant also records it locally and never re-wraps for it
    again, so a server that serves the resource's key from before the revoke cannot revive
    the grant through that device. Sharing with the grantee again from it clears the
    record. The owner's other devices still trust the server to serve the current key.

- **A hostile server could forge a verified share.** Grant wraps use HPKE base mode, which
  authenticates no sender, and `aqt shares` took the sender from the owner handle the
  server reported. Anyone holding the recipient's public enc key could wrap a key of their
  choosing, so the server could list its own file as `from <contact> (SHA256:…, verified)`.
  It could also answer a pull of a verified contact's share with one of its own under the
  same id, and it opened without a word.

  - Every grant now carries the owner's Ed25519 signature over the resource, both account
    handles, and a commitment to the content key it wraps. The client checks it before
    naming a sender, opening a share, or re-wrapping a rotated key.
  - A share is named after a pin only when the pinned key signed it. `pull`, `cat`,
    `clone`, and `info` refuse a grant without a valid signature, and print the sender the
    way `aqt shares` does.
  - A share signed by the key the server reports for an owner you have not pinned opens
    only once you pin that owner. A terminal shows the claimed email, handle, and
    fingerprint and asks; `-y` does not answer, since it would pin whatever key the server
    reports. A pin made by answering is first-use. A `--pin-owner` pin is verified, since
    the fingerprint came from you. In `aqt tui`, a clone refused for an unpinned owner
    shows the claim and pins on first use on confirm.
  - A verified pin to which the server attached the wrong handle names nothing, and
    neither does a pinned key that signed under a handle its pin does not hold.
  - A claim on an email already pinned is refused under any spelling: emails are compared
    lower-cased and NFKC-folded, and old pins stored with capitals are read that way. An
    email outside ASCII, which can imitate a pinned address with a letter from another
    script, is shown quoted with those characters escaped wherever a person reads it, with
    a warning.
  - A root-key rotation signs your outgoing grants again with your new identity key.
    Anyone who pinned the old one sees your shares as `unsigned` until they compare
    fingerprints and pin the new one. The rotation names every outgoing grant, and the
    server answers `409` to one that misses a grant; running it again lists them afresh.

## [v0.12.0] - 2026-12-25

This release fixes several ways a sync could lose files, adds recovery keys for
forgotten passphrases, and makes unchanged syncs faster. Upgrade the server first, then
the clients: starting the new server applies migration 23, and v0.11.0 cannot be run on
that database again, so back up the data directory before. The client capability stays
at 5, so v0.11.0 clients keep working in between. The update manifest, signature, and
trust roots are unchanged.

If the server is behind a reverse proxy, set `AQT_TRUSTED_PROXIES`, or all clients keep
sharing one rate limit ([deploy.md](docs/deploy.md#3-reverse-proxy)).

### Breaking Changes

- **No more default server.** A client with no profile and no `--server` used
  `http://localhost:8080`, so a forgotten flag on a new machine talked to whatever
  else listened there and failed after the passphrase with `error: not found`.
  Without a server, `signup` and `login` now ask for one on a terminal and refuse
  otherwise. `AQT_SERVER` sets one for machines and scripts without a profile;
  set it to `http://localhost:8080` for the old development default.

### Security

- The release is built with Go 1.26.12, which fixes four denial-of-service and
  connection-reuse bugs in the standard library that `aqt` or `aqt-server` can reach.

### Added

- **`aqt tui` previews a sync.** Press `p` in Files to list what the next sync would
  do. Status also shows incoming changes, conflicts, the last full sync, and whether a
  snapshot covers the current server version.
- **`git clone aqt://<id>`** opens a Git remote by its id without listing the account.

- **A forgotten passphrase is no longer the end of an account.** Signup now shows a
  random recovery key once (`--no-recovery-key` skips it), and `aqt passphrase
  recovery-key` makes one for an existing account. `aqt login --recovery-key` uses it
  to set a new passphrase on any machine; every other device is signed out. The
  server stores only the root key sealed under the recovery key, which is as hard to
  open as any 256-bit key, and the bootstrap serves a decoy for accounts without
  one, so it reveals neither account existence nor who has a key. `rotate-root`
  clears it. Server migration 23 adds the two columns.

- **Signup and login check the server before asking for anything.** They read the
  new `GET /v1/info` first, so a wrong URL, a plain-HTTP remote, or an invite-only
  server is reported before the passphrase prompt, and an invite-only server asks
  for the token up front. A server that predates `/v1/info` is still accepted when
  its `/livez` answers. A bare host (`aqt.example.com`) means `https://`.
- Signup ends with what to do next, including the exact `aqt login` line for the
  account's other machines, and `aqt --help` groups commands by task.
- `install.sh --join=URL` and `install.ps1 -Join URL` print next steps that name the
  server, for an operator to hand out one line per user.

### Fixed

- **A mode change could empty a file on every other device.** A pull-only sync that
  found the same new file on both sides recorded it without its content. The next
  `chmod` of that file then pushed an empty one, with no error. The content is now
  recorded, and a folder already in this state reads the file again before pushing.
- **`aqt sync --dry-run` could differ from the sync.** A push-only preview listed
  downloads the sync skips, and a forced rename could hide that it deletes a file
  another device had edited. Both now use one plan, and renames show their direction.
  `aqt status` also reports downloads that a push-only sync left behind.

- Signup and the login challenge stored an email of any length up to the 64 KiB
  request body, uncharged and before any credential was checked. Both now refuse one
  over 254 bytes, the longest address mail can be delivered to.

- Unauthenticated rate limits keyed on the full IPv6 address, so a host with a
  routed /64 had a fresh bucket for every address it chose, login attempts included.
  IPv6 clients are now keyed by their /64.

- **`aqt passphrase recovery-key` could exit 0 without showing the new key.** The
  server replaces the old key before the new one is printed, so a failed write
  (`> /mnt/usb/key.txt` on a full disk) left no working recovery key and no error.
  The command now fails and says the old key no longer works.
- **Behind a reverse proxy, one client could lock everyone out of login.** Rate
  limits keyed on the TCP peer, which is the proxy, so all clients shared one
  bucket. A peer listed in `AQT_TRUSTED_PROXIES` now has its clients keyed by the
  right-most untrusted `X-Forwarded-For` hop. The share page honors
  `X-Forwarded-Proto` only from a trusted proxy too. nginx setups need
  `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`
  ([deploy.md](docs/deploy.md#3-reverse-proxy)).

- **Public resource downloads are rate-limited and stream their ciphertext.**
  `GET /v1/resources/:id` had no limiter and held each blob in memory twice, so slow
  readers could pin about 128 MiB per request. Anonymous reads now share the public
  read budget and token reads the device's authed budget. Both the envelope form the
  CLI reads and the JSON form the browser share page reads stream the blob's
  ciphertext from disk, so a client that stops reading holds an open file instead of
  the blob.

- The server stored a grantee handle of any length up to the 32 MiB grant body but
  charged quota a fixed 128 bytes per grant, so one account could store gigabytes
  past its quota. A grant now refuses a handle longer than the 16 bytes every handle
  has, and signup, attach, and recover refuse a device name over 255 bytes.

- The Docker image's `/data` is now owned by the `nonroot` user, so a fresh named
  volume no longer leaves the server crash-looping on a permission error.
- `install.ps1 -Server` decodes `checksums.txt` when GitHub serves it as bytes. It
  previously always failed with "checksums.txt lists no entry".

- `aqt signup --server http://remote-host` sent the passphrase verifier over plain
  HTTP, created the account, and then refused to store the token, leaving an account
  this device could not use. It now refuses before sending anything.

- **Sharing with someone before they register no longer strands the share.** The
  server answers an unknown email with a placeholder key, so the first share pinned
  it, reported success, and never opened. Once the person registered, every later
  share failed with a key-mismatch error, and the only way out was `aqt contacts rm`
  and re-sharing each resource by hand. Now a share on a terminal shows the pinned and
  current fingerprints and asks before re-pinning. Without a terminal it refuses with
  both fingerprints. `aqt contacts pin <email> --fingerprint <fp>` replaces the old pin
  without asking. Either way, every earlier grant made against the placeholder is
  re-sent to the real account and the placeholder's rows are removed. Pins made with
  `--fingerprint` are now recorded as verified, and a mismatch against a verified pin
  is still refused.
- **`aqt-server admin accounts disable` applies from the next request.** The
  running server cached each account's suspension flag for up to 10 seconds, and the
  admin command runs in a separate process that cannot clear that cache, so a
  suspended account kept syncing until the entry expired. The server now reads the
  flag with the token on every request, so `enable` and `delete` are immediate too.

- **Ignoring a path that was already synced deleted it from the server and from the
  devices that still synced it.** A scan leaves ignored paths out, so the next sync
  read the path as deleted locally and pushed the delete. Now the server and those
  devices keep its last synced version, and the device that ignores it keeps its own
  copy and no longer sends or applies changes to it. Upgrading would have done this
  without any edit, because this release makes the rules in a CRLF `.aqtignore` match.
  The files those rules name now stop syncing after the upgrade and stay on the server
  and on other devices.

- An `.aqtignore` saved with CRLF line endings ignored nothing, because every rule
  kept its trailing `\r`. Rules now match as they do with LF endings.

- A directory junction in a tracked folder on Windows was not treated as a link. A
  pull could write through it outside the folder, and the next sync deleted those
  files everywhere. Pulls now refuse to write through a junction, and a scan reports
  it as skipped and keeps its last-synced contents. A remote delete no longer
  removes a file or directory through a symlink or junction in its parent path either.

- `notes` and `notes.` synced from Linux landed on one file on Windows, and the next
  sync lost one of them everywhere. Names that differ only by trailing dots or spaces
  are now refused like case collisions. A Windows device also refuses names
  containing a backslash, which it would otherwise write as nested paths.

- Renaming `notes` to `notes.` on Linux deleted the file on a Windows device, and
  that device's next sync deleted it everywhere. A lone `notes.` or `notes ` landed
  as `notes` there, and the next sync renamed it on every device. `CON`, `NUL` and
  the other device names open a device rather than a file on Windows, and so does
  `nul.txt` on Windows 10. A Windows device now refuses a tree holding any of these
  names, as it does a backslash, and names the first one to rename.

- A pull into a read-only directory no longer fails on every sync. The directory is
  writable for the pass, then gets its old mode back or the one the remote set.
- A remote file replacing a local directory that holds ignored content (`.git/`,
  `node_modules/`) is a file/directory conflict instead of failing every sync with
  "directory not empty". The ignored content stays.
- Sync fsyncs the directories it wrote to or removed from before saving the base, so
  a power loss cannot leave a base that records changes the disk lost, which the
  next sync would push as a revert.
- A hostile server can no longer crash a download by locating two objects at one
  pack offset with different lengths. The longer span is fetched on its own.

- Signup and login reported a 5xx from the server or an exhausted rate limit as "does
  not answer like an aqt server; check the URL" and exited 1. They now show the
  server's error and its documented exit code, and keep that message for a response
  that proves the URL is wrong.

- `aqt update policy <mode> --json` printed prose. It now prints the state as JSON,
  like `aqt update policy --json`.

- A background update check could undo an `aqt update policy` change made while it
  ran. It now re-reads the state before saving.

- On Windows, an update failed with "Access denied" while an agent that had not
  restarted since the last update still ran from the previous rollback file. Each
  update now moves the old binary to a fresh `.aqt-update-previous-*.old` name.

- The account bootstrap no longer reveals by timing which emails have accounts. Each
  decoy wrote to the database, so it answered slower than a real account while
  uploads held the writer. The decoy secret is now read once at startup.
- A suspended account can no longer be reset with its recovery key or attach a
  device; both answer `403 account_disabled`.
- A resource created or a recovery key made while `rotate-root` ran could be wrapped
  under the retired root key: the resource never opened and blocked every later
  rotation, and the recovery key never worked. Both requests now name their root key,
  and the server refuses a retired one with `409 root_key_changed`.

- On a Windows server, a blob or pack removed while a download was reading it stayed
  on disk. A deleted resource, a reclaimed link, or an erased account could leave
  ciphertext behind that nothing removed later, and a GC that hit a pack being
  downloaded failed. The server now opens the files it serves with delete sharing,
  so the removal goes through and the download still finishes.
- A sync killed while pulling into a read-only directory left it writable, and the
  next sync pushed that mode to every device. A pull now records the modes it changes
  in `.aqt/unlocked-dirs`, and the next sync restores them before it scans. Conflict
  copies and merged files in a read-only directory now land too, instead of failing
  every sync with "permission denied". Sync also fsyncs a conflict copy's directory
  before the push that replaces the remote version the copy holds.
- The grant-target lookup (`GET /v1/account/keys`) no longer reveals by timing which
  emails have accounts. It derived and signed its placeholder keys only after the
  lookup missed, so an unknown email answered about 200µs slower, and any signed-in
  device could tell registered emails apart, on invite-only servers too. Every
  lookup now derives them.

- **Suspending an account now stops its public links.** `aqt-server admin accounts
  disable` locked out the account's devices, but its public links kept serving
  downloads and share pages to anyone who held them. While the account is suspended,
  its links answer `404` like a missing link without spending a `--burn` or
  `--max-reads` read, and `enable` brings back every link that has not expired
  meanwhile.

### Changed

- **`aqt shares` names senders you have not pinned.** `GET /v1/shares` now carries
  the grantor account's email and identity key. The client shows them as an
  unverified claim, `a@example.com? (unverified, SHA256:…)`, because signup does not
  verify emails. Pinned senders read as before, marked `verified` when the pin was made
  against a fingerprint. `--json` rows gain `claimedEmail`, `claimedFingerprint`, and
  `attribution`. Each row now ends with the exact `aqt pull` or `aqt clone` command
  that fetches it. Sharing shows your account email to the accounts you share with.
- **`aqt login` and `aqt status` mention new incoming shares** on stderr until
  `aqt shares` has listed them.

## [v0.11.0] - 2026-10-05

Grants between accounts move to X-Wing, which raises the client capability to 5.
Below it the server answers `426` to signup, root-key rotation, the grant and share
listing routes, and reads through a grant; syncing your own resources, public links,
and snapshots keep working. There is no schema migration. The update manifest,
signature, and trust roots are unchanged, so v0.10.0 clients update as usual.

### Breaking Changes

- **Account-to-account grants are post-quantum.** An account's published enc key is
  now X-Wing (ML-KEM-768 + X25519) and every grant wrap is HPKE over it, so a grant
  stored on the server stays sealed unless both are broken. The server refuses
  X25519 keys and wraps, and signup and every grant route answer `426` below client
  capability 5. Server and clients upgrade together.

### Upgrading

- **Run `aqt login` once per account after upgrading.** It publishes the account's
  X-Wing key and re-wraps every grant it has received, in one transaction. Until it
  runs, the account is served as a decoy to anyone sharing with it: a new share to it
  never opens, and a sharer who pinned it sees a key mismatch. Shares it already
  holds keep opening meanwhile, unless their owner rotates the key.
- **Pins follow on their own.** A contact pinned before this release moves to that
  contact's X-Wing key the first time it is used after the contact has logged in,
  provided the handle and identity key still match the pin.
- **Rotate grants you want protected going forward, after their grantees have logged
  in.** Anyone holding a copy of the database from before the upgrade could, with a
  quantum computer, recover the content keys those X25519 wraps carried, and a
  content key opens every later version of its resource. `aqt unshare <id>` rotates a
  private resource's key and re-wraps it for the remaining grantees. A grantee who
  has not logged in yet is skipped, and loses access until you share with them again.
- **Building from source needs Go 1.26.** Grants use the standard library's
  `crypto/hpke`; the `cloudflare/circl` dependency is gone.

### Security

- **A login no longer signs whatever the server calls a challenge.** The identity
  key that signs the login challenge also signs the enc-key binding, so a hostile
  server could hand a logging-in client a "challenge" that was really a binding for a
  key the server held. That defeated `aqt contacts pin --fingerprint`: the server could
  present the contact's real identity key with its own enc key. The client now signs
  only a challenge of exactly 32 bytes, which a binding never is.

### Fixed

- Sync resolves file/directory clashes as conflicts, clears tracked subdirectories
  before replacing their parent with a file, and keeps a directory while a surviving
  local change or incoming remote entry needs it. Directories independently created
  on both sides enter the base without a recurring conflict.
- On macOS, a rename that changes only Unicode normalization follows the same path
  as a case-only rename. A remote conflict copy below a retained local file gets its
  suffix on the blocking ancestor, so it can be written. Copy names and sync retries
  also avoid file or symlink parents and reserved remote ancestors or descendants.
- Sync and tree diffs reject invalid directory-child names before planning. Ancestor
  walks also stop at `/`, so an absolute path cannot hang `sync --dry-run` or a watch
  agent. Downloads reject paths naming the tracked root, avoid directory creation
  through symlinks, and create symlinks after regular files.
- In-place restore preserves `.git`, ignored files, and other local paths that the
  restored rules still exclude. Files that would become tracked or collide with the
  restored tree stay in the backup, with a warning naming them. Folder aliases are
  resolved before the swap, parent directory modes survive, and staging/backup
  directories stay out of scans. Read-only source and restored parents are made
  writable while ignored paths move, then regain their original permissions.
- Pack locations with invalid bounds or contradictory duplicates fail before a
  download slices them. Exact repeated locations remain valid. Decompression bounds
  the declared output length before allocating, resource-envelope headers grow only
  as bytes arrive, and `.aqtconfig` rejects trailing JSON data.
- Accounts pushed over their storage quota by grant migration can still rotate keys
  and rewrite or shrink existing resources. Growing writes remain quota checked.
- Server quotas now charge metadata growth, new grants, and revived resources.
  Retried pack uploads and snapshot creates remain valid at the quota, and a write
  to a missing resource returns `not_found` before charging growth.
- A rejected snapshot create no longer consumes a limited-read public link.
  Authentication challenges are consumed atomically, and a token lookup racing a
  revocation cannot repopulate the auth cache with stale access.
- Oversized JSON and pack bodies return `413`, unmatched routes return the JSON
  `not_found` error, and sharing with pruned chunk references returns `missing_chunks`
  instead of `500`. Resource writes reject blob nonces outside the filename bounds.
- Root-key rotation and login migration remove incoming grants on reclaimed
  resources in the same transaction as the key change, including X-Wing wraps tied
  to a discarded root key.
- Account-key migrations reject incoming grants whose wraps changed while the
  client prepared the request. Grant writes also check the recipient's current
  lookup key, and fresh shares pin the resource version they opened, so a stale
  request cannot replace a working grant with a wrap to an obsolete key.

### Performance

- Pack verification and staging run outside the account's GC lock. Only the final
  file rename and database commit serialize, and startup sweeps abandoned staging
  files after their grace period.
- Chunk checks and location lookups avoid writes for recently touched packs. GC,
  pruning, and repacking include the touch interval in their grace calculation.
- Directory rename detection indexes sorted path ranges instead of repeatedly
  scanning the whole tree. Downloads retain per-file durability on macOS, including
  across mounted volumes.

### Maintenance

- The landing page uses Next.js 16.3.8 with matching ESLint configuration and
  refreshed dependency floors.
- New fuzz targets cover filesystem materialization, folder config parsing, pack
  location bounds, public download frames, and terminal-safe text.

## [v0.10.0] - 2026-09-20

A client-side release. Nothing in it changes a sealed format, the wire protocol, or
the server's schema; the server's source was split into files and keeps the same
routes and handlers. Every breaking entry is a CLI change.

### Breaking Changes

- **Update policies are now `off` and `notify`; `auto` is gone.** A saved `auto`
  policy is read as `notify`, so release notices keep arriving and nothing installs
  until you run `aqt update`. `aqt update policy auto` is refused. Running folder
  agents are still tracked, and an explicit install lists the ones to restart.
- **A bare path is no longer an upload.** `aqt <path>` was shorthand for
  `aqt push <path>`; it now fails as an unknown command, with no hint, so scripts
  that relied on it have to say `push`.
- **`snapshot export` is removed.** `aqt restore <snapshot-id> --out <path>` writes
  the same side-by-side plaintext tree, and the TUI's restore action uses it.
  `restore --json` reports the directory as `out` where export reported `to`. Inside
  a tracked folder, `restore` matches its argument against that folder's checkpoint
  names before treating it as a snapshot id.
- **`watch` runs in the foreground.** `watch -d` and `agent start --foreground` are
  removed: `aqt agent start` is the background path and `aqt watch` the attached one.
  `agent start` therefore no longer accepts `--progress`, which only the removed
  attached mode could draw. `watch --once` remains for scheduled runs.

### Upgrading

- **`aqt update` from v0.9.0 works unchanged.** The manifest, its signature, the
  archive layout, and the trust roots are the same. A v0.9.0 client on the `auto`
  policy installs this release on its next daily check if no watch agent is running,
  and defers with a notice otherwise; run `aqt update` to install it now.
- **Restart running watch agents after installing.** `aqt update` names the folders
  whose agents are still on the old binary; `aqt agent stop` and `aqt agent start`
  in each.
- **The server can move on its own schedule.** v0.9.0 and v0.10.0 servers and clients
  interoperate in every combination: no migration runs on first start, and a data
  directory opened by v0.10.0 still opens under v0.9.0.
- **Grep your scripts for the removed forms**: `aqt <path>` (use `aqt push`),
  `aqt watch -d` (use `aqt agent start`), `aqt agent start --foreground` (use
  `aqt watch`), `aqt snapshot export` (use `aqt restore --out`), and
  `aqt update policy auto` (use `notify`).

### Fixed

- Shared folder clones and subtree pulls now reject case-colliding directory
  names before writing, including empty directories outside file download batches.
- The backup restore drill now waits for server shutdown before copying its data
  and stops its server on exit. Subshells previously discarded the process IDs.
- Watchers select the tracked folder's profile before unlocking the session, so
  a folder bound to another profile no longer fails because the default profile
  is locked.
- **`aqt update` now fails if closing the extracted binary fails.** The extractor
  synced the new binary but discarded the error from closing it, so a write that only
  failed at close (a full or remote filesystem flushing on the last descriptor) could
  stage a short executable. The version probe that runs the staged binary before
  anything is renamed was the only check left between that file and the install.
- **The browser share page handles two failure paths it used to mishandle.** A
  `Retry-After` header that is not an HTTP date (a server sending `-1`) was parsed
  by `Date.parse` as a calendar date; the page now falls back to the body's
  `retryAfterSeconds`. A malformed inline folder entry threw synchronously after the
  download button was disabled, leaving it dead; the failure is now reported and
  the button re-enabled. Both are covered by the new `tests/share-page.test.mjs`.
- **TUI shortcuts and the space menu are one table.** Every entry in a panel's actions
  menu now answers to the key it shows: incoming shares (`h`), contacts (`o`), account
  usage (`U`) and clone-and-adopt (`C`) previously had menu entries without a working
  shortcut. Three entries advertised a key the cursor owned, so pressing it moved the
  selection or refreshed the panel instead: retention prune is now `P` (was `k`),
  grant read-only access is `S` (was `g`) and revoke account grant is `u` (was `r`).
  Inside the retention menu, keep-newest is `n` (was `k`).

### Changed

- Folder downloads share batching, validation, and materialization. File pulls and
  snapshot restores share decoding and atomic writes. Owner and shared metadata
  reads use one verified cache, and both search commands use one fzf runner.
- CLI flags and cancellation belong to each command invocation instead of global
  variables. Snapshot creation and checkpoints share one implementation, as do
  folder validation and server/profile forwarding to child commands.
- **Opening a resource you own reports the same three refusals everywhere.** A missing
  owner key, a resource that is not a folder, and a pre-tree folder used to be worded
  differently by each command.
- **`aqt-server` validates its environment before it opens the data directory**, so a
  bad `AQT_*` value is reported without creating the store first.
- `aqt update policy --json` no longer reports `deferredVersion`; with `auto` gone
  there is no deferred install to report.

## [v0.9.0] - 2026-08-30

### Breaking Changes

- **Every sealed record is now bound to its resource id, and the unbound (v1 AAD)
  read fallback is gone.** Every sealed read used to go through `OpenBound`, which
  retried the unbound v1 AAD when the id-bound open failed. That retry existed for
  create-time seals — the resource id does not exist until the server answers — but
  it also let a hostile server strip the binding by serving the unbound form of a
  record it had moved between ids. Creates now seal in two steps: create, then
  immediately re-seal root and metadata bound to the assigned id, deleting the
  unreadable first version if the bind cannot land. Nothing declares capability 1 any
  more, and the browser share page dropped its own v1 retry. A resource sealed before
  this stops opening and has to be re-pushed; see Upgrading.

- **Garbage collection moved to the client, and it is the only mode.** The server
  tracked chunk reachability through the flat ref list every push carried, which made
  push cost O(total folder size) on the wire, capped private folders at ~500k chunks,
  and put GC on the one party that cannot see the object graph. A current server
  never decides an object is garbage: it keeps every stored object until its owner
  deletes it, and reclamation happens through the new `aqt prune`, which computes
  reachability where the keys are. Deleting a resource unroots it — the bytes and the
  quota they occupy come back at the next prune, not immediately. Private writes send
  no refs at all; refs survive only as the read-authorization scope of public and
  granted resources, so a refs-less write against a shared resource is refused with
  `shared_needs_refs`. There is no negotiation between the two halves: server and
  clients upgrade together.

- **The server no longer accepts request shapes the current client never sends.**
  A resource upload must carry the `version=1` envelope media type (`415` otherwise),
  create is POST-only (an id-less `PUT` is `400`), a `minClient` below the baseline
  `1` is `400` rather than silently floored, and signup requires the account's
  published encryption key. That makes the login-time key backfill and
  `PUT /v1/account/enc-key` unreachable, so both are gone. Response negotiation is
  untouched — the browser share page still fetches the JSON representation.

- **`/healthz` is gone; `/livez` is the liveness endpoint.** It was an alias kept for
  a deployment shape that no longer exists. Anything probing `/healthz` — a load
  balancer, a container healthcheck, an uptime monitor — has to be repointed.

- **`.aqt` folder state must carry its owning profile, account handle, and
  remote-version pin.** Four fail-open paths kept for state written by older builds
  are gone: state without those fields is refused with a re-track message instead of
  being silently adopted by whichever account happens to be active, the rollback
  guard can no longer be switched off by an absent version pin, `sameAccount` binds on
  the owner handle alone, and `decodeBase` requires the sealed envelope — a bare
  manifest is no longer read as a base, since it carries chunk keys and inline
  plaintext. `Profile.SessionTTLSet` is dropped; the recorded seconds stand on their
  own, where zero means cache until lock or logout.

- **The last pack-and-seal remnants are deleted.** The format went in v0.8.0, but its
  refusal branches, the `pack` config field, `Metadata.Packed`, the
  `aqt-pack-v1`/`aqt-packroot-v1` AAD tags, the `.aqt/pull-in-progress` marker and its
  readers in `status`, `diff` and the TUI, and the `interruptedPull` key in
  `sync --json` all survived as dead weight. A stale `"pack": true` in `.aqtconfig` is
  now an ordinary unknown-field error rather than a format refusal. The retired AAD
  tags are enforced as tombstones: the disjointness test fails if either string is
  ever handed to a live role.

- **Capability 3's enforcement is removed.** It gated exactly one route
  (`rotate-root`) and was declared by nothing, since every requester is capability 4.
  The number stays as a record of when root rotation landed. `api.ClientCapability`
  is unchanged at `4`.

### Upgrading

- **Upgrade the server and every client together.** This is not a rolling upgrade.
  A current client against a pre-client-GC server sends no refs on a private write,
  and that server's reachability sweep would reclaim the data it just stored.

- **Take a backup, then start the new server.** Migrations 21 and 22 apply
  automatically on first start and are forward-only; an older binary refuses a
  migrated data directory. Migration 21 drops the snapshot pin table and the per-pack
  rooted-object counter that client-side reachability made unreadable; migration 22
  adds `accounts.object_count` and backfills it with one count per account. The first
  start also runs a one-shot `blob_size` backfill that stats each resource and
  snapshot row written before that column existed — one pass, on that start only.

- **Re-push everything sealed before the id binding.** A v1-sealed blob does not open
  on this release. Clone or export the affected resources with a v0.8.x client first
  if you no longer have the local originals.

- **Re-track folders whose `.aqt` state predates the owner, account, and version-pin
  fields.** The refusal names the path: `aqt untrack` in the folder, then `aqt init`
  or `aqt clone`. Untrack tolerates exactly the state the refusal rejects — its
  confirmation still names the resource id — and it never touches the working tree.

- **`base.json` upgrades itself.** The local base is now a compressed binary
  envelope; a base written by an older build loads transparently and is rewritten in
  the new format on the next save. The asymmetry is one-directional: a folder handed
  back to a pre-v0.9.0 client after a new-format save needs one
  `aqt sync --reconcile`.

- **Run `aqt prune` once after upgrading.** Anything deleted on the old server that
  its sweep had not yet reclaimed is now reclaimed by the client. Expect the first
  run on an established account to free a lot and to take a while: it decodes every
  resource and snapshot before it deletes anything.

- **Repoint health checks and any non-aqt API client.** `/healthz` becomes `/livez`;
  a tool that uploads resources must send the `version=1` envelope media type and use
  `POST` to create.

### Added

- `aqt prune` reclaims stored bytes. It decodes every resource and snapshot of the
  account, computes the full set of reachable chunks, diffs that against the server's
  inventory, and deletes the difference in batches. It fails closed twice over: if any
  root cannot be decoded nothing is deleted, and the server refuses to drop a chunk
  whose pack was uploaded or touched within the last hour, since a concurrent push
  from another device may be about to reference it. Those are reported as skipped, to
  be picked up by a later run. Before deleting, it re-lists the account's roots and
  aborts if any appeared or changed version while the walk was running, so a push that
  landed mid-walk cannot lose the chunks it just rooted. `--dry-run` reports the diff
  without deleting; `--json` prints the same summary machine-readably. The server side
  is `GET /v1/chunks` (paged inventory) and `POST /v1/chunks/delete`.

- **Ctrl-C stops what it looks like it stops.** No client method observed the
  command's context: every request was built on `context.Background()`, so an
  interrupt could not stop an in-flight transfer — it ran until the stall guard or a
  timeout gave up, and the resulting error mapped to exit `5`, telling cron to retry a
  command the user had deliberately killed. Every CLI client now parents on a signal
  context, including rate-limit cooldown parks and retry waits, with the per-request
  stall guard nesting underneath; a second Ctrl-C restores default signal handling.
  The three failure modes are typed apart: cancellation is the new exit code `130`
  ("interrupted"), a stall is the new `client.ErrStalled` sentinel (exit `5`, where it
  used to be a generic `1`), and transport failures are unchanged. An interrupt
  between packs can no longer let the uploader drop its batch and report success, and
  the passphrase prompt aborts on the first Ctrl-C with the terminal restored.

- **`aqt-server` reports its version.** The release workflow stamps every shipped
  binary with `-X main.version`, but the linker silently ignores that for a package
  declaring no such variable, and `cmd/aqt-server` had none — so through v0.8.0 an
  operator could not ask a running server which release it was. `aqt-server
  --version` (also `version`, `-v`) now answers without starting the server, and the
  version is the first line of the log on every start. A build that is not a tagged
  release is marked `(dev build)`, since an untagged version comes from
  `git describe` and reads like a release at a glance. The release workflow now runs
  both binaries after building them and fails if the stamp did not land, so the same
  silent drop cannot recur.

- **The updater remembers the newest release it has ever authenticated.** It refused
  a release older than the running build, but nothing remembered the high-water mark,
  so a replayed signed manifest newer than the running build yet older than the newest
  release ever seen was offered as an update — which is exactly how a replay pins a
  client at an intermediate version. `update.json` now records that ceiling per
  requested channel and checks pass it as a floor; a manifest below it fails after
  signature, channel, schema, URL, and version validation. Corrupt or unreadable state
  fails open to no ceiling and is never overwritten with defaults. Recovery from a
  genuine upstream retraction is `aqt update --accept-rollback`, which skips the floor
  for that check and lowers the record only once the older release is actually
  accepted — a `--check`, a declined prompt, or a failed install leaves the ceiling
  standing.

### Changed

- **The support policy says what actually holds.** The compatibility doc promised a
  readable window of two minor releases and backward-compatible servers over the same
  span. That describes a fleet this project does not have. It now states the real
  rule: one deployment, server and clients upgrade together, and capability numbers
  stage the next format break rather than carry old peers. The rungs below
  `ClientCapability` record which release introduced a format; they are not a support
  window.

- **The upload progress bar reports bytes moved and a rate instead of a percentage.**
  Sizing it up front cost a second full walk of the tree — and a second hash of every
  file on a first sync, where there is no base to stat against. A push learns its byte
  count only by walking, and that walk is the upload. The bar stays silent until the
  first byte lands, so a sync with nothing to send draws nothing at all. Downloads are
  untouched and keep their percentage: the total comes from the manifest and costs
  nothing.

- **`aqt update --check` documents what it actually guarantees.** It has recorded the
  freshness ceiling since the replay fix, so "makes no changes" overstated it. The
  flag help and docs now promise only that it never installs.

- Documentation refresh: the update doc's JSON samples and hand-verification example
  showed releases that no longer exist, and the signing-key runbook hardcoded an
  already-provisioned key's identity, so following it verbatim would have minted a
  duplicate key.

### Fixed

- **An empty resource id no longer reaches the unbound seal path.** `parseRef`
  returns `""` for `aqt://`, for an empty ref, and for a share URL truncated at
  `/x/`, and the `GetResource` id pin is vacuously satisfied when both sides are
  empty, so a hostile server echoing `"id": ""` passed it — the last read-side path
  back to the v1 AAD. `OpenBound` now errors on an empty id, `Client.GetResource`
  refuses one before any request is made, and the router no longer redirects
  `GET /v1/resources/` onto the authenticated list endpoint, where the client handed
  a JSON listing to the envelope decoder and reported a nonsense 2 GB header. That
  route now honestly `404`s.

- A resource create whose idempotency key conflicts now answers `409` rather than
  `507` when the account is over quota, and the existence probe behind that check is
  bounded to rows with real TTL left, so a row the sweep deletes between the probe
  and the writer transaction can never let a create land unmetered.

### Performance

A stress-test wave and a profiling pass, measured end to end rather than in
microbenchmarks alone.

- **Directory renames stop being quadratic.** Renaming a directory on one device made
  the other device's next sync O(N x M): the rename arrives as N deletes plus N
  downloads, no old path nests with any new one, so the delete/download partition's
  inner loop never hit its early exit and rebuilt an allocated key on every
  comparison. Measured as 9.8 s of silent wedge at 20,000 moved files on a
  case-sensitive filesystem and 54.1 s on a case-folding one. Each delete now answers
  both nesting questions against keys computed once — a sorted slice for "is any
  download under this delete?", a set for "is any ancestor of this delete a
  download?" — for O((N+M) log M) total, pinned against the old pairwise scan by a
  differential test.

- **Unchanged directory-node seals are reused across pushes.** A full-tree seal of a
  13.6k-file tree cost ~310 ms, which was 24% of a no-change sync and 37% of a prune
  closure. An advisory memo keyed on a plaintext digest returns the ciphertext for a
  node that has not changed, verified by re-deriving the node key and reopening, so a
  bad entry degrades to a cold seal and output stays byte-identical either way. Warm
  seals are 2.7x faster on a mixed layout.

- **Ignore rules are classified when they are compiled.** Bare literals, prefix and
  suffix wildcards, and anchored literals are matched directly; a regexp is built only
  for a rule that genuinely needs one.

- **The chunker stops compacting its buffer per chunk.** It moved the entire unconsumed
  tail to the front after every emitted chunk. Reads now land in the window's spare
  capacity behind an offset and the tail slides only when that capacity runs out — one
  sub-max copy per max bytes consumed, with the separate read-staging buffer gone.
  Random-data throughput rises 14-50% depending on profile; cuts stay byte-identical.

- **Small payloads stop paying fixed costs they cannot amortize.** Content under
  64 KiB routes to the serial seal path rather than the parallel one, and the zstd
  encoder no longer reserves 16 MiB of window history per state for one-shot calls
  that cannot use it. Compressed output is byte-identical, pinned by a test, so
  convergent ids are unaffected.

- **The server counts object rows incrementally.** On a server with a quota or a row
  cap configured, usage accounting re-aggregated every owner-scoped table on every
  pack PUT and resource write — 22.4% of server CPU under 20 concurrent clients, the
  largest single function in the profile, and it ran under the per-owner lock.
  `accounts.object_count` is now maintained in the same transactions that insert or
  delete object rows, and the usage query returns raw components that Go assembles.
  A drift test pins the counter against a fresh count after every mutation path. A
  default self-hosted server with no quota and no caps never ran any of this and is
  unaffected.

- **A resource create is hashed for idempotency only when a key makes the digest
  usable.** Every create marshaled the complete request — blob ciphertext included —
  and SHA-256'd it, even with no `Idempotency-Key` present. A keyless 4 MiB create
  goes from 14.8 ms to 6.1 ms per operation, with allocations down from ~7.5 MB to
  ~6 KB.

- **`aqt share ls` stops fetching grants for resources that have none.** The resource
  list echoes a per-row grant count, so the common case — a private, never-shared
  resource — costs no round-trip.

- **`base.json` is a compressed binary envelope.** It went through two layers of
  base64: inline file bytes inside the manifest JSON, and the envelope encoding the
  whole sealed manifest again. For a tree of small incompressible files that produced
  a base roughly 1.9x the size of the content it described — 113.2 MB of base for
  60 MB of inline bytes — parsed through three simultaneous full-size copies on load
  and four on save. The outer base64 is gone and the manifest is compressed before
  sealing. Sealing semantics are unchanged: same key, same AAD, and an unsealed
  manifest is still refused rather than trusted.

- **The upload progress bar no longer costs a second tree walk.** See Changed. The
  deleted pre-pass measured 122 ms on a no-op sync and 623 ms on a first sync over a
  30k-file tree, worse cold and worse still at 200k files.

## [v0.8.0] - 2026-08-16

### Breaking Changes

- Pack-and-seal folder sync (`"pack": true` in `.aqtconfig`) is gone. It existed
  primarily to sync Git internals, which the encrypted Git remote now handles at the
  protocol level; what remained was a narrow structure-hiding mode that re-uploaded
  the entire folder on every change, deduplicated nothing, resolved conflicts
  whole-folder last-writer-wins, and carried a parallel branch through sync, clone,
  sharing, diff, and recovery. A packed resource — or a stale `pack: true` config —
  is now refused with recovery guidance; see Upgrading below. This also retires the
  unsafe baseless resume of a torn pack pull (#176): the path no longer exists, and a
  leftover `.aqt/pull-in-progress` marker from an older build still keeps `status`
  and `diff` from misreading the torn tree as local edits.

### Upgrading

- The two `pack: true` states differ: a stale line on a folder that is actually
  chunked just needs the line removed from `.aqtconfig`, while a genuinely packed
  resource needs a one-time export — clone it with an aqt release that still reads
  the format (v0.7.x or earlier) and push the tree again as a normal chunked folder.
  Do the export before upgrading the last client that can read the format.
- Upgrade the server before the clients. Migrations 19 and 20 apply automatically on
  first start and are forward-only; an older binary refuses a migrated data
  directory, so take a backup first if you need the option to roll back to v0.7.x.

### Added

- Every server error response now carries a stable machine-readable `code`. The
  ~100 conditions that previously answered prose plus an HTTP status alone get a
  status-bucket code (`invalid_request`, `unauthorized`, `forbidden`,
  `not_acceptable`, `payload_too_large`, `unsupported_media_type`, `internal`),
  attached centrally in the error helper so no future response can ship without
  one. Five conditions a client branches on more finely than the status gained
  condition codes: `invite_required`, `invalid_challenge`, `invalid_credentials`,
  `proof_mismatch`, and `git_remote_policy`. Existing codes, statuses, and
  messages are unchanged, and clients that ignore `code` see identical behavior.

- `aqt untrack [dir]` stops tracking a folder: it removes the `.aqt` control
  directory behind a confirmation and touches neither the working tree nor the
  server-side resource, which `--delete-remote` opts into deleting as well. It is the
  way out of a folder whose resource was deleted — with `aqt rm` here, from another
  device, or by an operator — which until now left every sync failing with "not found
  on the server" while `aqt init` refused the directory for still having `.aqt`. The
  only recovery was `rm -rf .aqt`, documented nowhere; both dead-end errors now name
  the command instead. A running watch agent is refused, since it would keep syncing
  a folder whose control state had just been removed.

- `aqt shares rm <ref>` declines an incoming share, and `--block` refuses that
  account's future grants while dropping the shares it has already sent. Registration
  is open by default and the handle lookup behind `aqt share --with` is unrestricted,
  so any account on a server could append a row to any other account's share list and
  was, until now, the only party able to take it out again. Blocks are grantee-scoped
  (`aqt shares blocked`, `aqt shares unblock <email-or-handle>`), and a blocked sender
  gets `403 sender_blocked` rather than a silently discarded grant — the one place a
  grant write distinguishes a real account from a decoy, and only to the account the
  recipient deliberately blocked.

- `aqt shares` now names the sender: a grant carries an opaque handle, which is
  reverse-resolved against the local contact pins and shown as the pinned email and
  key fingerprint, or as `unknown sender` when nothing matches. That fingerprint is
  the one to compare out-of-band, and `aqt contacts verify` covered only the outgoing
  direction.

- `aqt contacts pin <email>` pins another account's keys before the first grant.
  `--fingerprint <fp>` fails closed unless the server presents that key, which makes
  the out-of-band pinning the threat model names as the mitigation for the
  placeholder-key hole actually reachable: previously a pin could only be created
  implicitly by a first share, which is the moment it was supposed to precede.

- `aqt init --git` / `--no-git` answer the "sync the .git directory too?" question up
  front. It was a prompt with no flag, so a scripted init hung on it or silently took
  the default, and the TUI — which drives every action by re-executing the CLI — had
  to feed the child an `n` over stdin. The TUI now passes `--no-git`, which leaves
  that stdin channel carrying nothing but a share password, the one secret that must
  stay out of the process table.

### Changed

- The updater now supports the two installation paths this project actually ships:
  standalone release binaries and source builds. Homebrew, WinGet, and Scoop receipt
  detection and package-specific guidance have been removed. Update metadata now
  comes directly from public GitHub release assets, or from the explicit
  `AQT_UPDATE_BASE_URL` override; the unused GitHub CLI/private-fork fallback has
  also been removed.

- Text this client did not author is rendered inert. A grantor picks the plaintext
  name of a resource they share, a link author picks the name a puller sees, and the
  server picks the ids and account handles printed beside them; all of it landed
  unescaped in a terminal, where an ANSI escape can erase the line and forge output
  that looks like aqt's own (a fake `aqt://` ref, a fake fingerprint MATCH), a newline
  can forge extra rows, and a bidi override can make what is left read as a different
  string than it is. `aqt shares`, `aqt shares blocked`, `aqt info`, and the pull
  paths now bound the length and strip the control bytes, the Unicode format controls
  (bar the two joiners real scripts and emoji need), and the line and paragraph
  separators, using the same sanitizer that already guarded server prose (now
  `internal/safetext`).

- `aqt ls` names the capability a row needs (`(needs aqt supporting capability 5)`)
  instead of rendering it as `(unreadable)`. The resource listing is the one read path
  that cannot answer `426` — refusing the whole list over one too-new row would hide
  every resource the client can read — so each row now carries its `minClient` and the
  client says which release the row wants. `(unreadable)` still means what it always
  did: a metadata decryption that genuinely failed.

- `-q/--quiet` and `--progress` now behave like `--json`: a command that does not
  implement one refuses it instead of accepting a flag that changes nothing. Both were
  registered globally, but `-q` was read by `push`, `update` and `git setup` alone and
  `--progress` promised a bar on commands that never draw one, so a script that piped
  `aqt sync -q` got the full summary in its data and had no way to find out. `-q` is
  now implemented where stdout mixed machine and human output — `init` prints the ref,
  `snapshot create` and `checkpoint` the id, `restore` the directory it wrote, `share`
  the link alone, and `sync` drops its per-file lines and summary while still printing
  errors and the conflicts a blocked sync exits `4` with.

- Every first-party source file carries an `SPDX-License-Identifier:
  AGPL-3.0-or-later` header. `README.md` asserted AGPL across the repository while no
  file said so, so a license scanner reported "unknown license" — a worse answer than
  AGPL, and the copyleft is what backs the source offer the server implements through
  `AQT_SOURCE_URL`. The vendored MIT and ISC runtimes under
  `internal/server/webassets` are untouched. `CONTRIBUTING.md` is new and states the
  build, the test command, the commit convention, and what the license means for a
  contribution.

- A resource upload no longer pays for a quota check nobody configured. Every `PUT` ran
  the seven-table usage aggregation under the per-owner lock — around 155 ms per call
  against a million-row store — because the test for whether a limit exists at all came
  after the scan rather than before it. `checkAccountLimit` now resolves the effective
  quota, per-account override included, and the row cap first, and returns without
  touching `AccountUsage` when there is nothing to enforce. Migration 20 adds the
  owner-leading indexes the usage aggregation and the other per-owner scans were missing
  (`resources`, `grants`, `devices`), plus `snapshots(resource_id, version_captured)` for
  the auto-snapshot due probe.

- Pulling a large share link or grant no longer sizes its memory by the whole tree. Those
  two paths built their object index in one pass — roughly 484 MiB for a 20 GiB clone —
  never reaching the batching that already bounded the authenticated path.
  `runPublicDownloads` now materializes in the same chunk-bounded batches, carrying one
  LRU across them so an object shared by several files is still fetched once. That LRU
  updated recency by scanning its order slice, and the link path caches per chunk, so at
  500k chunks every cache hit walked the entire list under the mutex that serializes the
  worker pool — 14.7s of pure bookkeeping, now O(1) through a linked list. A folder
  standing in conflict also stops retrying a full failing sync at the base interval
  forever: a failed or deferred attempt counted as watch activity and reset the backoff,
  and now grows the idle streak instead, while any real change to the tree — resolving
  the conflict, for one — still snaps polling back to base.

- A push no longer assembles a pack the server is required to refuse. The client checked
  its size target only after appending, so a large directory node landing on a nearly
  full buffer could build a pack past the server's body cap and earn a `413` that no
  retry could ever clear. `api.MaxPackBytes` is the single wire contract now — the server
  derives its body cap from it, and the uploader dispatches before an append would cross
  it, through `syncengine.FitsInPack`, whose overhead bound over-estimates the index
  trailer rather than under-estimating it. Two consolidations ride along: the
  conflict-mode value set was declared in `cmd/aqt` and separately validated against
  string literals in the `.aqtconfig` loader, and now lives once in `syncengine` with
  both sides deriving from it; and the client's response reader, which buffered any body
  with an unbounded `io.ReadAll` against its own hostile-server posture, caps at 256 MiB
  — generous headroom over the largest legitimate body — and refuses a larger stream in
  words.

### Fixed

- A folder that outgrows one manifest upload now says so. Every resource PUT carries
  the folder's whole `chunkRefs` set in the 32 MiB wire header, which caps a folder
  at roughly 500k chunks — about 3.8 GiB at the default ~8 KiB chunk profile — and
  past that the server answered a bare `400 invalid resource body` that named nothing
  and no retry could clear. The rejection now carries the `resource_too_large` code
  (the status is unchanged) and the client explains the ceiling and the two ways
  around it: split the folder, or pin a coarser `chunkProfile`. Raising the ceiling
  itself needs segmented refs and is still open.

- Case-colliding paths no longer destroy data through a case-insensitive device. A
  Linux folder can legally hold `Notes.md` and `notes.md`; cloning it on macOS or
  Windows collapsed both into one file, and that machine's next sync then uploaded
  the survivor's bytes under both names — both copies gone, silently. A push now
  refuses to commit case twins on every platform (naming them, since renaming one is
  the fix), and a pull or clone onto a case-insensitive filesystem refuses such a
  tree before writing anything.

- Permission bits no longer round-trip destructively through a Windows device.
  Windows has no POSIX modes — Go reports 0666/0777 synthesized from the read-only
  flag — and a scan recorded that as a genuine change, so one sync from a Windows
  box stripped `+x` from every executable and made the tree world-writable on every
  other device. A Windows scan now carries the last-synced mode forward untouched
  (new paths record 0644/0755).

- One symlink no longer makes a folder unusable on Windows. Creating a symlink
  there needs a privilege that is off outside Developer Mode, and any tree with one
  failed clone and wedged sync with a raw Win32 error. A filesystem that cannot
  create symlinks now receives everything else, skips the links with a warning that
  names the fix, and keeps their entries in the base so their absence is never read
  as a deletion to push. Files another process holds exclusively open (Outlook's
  .pst, a running .exe) are likewise skipped as unreadable instead of failing the
  scan.

- An interrupted migration no longer wedges a server data directory permanently. Each
  step ran as one statement batch with its `PRAGMA user_version` bump separate, and
  most steps are `ALTER TABLE ADD COLUMN` blocks, which are not idempotent. A power
  loss, OOM kill, or full disk during the first start after an upgrade left some
  columns added and the version behind, and every later start replayed the step and
  failed with `duplicate column name` — with no recovery but deleting the data
  directory, which on a zero-knowledge server is every account's only copy of its
  ciphertext. Each step and its version bump now commit in one transaction. An older
  binary also refuses a data directory a newer one has migrated, rather than serving
  it against a schema it does not know; take a backup before upgrading if you need
  the option to roll back.

- `aqt-server` exits non-zero when it fails to serve. A serve error was logged and
  the process exited 0, so systemd with `Restart=on-failure` read a port conflict or
  a lost `CAP_NET_BIND_SERVICE` as a clean stop and never restarted — `systemctl
  start` reported success and left an inactive unit with result `success` while the
  server was down. A drain that overruns `AQT_SHUTDOWN_GRACE`, and a store that fails
  to close cleanly, are failed exits too.

- `confirmPinnedKeys` reaches its own diagnosis on the re-wrap path. It compared a pin
  against a lookup that already errors on any disagreement, so its mismatch branch was
  dead code and a grantee's routine root-key rotation surfaced in the words reserved
  for a server substituting keys — the most alarming possible reading of an ordinary
  event, which trains users to ignore the warning that matters.

- The quickstart names `aqt signup` for a new account. The README and both installers
  printed `aqt login` under a comment promising it would create one, but `login`
  bootstraps against an account that already exists — and because the server answers
  an unknown email with an indistinguishable decoy, the very first command after
  `curl … | sh` spent a full Argon2id derivation to fail with a message that could
  name neither the problem nor the command that would have worked. That message now
  names `aqt signup` as the recovery for the half of it the client can never rule out.

- `aqt pull`, `aqt cat`, `aqt clone`, and `aqt ls <folder>` resolve the names `aqt ls`
  prints. Only `info`, `rm`, `mv`, `share` and `unshare` did, so `aqt pull notes.txt`
  sent "notes.txt" to the server as an id and reported the resource as missing — which
  reads as "your file is gone", not "that is not an id". They now take the same branch
  `info` does, only for refs carrying no fragment and no foreign host so a public link
  stays opaque, and reuse one unlocked master key for both the lookup and the unwrap.
  A `<name>/<path>` argument is still not split into a folder and an entry, so the
  not-found errors name the forms that work.

- Four flags that accepted what they could not honor. `--id` rejected the `aqt://`
  refs the CLI itself prints, and now parses them; `watch --once -d` let `--once` win
  in the dispatch and detached nothing without saying so, and is now refused;
  `aqt account delete` derived a key from an empty piped passphrase and blamed the
  result on a wrong one, and now reports the missing input; and the TUI, which set its
  unlocked flag once and never cleared it, returns to its unlock view when an action
  exits `3` instead of failing every later action until the user quits.

- The browser share page implements the rate-limit contract the API specifies. A
  folder browse fires the same bursty object requests a CLI pull does, against the
  same bucket, and answered every `429` by giving up with "The server answered 429."
  It now honors `Retry-After` (the header authoritative, the body value a fallback),
  shares one cooldown across the preflight, resource, and object fetches so they do
  not all resume on the same instant, jitters above it, and bounds the retrying at
  three attempts, 30s per wait, and 60s in total before it says so in words.

- A `426` on the share page names the capability instead of the status code. The page
  already fetched the preflight that carries `minClient` and discarded it; it now
  refuses a too-new share there, *before* the counted resource fetch spends one of the
  link's reads, and says which capability the share wants and which the page has. The
  capability the page advertised was also stale — `3`, against a current `4` — so it
  was taking some `426`s it had no reason to take.

- A scan no longer fails because the tree changed underneath it. An entry removed
  mid-walk, or a parent that became a file and surfaced as `ENOTDIR`, aborted the entire
  sync — an ordinary outcome for a build directory or a mail spool. Vanished entries are
  now read as churn and skipped, entries that exist but cannot be read are carried
  forward from the base and reported by name, and anything else still fails. Files a pull
  writes record the mtime they landed with, so the first `aqt status` after a clone takes
  the stat fast path instead of re-hashing the whole tree. Downloads resolve chunk
  locations in batches of about 50k chunks, which bounds the location index by the batch
  rather than by the size of the folder.

- A case-only rename no longer deletes the file it renamed. On a case-folding filesystem
  — macOS and Windows by default — `notes.md` to `Notes.md` planned as an add paired with
  a delete whose two paths are one physical file: the download landed on it, the delete
  then resolved to the same file and removed it, and the next sync pushed the loss to
  every device. Directory renames lost their contents the same way. Such pairs are now
  matched on case-folding roots and executed as a real rename before any other byte
  moves, with the delete dropped; the early/late delete partition folds case when it
  nests paths too, so a change of type across cases still clears the download's way.

- A root-key rotation racing an in-flight upload no longer strands the resource. Rotation
  replaced each migrated resource's `wrapped_key` without touching its version, and a
  write never re-checked the auth epoch, so a `PUT` that authenticated before the
  rotation and committed after it pinned a key sealed under the destroyed old root — once
  the writer's local copy was gone, that resource was unrecoverable from server state.
  Rotation now bumps every migrated resource's version inside its own transaction, so the
  stale writer loses on the version predicate each write path already commits under and
  the client re-syncs against the new state. The reverse order was already safe: the
  migration pins each enumerated version, so a write that commits first fails the
  rotation, and the client re-runs it.

- A pull that empties a tracked directory no longer deletes it everywhere. Removing a
  file pruned its now-empty parents with no regard for the tracked set, so a pull that
  took the last file out of a first-class directory removed the directory locally, the
  next sync read that as a local delete, and the directory disappeared fleet-wide. A
  healing pass now recreates missing tracked directories after the destructive half of an
  apply, applying recorded modes only to what it creates.

- Anchoring a snapshot while the auto-snapshot prune runs no longer loses it. The delete
  read the `anchored` flag outside its own transaction and the `DELETE` carried no
  predicate on it, so a snapshot anchored in that window could still be pruned — the
  audit reproduced it 2797 times in 3000 — against the guarantee that an anchored
  snapshot is exempt from all retention. The read happens inside the delete transaction
  now, the `DELETE` itself carries `AND anchored = 0` with a rows-affected check behind
  it, and a prune treats a snapshot anchored or deleted since it was enumerated as no
  longer due rather than as a failed prune.

- A read-exhausted share link stops serving a live page at once. The share page's
  visibility query read neither `max_reads` nor `reads`, despite a docstring claiming it
  did, so `GET /x/:id` answered `200` until the GC sweep tombstoned the link — possibly
  hours in which a non-JS viewer or a crawler saw a live share the owner believed was
  burned. It applies the same exhaustion predicate the preflight endpoint already used,
  and answers `410` the moment the last read permit is spent.

- An email that differs only in case reaches the account it names. The client compares
  addresses case-insensitively while the server collated them as bytes, so `User@X.com`
  got the decoy salt and a wrong-passphrase dead end, mixed-case rows for one mailbox
  could coexist and cross-write key material, and a share sent to a mixed-case address
  fell through to the decoy and produced a grant that would never decrypt.
  `api.NormalizeEmail` is the canonical form on both ends now: the client normalizes at
  signup and login, and the store normalizes on write and folds case on lookup — the
  grant-target and admin lookups included — while the decoy salt derives from the
  normalized form, so casing cannot be used to probe whether an address is registered. A
  signup that would twin a legacy mixed-case row is refused. Two more conditions go with
  it. A read racing an update no longer `404`s a resource that exists: an update unlinks
  the superseded blob after its row commits, so the read retries once on the miss and
  reports a second miss as the internal inconsistency it is. And a reclaimed resource is
  visible on the wire, so `aqt ls` labels the tombstone with the `aqt rm` hint instead of
  printing a row that fails every read, and setting visibility on one answers `410`
  rather than resetting the read counters over a corpse.

- A path deleted on both sides is agreement, not a conflict. It planned as a conflict, so
  a crash in the window between a successful `PUT` and the base being saved wedged every
  later sync at exit `4` until someone reached for `--force`. Planning emits no action for
  a converged deletion now, and the apply drops the path from the new base so it stops
  reading as forever-pending; a one-sided delete, and a delete against an edit, are
  unchanged. Separately, the scanner's built-in ignore set covers aqt's own transient
  files — the `.aqt-tmp-*` materialize temporaries a crash leaves behind, and the
  `.aqt-CaseProbe-*` and `.aqt-linkprobe` filesystem probes — which were otherwise
  scanned as tracked content, so a leftover, or a scan racing a probe, was pushed
  fleet-wide as a local add. They stay re-includable with `!` like every other default.

- `aqt restore --in-place` and `aqt clone --adopt` survive a folder whose own config
  resolves conflicts. Both run an internal sync after mutating local state, and a synced
  `.aqtconfig` selecting `conflicts=copy` or `conflicts=merge` made that sync abort on a
  flag contradiction the user never expressed — after the tree had already been swapped,
  or the tracking metadata already written. Both internal syncs pin `conflicts=block`
  now, which the flag layer is entitled to do over a config. The in-place swap also
  gained a crash marker: a kill mid-swap left a half-emptied root that the next sync or
  watch tick scanned as a mass deletion and replicated everywhere.
  `.aqt/restore-in-progress` is written before the swap and cleared once the tree is
  whole, and while it exists every sync refuses and names the way out — finish the
  restore, or recover from the preserved `.aqt-backup-*` directory.

- The sync lock is an OS file lock rather than a pid file. Reclaiming a stale pid file
  was a check-then-act: two syncs, or a watch agent and a manual sync, racing over a
  crashed holder's file could both remove it and both create their own, ending with two
  holders — reproduced in the audit — and a second window let a reader catch the file
  between the `O_EXCL` create and the pid write and reclaim it as garbage. `.aqt/lock` is
  now held with `flock` (`LockFileEx` on Windows), taken non-blocking on an open file the
  release closes: the kernel drops it when the holding process exits, so a crash frees
  the lock with no reclaim step left to race, and the recorded pid is informational, used
  for the busy message alone. The file itself persists across releases, since removing it
  would reopen the unlink race — `aqt untrack` clears the rest of the control directory
  under the lock's protection, then releases and takes the now-empty directory with it,
  which is what Windows needs in order to delete an open file.

- `aqt info`, `aqt share`, and `aqt clone` accept a share ref carrying a subpath. Two ref
  parsers disagreed about where the resource id sits: one treats the first `/x/` segment
  as the route, the other scanned from the end and read the subpath's tail as the id.
  `aqt pull` happened to strip the subpath before parsing, so the same URL worked there
  and `404`ed everywhere else. There is one parser now — the subpath is stripped first,
  and the callers that need it split it themselves and pass a base ref the strip leaves
  alone.

- The TUI reports three states the way the CLI already does. A deferral — exit `75`, a
  git operation holding the sync back — is deliberate, but rendered as a red failure; it
  gets its own note and neutral treatment in the log and the toast. An interrupted pull
  leaves a tree part remote and part stale, which `aqt status` says plainly while the TUI
  read it as ordinary local edits; the files load carries the `.aqt/pull-in-progress`
  marker now, and the interruption outranks every other verdict. And a version-only
  remote delta — a policy change, or a key-rotation bump — showed as `incoming: 0
  change(s) to pull`, which reads as drift, and collapses to the up-to-date wording.

- A link's end-of-life action can no longer be destruction by fall-through. The expiry
  sweep treated `retire` as the only named case and reclaimed — destroyed content — for
  any other stored `on_expiry` value, and the write path and the policy echo each
  re-derived the action separately from the request. The sweep now switches over the
  stored value with an erroring default, so a value this build does not know (a newer
  server's enum, a hand-edited row) stops the sweep and leaves the resource untouched;
  and one mapping is what the write stores and the echo promises, so the server can no
  longer promise one action and perform another.

- A push slower than the server's unreferenced-pack grace period no longer loses the
  race with GC. Packs upload as a push walks the tree, but only the final manifest PUT
  roots them, and an owner-wide sweep — any other folder's push, or the six-hour tick —
  reaps unrooted packs after an hour, so a multi-hour initial push could have its
  earliest packs swept before it committed. The foreign-key backstop already refused
  such a PUT rather than committing dangling refs, but as an opaque internal error, and
  a push that reliably outlives the guard failed the same way on every attempt. A push
  running longer than 15 minutes now re-checks its chunk ids right before the PUT — the
  check re-arms the age guard on every pack still holding them — and ids already swept
  fail with the recovery path (re-running sync re-uploads exactly the missing chunks);
  the server names the backstop `400 missing_chunks` with the same guidance.

- An atomic file replace fsyncs the parent directory after the rename on POSIX, so a
  crash moments later can no longer roll back a rename the caller already depends on.

### Security

- The threat model understated the chunk-size side channel. Chunks are compressed
  before they are sealed, so the observable per-chunk ciphertext length is
  `min(len(raw), len(zstd(raw))) + 16` — a function of the chunk's entropy, not only
  of where the chunker cut. That is a strictly stronger fingerprint than the boundary
  sizes the document described: an observer can separate incompressible or media
  content from source text inside a folder, and match a candidate file against
  compressed lengths that vary far more than raw boundaries do. Pack-and-seal, while
  it existed, was imprecise in the same direction — it leaked the compressed total, so
  choosing it for a highly compressible tree revealed its compressibility rather than
  its size. Its removal (see Breaking Changes) also removed the only structure-hiding
  mitigation the threat model listed: per-entry name, size, and shape exposure is now
  recorded there as an unmitigated side channel. Beyond the document, no behavior
  changed, including in the "Still open" padding trade-off, which had been reasoning
  about the wrong quantity.

- Release binaries build on Go 1.26.6 (`go.mod` now carries the toolchain
  directive), taking the standard-library fixes `govulncheck` flags as reachable
  from this code: GO-2026-5026, GO-2026-5972, GO-2026-6089, GO-2026-6090,
  GO-2026-6091, and GO-2026-6218 (`net/http`, `crypto/tls`, `html/template`,
  `net/url`, `encoding/asn1`). `pnpm audit` over the landing site reports no known
  vulnerabilities.

- The landing site's transitive `nanoid` floor rises to 3.3.18: earlier versions
  spin forever in `customAlphabet`/`customRandom` when given a size of 0 (Dependabot
  alert 30). It reaches the site through `next` and `tailwindcss`; the existing
  workspace override floor takes the fix the same way the previous ones did.

## [v0.7.0] - 2026-08-11

### Added

- `aqt account delete` (alias `aqt account unregister`) erases your own account and
  everything stored under it: devices, resources, snapshots, grants, objects, packs,
  and every ciphertext file behind them. Grants *to* the account go too — its
  published key is gone, so those wraps could never be opened again. Until now the
  only way out was to ask the server's operator, which is a poor answer for a
  product whose whole claim is that the operator cannot read your data.

  The request carries the passphrase-derived verifier, not just a device token: a
  token can leak from a stolen laptop, a backup, or a CI secret, and this is the one
  operation no restore undoes. The proof is checked inside the same transaction that
  does the deleting, so a passphrase change cannot land between the proof and the
  erasure it authorizes. The client checks the passphrase locally against the cached
  wrapped root first, so a typo fails without a round trip, and the confirmation
  wants the account email typed back rather than a `y`. `-y/--yes` skips that
  confirmation but never the passphrase. A suspended account cannot delete itself,
  so an operator hold still holds. On success the local profile, cached session, and
  keychain entries are removed; tracked folders keep their local files.

  The receipt reports the storage total on the same basis `aqt usage` does, so it is
  the number the confirmation quoted rather than a smaller one covering only the
  ciphertext files; if the server cannot read a total it reports none instead of
  approximating. Files it could not unlink are counted back to the caller — the rows
  are gone, so the account is deleted regardless, but the ciphertext may still be on
  the operator's disk, and the person who asked to be erased is the one who needs to
  know to ask about it.

- Install scripts for macOS, Linux, and Windows, served from the landing site:
  `curl -fsSL https://web.sync.aquitano.me/install.sh | sh` and
  `iwr -useb https://web.sync.aquitano.me/install.ps1 | iex`. Each reads the release's
  signed update manifest to learn which archive belongs to the platform, then refuses
  a download whose length or SHA-256 disagrees with what that manifest declares —
  neither script guesses an asset name. `--server` also installs `aqt-server`,
  `AQT_INSTALL_DIR` relocates the install, and `--version` pins a release. Installing
  a release archive is also what makes `aqt update` work afterwards: the previously
  advertised `go install` produced a binary stamped `dev`, which the updater declines
  to replace because its version names no release. The scripts live in `scripts/` and
  are copied into the site's `public/` at build time, so there is one copy to review.

### Changed

- `aqt update` no longer requires the GitHub CLI. The repository is public, so the
  default is now a plain HTTPS read of the release assets — no tool to install, no
  `gh auth login`. The stable channel resolves through GitHub's
  `releases/latest/download/` redirect, which is by definition the newest
  non-prerelease, so the routine check costs no API call and cannot be rate limited;
  `--prerelease` asks the public API for the newest release including prereleases,
  which no static URL exposes. `gh` is still tried, but only after the HTTPS read
  fails and only when it is already installed, which keeps a private fork or mirror
  updating. `AQT_UPDATE_BASE_URL` still overrides everything for a mirror or
  self-hoster. None of this moves the trust boundary: the manifest signature is
  checked against the keys compiled into the binary whichever transport supplied the
  bytes, and the archive is checked against the size and digest that manifest
  declares.
- A source build now reports its version as `dev` rather than a hardcoded
  `0.3.0-dev`. The old default named a release that was never tagged, so
  `aqt --version` on any source build claimed to be something it was not.
- `DESIGN.md` has been split into `docs/`. One ~1,100-line file held the threat
  model, the whole CLI flag list, three wire formats, the HTTP API, and a resolution
  log, which is why the last documentation pass found the same fact stated twice and
  drifted — server env vars in `DESIGN.md` against `docs/deploy.md`, capability rules
  against `docs/compatibility.md`.

  The content now lives in `docs/architecture.md` (locked decisions, package layout,
  and an index of everything else), `docs/threat-model.md`,
  `docs/protocol/api.md`, `docs/protocol/folder-sync.md`,
  `docs/protocol/git-remote.md`, and `docs/decisions.md` for the resolution log.
  Each moved fact has exactly one home; the other documents link to it rather than
  restating it, which is what `docs/compatibility.md` now does for the wire protocol
  and rate-limit contracts.

  The CLI flag list is gone rather than moved: `aqt --help` is generated from the
  same code that parses the flags, so a hand-maintained third copy could only be
  wrong. The behavior `--help` cannot express — exit codes, `--json` envelopes, what
  each comparison command compares — is in `docs/cli.md`. The pre-Go TypeScript
  interface sketches are gone too; the Go signatures in `internal/` were always the
  authoritative ones.

  `DESIGN.md` is gone; see the Removed section below.

### Fixed

- HTTPS artifact downloads no longer fail on GitHub's own redirect. Release downloads
  leave `github.com` for a signed, expiring `*.githubusercontent.com` asset URL, and
  the update client refused every cross-host redirect — so the HTTPS path could never
  have downloaded a real release, only the single-origin fixtures the tests serve.
  That one hop is now permitted, matched against `githubusercontent.com` and its
  subdomains (the leading dot keeps a lookalike domain out); every other cross-origin
  redirect is still refused, and a differing port still counts as a different origin.

- `aqt` is now a multi-call binary, so encrypted Git remotes no longer need a second
  executable. Git discovers a remote helper by exec'ing `git-remote-<transport>`;
  invoked under the name `git-remote-aqt` — matched exactly, plus `.exe`, so renaming
  the binary cannot change what it runs — `aqt` runs its own `git-remote-helper`
  subcommand. `aqt git setup` creates that link beside the running binary (symlink,
  falling back to a hard link and then a copy on Windows, where symlinks need
  Developer Mode), reports where it went, and warns when the directory is not on
  `PATH` or another `git-remote-aqt` comes first. `--dir` puts one anywhere else.
  Re-running is a no-op, and replacing an existing helper asks first.

  This closes the gap where `aqt update` upgraded only the client: there is now one
  file to replace, so the two can no longer disagree about protocol or crypto. A
  symlink resolves by name and follows the update; the hard-link and copy fallbacks
  stay bound to the file the update renamed away, so the update reports the stale
  link and names the command that remakes it.

- An update fetch that started over HTTPS now refuses a redirect back to plain
  HTTP, even on the same host. The manifest signature and the archive digest are
  what make a download trustworthy, so this was never an integrity hole, but a
  downgrade would put which version a client is fetching in the clear.

- `install.ps1` no longer writes an empty entry into the user `PATH`. It appended
  `";$Dir"` to whatever was there, and an unset user `PATH` — normal on a fresh
  Windows account — left a leading separator, which Windows reads as "the current
  directory" and searches for every command. It now compares and joins real
  entries, so a directory nested under one already on `PATH` is also no longer
  mistaken for being on it.

### Removed

- `DESIGN.md`. It briefly survived the split above as a table of redirects, which
  bought deep links from old pull requests one release of grace and otherwise gave
  the repository a top-level file whose only content was where to look instead.
  Start at [docs/architecture.md](docs/architecture.md), which indexes every
  specification document. An old `DESIGN.md#…` link now 404s rather than landing on
  a signpost; where each part of it went is in the Changed entry above, and the one
  spec that cites the old section numbers carries its own mapping table.

- The standalone `git-remote-aqt` archive and the `cmd/git-remote-aqt` binary it was
  built from. Releases now publish `aqt` and `aqt-server` only, so an install script
  that fetches `git-remote-aqt_<version>_<os>_<arch>` needs updating: download `aqt`
  and run `aqt git setup`. A standalone helper already on disk keeps working — it
  execs the `aqt` beside it, and the subcommand it targets is unchanged — so no
  existing checkout breaks at the moment of upgrade.

## [v0.6.0] - 2026-08-09

### Changed

- A `426 Upgrade Required` now ends in the command that upgrades *this* install
  instead of generic prose. The client composes the message from facts it knows
  first-hand — the running version, the capability this build declares, and the
  `minClient` the server reported — and routes the action by install ownership:
  `aqt update` for a standalone copy, the owning package manager's command for a
  Homebrew/WinGet/Scoop copy, `make build` for a source build. The server's text is
  still shown but quoted and sanitized (C0/C1 controls and DEL stripped, length
  bounded), so a hostile server cannot emit escape sequences, rewrite the line, or
  forge what looks like a second line of aqt's own output. A server reporting a
  `minClient` the running build already satisfies is contradicting itself; the client
  reports the next capability up rather than naming a bar the user already clears.
  `errors.Is(..., ErrUpgradeRequired)` and exit code `6` are unchanged, and the TUI
  carries the same routing condensed to one line.
- `429` retries are now coordinated across the whole client. A sync fires many chunk,
  pack, and object requests concurrently against one limiter bucket; each used to ride
  out its own `Retry-After` and they all woke together, reproducing the burst that
  tripped the limit. Any 429 now publishes its deadline to a client-wide cooldown that
  every other in-flight request observes before sending, a later deadline always wins
  over a shorter overlapping one, and each waiter adds bounded positive jitter (up to
  750ms) so they do not resume on the same instant. `Retry-After` is accepted in both
  RFC 9110 forms (delay-seconds and HTTP-date); past or malformed values fall back
  safely and excessive ones are clamped, so a hostile server cannot park a client.
  Three budgets bound the retrying — 3 retries per request, 30s per wait, 60s summed —
  and waits are context-cancellable. Only replayable requests are ever retried.
- Exhausted rate limiting now returns a typed `*client.RateLimitedError` carrying the
  attempt count, last delay, and next safe retry time, and maps to **exit code 5**
  (retryable network) instead of a generic exit 1, so cron and `watch --once` treat
  throttling as "try again later" rather than a permanent failure. It still satisfies
  `errors.Is(..., ErrRateLimited)`.

### Added

- A `429` response carries `retryAfterSeconds` in its structured body alongside the
  `Retry-After` header, both derived from the same limiter result, so a client behind
  an intermediary that strips unknown headers still learns the real refill time. The
  header stays authoritative whenever it survives and parses. No encrypted format
  changes, so the client capability is not bumped and old clients and servers
  interoperate unchanged.
- The project is licensed under AGPL-3.0-or-later: client, `git-remote-aqt`
  helper, server, and landing site. `AQT_SOURCE_URL` overrides the source link the
  share page offers, for operators running a modified server. The value must be an
  absolute `http(s)` URL or the server refuses to start.
- `aqt-server admin accounts list|show|quota|disable|enable|delete` gives an
  operator the account lifecycle the server previously had no answer for: every
  policy was a global environment variable, so a single account could not be
  inspected, capped, suspended, or removed without editing the database by hand.
  The verbs act on the data directory directly — filesystem access to it is
  already the trust boundary, so an admin HTTP API would add remotely reachable
  privileged surface without adding capability — and are safe to run against a
  live server. Accounts are addressed by email, owner handle, or an unambiguous
  handle prefix; an ambiguous prefix is refused rather than resolved.
- Per-account storage quotas (`admin accounts quota`). `AQT_QUOTA_BYTES` becomes
  the default rather than the only setting, and three states stay distinct: an
  explicit byte cap, `unlimited` (which stays exempt when the server default
  changes), and `default` (inherit again). `aqt usage` now reports the cap that
  actually applies instead of the server-wide one.
- Account suspension (`admin accounts disable`/`enable`). A suspended account's
  devices receive `403` with code `account_disabled` — deliberately not `401`,
  which would loop the user through a re-login that cannot succeed. Nothing is
  deleted and no key is destroyed, so restoring is immediate and the existing
  device tokens keep working. A running server observes a suspension written by
  the admin process within 10 seconds.
- Account deletion (`admin accounts delete`). Erases the account, its devices,
  resources, snapshots, grants, objects, packs, and every ciphertext file behind
  them, including grants *to* the account from other owners (its published key is
  going away, so those wraps could never be opened again) and superseded blob
  files a reseal left on disk. Rows commit as one transaction so the account never
  half-exists; files are removed afterwards, and any that could not be are reported
  by path. `--dry-run` reports the scope without touching anything, and without a
  terminal the command refuses rather than let a prompt read EOF as consent.

`aqt-server` with no arguments, and every existing environment variable, behave
exactly as before, so systemd units and container commands are unaffected.

### Fixed

- Releases now publish the `git-remote-aqt` helper. It was built by `make build` but
  attached to no release, and Git resolves an `aqt::` remote only by executing a
  program named exactly `git-remote-aqt` on `PATH` — so encrypted Git remotes were
  unusable for anyone who installed aqt from a release rather than building from
  source. The helper is cross-compiled for the same five targets as the client and
  ships as its own archive (`git-remote-aqt_<version>_<os>_<arch>`) beside the `aqt`
  and `aqt-server` ones, because `aqt update` refuses a client archive holding any
  entry other than the `aqt` executable. The signed update manifest is unaffected: it
  looks up one exact archive name per platform rather than scanning the release
  directory, so the new archives can neither be mistaken for a client build nor
  duplicate a platform. `aqt update` still replaces only the client, so the helper is
  upgraded by unpacking the matching archive from the same release.
- A resource update that repeats the blob nonce already stored is refused with a
  `400`. Blobs are addressed by id+nonce and treated as immutable per nonce, so a
  repeated nonce made the write target the *live* file: it was truncated before the
  transaction opened, and any later failure (such as dropped chunk roots or a
  failed commit) ran the cleanup that deletes the new file —
  deleting the blob the committed row still named and leaving the resource
  undecryptable. Every reseal draws a fresh nonce, so no correct client is affected.
- A failed signup no longer reports an unrelated server error as "email already
  registered". The SQLite constraint match behind that mapping tested for
  `constraint failed`, which the driver also emits for `NOT NULL` and `CHECK`
  violations; it now matches `UNIQUE constraint failed`.
- Pack compaction no longer over-charges an owner's storage quota when the compacted
  pack's content address collides with a pack the owner already stores. The swap
  added the new pack's bytes unconditionally, but a pre-existing row's bytes were
  already counted, so the counter drifted upward permanently — it has no ceiling and
  feeds the quota check on every upload.

### Security

- Updated `golang.org/x/text` and `golang.org/x/net` to patch
  GO-2026-5970 in automatic-TLS host validation and remove GO-2026-5942 from
  the dependency graph.
- Raised the landing site's transitive security floors for PostCSS, nanoid,
  js-yaml, and both supported brace-expansion major lines, resolving
  GHSA-fxqj-rqcc-2cmp, GHSA-2v37-7h3g-55p8, GHSA-5p4m-2wfm-xmqj, and
  GHSA-rgw5-rvv9-x895.

## [v0.5.0] - 2026-08-07

### Added

- Encrypted Git remotes: `aqt repo create|ls|info|gc|restore|rm` and the
  `git-remote-aqt` helper make `git clone aqt::<repo>`, fetch, push, force-push,
  tags, and ref deletion work through the existing zero-knowledge pack API.
  Pushes use fast-forward checks plus bounded version-CAS retries; bundle chains
  compact automatically or via `repo gc`, snapshotting the pre-compaction root;
  `repo restore` rolls back to that root after snapshotting the current chain.
  SHA-1 and SHA-256 clone formats are negotiated through Git's remote-helper
  object-format extension. Already-full GC and same-version CAS retries reuse
  their bundle/snapshot work.
- Pre-compaction and pre-restore snapshots are anchored at creation so scheduled
  auto-retention cannot prune a rollback before its swap is validated. Once its
  swap commits, a compaction lists the remote's checkpoints server-side and
  releases every one but its own, so after each successful compaction exactly one
  rollback per remote stays anchored, no matter how many compactions, CAS retries,
  or restores preceded it.
  A user's `aqt checkpoint` is anchored but not automatic and is never released.
- `aqt sync --conflicts=merge` (and `.aqtconfig` `conflicts: "merge"`) performs
  bounded three-way text merges for non-overlapping edits and falls back to the
  collision-safe conflict-copy behavior for overlaps, binary/oversized files,
  delete/modify conflicts, or unavailable base chunks. It never writes conflict
  markers, and a post-CAS drift check preserves edits made while a merge PUT is
  in flight. Clean results are also checked line-by-line against all three inputs,
  so adjacent unterminated hunks cannot synthesize content by concatenation. A
  merged result stays in memory until the post-CAS write, so a per-sync budget
  (128 MiB) bounds what a sync with many conflicting text files holds at once;
  conflicts past it take the streaming copy path and are reported on stderr, and
  a re-run merges them.
- `aqt diff [path...] [dir]` renders unified local-versus-base diffs;
  `--remote` shows incoming changes and `--against <snapshot-id>` compares a
  snapshot with the working tree without requiring `base.json`. Binary,
  oversized, and excessive-edit-distance changes use a one-line marker.
  `--against <snapshot-id>` reads the snapshot's manifest for a path-level
  answer (`--name-status`, `--json`) instead of reconstructing its tree, so
  classifying a 4 MB folder moves 736 bytes rather than the whole folder, and
  nothing lands in the temp directory. Only the unified text diff, which needs
  both sides' bytes, still reconstructs.
- `aqt diff --against=remote` compares the working tree with the folder's current
  remote state directly, the one question `status` (base-relative, two independent
  halves) and `sync --dry-run` (a three-way plan) could not answer: two sides that
  converged on the same content report no differences even while both are ahead of
  the base. `--name-status` (implied by `--json`) lists classified paths instead of
  file content — `A` added, `M` modified, `P` permissions, `T` type, `D` deleted,
  `R` renamed — and works for every `diff` mode. Every mode is read-only: nothing is
  uploaded, nothing lands in the working tree, and neither `base.json` nor the
  recorded remote version is touched. JSON output always carries `complete` and, when
  file-level comparison was unavailable, a stable `reason`, so a caller never reads
  an empty change list as a clean tree; the human rendering says the same in prose.
  A locked session prompts on a terminal and never under `--json` or a non-terminal
  stdin, where it reports `reason: "session-locked"` with both sides still named.
  Pack-and-seal folders are streamed back and hashed in memory for a truthful
  per-entry answer; their unified text diff reconstructs the remote into a
  temporary directory instead. The TUI exposes the same comparison (`C` on the
  files panel) through the same result type.

### Fixed

- Git bundles are built inside a private (0700) temporary directory instead of at
  a reserved-then-deleted path in the shared one. `git bundle create` requires a
  path that does not exist, and the old dance left a window in which another local
  user could plant a symlink on the freed name and capture the bundle — the
  repository in plaintext. Bundles written for `git bundle unbundle` to read moved
  with them.
- A Git-remote push no longer costs one `git` process per (pushed ref, remote ref)
  pair. Deciding whether the remote already had a tip ran `git merge-base` against
  every remote ref in turn, so push time grew with the product of the two ref
  counts: pushing 80 unrelated branches to a remote holding 60 took 10s, and a CAS
  retry paid it again. Reachability is now one `git rev-list` per pushed tip
  against the whole remote frontier, and object presence one `git cat-file
  --batch-check` for the whole chain (fetch included). The same push takes 0.9s.
- Pack-and-seal sync missed changes that touched no file. Its local-change gate
  consulted the file planner alone, so an empty directory appearing or
  disappearing, or a directory's mode being edited, was reported as already
  synced and never pushed. The pack archive now carries a header per tracked
  directory (so an extract restores empty directories and directory modes rather
  than inferring parents from file paths), and a pull prunes tracked directories
  the remote dropped. A pack folder written by an older client re-ships once on
  the first sync after upgrading, then converges.
- Restoring a folder that tracks a non-writable directory no longer fails part
  way through: directory modes are applied once the tree has landed, so a
  directory cannot lock out the contents that belong inside it.

### Changed

- One manifest-delta module (`syncengine.Diff`) now defines a changed tree for
  every tracked-folder caller: `status` (local and incoming), the TUI's files
  panel, both sync adapters' local-change gates, and `snapshot diff`. It
  classifies files, symlinks, and directories across additions, removals,
  content, mode, and type changes. `status` gained `mode` and `type` rows and
  prints directories with a trailing slash; `snapshot diff` gained `m` and `t`
  gutter marks and now reports symlink retargets, directories, and directory
  modes, which its Merkle-tree walk previously dropped. `status --json` and
  `snapshot diff --json` keep their existing `added`/`modified`/`deleted`
  buckets and add a `changes` array carrying the classification behind them.
- Client capability 4 gates the sealed `gitremote` root format. Git remotes are
  private-only in this release; public visibility and grants are refused
  server-side. Upgrade every Git-remote reader before creating one.
- Both sync adapters now share one prologue (`syncSession`): state and base
  loading, the missing-base refusal, session acquisition, resource fetch, key
  unwrap, metadata decode, format check, and rollback classification are defined
  once instead of mirrored per adapter. Rollback classification now runs before
  the content key is unwrapped and the metadata decoded on both paths, so a
  rolled-back server is reported ahead of a cross-mode `.aqtconfig` mismatch (and
  ahead of a keyless resource) on the pack-and-seal path, which previously masked
  it behind those errors. Every message and exit code is otherwise unchanged.

## [v0.4.1] - 2026-08-01

### Added

- Tagged releases now publish a canonical update manifest (`aqt-update.json`) and a
  detached Ed25519 signature (`aqt-update.json.sig`) alongside the archives,
  checksums, SBOM, and attestations. The manifest carries the version, channel,
  publication time, and one exact name/size/SHA-256/URL tuple per published platform.
- `aqt update --check` reports whether a newer release is published. It verifies the
  signature against keys compiled into the binary before trusting any field, selects
  only the `aqt` archive for the running OS and architecture, and never modifies the
  installation. `--prerelease` opts into the beta channel; `--json` emits
  `currentVersion`, `availableVersion`, `channel`, `status`, and `releaseUrl`.
  Unknown keys, bad signatures, malformed or oversized metadata, duplicated
  platforms, missing platform builds, and downgrades all fail closed. Source builds
  report that automatic updates do not apply to them.
- `cmd/updatectl`, the release-side tool that generates, signs, and verifies the
  manifest. Signing runs in a protected `release-signing` environment; key custody,
  rotation with overlapping keys, and compromise recovery are documented in
  `docs/updates.md`.
- `aqt update` now installs the release it finds, after showing the transition and
  asking for confirmation; `--yes` is the explicit non-interactive path and `--check`
  keeps the old report-only behavior. The archive is downloaded into the install
  directory and verified against the signed length and SHA-256 as it arrives,
  unpacked to exactly one regular `aqt` executable (path traversal, links, devices,
  duplicates, extra payloads, and decompression bombs are all refused), and run to
  confirm it reports the promised version before the installed binary is touched. The
  old binary is renamed aside rather than overwritten — the one operation Windows
  refuses on a running image — and renamed back on any failure. Permissions are
  preserved; setuid, setgid, and sticky bits are dropped.
- Installation ownership detection. Homebrew, WinGet, and Scoop installations are
  recognized from the resolved executable path and the receipts beside it rather than
  from what `PATH` resolves to, and are reported with their owner's upgrade command
  instead of being replaced. Source builds refuse self-replacement. aqt never invokes
  a package manager itself.
- `aqt update policy [off|notify|auto]`, an opt-in global policy stored atomically.
  The default `off` means installing aqt adds no background network traffic. `notify`
  and `auto` check at most once per 24 hours with a five-second timeout, only after a
  command that succeeded on a terminal, and never for `--json`, `--quiet`,
  non-interactive scripts, or watch agents; a failed check never changes the exit
  status or output of the command that triggered it. `auto` installs stable releases
  only — never a prerelease, a downgrade, unsigned metadata, or an asset for another
  platform — and its install is budgeted separately from the check, at two minutes,
  because it moves an archive rather than a few kilobytes of metadata.
- A global watch-agent registry, so an update started in one folder can see agents
  running in every other. `auto` defers while any registered agent is live and reports
  how to complete the install; entries are dropped on clean shutdown and reaped when
  the process is gone.

### Changed

- Replaced the unrecoverable signing key from the unpublished v0.4.0 attempt and
  added an encrypted recovery-copy procedure. v0.4.1 is the first release that
  publishes updater metadata and binaries signed by a compiled trust root.
- The release workflow is split into `build` and a tag-only `publish` job. Checksums
  and attestations are computed after signing, so the update manifest, its signature,
  and the SBOM are all covered. A manual `workflow_dispatch` run builds and uploads
  archives without signing, attesting, or publishing.
- Windows now runs the native build, vet, formatting, and test gate on every pull
  request and push to `main`, instead of discovering platform regressions only when a
  release tag is built.

### Fixed

- Updated the landing site to patched Next.js, PostCSS, Sharp, and
  `brace-expansion` releases, clearing the known high-severity dependency alerts
  present when v0.4.0 was tagged.
- Windows tests now isolate profiles, sessions, and contact pins through `AppData`,
  keep Go sources and digest-pinned embedded JavaScript on LF bytes, accept CRLF in
  the documented config example, and avoid asserting POSIX permissions or umask
  behavior that Windows does not implement.

## [v0.4.0] - 2026-08-01

No release artifacts were published. The signing key was lost before publication,
and this tag is superseded by v0.4.1.

## [v0.3.0] - 2026-07-21

Never tagged or published — the date is when the work landed on `main`. Everything
below first reached users in v0.4.1, since v0.4.0 published no artifacts either.
Kept as written because other documents cite these changes; do not treat `v0.3.0`
as an installable version.

### Breaking Changes

- `aqt logout` now revokes this device on the server and deletes its local
  profile. It previously only cleared the cached session key; that behavior is
  now `aqt lock`. Scripts that ran `logout` to drop a cached key must switch to
  `lock`, or they will deauthorize the machine. Recovery is `aqt login` with the
  account passphrase.
- `aqt login` no longer creates accounts. Account creation is `aqt signup`, and
  `--invite` moved with it (`AQT_INVITE_TOKEN` is unchanged). `login` now only
  attaches or unlocks an existing account.
- `AQT_ADDR` defaults to `127.0.0.1:8080` instead of `:8080`, and a non-loopback
  listener serving plain HTTP now refuses to start unless
  `AQT_ALLOW_INSECURE_HTTP=1` is set. Deployments that bound every interface
  must set the address explicitly, front the server with a TLS proxy, or opt in.
- `AQT_QUOTA_BYTES` counts physical storage across packs, resource blobs,
  retained snapshots, and attributable database growth. It previously counted
  stored pack bytes only, so an account near the limit can be over it after
  upgrading without having written anything. Over-quota writes are rejected with
  `507`; nothing is deleted.
- `.aqtconfig` is parsed strictly: unknown fields and invalid values fail at load
  with the file path and field name. A config carrying a typo'd or
  forward-looking key stops working until it is corrected.
- A tracked folder is bound to the profile and account that created it.
  `.aqt/state.json` records the owning profile name and the account signing-key
  fingerprint, and a conflicting explicit `--profile` or `--server` is refused.
  Legacy state adopts the active profile only when that profile's server matches
  the recorded one; otherwise the command fails with instructions rather than
  silently rebinding.
- `-v` is now the shorthand for `--version`. It was previously a no-op verbose
  flag. It is not inherited by subcommands, so `aqt sync -v` fails with an
  unknown-shorthand error instead of silently doing nothing.
- `aqt snapshot restore` is removed in favor of `aqt restore`, which defaults to
  a side-by-side restore instead of an in-place rollback (`--in-place` opts back
  in). `aqt snapshot anchor --remove` is replaced by `aqt snapshot unanchor`.
- `aqt private` and `aqt share --revoke` are removed in favor of `aqt unshare`
  (bare: rotate the key and kill every link; `--with <email>`: revoke one grant).
- The `426` error body's `min_client` field is renamed `minClient`, matching
  every other field's camel case.

### Upgrading

- Several of the changes above make a misconfigured client refuse to sync rather
  than sync wrongly: strict `.aqtconfig`, tracked-folder identity binding, the
  physical quota, and the loopback listener default. Each one reports why, but an
  unattended `aqt watch` or cron sync can stop without anyone reading the output.
  Check those jobs after upgrading.
- Server upgrades apply schema migrations in place and are safe. Rolling a data
  directory **back** to an older server binary is not: the older build finds a
  `user_version` above its own migration count, skips the loop, and opens the
  newer schema anyway. It does not understand the columns added since, so it
  would prune anchored snapshots and serve links that should return `410`. Take a
  copy of the data directory before upgrading if a rollback needs to stay open.
- `aqt push --public` with `--expire`, `--max-reads`, or `--burn` destroys the
  content when the policy fires — that is what an ephemeral upload asks for.
  `aqt share` on an existing resource instead retires the link and keeps the
  data, and fails closed against a server too old to honor that distinction.

### Added

- `aqt signup` creates an account and attaches the device; `aqt lock` forgets the
  cached key while keeping the device attached. Together with the narrowed
  `login` and `logout`, each account command now does one thing.
- Resource representations are explicit, versioned media types
  (`application/vnd.aqt.resource+json; version=1`, the matching
  `+octet-stream` envelope, and `application/vnd.aqt.object-frames; version=1`).
  `Accept` selection honors media parameters and quality values, returning `406`
  when nothing offered is supported and `415` for an unsupported write
  `Content-Type`. The unversioned `application/json` and
  `application/octet-stream` forms remain aliases for pre-v1 clients. See
  "Resource wire protocol v1" in `docs/compatibility.md`.
- Resource and snapshot creates accept an `Idempotency-Key` (at most 128 bytes),
  scoped to the account and operation and recorded atomically with the create, so
  a retried create replays the original response instead of duplicating. Reusing
  a key for a different payload returns `409 idempotency_conflict`. The client
  retries only these key-backed creates, and only on transport failures and
  transient `5xx` — never on a definitive `4xx` or a `507` quota rejection.
- Mutations carry preconditions: visibility changes send `expectedVersion` and
  deletes send an `If-Match` resource version, so a stale mutation returns
  `409 version_conflict` instead of clobbering a concurrent write.
- Per-account row limits `AQT_MAX_RESOURCES`, `AQT_MAX_SNAPSHOTS`, and
  `AQT_MAX_OBJECTS` (`0` = unlimited) bound an account's footprint beyond bytes.
- The server splits liveness from readiness: `GET /livez` always answers while
  the process is up, and `GET /readyz` checks storage and returns `503` during
  shutdown or when storage is unavailable — use it for traffic admission.
  (`/healthz` is retained as an alias.) Shutdown is coordinated: readiness fails
  first, then HTTP, metrics, snapshot, and GC work share the
  `AQT_SHUTDOWN_GRACE` deadline (default `20s`) before the store closes.
- Server configuration fails closed. Every numeric and duration environment
  variable is validated at startup and a malformed value aborts the boot instead
  of silently falling back to a default.
- Destructive batches are preflighted: `aqt rm`, `aqt snapshot prune`, and
  `aqt devices rm` validate and deduplicate every target before acting on any of
  them, and report per-target `succeeded`/`failed`/`not_attempted` results in a
  stable `--json` envelope. See `docs/cli.md`.
- Tracked-folder and export writes are atomic. `clone` (owned, link, and grant),
  directory pulls, snapshot export, and side-by-side restore stage into a sibling
  temp directory and rename on success, so an interrupted transfer commits a
  complete tree or leaves the destination untouched. `aqt init` stages `.aqt` and
  the starter ignore file before creating the remote resource and deletes that
  resource if the local commit fails, so a failed `init` is side-effect-free on
  both ends.
- `.aqtconfig` accepts an optional `version` field (absent or `0` and `1` are
  accepted; higher is refused).
- The TUI covers the rest of the CLI: push, init, clone (including `--adopt`),
  device management, and starting or stopping the watch agent from the status
  panel; pull, share expiry and read limits, account grants and revocation, and
  the auto-snapshot toggle from the resources panel; and restore, export,
  retention, and filtering from the snapshots panel.
- Share links open in the browser. A CSP-locked share page served from the
  server decrypts inline public and password-gated files client-side against
  pinned same-origin crypto runtimes, with line-numbered text previews and a
  Raw/Download path. The key never leaves the URL fragment, and a wrong password
  fails locally without consuming a read.
- Browser recipients of a share link can now open folders and streamed files, not
  just single inline files. A folder link renders a navigable listing with
  decrypted names and sizes, fetching only the directory nodes a path needs (spine
  reads) and decrypting per-file on click with a download progress indicator;
  streamed files decrypt and save the same way. Everything stays client-side: the
  key never leaves the URL fragment, and browsing a folder still counts as one read
  against a `--max-reads` link (object fetches are uncounted). Very large files
  (over 512 MiB) and packed folders remain CLI-only, and the page says so. The
  page vendors a pinned pure-JS zstd decoder (`fzstd`) for aqt's chunk/node codec.
- A standalone Next.js landing site (`landing/`) with a pixel-editorial design,
  reduced-motion behavior, and local setup documentation.
- Every list endpoint (`/v1/resources`, `/v1/shares`, `/v1/snapshots`,
  `/v1/devices`, `/v1/resources/:id/grants`) is now paginated with `?limit=`
  (default 100, max 1000) and an opaque `?cursor=`, returning `nextCursor`
  alongside the existing items array. The Go client follows the cursor
  transparently, so CLI callers still get the whole slice in one call.
- `POST /v1/resources` creates a resource (server-assigned id); `PUT
  /v1/resources` is now the in-place update. The client uses `POST` for creates.
  The legacy `PUT`-create path still works for older clients.
- `429` responses carry a `Retry-After` header (whole seconds) computed from the
  tripped limiter's refill rate.
- Everyday resource management no longer requires copying opaque ids: `share`,
  `unshare`, `rm`, and `info` accept a unique decrypted name or a local tracked
  path. `aqt mv` (`rename`) re-seals only client-encrypted metadata, `info` shows
  link expiry/read limits, and `ls` adds `-l`, filtering, and name/size/date sorts.
- `aqt passphrase rotate-root` performs account-compromise recovery: it creates a
  new root key, atomically rewraps all recoverable resource and snapshot keys plus
  incoming grants, migrates the account signing/encryption identities, and revokes
  every device except the initiating one (which receives a fresh token). Future
  convergent writes use the new root-derived identity.
- Capability negotiation now fails closed for missing or malformed headers.
  Header-less legacy clients are baseline-only and receive `426 Upgrade Required`
  before an id-bound or newer resource is served.
- Account-to-account sharing: `aqt share <id> --with <email>` grants a specific
  account read-only access to a file or chunked folder — no public link, no key
  in any URL. Every account now publishes an X25519 encryption key (derived from
  the master key like the signing key, self-signed with the Ed25519 identity
  key; existing accounts backfill it on next login), and a grant is the
  resource's content key HPKE-wrapped (RFC 9180) to the grantee, bound to
  (resource, owner, grantee) so the server cannot replay it elsewhere. The
  grantee sees the share under `aqt shares` and pulls or clones it read-only;
  all mutations stay owner-scoped server-side. `aqt unshare <id> --with <email>` deletes the
  grant and rotates the content key (re-wrapping remaining grantees), so
  revocation is forward-secure immediately. Grant-target lookups answer unknown
  emails with a deterministic decoy (no account-existence oracle), and
  `aqt contacts verify <email>` prints key fingerprints to check the
  trust-on-first-use pin out-of-band. The server still stores only ciphertext.
- Public whole-folder sharing: `aqt share <folder-id>` now mints a fragment link
  for a chunked folder (password gating, `--expire`, `--max-reads`, and `--burn`
  work as for files; a clone counts as one read). A link holder — no account
  needed — runs `aqt clone <link>` to materialize the tree read-only, or
  `aqt pull <link>/<subpath>` to fetch a single entry or subtree; all reads go
  through the existing membership-checked public object endpoint, and there is
  no unauthenticated write path, so links are strictly pull-only.
  `aqt unshare <folder-id>` rotates the folder key root-only (nodes and chunks
  stay deduplicated) so old links die. Pack-and-seal folders remain unshareable.
- Prometheus metrics for the server, exposed on a separate operator-only listener
  (`AQT_METRICS_ADDR`, default off): per-route request/latency/status counters
  (410/426 included), pack transfer volume, GC sweep results, and per-account
  storage gauges computed from SQLite at scrape time. See "Monitoring" in
  `docs/deploy.md`.
- `aqt usage` (and `GET /v1/account/usage`) shows the account's server-side
  storage: pack bytes against the quota, plus resource, snapshot, pack, object,
  and device counts. `--json` for scripts.
- `aqt tui` — a lazygit-style terminal dashboard. Four panels (status, files,
  snapshots, resources) over a main detail pane: local changes stay live via
  kernel file events, incoming changes are decrypted client-side exactly like
  `aqt status`, snapshots diff against the live tree on demand, and resources
  can be shared (with expiry/burn), rotated private, or deleted. Every mutating
  action re-runs the corresponding `aqt` command and streams its output into a
  log pane, so the TUI adds no new write paths and everything it does is
  reproducible at the shell. Requires an unlocked session or prompts for the
  passphrase in-app; reads happen in-process against the existing client layer.
- `aqt checkpoint <name>` saves a named, anchored snapshot that retention never
  prunes, and `aqt restore <name>` brings it back — side-by-side by default, or
  in place with `--in-place`. `aqt snapshot anchor <id>` anchors and
  `aqt snapshot unanchor <id>` unanchors an existing snapshot. Anchoring fails closed
  against an older server that would silently ignore it.
- `aqt sync --conflicts=copy` (also `conflicts: "copy"` in `.aqtconfig`) resolves a
  two-sided change Dropbox-style: the local version stays at its path and the remote
  version is written alongside as `<name>.conflict-<host>-<timestamp>`, then the sync
  continues at exit 0. The default (`--conflicts=block`) and `--force` are unchanged.
  Copy mode is refused with `--force`, `--reconcile`, `--accept-rollback`,
  `--push-only`/`--pull-only`, and on pack-and-seal folders.
- Server-enforced lifecycle controls on public share links. `aqt push` and `aqt share`
  accept `--expire <dur>` (e.g. `30m`, `24h`, `7d`), `--max-reads <n>`, and `--burn`
  (shorthand for `--max-reads 1`). An expired or exhausted link returns `410 Gone`
  (new exit code `7`); the ciphertext is then reclaimed while the link keeps reporting
  `410`. Zero-knowledge is preserved — the server gates the opaque id and never sees the
  plaintext or the fragment key. New clients fail closed against an older server that
  does not enforce the policy (no capability bump; see `docs/compatibility.md`).
- Client capability negotiation. Every request advertises which encrypted-resource
  formats the client can read (`X-Aqt-Capability`), and resource writes record the
  lowest capability that can read them. A client too old to read a resource now gets
  an actionable `Upgrade Required` error (exit code `6`) before any download, instead
  of a bare decryption failure. This is forward-looking: it gates the next format
  boundary once every device advertises a capability. See `docs/compatibility.md`.
- Streamed (large) files can now be shared publicly with `aqt share`, gated with
  a password, and pulled by anyone holding the link — no account required.
- `aqt push --public` (and `-P`) now streams a large file through the chunk
  pipeline instead of sealing it whole in memory.
- `aqt unshare` rotates a streamed file's key by re-wrapping its root and making
  it private again, so a previously shared link no longer decrypts or fetches it.
- `--password-stdin` on `push`, `share`, `pull`, `cat`, and `info` reads a link
  password from stdin instead of the command line. `-P/--password` still works,
  but it puts the secret in the process's argv, which is world-readable on the
  local machine; prefer the new flag in scripts. `aqt tui` now uses it for
  password-gated shares.

### Changed

- Every distinct API error condition now carries a stable snake_case `code` in
  the error body (quota, version conflict, device limit, bad pack, too-many-ids,
  grant limit, invalid policy/cursor/limit, drops-roots, not-found, idempotency
  conflict — alongside the existing upgrade-required/gone/snapshot-anchored). The
  client maps by code, and the server no longer echoes raw Go error text that
  could leak internal detail.
- `POST /v1/chunks/check` and `/v1/chunks/locate` now cap a request at 10,000
  ids (`400 too_many_ids`), matching the object endpoints; the client batches
  `check` like it already batched `locate`.
- Public DTO fields are lower camel case and no longer depend on Go field names.
- Standardized the CLI surface: `contacts rm` is canonical (`remove` remains an
  alias); pull, restore, and snapshot export use `-o/--out`; snapshot retention
  uses `--since/--before`; `snapshot create` accepts a positional label;
  `snapshot unanchor` replaces `anchor --remove`; the no-op verbose flag is gone
  and `-v` prints the version; `ls` accepts subpaths only in refs; and `cat` is
  the sole stdout-fetch command.
- Restore is one command: `aqt restore <name-or-id>` accepts checkpoint names and
  snapshot ids and defaults **side-by-side** (into `aqt-restore-<id>`, or
  `--out <dir>`); `--in-place` opts into the destructive rollback.
  `aqt snapshot restore` is removed — it defaulted the opposite way for the
  same action.
- Sharing is one family: `aqt share ls [<id>]` lists outgoing access (public
  links with their server-reported lifecycle policy, and account grants), and
  `aqt unshare <id> [--with <email>]` replaces both `aqt private` (bare: rotate
  the key, kill every link) and `aqt share --revoke` (`--with`: revoke one
  grant). `aqt shares` (incoming) and `aqt contacts` are unchanged.
- `--json` now works on `share`, `unshare`, `sync` (summary, dry-run plan, and
  conflict lists), `status` (local + incoming), `whoami`, `shares`, `contacts`,
  `rm`, `clone`, `restore`, `pull`, `devices rm`, `snapshot export`, and the
  explicit-id half of `snapshot prune`. A command that does not implement
  `--json` now errors instead of silently printing prose.
- Destructive commands confirm uniformly: `rm` (including `--with-snapshots`),
  `devices rm`, `logout --all-devices`, `unshare`, `snapshot prune`, and
  in-place restore all prompt, accept `-y`, and abort on a non-terminal stdin
  without it.
- `aqt agent start [dir] [--foreground]` starts the watch daemon (alias for
  `aqt watch -d`), completing the `agent start|stop|status|logs` lifecycle tree.
- The share page's `500` now renders the same styled page as its `404`/`410`.
- The share page reports a link's remaining reads before decrypting and no longer
  consumes one while checking whether it can be opened at all.
- The TUI reports which stage of a public-link build failed (fetch, key recovery,
  unwrap, encode) instead of collapsing every cause into one message.
- `DESIGN.md`, `README.md`, and the landing page match the shipped CLI: the
  nonexistent `aqt diff` example is gone, and `--password-stdin`, `--progress`,
  `sync --reconcile/--rehash/--accept-rollback`, `clone --adopt`,
  `rm --with-snapshots`, the full login/passphrase surface, the
  snapshot/checkpoint/restore reference, `aqt shares`, `aqt contacts`, and the
  account-grant workflow are all documented.

### Fixed

Release-audit fixes. Every item below is a defect found auditing this release
before tagging; each is covered by a regression test.

- `aqt lock` and `aqt logout` no longer destroy every tracked folder's sync base.
  `.aqt/base.json` was sealed under the session key, which locking deletes, so
  the next `aqt sync` in each folder reported no base and demanded `--reconcile`
  (which resurrects deletions). The base now has its own key that survives both.
- `aqt passphrase rotate-root` no longer wedges every tracked folder on every
  device. Rotation mints a new signing key, and folders were bound to that key's
  fingerprint with no bypass. Binding is now on the account's owner handle, which
  rotation preserves; the recorded fingerprint is refreshed as folders are used.
- `aqt unshare` can always kill a link. On a folder whose tree could not be
  re-sealed under the current account key — what a root-key rotation leaves
  behind until the next sync — the rotation refused and the folder stayed public
  with its original link still decrypting. It now falls back to making the
  resource private and says plainly that the key was not rotated.
- `AQT_QUOTA_BYTES` is enforced on in-place updates. The check ran only on
  create, so a `PUT` carrying an id wrote up to the route cap regardless of
  quota. An update is charged the difference between its new and current bytes,
  so a same-size rewrite is not charged twice.
- A refused read no longer spends a `--burn` / `--max-reads` permit. A `426`
  (client too old) or `406` (unacceptable `Accept`) served no bytes but had
  already counted the read, so a link-unfurling bot could exhaust a burn link and
  the intended recipient got `410` forever.
- `DeleteGrant` rolls back the transaction whose statement failed. It previously
  returned without one, and since the store has a single writer connection the
  abandoned transaction held it permanently — every later write on the server,
  for any account, blocked until the process was restarted.
- Reclaimed link tombstones can be deleted. `aqt rm` fetched the resource version
  first and a tombstone answers `410`, so the row `aqt ls` told you to remove
  could not be removed. Mutations now pin the version they already hold and
  tolerate a tombstone.
- `aqt restore --in-place` holds the sync lock across the tree swap and the sync
  that publishes it. A concurrent `aqt watch` could otherwise observe the
  half-swapped root, take the lock first, and commit the mass deletion to the
  server and every other device. The lock is now re-entrant within a process.
- Resource ids no longer begin with `-`, which cobra parsed as a flag cluster,
  making roughly one resource in 65 unaddressable as a bare argument to `rm`,
  `info`, `share`, `unshare`, `mv`, `pull`, and `cat`. Both id generators fold
  the leading character identically, so a decoy account handle stays
  indistinguishable from a real one. Ids minted before this are repaired at the
  CLI layer and remain usable.
- `aqt restore -o` and `aqt snapshot export -o` no longer silently overwrite an
  existing file at the destination; both take `--force`, matching `aqt pull`.
- `aqt rm --with-snapshots` re-lists snapshots after the delete, so one pinned by
  the scheduled job mid-command is not left behind under a `succeeded` result. A
  snapshot that cannot be deleted no longer reports the resource delete as failed
  (a retry then hit "resource not found").
- Clone, share-clone, `pullSubtree`, snapshot export, and side-by-side restore
  respect the umask again when creating their destination directory:
  `umask 077; aqt clone <id> ~/secrets` produced `0755` and now produces `0700`.
- A tracked folder is no longer locked out by an explicit `--profile` naming a
  different local profile for the same account, which a restored `$HOME` produces.
- `aqt login --email <other-account>` refuses to overwrite a profile already
  logged into a different account, which orphaned that device's server-side
  session with no way to revoke it. `aqt signup` already refused this.
- A grant re-wrap re-verifies the grantee's pinned keys against the server, as a
  fresh share does. A grantee who had rotated their own root key previously had
  their working wrap silently and permanently replaced with a dead one by an
  unrelated revocation.
- `aqt unshare --with <email>` on a public resource no longer reports a bare
  "revoked": removing the grant does not remove access while the resource is
  public, and stdout now says so.
- Scripted `aqt signup` works again. The passphrase confirmation is skipped
  without a terminal, instead of reading twice and failing with "passphrases do
  not match".
- A duplicate signup that proves ownership (by presenting the account's own
  passphrase verifier) gets a clear `409 account_exists` instead of the
  enumeration decoy, which authenticates nothing and previously left the real
  owner with an opaque error. `DESIGN.md` now states plainly that open
  registration is enumerable regardless, and that invite mode is what closes it.
- Content objects stop serving 10 minutes after a link's last read is spent.
  Exhaustion did not gate them at all, so a recipient (or anyone they forwarded
  the link to) could keep pulling the bytes until the GC sweep ran — up to
  `AQT_GC_INTERVAL + 1h`, about seven hours at the defaults.
- An idempotent create replay is no longer refused with `507` at a quota or row
  cap: the limit check ran before the store consulted the idempotency table, so a
  `push` whose response was lost reported "storage quota exceeded" for a resource
  that already existed.
- `POST /v1/snapshots` against a reclaimed tombstone returns `410` instead of
  `500`, which the client's idempotent retry treated as worth repeating.
- Paginated listings are bounded: a server returning a constant or unchanging
  cursor now ends the listing with an error rather than spinning `aqt ls`
  forever. The stall guard never fired because every request completed normally.
- Clients honour `Retry-After` on `429`, retrying a bounded number of times
  instead of failing the command, and `429` carries the `rate_limited` code like
  every other error condition.
- Shutdown fails readiness before closing listeners, so a load balancer sees a
  `/readyz` `503` and drains rather than connection-refused. A timed-out drain
  can no longer consume up to twice `AQT_SHUTDOWN_GRACE`.
- Account usage no longer runs one `os.Stat` per resource and per snapshot on
  every resource create, snapshot create, pack `PUT`, and Prometheus scrape.
  Blob sizes are recorded on write (migration 16); rows predating it fall back to
  a stat until they are next rewritten.
- The browser share page bounds allocations from attacker-declared lengths: the
  zstd frame's declared size is checked before the decompressor allocates from
  it, the inline path is bounded rather than unchecked, and assembly is capped by
  what the chunk list actually references rather than the entry's declared size.
- Vendored browser crypto runtimes are pinned by the SHA-256 of the files as
  served, enforced by a test. The README's npm digests verify the packages the
  builds came from and cannot detect an edit to a re-wrapped single-file build.
- Pagination cursors escape their parts, so a grantee handle containing the
  separator (handles are deliberately unvalidated) cannot forge an extra field.
- `aqt snapshot auto --on/--off --json` emits JSON instead of prose on stdout.
- `DESIGN.md` §3.6 documents `aqt signup` and `aqt lock`, and no longer shows
  `login --invite` or the `--kdf-*` flags, which moved to `signup`.
- The landing site sends CSP, HSTS, `nosniff`, `Referrer-Policy`, and
  `X-Frame-Options`, and pins `postcss` to the patched line so the transitive
  `8.4.31` advisory no longer appears.
- `make restore-drill` works again. It created the account with
  `aqt login --kdf-*`, which moved to `signup`, so the only end-to-end proof that
  a backup is restorable had been failing silently. It now runs in CI.

Other fixes in this release:

- A download response no longer exposes a link's lifecycle fields (expiry, read
  counts, create/update timestamps) to public-link recipients or grantees; they
  are returned to the owner only. Enforcement is unchanged.
- `aqt logout` no longer strands a machine whose token was already revoked
  elsewhere (a passphrase change on another device): a `401` or `404` on the
  current-device revoke is treated as already done and the local profile is
  still removed.
- `aqt signup` refuses to overwrite an existing local profile, which would orphan
  that device's server-side token, and an email conflict now points at
  `aqt login` instead of blaming the passphrase.
- `--ttl` between zero and one second is rejected: it truncated to `0` on disk,
  which means "cache forever" — the inverse of the intent.
- Reclaimed tombstones are excluded from an account's modeled quota bytes, so a
  delete-heavy account can get back under quota without touching every tombstone
  by hand.
- Usage accounting tolerates a missing blob file: one orphaned row no longer
  breaks metrics, puts, and auto-snapshots account-wide.
- `idempotency_keys` rows older than 48h are reaped by the per-owner GC; the
  table stores full JSON responses and previously grew without bound.
- Auto-snapshot runs compute an account's usage once per owner rather than once
  per due resource, which stats every blob the owner has.
- `aqt mv` against a server too old for the resource-metadata endpoint now
  reports that the server lacks rename support (upgrade it) instead of a bare
  "not found".
- `aqt mv` warns when the new name already belongs to another resource, so a
  later name-based ref does not silently become ambiguous.
- `aqt info` no longer prompts for the passphrase twice when session caching is
  unavailable: the master key is unlocked once per invocation.
- Local file errors (`aqt push missing-file`) no longer exit with code 5
  ("network, retry later"): `*fs.PathError` satisfies the `net.Error` interface
  and was misclassified. They now exit 1.
- Bare `aqt <word>` no longer uploads a file that happens to match a typo'd
  subcommand: the push sugar requires a path separator, or an interactive
  confirmation when the bare word names an existing file.
- `-P`/`--password` without a value now prompts for the password (hidden, on a
  terminal), as DESIGN.md promised; an inline value must be attached
  (`-P<pw>`/`--password=<pw>`), and `--password-stdin` remains for pipes.
- `aqt push --help` renders `--name` as a plain string flag (backticks in the
  usage string were parsed by cobra as a flag type).
- `aqt push <dir>` explains the `init`/`sync`/`clone` folder workflow instead of
  failing with a raw `read ...: is a directory`.
- `aqt passphrase rotate-root` without a terminal requires `-y` instead of
  silently proceeding to revoke every other device.
- TUI: folders can be shared from the resources panel (the "folders cannot be
  shared publicly yet" guard was stale since chunked-folder links shipped), and
  the help overlay no longer lists tracked-folder-only keys outside one.
- A file changed on both devices to the same content but different permissions
  is now reported as a conflict instead of being silently treated as converged,
  matching how directory modes already reconcile. Found by a new property-based
  test suite (pgregory.net/rapid) over the sync planner.
- The expiry sweep could reclaim a link that had just been re-shared. Between the
  unlocked scan and the per-resource lock, a concurrent update can reset the
  link's lifecycle while leaving `reclaimed = 0`; the under-lock re-check tested
  only that flag, so it still tombstoned the row and destroyed its only wrapped
  key. It now re-runs the full lifecycle predicate under the lock.
- A conflict copy could be planned onto a path the same sync was about to write
  (a remote entry due for download, or another copy planned in the same pass),
  so one side's bytes were overwritten moments after being saved. Copy names now
  bump past everything the sync will materialize, not just what is already on disk.

## [v0.2.0] - 2026-07-09

### Breaking Changes

- A tracked folder that is synced with `v0.2.0` is no longer readable by
  `v0.1.0` clients. Folder roots and metadata are now authenticated against
  their resource ID to detect server-side record swaps. Upgrade every device
  that accesses a shared tracked folder before allowing a `v0.2.0` client to
  sync it. New clients remain compatible with folders last written by `v0.1.0`.

### Added

- `aqt clone --adopt` binds an existing local directory to a matching remote
  folder without downloading files that already match by hash.
- `aqt pull`, `aqt cat`, and `aqt ls` support a path within a chunked folder
  reference, such as `aqt://<folder-id>/docs/guide.md`.
- `aqt status` reports incoming server changes by default; `--offline` retains
  the local-only behavior for scripts.
- `--progress` shows an opt-in transfer progress bar for `sync` and `clone` on
  terminals.
- New folders start with editable build-artifact and cache exclusions in
  `.aqtignore`. Existing ignore files are unchanged.

### Changed

- Remote tree walks use a bounded local ciphertext cache and shared range
  fetches, reducing repeated clone, find, and snapshot-diff transfers.
- `aqt watch` uses filesystem events where available, with polling retained as
  a safety fallback.
- Long transfers use a progress-stall watchdog instead of fixed request and
  server body-transfer timeouts.

### Fixed

- Share URLs now use their embedded server host for `pull`, `cat`, and `info`,
  without sending an account token to a foreign host.

## [v0.1.0] - 2026-06-28

- Initial public release.
