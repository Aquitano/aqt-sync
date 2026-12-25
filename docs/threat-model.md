# Threat model

What the server can see, what it cannot, and where the boundary is deliberately
imperfect. The protocol documents describe *how* the formats work
([folder sync](protocol/folder-sync.md), [Git remotes](protocol/git-remote.md),
[HTTP API](protocol/api.md)); this one describes what they protect.

The client encrypts file contents and filenames before upload. The server stores
ciphertext, public keys, and wrapped keys, but does not receive the passphrase or
plaintext decryption keys. It also sees sizes, timing, and operational metadata for
routing requests and enforcing access policies. These are enumerated below; residual
limits are collected under [Still open](#still-open).

## Key hierarchy

```text
passphrase ──Argon2id(salt)──▶ unlockKey (UK)       (never leaves the device)
recoveryKey ──HKDF──▶ recoveryUnlockKey (RUK)       (random, shown once)
                                  │
                                  └─ either unwraps ─▶ rootKey (RK), the master key
                                                  │    (random, minted at signup;
                                                  │     the server stores only
                                                  │     wrappedRoot = seal(RK, UK)
                                                  │     and seal(RK, RUK))
                                                  ├─ wraps ─▶ contentKey (one per resource)
                                                  ├─ HKDF ─▶ convergence key (chunk dedup)
                                                  ├─ HKDF ─▶ Ed25519 signing key
                                                  │            (public half registered with the
                                                  │             server; logins sign a server
                                                  │             challenge and owners sign grants
                                                  │             — no secret is sent)
                                                  └─ HKDF ─▶ X-Wing encryption key
                                                               (ML-KEM-768 + X25519; HPKE grant
                                                                wraps; public half published)
file ──encrypt(contentKey)──▶ ciphertext + nonce + AEAD tag  ──▶ server (opaque blob)
metadata (real name, size…) ──encrypt(contentKey)──▶ sealed metadata ──▶ server
```

The passphrase never derives the master key directly. It derives `UK`, whose only job
is to wrap `RK` — which is what makes a passphrase change cheap; see
[the wrapped-root model](#the-wrapped-root-model).

### The wrapped-root model

The account's *master key* is a random root key (`RK`), minted at signup and rotated
only during compromise recovery; it wraps content keys and derives the signing and
convergence keys. The passphrase derives an *unlock key*
(`UK = Argon2id(passphrase, salt)`) whose only job is to wrap `RK` —
`wrappedRoot = seal(RK, UK)`, stored server-side (opaque, zero-knowledge) and cached
locally.

A passphrase change is therefore cheap: re-derive `UK`, re-wrap `RK`, upload one
record. **No resource is re-encrypted**, because the master key is unchanged. It also
bumps an **auth epoch**, which invalidates every other device's token (the server
rejects a token whose epoch is behind), and rotates a passphrase **verifier** the
server stores hashed. A device re-attaches by presenting both an Ed25519 challenge
signature (proves `RK`) *and* the verifier (proves the *current* passphrase), so a
stale passphrase or a cached root key alone cannot re-attach after a change.

`aqt passphrase rotate-root` is the compromise-recovery operation: it mints a fresh
`RK`, re-wraps every recoverable resource and snapshot content key plus incoming
grant, migrates the derived signing and encryption identities, re-signs the outgoing
grants the old identity signed, and atomically switches the account record. The
request names every outgoing grant, and the server refuses one that misses a grant
created meanwhile, which would otherwise keep the retired identity's signature. A
recipient who pinned the old identity key sees those grants as unsigned until they
compare fingerprints and pin the new one. The server issues a fresh token only to the
initiating device and removes every other device; they recover by logging in again
with the passphrase. Existing convergent objects stay readable because their
per-object keys are sealed in their roots; future writes derive convergence from the
new `RK`.
Updates and snapshots are fenced by the resource version the rotation bumps. A create
and a recovery-key write name the identity key of the root they wrapped under instead,
and the server refuses one that names the retired root, so neither can store a wrap
the new `RK` cannot open.

A typo'd first passphrase can only be undone with the [recovery key](#the-recovery-key)
— there is nothing server-side to reset against — so `signup` on a terminal confirms
it. Without a terminal the passphrase is read once and the confirmation is skipped.

### The recovery key

Signup mints a second, random 256-bit secret and shows it once; `--no-recovery-key`
skips it and `aqt passphrase recovery-key` makes a new one, replacing the old. HKDF
turns it into `RUK`, and the server stores `seal(RK, RUK)` next to `wrappedRoot`,
plus the hash of a verifier derived from `RUK`. Because the key is random rather than
chosen, that wrap is as hard to open offline as any 256-bit key: the server learns
nothing it could not already see.

The recovery key is worth more than the passphrase. `aqt login --recovery-key` unwraps
`RK` from it, signs the attach challenge with `RK`, presents the recovery verifier, and
uploads a new passphrase's `wrappedRoot` and verifier; the server bumps the auth epoch
and removes every other device. Whoever holds the key can therefore take the account
over, which is why the CLI says to keep it offline and apart from the machine.

- **Setting one needs the current passphrase.** A recovery key can reset the
  passphrase, so storing one requires the passphrase verifier, not just a device
  token: a stolen token cannot plant a key of its own.
- **The bootstrap does not say who has one.** It always carries a recovery wrap,
  a deterministic decoy for an unknown email and for an account without a key, so
  neither account existence nor the presence of a recovery key leaks.
- **It survives use and passphrase changes**, since neither changes `RK`.
  `rotate-root` does change `RK`, so it clears the wrap; the CLI says to make a new
  key afterwards.
- **Suspension holds against it.** Recovery, like a passphrase login, re-reads the
  operator's suspension flag in the transaction that would attach the device.

### KDF calibration

`crypto.CalibrateKdf` benchmarks the creating machine at signup (and on `passphrase
change`) and scales the Argon2id iteration count to a preset's target unlock time:
`interactive` ~0.5s at 64 MiB, `moderate` ~1s at 256 MiB (the default), `sensitive`
~2.5s at 1 GiB. On a machine too slow to fit one pass it steps memory down toward a
64 MiB floor rather than blowing the target.

Parameters are public and travel with the account, so every device re-derives the
same key. `--kdf-preset`, or manual `--kdf-time`/`--kdf-memory`/`--kdf-threads`,
override the calibration, and `aqt passphrase calibrate` re-tunes an existing account
in place through the cheap wrapped-root re-wrap (no resource is re-encrypted; other
devices re-login).

## What the server stores

Per resource: `id`, opaque `ownerHandle`, ciphertext blob(s), encrypted-metadata
blob, a `visibility` flag, a wrapped-key record for *every* account-owned resource
(public ones included) that is returned only to the owner — a public resource read by
anyone else carries none — version counter, timestamps, the `min_client` capability
floor, an `auto_snapshot` opt-out flag, a `compact_at` stamp, a `blob_size`, and —
for a public link with a lifecycle policy — an `expires_at` timestamp, a `max_reads`
cap, a `reads` counter, an `on_expiry` selector, an `exhausted_at` stamp, and a
`reclaimed` tombstone flag.

No user content is ever stored in plaintext: the file, its name, its size, and every
other attribute a user set live inside the sealed blob and sealed metadata. What is
plaintext is the operational metadata in that list — visibility, version, timestamps,
and the lifecycle counters — which the server must read to route and enforce. Those
are the [deliberate side channels](#deliberate-side-channels) below; nothing in them
identifies content.

## Reference forms

Three forms a user can hold. A share link is served by the server that stores the
resource, so `aqt.example.com` below stands in for wherever you host it.

| Form | Looks like | Who can decrypt | Used for |
| --- | --- | --- | --- |
| Private ref | `aqt://<id>` | only the owning account (master key unwraps the stored wrapped key) | `.env`-to-your-other-machine |
| Public link | `https://aqt.example.com/x/<id>#k.<key>` | anyone with the link (key in fragment) | sharing |
| Gated link | `https://aqt.example.com/x/<id>#p.<wrappedKey>` | anyone with the link **and** the password | sharing a secret semi-publicly |

The `k.` / `p.` prefix in the fragment tells the client whether to use the key
directly or prompt for a password to unwrap it. The fragment never reaches the
server; it sees only `<id>`.

## What revocation actually guarantees

`aqt unshare <id>` rotates the content key, re-encrypts, and prints the new
`aqt://` ref. Every link ever issued for that resource is dead.

For a **streamed file or a chunked folder**, rotation is root-only: the
`FileRoot`/`TreeRoot` and the sealed metadata re-seal under a fresh content key while
the convergent chunk ciphertext and per-chunk keys stay as they are. Re-sealing them
would break dedup and re-upload the whole resource, and it would buy nothing a link
holder could not already have taken: the per-object keys derive from the account
convergence key, which a link never carried.

The consequence is worth stating plainly. Revocation of the *content bytes* is
enforced by the server's visibility check, not by re-encryption. An old link holder
who saved the root's chunk keys could still decrypt that ciphertext if they somehow
obtained it later — but they could equally have saved the plaintext. Either way the
old **link** is dead: the root no longer opens under the old key, and the server
stops serving the objects.

A rotation re-wraps the new key for the grantees that remain, and the server says
which those are. The client follows only a grant it signed over the key being
replaced (see [signed grants](#incoming-shares-are-attacker-appendable)), so a server
that lists a pinned contact on a resource never shared with them gets no wrap for
them. A grantee revoked by an earlier rotation is skipped the same way, since that
grant's signature covers a key the rotation replaced; the revoke itself skips the
revoked handle by name. Pin repair applies the same rule to the resources it
re-sends. A grant is signed to a handle, and the server assigns handles, so a pin is
refused when the server reports for its email a handle another pin already holds;
otherwise a rotation could re-wrap one contact's share to the other's key. A grant stored before grants were signed fails the check too, so it is
never re-wrapped; its owner shares it again to sign it. Before it rotates, `aqt
unshare` lists the grantees it will re-wrap, named by their pins, and the listed
grants it will leave behind, and asks on a terminal.

Every revoke rotates the key, because deleting the grant row is not what stops a
later rotation from following it; the signature over a replaced key is. A revoke that
only deleted the row would leave its signature valid for the current key, and a
server that kept the row could list it at the next rotation, from any of the owner's
devices, which would re-wrap the new key to the revoked account. So a revoke on a
public resource rotates too, which makes it private and kills its links: the
grantee could read it through a link anyway. A folder that cannot rotate until it is
re-synced (after `aqt passphrase rotate-root`) refuses the revoke and changes nothing.
Only a public resource with no owner key revokes without rotating: no device can
rotate it, so no rotation can follow the grant either. A private resource always has
an owner key, since the server refuses to store one without it, so a revoke refuses
a private resource the server reports without one rather than delete the grant and
leave its signature valid for the key the resource still has.

A rotation checks signatures against the key the server serves, so a server that rolls
a resource back to its key from before a revoke also brings back the revoked grant's
signature over that key. The device that revoked the grant is protected against this:
it records the resource and the grantee's handle in a local state file, and its
rotations and pin repairs never follow that grant again, whatever key the server
serves, until `aqt share <id> --with <email>` from that device grants it again. The
owner's other devices hold no such record and still assume the server serves the
resource's current key: a rotation from one of them, against a server that rolled the
key back, re-wraps the new key for the revoked account, and nothing on those devices
detects the rollback.

The same rule means no rotation repairs a grant an earlier one did not re-wrap,
whether its re-wrap failed, its grantee is pinned only on another device, or a lost
response left a revoke's outcome unknown: that grant's signature covers the key the
earlier rotation replaced. Each rotation names every such grant and why, `aqt share
ls` marks it `(unsigned)`, and sharing it again signs it over the current key.

An expiring link is a different operation from revoking one. Expiry can either
`reclaim` (destroy the content) or `retire` (take only the link down); a retired
link's fragment is dormant, not dead, because no key was rotated. See
[`compatibility.md`](compatibility.md#what-expiry-does-to-the-resource-onexpiry).

## Incoming shares are attacker-appendable

Registration is open by default and the handle lookup behind `aqt share --with` is
authenticated but unrestricted, so any account on a server can put a row into any
other account's `aqt shares` list. Four properties keep that from being worse than
noise:

- **The row is somebody else's text.** A grantor picks the metadata a recipient's
  terminal renders and the server picks the ids and handles beside it, so control
  bytes in either could erase the line and forge output that looks like aqt's own — a
  fake `aqt://` ref, a fake fingerprint MATCH. Every string the client did not author
  is bounded before display (`aqt shares`, `aqt shares blocked`, `aqt info`, and the
  pull paths) and stripped of the control bytes that rewrite a terminal and of the
  Unicode bidi controls that reorder how the rest of it renders, so the worst case is
  an odd-looking string on one line.
- **The recipient can remove it.** `aqt shares rm <ref>` deletes the row under a
  `grantee_handle = caller` predicate — it touches nobody else's access — and
  `--block` additionally refuses that account's future grants and drops the shares it
  has already sent. Blocks are listed by `aqt shares blocked` and lifted by
  `aqt shares unblock`.
- **The sender is named only when it signed.** A grant carries an opaque owner handle
  and the owner's Ed25519 signature over the resource id, both handles, and a
  commitment to the content key it wraps. HPKE base mode authenticates no sender, so
  without the signature anyone holding the recipient's public enc key could wrap a key
  of their choosing, and the server could list it under any owner. `aqt shares`
  reverse-resolves the handle against the local contact pins and prints the pinned
  email and key fingerprint only when that pin's key signed the grant, marked
  `verified` when the pin was checked against a fingerprint. A pin is the only
  attribution the client vouches for. Without one, it checks the signature against the
  identity key the server reports for the grantor's account and shows that account's
  email and fingerprint as an unverified claim (`a@example.com?`): signup does not
  verify emails, so open registration lets anyone hold an address that reads like
  someone else's, and the server can report anything. The fingerprint is the one to
  compare out-of-band; `aqt contacts pin <email> --fingerprint <fp>` then turns the
  claim into a verified pin. A grant whose signature does not verify is listed as
  `unsigned`, and `pull`, `clone`, and `info` refuse to open it. The handle in a pin is
  the server's word as well, but a pin on the wrong handle names nothing, because the
  contact's key never signs a grant under that handle; a pinned key that signed under
  a handle its pin does not hold names nothing either, and does not open. The flip
  side is that sharing shows your account email to every account you share with.
- **A share opens only from a sender you have pinned.** `pull`, `clone`, and `info`
  print the sender of a share the way `aqt shares` does before opening it. A share
  signed by the key the
  server reports for an owner nobody pinned is the server's word all the way down:
  the server can wrap a key of its own to you, sign it with a key it made up, and
  answer a pull of a share `aqt shares` named as a verified contact's with that one
  under the same id. So it opens only once its owner is pinned: on a terminal after
  showing the claimed email, handle, and fingerprint, and without one only with
  `--pin-owner` naming that fingerprint. Answering the prompt makes a first-use pin;
  `--pin-owner` makes a verified one, since the fingerprint came from the user. Both are
  checked against the keys the server publishes for the claimed email. A claim on an email
  already pinned to another key is refused outright, comparing emails after the
  server's lower-casing and Unicode compatibility folding (NFKC), and pins stored under
  another spelling are read in that form too. Folding cannot catch a homoglyph from
  another script, such as a Cyrillic `е` (U+0435) for an `e`, so every email shown
  to a person, claimed or pinned, that holds a character outside ASCII is quoted with
  those characters escaped, and the pin prompt warns about it. The Git remote helper never
  reads through a grant: Git remotes cannot be granted, and it opens only remotes the
  account owns.

A block is the one place a grant write distinguishes a real account from a decoy, and
only to the account the recipient deliberately blocked.

## Deliberate side channels

**Lifecycle metadata.** Expiry timestamps and read counters are plaintext
operational metadata the server uses to enforce link limits. It knows *when* a link
expires and *how many times* it has been fetched, but does not receive plaintext
file contents, filenames, or decryption keys.

**Chunk size sequence (chunked folders).** FastCDC boundaries are content-derived
and the pack index stores each object's ciphertext length, so the *sequence of chunk
sizes* of a file is observable to the server, and to anyone who reads the object
store. The keyed convergence key stops an attacker *matching chunk hashes* against a
candidate file, but not matching that size sequence — the classic
content-defined-chunking leak. For a known target file an attacker can confirm its
presence from the shapes alone.

That length leaks more than the boundary, because a chunk is **compressed before it
is sealed** (`compress.Encode`: zstd, kept only when it is strictly smaller than the
raw bytes). The observable ciphertext length is therefore
`min(len(raw), len(zstd(raw))) + 16` — a function of the chunk's *entropy*, not only
of where the chunker cut. That is strictly stronger than a leak of the boundary sizes
alone. An observer can separate already-encrypted or media content, which does not
compress and so lands exactly at its boundary size, from source text, which lands
well below it; and a candidate file is confirmed against the compressed lengths its
own chunks would produce, which discriminate far better than raw boundaries because
compression spreads the lengths out instead of clustering them near the profile's
normal size.

Pack-and-seal (`pack: true` in `.aqtconfig`) used to avoid this by tarring the whole
tree into fixed-size segments with no per-file boundary, but the format has been
removed: its costs (whole-folder re-uploads, no dedup, no per-file conflicts, and a
parallel branch through every transfer path) outweighed the mitigation for a mode
with no known users. The size-sequence side channel below is therefore currently
unmitigated. See [folder sync](protocol/folder-sync.md#pack-and-seal-removed).

**Timing and volume.** The server sees when a push happens, how many segments it
carries, and how large they are. Nothing in the design hides that.

## Domain separation and record binding

AEAD additional-data domain separation across blob, wrap, and gated-wrap has been in
since v1. The resource id is bound into the AAD as well (`SealBound`/`OpenBound`, tag
form `aqt-<role>-v2:<id>`) over the metadata, the inline body, the
`FileRoot`/`TreeRoot` resource blobs, and snapshot labels — so a server
swapping whole records between ids fails the tag check, even though a record's blob,
meta, and wrapped key are mutually consistent under the per-resource key.

The id the check verifies against is the client's own: `GetResource` rejects a
response whose echoed id differs from the requested one, and a filtered snapshot
listing rejects rows claiming another resource, so the server cannot satisfy the
binding by echoing the id of whatever record it chose to serve.

Chunk objects, directory nodes, and pack segments stay id-free. They are
content-addressed, client-verified against their address, and reachable only through
an id-bound root; binding them would kill cross-resource dedup.

A create still seals before the server assigns the id, but that unbound form never
becomes readable state: every create re-seals its root and metadata bound to the
assigned id as its second write, and a create that cannot complete that write deletes
itself. Reads open bound-only — there is no v1 fallback for a server to downgrade to.

Two bounded caveats:

1. A snapshot browsed without naming a resource has no client-side expectation to pin
   its claimed resource id to. An in-place restore checks the tracked folder's id;
   `--out` restores trust the claim.
2. Once a resource has been sealed by an id-binding client, it no longer opens on
   clients from before that change — upgrade every device together.

Capability negotiation gates every declared format boundary: a client below a
resource's `min_client`, including a header-less client treated as baseline
capability 1, is refused before any ciphertext is served. See
[`compatibility.md`](compatibility.md) for the policy and
[`protocol/api.md`](protocol/api.md#request-contract) for the mechanism.

**Key wiping.** `ContentKey.Wipe` exists and every acquisition site scrubs on scope
exit, including the longest-lived by-value copies in the sync and pack apply
contexts. Transient by-value copies on intermediate stack frames remain out of
reach — the inherent Go caveat `Wipe` documents.

## Quantum adversaries

The threat that matters now is *store now, decrypt later*: an adversary keeps
ciphertext today and breaks it once a quantum computer can. Only public-key
encryption is exposed to that; symmetric keys at 256 bits keep 128-bit strength
against Grover's algorithm.

- **Symmetric, so unaffected.** File contents, metadata, every wrapped content key,
  share-link fragments, gated links (Argon2id), and the convergent chunk keys use
  XChaCha20-Poly1305, HKDF-SHA256, SHA-256, and Argon2id only.
- **Grants are hybrid.** An account's published enc key is X-Wing (ML-KEM-768 combined
  with X25519), and every grant wrap is HPKE over it, so a stored wrap stays sealed
  unless both are broken. The server stores only X-Wing keys and 1168-byte X-Wing
  wraps.
- **Transport.** Go 1.24 and later negotiate the hybrid X25519MLKEM768 TLS key
  exchange by default, and `aqt-server` does not narrow its curve preferences, so a
  current client talking to `aqt-server` directly gets it. Behind a reverse proxy, the
  proxy's key exchange applies. Everything the protocol protects is sealed before it
  reaches TLS anyway.
- **Signatures are classical.** Device attach, the enc-key binding, and update
  manifests are Ed25519. A forgery needs a quantum computer at the time of the attack,
  so nothing recorded today becomes forgeable later. Device attach also needs the
  passphrase verifier. A pinned contact's enc key is compared byte for byte, so a
  forged binding cannot replace it. Only a first-use pin rests on the binding (already
  trust-on-first-use against the server), and so do a confirmed re-pin, which is a
  first use over again, and the one-time move of a pin made while grants were X25519. The identity key signs nothing a server can choose
  beyond a 32-byte login challenge, which can never be a binding message. A grant
  signature covers a server-assigned id and handles, but under its own prefix and with
  a content-key commitment the server never sees, so it is neither of the other two
  messages. A forged one could put a sender's name on a file the forger chose; it
  decrypts nothing. Release signing is the one
  signature a forger could turn into code execution; see
  [Still open](#still-open).

Grants wrapped before capability 5 were X25519. The grantee's next `aqt login`
re-wraps live grants to X-Wing and removes grants on reclaimed resources in
the same transaction that publishes the X-Wing key. Root-key rotation applies the
same cleanup, including X-Wing wraps that would depend on the discarded root key,
so no X25519 wrap outlives that account's upgrade. That cannot reach
copies taken earlier: whoever holds a pre-upgrade database can, with a quantum
computer, recover the content keys
those wraps carried. A content key also opens every later version of its resource
until the owner rotates it. `aqt unshare <id>` rotates a private resource's key and
re-wraps it for the remaining grantees.

## Account enumeration

Unauthenticated auth routes are rate-limited, and `GET /v1/account/salt` returns an
indistinguishable decoy `{kdf, wrappedRoot}` for an unknown email instead of a 404.
The decoy's Argon2id costs are drawn per-email (HKDF over the server secret) from the
same value set a moderate calibration produces — memory ∈ {64, 128, 256 MiB},
iterations clustered where a ~1s unlock lands on common hardware — rather than the
fixed package default, so a decoy's parameters do not stand out. The server secret
behind every decoy is read once at startup, so a decoy is answered from memory like a
real account is from the read pool, and a busy writer connection cannot time the two
apart.

`POST /v1/account` does not answer `409` on a duplicate email in the default *open*
registration mode. It returns the same success shape with a decoy token that grants
nothing, so signup is not an existence oracle either: the caller's next authenticated
call fails, matching the wrong-passphrase ambiguity. The exception is a caller who
proves ownership by presenting the account's passphrase verifier; that request gets
`409 account_exists`, because confirming the account to the person who can already
unlock it leaks nothing.

Open registration is nonetheless enumerable by design. Signing up for an unused
address must succeed, so "the signup worked" always reveals that the address was
free. A prober cannot confirm a *specific* address without also taking it, but only
`AQT_REGISTRATION=invite` (with `AQT_INVITE_TOKENS`) actually closes enumeration, and
it is what closes the email-squatting hole for a hosted deployment.

`GET /v1/account/keys` returns the same kind of decoy — deterministic and correctly
self-signed — for an unknown grant target. That removes the oracle at a cost recorded
under [Still open](#still-open).

## Client data at rest

**Session cache.** The cached master key is sealed under a random per-profile key
kept in the OS keychain (macOS Keychain, Windows Credential Manager, Linux Secret
Service, via pure-Go `zalando/go-keyring`); the on-disk 0600 file holds only
ciphertext and `expiresAt`, and is useless without the keychain entry. The device
token lives in the keychain too. A host with no keychain backend (a headless server),
or one that sets `AQT_NO_KEYCHAIN=1`, falls back to a machine-bound key and file, so
non-interactive operation is unchanged there. Exposure stays bounded by `--ttl` and
is cleared by `aqt logout`.

**Last-synced base.** `.aqt/base.json` carries per-chunk decryption keys and inline
small-file plaintext, so it is sealed at rest under the **same** per-profile sealing
key, with a distinct `aqt-base-at-rest-v1` AAD. A backed-up, cloud-synced, or
stolen-disk copy is therefore useless off-machine. The seal is read offline by
`status` and before the master key is unlocked, so it uses the sealing key, not the
master key. A `base.json` that is not the sealed envelope is refused rather than read
as a bare manifest; the sync degrades to `--reconcile`, which rebuilds it.

Both inherit the same residual: a process running as the same user can reach the
keychain, or re-derive the machine-bound key.

## Still open

Everything above ships. These seven do not, and each is a deliberate limit rather than
an unfinished task — they are the honest answer to "what does aqt still not protect
you from":

- **Chunk size-sequence fingerprint.** Chunked mode leaks the sequence of ciphertext
  chunk lengths, and those lengths are *post-compression*, so what an attacker
  matches against a candidate file is the compressibility of each of its chunks and
  not merely where the chunker cut them. Holding the candidate is enough to confirm
  its presence without breaking anything. No mitigation exists today: pack-and-seal
  (which leaked one compressed total instead of a per-chunk profile) was removed
  with no known users. Length-bucket padding would blunt it, but padding applied after
  compression changes the sealed ciphertext length and therefore the content address,
  breaking dedup identity against every existing chunk — and buckets wide enough to
  hide a compression ratio are far coarser than buckets that would only hide a
  boundary, so the dedup cost is correspondingly larger. Deferred rather than folded
  into the seal path.
- **Same-user process reach.** The session cache and `.aqt/base.json` are sealed
  under a keychain-held per-profile key, which stops an off-machine copy but not a
  process running as the same user on the same machine. Closing it needs a
  passphrase- or biometric-gated agent, or a hardware enclave.
- **Grant to an address that has never been pinned.** `GET /v1/account/keys` returns
  an indistinguishable decoy for an unknown email — that is what removes the
  existence oracle, but it also means a hostile server can answer a first-time
  `share --with` for an unregistered address with a key it controls. The client pins
  on first use, warns on stderr, and offers `aqt contacts verify <email>` for an
  out-of-band fingerprint comparison, so the exposure is trust-on-first-use, not a
  standing hole — but a first grant to a never-seen address is only as trustworthy as
  that verification. `aqt contacts pin <email> --fingerprint <fp>` closes it for a
  contact who can read their fingerprint out over a separate channel: the pin lands
  only if the server presents that key, which is a check no decoy passes, and it is
  recorded as verified. Without a fingerprint to check against, the pin is still
  trust-on-first-use.

  An unverified pin may therefore be a decoy, and once its owner registers, the
  server's keys for that email stop matching it. A share on a terminal then shows
  both fingerprints and asks before re-pinning. Confirming replaces the pin and
  re-sends every grant this account signed against the old one, listing them, since
  the server chooses which resources it says hold one; when the handle changed, it deletes
  the old rows without rotating the content key, since nobody holds a decoy's key.
  Without a terminal the share refuses, and no flag accepts the change in advance:
  the question is the out-of-band comparison, and a server presenting its own key
  looks exactly like a late registration. `aqt contacts pin --fingerprint` replaces an
  unverified pin without asking, because a matching fingerprint is the stronger
  evidence, and re-sends the same way. A verified pin is never replaced by either
  path: a mismatch against it is an error until `aqt contacts rm`. A share does not
  offer to replace a pin made before grants moved to X-Wing either: the server serves
  a decoy for its owner until they log in once, and re-pinning would move their
  working grants onto it. `--fingerprint` still can, since no decoy passes it.
- **Plaintext base residue.** Refusing an unsealed `.aqt/base.json` stops this build
  from reading one, but it does not erase what an older build already wrote: the file
  sits there until a reconcile replaces it through an atomic rename, and the freed
  disk blocks holding the old plaintext are not scrubbed. `aqt sync --reconcile`
  overwrites the file; scrubbing the blocks is the disk's job. Forensic-only, and
  local to that disk.
- **Classical release signatures.** Update manifests are signed with Ed25519 only, so
  once a quantum computer exists a forger could sign a release every shipped client
  accepts. Nothing recorded today helps that forger, and a hybrid Ed25519 + ML-DSA
  signature, with both required, closes it. It has to reach clients well before such
  a computer does, because a client only trusts the roots compiled into it.
- **Freshness beyond a device's own memory.** A tracked folder refuses a root whose
  sealed write counter is below the last one that device synced, so a server cannot
  roll a device back to a state older than what it has seen. The counter is all a
  device has to go on. One that has been offline since before a change can be kept
  on the old state, and two devices can be shown different histories for as long as
  the server never lets either see the other's writes. A folder last written by a
  release without the counter has none until its next write, and until then the
  server can replay its older states. A single file fetched with
  `aqt pull`, a share, and a Git remote keep no counter at all: the server can serve
  any state their owner once wrote. Closing this needs a signed, hash-chained log of
  each resource's states that every device checks the next one against.
- **The share page is the server's code.** A link opened in a browser is decrypted
  by JavaScript the server sends with it, and the key is in the same page's URL
  fragment. A hostile server can send a script that reads the fragment and reports
  it. No page the server controls can rule that out. `aqt pull` and `aqt clone` take
  the same link and run no code from the server, so they are the way to open a link
  from a server you do not trust.

Nothing here changes an interface, which is why they are recorded as limits rather
than blocking work.
