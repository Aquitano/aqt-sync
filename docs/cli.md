# CLI output contracts

`aqt --help` is the authoritative list of commands and flags. This document covers
the contracts a script depends on and the behavior `--help` cannot express.

## Invocation

`aqt <command> [args] [flags]`. Upload a file with `aqt push <path>`.

`--server <url>`, `--profile <name>`, and `-h/--help` apply to every command. The
server comes from `--server`, then the profile, then `AQT_SERVER`; a bare host means
`https://`. With none of them, `signup` and `login` ask on a terminal, and anything
else that needs a server refuses: there is no built-in default. `-v/--version` is registered on the root command
alone: `aqt --version` prints the build, `aqt ls --version` is an unknown flag — it
is deliberately not global, because promoting it would spend the `-v` short flag for
every subcommand that ever wants it. The three output flags apply only where they
mean something, and a command that does not implement one refuses it rather than
accepting it and behaving identically:

- `--json`: every command whose `--help` documents a JSON shape.
- `-q/--quiet`: `push`, `share`, `init`, `sync`, `snapshot create`, `checkpoint`,
  `restore`, `update`, and `git setup`. It reduces stdout to the single value the
  command produced — the ref, link, snapshot id, or restored directory — or, for
  `sync`, drops the per-file lines and the summary. Errors, and the conflict list a
  blocked sync exits `4` with, still print; so does `sync --dry-run`'s plan, which is
  the output that run was asked for.
- `--progress`: `pull`, `sync`, `clone`, `watch`, and `restore`, and
  only on a terminal. Those are the commands that transfer enough at once to draw a
  bar — `pull` for a subtree (`aqt://<id>/<dir>`), `restore` for the re-sync
  `--in-place` ends with. A download knows its size from the manifest and shows a
  percentage; an upload shows bytes moved and the rate, because a push discovers what
  it will send only by walking the tree, and that walk is the upload.

Every prompt has a flag that answers it ahead of time, so a scripted run neither
blocks nor silently takes a default it did not choose: `-y/--yes` for a destructive
confirmation, `--pin-owner <fingerprint>` for opening a share from an owner not yet
pinned, `--git/--no-git` for whether `aqt init` syncs a git repository inside the
folder, and `-P/--password` with a value instead of the bare form that prompts. `-y`
never decides whom to trust: the commands that read through a grant do not take it,
and `--pin-owner` names the identity key it accepts.

Everyday resource arguments accept a unique name, an id, or a tracked path:
`info`, `pull`, `cat`, `clone`, `ls <folder>`, `rm`, `mv`, `share`, and `unshare`
all resolve the name column `aqt ls` prints. Addressing one entry *inside* a folder
still needs the ref form (`aqt://<id>/<path>`, or a share URL), since a name and a
path inside it cannot be told apart in `<folder>/<path>`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | ok |
| `1` | generic failure |
| `3` | auth required, or the session is locked |
| `4` | sync conflict |
| `5` | network, including a stalled transfer and a rate limit that outlasted the client's retry budget |
| `6` | upgrade required — the remote resource is sealed in a format this build cannot read |
| `7` | link gone — the public link expired or reached its read limit |
| `75` | deferred — `watch --once` skipped because git was busy |
| `130` | interrupted — the command was killed by ^C/SIGTERM, which also aborts any in-flight transfer |

`5` and `75` are temporary by construction, so cron retries rather than giving up;
`130` is deliberate, so cron must not.
The `6` message names the command that upgrades *this* install; see
[`compatibility.md`](compatibility.md#recovering-from-a-426).

## Push

Human default: the ref or URL, with `(copied to clipboard)` when applicable, then a
metadata line. `-q` prints only the ref or URL on stdout, so it pipes. `--json`
returns `{ id, ref, url?, name?, bytes, visibility }`.

The lifecycle flags (`--expire`, `--max-reads`, `--burn`) require an explicit
`--public` or `-P`; they never silently mint a link. They are server-enforced, and
the client fails closed against a server that does not echo the accepted policy,
deleting the just-created resource rather than handing out a link that would never
expire. An expired or exhausted link returns exit `7`.

## Destructive batches

`aqt rm --json`, `aqt snapshot prune --json`, and `aqt devices rm --json`
return the same stable envelope:

```json
{
  "complete": false,
  "dryRun": false,
  "results": [
    {"id": "first-id", "status": "succeeded"},
    {"id": "second-id", "status": "failed", "error": "reason"},
    {"id": "third-id", "status": "not_attempted", "error": "an earlier operation failed"}
  ]
}
```

`status` is one of `succeeded`, `failed`, or `not_attempted`. Results follow
execution order; device batches move the current device to the end. `complete` is
true only when the requested execution completed, or when a dry run was produced
successfully. `dryRun` is true only for `snapshot prune --dry-run`; all of its
results are `not_attempted` and no delete request is sent.

Resource results may also include `snapshotsDeleted` or `snapshotsRemaining`.
On preflight or execution failure the command exits non-zero after writing the full
report, so scripts can use both the exit status and the per-item results.

## Accounts and recovery keys

`aqt signup` creates an account and attaches this device. `aqt login` attaches an
existing account or unlocks its existing device. Both check the server before
reading a passphrase. Server selection uses `--server`, the active profile, then
`AQT_SERVER`, and prompts on a terminal if none is configured.

Signup prints a recovery key once to stdout. Store it offline. `--no-recovery-key`
skips creating it. `aqt passphrase recovery-key` creates a key for an existing
account or replaces its current key, after checking the current passphrase.

`aqt login --recovery-key --email <email>` checks the server, reads the recovery key,
and asks for a new passphrase. It preserves existing encrypted data and signs out
every other device. The recovery key remains usable until it is replaced or the
account root key is rotated. `aqt passphrase rotate-root` clears the recovery key;
run `aqt passphrase recovery-key` afterwards to create another.

## Incoming shares

`aqt shares` lists what other accounts granted this one, each row followed by the
command that fetches it: `aqt pull aqt://<id>` for a file, `aqt clone aqt://<id> <dir>`
for a folder, with `<dir>` derived from the folder's name. `--json` returns
`[{ ref, name?, kind?, from, fromEmail?, fingerprint?, claimedEmail?,
claimedFingerprint?, attribution, since, stale? }]`.

`name` and `kind` are the *grantor's* plaintext, so both are stripped of control
bytes and bounded before they are printed or returned — a sender cannot emit escape
sequences into the recipient's terminal. `from` is the sender's opaque account handle.
Every grant carries its owner's signature, and `attribution` says what names the
sender:

- `verified` or `pinned`: a local contact pin matches the handle and its identity key
  signed the grant, and `fromEmail` and `fingerprint` come from the pin. `verified`
  means the pin was made against a fingerprint (`aqt contacts pin --fingerprint`).
- `claimed`: no pin matches, the identity key the server reports for the sender's
  account signed the grant, and `claimedEmail` and `claimedFingerprint` are what the
  server reports for it. Emails are not verified at signup, so the human output marks
  it `a@example.com? (unverified, SHA256:…)`.
- `unsigned`: the key the row would be attributed to did not sign it. It is a grant
  from before grants were signed, or one the server wrote; it gets no fetch command,
  `aqt pull` and `aqt clone` refuse it, and it opens once its owner shares it again.
- `unknown`: the row is stale, or the server named no sender; the human output says
  `unknown sender`.

Signup takes any string as an email, so one with a character outside ASCII can
imitate an address you know, such as a Cyrillic `е` (U+0435) for an `e`. Human
output shows such an email quoted with those characters escaped,
`"e2\u0435@example.com"`, whether it is a claim or a pin, and `aqt shares` adds a
warning; `--json` carries it as is.

Compare the fingerprint with the sender out-of-band before acting on a share;
`aqt contacts pin <email> --fingerprint <fp>` then makes the attribution `verified`.
A successful listing also marks every share as seen: `aqt login` and `aqt status`
mention shares that arrived since, on stderr.

`aqt pull`, `aqt cat`, `aqt clone`, and `aqt info` work the attribution out again
from what the server returns for the read itself, and print it on stderr as
`aqt://<id> is shared by <sender>`. They refuse an `unsigned` grant. A `claimed` one
opens only once its owner is pinned: on a terminal they show the claimed email,
handle, and fingerprint and pin on yes; without one they refuse and say how to pin.
`--pin-owner <fingerprint>` pins the owner without asking, but only if their identity
key has that fingerprint (with or without the `SHA256:` prefix, as `aqt contacts pin
--fingerprint` takes it), and opens the share. That pin is verified, like one from
`aqt contacts pin <email> --fingerprint <fp>`, since both take a fingerprint you
brought; a pin made by answering the prompt is first-use. A claim on an email pinned to another key is refused either way, comparing the
two after the server's lower-casing and Unicode compatibility folding, so a
differently cased or fullwidth spelling of a pinned address counts as that address.
The prompt shows a claimed email outside ASCII escaped, with a warning. In `aqt tui`, a
clone refused this way shows the same claim and, on confirm, pins on first use like
the prompt.

Anyone with an account on the server can add a row here, so the recipient can remove
one:

- `aqt shares rm <ref-or-name>` drops the row. The resource is untouched and the
  owner can grant it again. `--block` also refuses that account's future grants and
  drops the shares it has already sent. `--json` returns
  `{ ref, from, removed, blocked }`.
- `aqt shares blocked` lists blocked senders (`[{ handle, email?, blocked }]`), and
  `aqt shares unblock <email-or-handle>` lifts one. An email resolves through the
  local contact pins.

`aqt contacts pin <email> --fingerprint <fp>` pins a contact's keys *before* the
first grant and fails closed unless the server presents that fingerprint; the pin is
recorded as verified. Without `--fingerprint` it prompts (or takes `-y`) and the pin
is only trust-on-first-use. `--json` returns
`{ email, fingerprint, encFingerprint, alreadyPinned, verified }`.

A first-use pin made before the contact registered holds the server's placeholder
key, so their grants never open. Once they have registered, either way out lists and
re-sends every grant you signed against the placeholder. A grant the server lists for
the placeholder without your signature is left alone and counted in a warning:

- `aqt share <id> --with <email>` on a terminal shows both fingerprints and asks
  before re-pinning. Without a terminal it refuses rather than accept a key change
  nobody compared.
- `aqt contacts pin <email> --fingerprint <fp>` replaces an unverified pin without
  asking, since the fingerprint is the stronger evidence.

If a re-send or deletion fails, the command keeps the old pin. Run the same command
again to retry the remaining shares; completed shares remain usable.

A verified pin is never replaced this way: a mismatch against it is an error until
`aqt contacts rm <email>`.

## Taking access back

`aqt unshare <id>` and `aqt unshare <id> --with <email>` both rotate the content key.
Before they do, they list on stderr the grantees the new key will be re-wrapped for,
named by their pins, and the grants that will stay on the old key, with the reason,
then ask (`-y` skips the question, not the list). Revoking a grant on a public
resource also makes it private, so its links stop working: the grantee could read it
through a link anyway. A folder that cannot rotate until it is re-synced refuses the
revoke and changes nothing; run `aqt sync` in it, then revoke again. Only a public
resource with no owner key revokes without rotating; a private resource the server
reports without one is refused, since the server never stores one that way.

`--dry-run` prints the same list on stdout, after a line saying what else the
rotation does (a public resource goes private and its links stop working), and
changes nothing. `aqt tui` runs it first when you revoke a grant or make a resource
private, and asks over its output before running the command with `--yes`.

After the rotation, a warning names every grant that was not re-wrapped. No later
rotation picks one up, since its signature covers the replaced key, and `aqt share
ls` marks it `(unsigned)`; `aqt share <id> --with <email>` puts its grantee back on
the current key. If the response to a rotation is lost, the error says it may have
gone through anyway: running bare `aqt unshare <id>` again is safe either way, and
`aqt share ls <id>` marks `(unsigned)` the grants a committed rotation left behind.
With `--json`, `grantees` holds everyone and `unsigned` repeats the marked ones.

`aqt share resign` goes through every `(unsigned)` grant at once: the shares made
before grants were signed, and the ones a rotation left behind. It lists each
resource and the pinned contact it would share with, asks, and then shares them
again, wrapped to the pinned keys and signed. It only runs on a terminal and takes
no `--yes`, because the server chooses which grants it lists: a row it added looks
the same as a share you made, and reading the list is what tells them apart. Grants
to accounts not pinned on this device, or revoked from it, are named and left alone.

The device that revokes a grant also records it locally, so its later rotations and
pin repairs list that grantee as `revoked from this device` and never re-wrap for
them, even if the server serves the resource's key from before the revoke. `aqt share
<id> --with <email>` from the same device clears the record. Other devices of the
account do not see it.

## Four questions, four commands

Comparison commands are easy to confuse, so each one names what it compares:

| command | left | right | answers |
| --- | --- | --- | --- |
| `aqt status` | last-synced base | working tree, *and* current remote | what changed here, and what is waiting there |
| `aqt sync --dry-run` | base + both sides | — | what a reconcile would do (three-way plan) |
| `aqt diff --against=remote` | current remote | working tree | how these two states differ, right now |
| `aqt snapshot diff <id>` | a snapshot | live resource, or a second snapshot | how a past state differs from another |

`status` compares each side with the base, so a path can appear in both lists.
After a push-only sync, the client can know the latest server version and still
have downloads pending. When the base cannot confirm that version, `status`
uses the unlocked session to compare files. If it cannot check either way,
it omits the incoming report and prints a warning on stderr.

`aqt sync --dry-run` honors `--push-only` and `--pull-only`. Conflicts that
would block the sync still appear. If every change is in the other direction,
the text preview reports how many operations it skipped and `--json` returns
`[]`. Each rename includes its direction (`push` or `pull`) in the text
preview and the JSON `direction` field. With `--force`, a local deletion
that discards a remote edit appears as `delete-remote`, even if the original
file moved to a new name locally.

Every `diff` mode is read-only: nothing is uploaded, nothing lands in the working
tree, and neither `.aqt/base.json` nor the recorded remote version is touched, so a
comparison can never change what a later `sync` decides to do.

## Terminal dashboard

In the Files panel of `aqt tui`, press `p` to run `aqt sync --dry-run`. The
plan opens in the command log. Press `@` to return to the details or `s` to
run a two-way sync. Sync checks both sides again before applying changes.

The last sync time comes from the most recent successful two-way sync on this
device. It stays unknown until the client records one. Press `r` in Files or
Status to check the folder again. A snapshot or checkpoint saves the server
version. Sync local edits first to include them.

## Line diffs

`aqt diff [path...] [dir]` writes standard three-context unified diffs to stdout and
no progress or color escapes, so it can be redirected or piped to a pager. Paths may
name individual files or directory prefixes. The final argument is treated as `dir`
only when it is itself a tracked root.

- Default: working tree versus `.aqt/base.json`.
- `--remote`: current remote tree versus the same base; unsynced local edits do not
  appear.
- `--against <snapshot-id>`: snapshot versus the working tree. The snapshot must
  belong to that tracked resource.
- `--against remote`: the folder's current remote state versus the working tree.
  Neither side is the last-synced base — it is read only to reuse node ciphertexts
  and skip re-hashing unchanged files, and a folder without one still compares — so
  two sides that converged on the same content report no differences even while
  `status` still shows work pending on each. It needs the
  folder key: on a terminal it prompts, and under `--json` or a non-terminal stdin a
  locked session reports `"complete": false` with `"reason": "session-locked"`
  instead of blocking on a prompt nobody would answer.

Binary files (a NUL in the first 8 KiB) and files over 8 MiB emit one
`Binary files <old> and <new> differ` line.

`--name-status` lists classified paths instead of file content — `A` added,
`M` modified, `P` permissions, `T` type, `D` deleted, `R` renamed — and is implied by
`--json`. A remote comparison answers from directory-node metadata alone; a unified
text diff streams both sides' bytes per entry. The working tree is never written.

The same completeness fields appear in the human output as an explicit sentence, so
an incomplete comparison is never mistaken for a clean one.

## Reclaiming space

A current server never decides for itself what is garbage — it cannot see which
chunks a resource references. `aqt prune` makes that decision where the keys are:
it decodes every resource and snapshot of the account, computes the full set of
reachable chunks, and deletes what the server stores beyond it. Deleting a folder
or a large file frees quota at the next prune, not immediately.

`--dry-run` reports the diff without deleting. The command fails closed twice
over: if any resource or snapshot cannot be decoded, nothing is deleted, and the
server refuses to drop chunks whose pack was uploaded or touched within the last
hour — a concurrent push from another device may be about to reference them. Those
show up as skipped; re-run later. `--json` prints the same summary
machine-readably.

## Getting a folder unstuck

`aqt untrack [dir]` removes the folder's `.aqt` control directory after a
confirmation. The working tree is never touched, and the server-side resource is kept
unless `--delete-remote` is passed (`--keep-remote` states the default explicitly).
Use it when the remote resource was deleted — by `aqt rm` here, from another device,
or by an operator — which leaves every sync failing with "not found on the server"
while `aqt init` refuses the directory for still having `.aqt`. It is also the
step before re-tracking a directory against a different resource, account, or server.
`--delete-remote` deletes the resource first, so a failure there leaves the folder
tracked and the command retryable rather than orphaning a resource. A running watch
agent is refused (`aqt agent stop` first), since it would keep syncing a folder whose
control state had just been removed.

## Encrypted Git remotes

`aqt repo create|ls|info|gc|restore|rm` manages private `gitremote` resources. `create`
prints the Git URL (`aqt::<name>`); `--compact-at` sets the chain threshold. `ls`,
`info`, `gc`, `restore`, and `create` support `--json`; `restore` and `rm` use the
normal confirmation flow.
Git itself invokes `git-remote-aqt`, which is a link to `aqt` created by `aqt git
setup` (`--dir` places it elsewhere, `--json` reports what it did) and uses the active
aqt profile/session. See [`git-repositories.md`](git-repositories.md) for the workflow.
