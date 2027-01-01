# Storage

How the outbound spool is laid out on disk, what protects it, and how to
check it with `epistle status`.

## Outbound spool

`data_dir/spool/` holds the outbound queue. Every accepted message is two
files under one id (a UUID v7):

- `spool/new/<id>.eml`: the raw message.
- `spool/new/<id>.json`: the envelope (sender, recipients, per-recipient
  state, last error).

Both are written under `spool/tmp/`, fsynced and renamed into `spool/new/`,
body first and envelope last, so a visible envelope always has a complete
body next to it. `spool/lock` is the `flock(2)` file the delivery worker and
the operator commands take before editing or removing an entry.

## File permissions

Spool files are created at `0600` and directories at `0700`, whatever the
umask: the mode is set when the file is created, not changed afterwards.

At start-up the server retightens a spool written by an older version: the
root, `tmp/`, `new/` and the `.eml`, `.json` and `lock` files directly in
them. It logs how many files it changed. Each path is opened without
following links and changed through the open descriptor, and only paths
owned by the owner of the spool root are touched. If any path cannot be
checked or fixed, the server refuses to start rather than run on a spool
other users may read.

## Certificates another tool renews

The files of `[tls]` can belong to any user, as long as the server can read
them and enter every directory on the way, symlinks included. Grant that with a
group read or an ACL; there is no need to change the owner. The server runs as
`glyndor-epistle` (inside the `mail` container it shows as uid 65532). In a
rootless container only the primary group of that user reaches the files, so an
ACL is the simpler grant.

certbot keeps `live` and `archive` for root alone and writes each new key as
`0600`, so the grant has to be repeated after every renewal. Save this as
`/etc/letsencrypt/renewal-hooks/deploy/epistle`, with your certificate name,
make it executable and run it once by hand:

```sh
#!/bin/sh
set -eu
name=mail.example.org
cd /etc/letsencrypt
setfacl -m u:glyndor-epistle:x live archive
setfacl -R -m u:glyndor-epistle:rX "live/$name" "archive/$name"
```

Point `[tls]` at the files under `live`:

```toml
[tls]
cert_file = "/etc/letsencrypt/live/mail.example.org/fullchain.pem"
key_file = "/etc/letsencrypt/live/mail.example.org/privkey.pem"
```

In a container stack, then run `sudo epistle stack update` (`epistle init` does
the same): it mounts `live/<name>` and `archive/<name>` in `mail`, read-only.
Directories of a `[tls]` pair outside the configuration directory and
`data_dir` are added this way. A mount shows `mail` the whole directory, so
keep a certificate in a directory of its own. A directory is added only when it
holds nothing but certificate material: files ending in `.pem`, `.crt`, `.cer`,
`.der`, `.key`, `.csr`, `.p7b`, `.p12` or `.pfx`, a `README`, and `.json`,
`.conf` or `.csr.conf` files named after a configured one; no subdirectory and
no hidden file. Never added: `/etc`, `/home`, `/root`, `/tmp`, `/var`,
`/var/lib`, `/var/tmp`, `/srv` and `/opt` themselves, a user's home directory
(`/home/<user>`), and any directory that holds what the stack already mounts.
`epistle status` names the files left outside. With `[acme]` only `client_ca`
is added, because the pair in service is the issued one.

The server picks a renewed pair up within a minute, with no restart. While it
cannot read or use the new files, the previous pair stays in service, the
reason is written to `<data_dir>/tls-reload.error` and `epistle status` reports
it. `epistle check tls` loads both files and checks that they belong together.

## Account identifier

Every account made through the API or the CLI, every account declared in
`mail.toml` and every account that the SQL or the LDAP directory lists holds an
internal identifier: a UUID version 7 given once and never reused. It is
opaque, it is not a secret or a credential, and nobody is asked for it.
`epistle account show` prints it as `id`, and `GET /api/v1/accounts` lists it
as the optional field `id`. Two things read it: the removal of an account
(see below) and the OAuth tokens the built-in authorization server issues
(see "OAuth tokens and the identifier"). The stores that name an account keep
it beside the name (see "Identifier in the records" and "Records that name an
account"), and the log pseudonym and the satellite folders described below are
its other two uses.

It is kept in three places for an account made through the API or the CLI:

- the `id` field of its row in `accounts.toml`;
- the marker file `accounts/<name>/account.id`, at `0600`, holding the
  identifier and a newline. It is written when the account has a directory,
  which the first delivery of mail makes: creating an account does not make
  its directory, and a mailbox that has never received mail has no marker.
  The start of `serve` writes the marker of a directory that has appeared
  since;
- an entry in `data_dir/account-ids.toml`, the registry, which also holds a
  tombstone (`id`, `name`, `deleted_at`) for every identifier that was retired.
  It is written through a staging file and a rename, at `0600`, under the lock
  of `accounts.toml`.

An account declared in `mail.toml` has only the registry entry.

An identifier counts when the registry names one for the account, the marker
does not name a different one, and `accounts.toml`, when its row has the field,
agrees. A marker that is absent does not retire the identifier as long as the
row carries it. In every other case the account gets a new identifier, the old
ones are retired (never one the registry lists for another account) and the
server logs a warning that names the account by its log pseudonym. The check
runs when `serve` starts and whenever an account is created. Removing an
account retires its identifier, so an account created later with the same name
never inherits it; an older release that removes or recreates an account while
it runs gets the same treatment at the next start. A release that rewrites
`accounts.toml` without the field loses nothing as long as the marker and the
registry agree: they give it back.

When the identifier of an account is replaced, the application passwords, the
masked addresses and the API keys that carry the retired one stop matching the
account and stay invalid. They are not moved to the new identifier on purpose:
an account that was removed and created again under the same name looks the
same as an account whose row lost its field, and moving them would hand the
credentials of the earlier holder to the later one. The account has to get its
credentials again. An account without a mailbox folder has no marker and is
the case this reaches when an older release rewrites `accounts.toml` and the
server is moved forward again.

The registry is written first, then `accounts.toml`, then the marker, so a
failure between them never leaves a copy that the next start reads as a
different account.

A registry that cannot be parsed is not treated as empty, because that would
hand out identifiers that were retired. The server logs the file and starts
anyway, but no account folder is moved and accounts can be neither created nor
removed until the file is restored from a backup or moved aside; the log gives
the command that moves it aside. The log never quotes the file, which holds
account names.

**Keep `account-ids.toml` in every backup.** `epistle backup` takes it with the
rest of the data directory. It is what says which identifier each account holds
and which ones are retired. When it is deleted or replaced by an older copy,
the next start takes an identifier back from the data directory where the link
of the account (or its row in `accounts.toml`) leads to a folder that records
the account's name and was not marked as retired. A retired folder that stays
on disk is marked with a `.retired` file, so it is not given out again. What
the file alone knew, such as retired identifiers with no folder, is lost.

Where an account holds a new identifier and a folder that nothing marks as
retired records its name, that folder may hold its mail. The server does not
take the link away from it and serves nothing through it; the log and
`epistle status` report it. See "Two folders with one name".

#### Two folders with one name

The folder may be of the same person, or of an earlier holder of a name that
was given out again. Nothing in the data directory always tells which, so what
the report offers depends on the folder of the identifier held now:

- While it holds no message, or does not exist, the report gives a command.
  Run it only if both are the same person's account, with `epistle serve`
  stopped, and start the server again. An empty folder of the identifier held
  now is not deleted: it is left beside it with `.new` added to its name.
- Once it holds a message, or its messages cannot be counted, no command is
  offered and a person has to decide. The report gives both paths, with the
  number of messages in each and the time of the newest. `status --json` gives
  the same under `folders`: `recorded` and `held`, each with `path`, `messages`
  and `newest`, and `command_offered`.

To look, stop `epistle serve` and list the `.eml` files under both folders;
`new/` and `cur/` are the inbox. The addresses and dates in the headers of a
few messages usually show whose they are. With encryption at rest the files do
not show this, so go by their dates and by when the name was given out again.

To join them when both are the same person's:

1. Stop `epistle serve` and copy both folders somewhere else first.
2. Copy each message from the recorded folder into the directory of the same
   relative path in the held folder, creating it if it is missing. Copy the
   files that sit beside a message under the same base name with it. Do not
   overwrite any file (`cp -n`), and do not copy `account.id`,
   `.account-name`, `.retired` or the other index and state files at the top of
   the folder or of a mailbox.
3. Move the recorded folder out of `accounts/by-id`, and keep it until the
   account has been checked.
4. Start the server.

When they are different people, move the recorded folder out of
`accounts/by-id`, keep it for whoever it belongs to, and start the server.

JMAP shows the identifier as `accountId` and SCIM shows it as `id`, for an
account that holds one, and both still take the account name as input. The API
guide describes both.

### Accounts of the SQL and LDAP directories

The SQL and LDAP directories belong to their operator, so epistle cannot give
the identifier when the account is created. It gives it the first time a load
of the directory lists the name, and keeps it in `data_dir/account-ids-external.toml`.
That file has the shape of the registry (an entry per live account, under
`[[account]]`, or under `[[holder]]` while the folders are under
`accounts/by-id`, with `source` set to `sql` or `ldap`, and a `[[tombstone]]`
per retired identifier) and its own lock, and it is separate from `account-ids.toml` so
that a release that does not know these sources never has to read them. It is
written, atomically and at `0600`, only when a load changes it.

- The identifier is read back unchanged on every later load and every start.
- A name that a load no longer lists is retired. If the name is listed again,
  it receives a new identifier and does not inherit the old one.
- A name that a static or a dynamic account holds gets no identifier from a
  directory, and a name that both directories list belongs to the SQL one.
- The identifiers a load issued are published to the logs, to `epistle account
  find-log-id` and to the identifier columns of the database only after the file
  holds them. A file that cannot be read or written is logged; the accounts
  already known keep their identifier and a new one has none until a later load
  succeeds. The file is never treated as empty when it cannot be parsed: the
  writer refuses to go on over it, while the readers (the identifier columns of
  the database, `epistle account find-log-id`) log it and go on without the
  accounts of the external directories.
- A load that succeeds but lists no account retires every identifier of that
  directory, so the records that carry one stop matching the accounts that
  return. The exception is a load that comes back short: when a directory was
  known by at least 4 live names and the load lists fewer than half of them,
  nothing is retired and the file keeps those identifiers, because a directory
  that answers halfway would otherwise invalidate the application and masked
  passwords that carry them. The names the load does list are still assigned,
  and a warning with the two counts and the directory (never an account name) is
  logged. A directory known by 3 names or fewer is not held back, because a
  partial answer cannot be told from a real removal there, and the credentials of
  an account retired that way stay invalid until they are issued again.
- The directories do not report that a row was removed and created again
  between two loads, or while the server was stopped: such an account keeps its
  identifier.

### Account folders under the identifier

The folder of an account that holds an identifier is
`accounts/by-id/<identifier>`, and `accounts/<name>` is a relative link to it,
so the folder does not depend on the name. `serve` moves the folders when it
starts, before it serves anything: one rename for each account, under the
admission lock of the account. The file `.account-name` inside a moved folder
holds the name it is linked from. It is written before the rename, so a start
that was stopped half way is finished by the next one. A folder made during a
running server, for an account that had none, keeps the name until the next
start. No other link at an account name is followed. Removing an account removes
its folder and its link. A symbolic link in place of `accounts/by-id` is
refused.

A missing link is made only when the account that holds the recorded name has
the identifier the folder is called by, so a name that was removed and given
again never reaches the former holder's mail. `serve` takes the identifiers of
its accounts, the ones it moves folders by; `restore` and `stack rollback` take
those the data directory records. Any other folder stays where it is, the log
names it, and it counts as data of its name: `account add` refuses the name,
`doctor` names it when no account holds the name, and `account purge-trace`
removes it. Removing an account leaves a folder of another identifier where it
is. A link found at the name of an account that leads to another identifier is
removed at start, and its folder stays.
A folder with no `.account-name` cannot be told to belong to any account and is
only logged.

A real directory found at `accounts/<name>` while the account already has its
folder was made while the link was missing. It is renamed whole to
`accounts/by-id/<identifier>.aside-<uuid>`, and its messages are then delivered
again into the same mailboxes of the account, where they get new UIDs; its
mailbox state is not carried over. A start that stops half way goes on at the
next one, and no message arrives twice. The set aside folder is removed once
only mailbox state is left in it. Otherwise it is kept and the log names it:
`export`, `verify`, the usage counts and `rekey` do not read it, while removing
the account or purging its name removes it.

Folders are moved and linked only while the starting server has the data
directory to itself. It takes it for that alone, and only when there is
something to move or link: the rest of the time commands and other servers run
beside it. When another process holds it, the start moves nothing, logs it and
serves the folders as they are; the next start tries again.

The mark `accounts/by-id/.by-id` tells that directory apart from the folder of
an account. `by-id` cannot be given to a new account. Where an account already
has that exact name, or `accounts/by-id` holds data of its own, nothing moves and
every folder stays under its name.
An account that already has the name in another case, such as `By-Id`, moves
like any other where the file system tells case apart. Where it does not, both
spellings are one directory: that account keeps its folder and nothing moves.

A backup holds the folders and no links; `restore` makes the links again, and
so does the next start. Restoring an archive made before the folders moved puts
the folders back under the names first. Once folders have moved, `restore`
needs the server stopped, also with `--force`. An archive that holds a folder
under `accounts/by-id` without the mark or the folder's `.account-name` is
refused, because nothing would link its mail to an account.

`epistle stack rollback` renames the folders back to `accounts/<name>`, with
`mail` stopped, before it puts the older binary in place. A manual downgrade
without that step leaves a release that refuses the links, and so cannot read
or deliver into the moved mailboxes; no mail is lost, and starting the newer
release again or running the rollback restores access.

While the folders are under `accounts/by-id`, the registry files
(`account-ids.toml`, and `account-ids-external.toml` if it exists) are written
in a form that release 0.19.2 and earlier refuse to parse: the accounts are
listed under `[[holder]]`, and `account` is a note, not a list. Such a release
starts, says that it cannot assign account identifiers, serves no moved
mailbox and changes none of them. Do not remove `account-ids.toml` in that
state, although the message of that release offers it: removing it gives every
account a new identifier when the newer release starts again. Run
`epistle stack rollback` to put the folders back and the files in the form
that release reads.

### Identifier in the records

Four stores that name an account also keep its identifier, in an optional
`account_id` field written beside the name. The name stays the key and every
read still goes through it, so an installation with existing data keeps working
and a release that predates the field reads the same files: none of these
formats rejects unknown fields, and a record of an account with no identifier
is written exactly as before.

- The spool envelope (`spool/new/<id>.json`): `account_id` next to `account`.
- A held submission of undo send (`undo/pending/`, `undo/inflight/`,
  `undo/handed/`): `account_id`
  next to `account` in the metadata. The record of a released submission
  (`undo/released/<epoch>-<id>.done`) holds the name only, as it always did; the
  identifier is in a file beside it, `<epoch>-<id>.id`, which a release that
  predates it does not read and leaves alone. Both go when the record is
  forgotten after a day.
- The delivery log (`deliverylog/<day>.jsonl`): `account_id` on the line of a
  record that names an account. Readers that only show the record parse it as
  before and ignore the key; `GET /api/v1/deliveries` reads it to decide whom
  a record is handed to.
- The vacation setting (`accounts/<name>/.vacation.json`): `account_id` beside
  the setting.

The identifier written is the one the running server holds for the account at
that moment, except where a record continues something written earlier: a
delivery record, and the queue entry of a submission released from undo send,
carry the identifier of the entry or hold they come from, which the account may
no longer hold. A command-line run, which does not publish identifiers, and an
account that has none yet write no field.

Where a name read back could hand a record to a later account of the same name,
the identifiers are compared: a held submission cannot be cancelled by an
account whose identifier differs from the one stored (nor learn that it was
released), removing an account only discards or counts the queue entries and
held submissions of the identifier it held, a restricted key of
`GET /api/v1/deliveries` does not see the records of an earlier account of the
name, and a vacation setting
written for another identifier is not read (the disabled default applies, and
the file stays). When either side has no identifier the name alone decides, as
it did before. The operator can still cancel any held submission.

The directories that are named after a digest of the account name
(`correspondents/<digest>` and `suppression/accounts/<digest>`), the per-sender
reply markers under `accounts/<name>/.vacation/`, the signed evidence records
and `class-bindings.json` (which refuses unknown fields) are not covered by this
field.

### Identifier in the retention rules

The rules of the evidence policy that name an account also keep its identifier,
in an optional `account_id` field written beside the name. The name stays the
key and every read still goes through it, so an installation with existing data
keeps working and a release that predates the field reads the same file: it does
not know the field and ignores it, and a rule of an account with no identifier
is written exactly as before.

Where a name read back could hand a rule to a later account of the same name,
the identifiers are compared: a rule written for the account that held the name
before does not apply to the account that holds it now, and the removal of an
account drops the rules that apply to it and leaves the rules of another account
of the same name, which are not its rules to drop. When either side has no
identifier the name alone decides, as it did before. A rule of an account that
has no identifier, or that was written before the field existed, keeps applying
by name until the pass that fills the old records gives it the identifier the
account holds now.

A rule written by `epistle evidence policy set` has no identifier: the command
works on the policy alone and does not read the directory of the accounts. The
pass that fills the old records gives it one at the next start of the server.

### Identifier in the blob partition

Each account's uploaded blobs live in their own partition, and the partition
records the identifier of the account it belongs to in a marker file inside it:
`blobs/accounts/<name>/account.id`, holding the identifier and a newline. The
directory is named after the account and stays it, so no blob moves and no file
under the data directory changes shape. With `[storage.blobs]` set to S3 the
marker is an object of the partition, `accounts/<name>/account.id`, beside the
blobs.

The partition belongs to the account that holds the name now:

- a partition that records no identifier belongs to whoever holds the name, as
  it did before: a partition written before the marker existed is not claimed
  until an account that has an identifier writes into it;
- a partition that records the identifier of the account is that account's: it
  is read and written by it;
- a partition that records another identifier holds the blobs of another
  account: it is not read, nothing is written into it, and the removal of the
  account that holds the name leaves it as it is.

The name of the account is still what the partition is named after, and the
`.owner` sidecar of each blob still names the account: the marker tells the two
apart where the name alone cannot.

### Records that name an account

Masked addresses (`masked.json`), app passwords (`app_passwords.toml`) and API
keys bound to an account (`api_keys.toml`) are still looked up by account name.
Each new record also stores the identifier the account holds at that moment, in
an optional field written next to the name: `owner_id` for a masked address,
`account_id` for an app password and for an API key. The field is left out when
the account has no identifier yet, and for every record made before the field
existed.
None of the three files rejects unknown fields, so a release that does not know
the field reads the file unchanged; if that release rewrites the file, the
field is dropped and the records are read by name, as before. A value that is
not an identifier reads as no identifier.

When the identifier of a record and the identifier the account holds under that
name today are both present and differ, the name has gone to another account:
the masked address does not resolve, the app password does not authenticate and
the API key is refused, as for an account that does not exist. A record or an
account without an identifier is read by name, as before.

### Records made before the identifier

When `serve` starts, after the SQL and LDAP directories are loaded, one pass
gives the records that have no identifier the one their account holds at that
moment. It covers the app passwords, the API keys bound to an account, the
masked addresses, the retention rules of the evidence policy, the envelopes of
the queue, the vacation settings and the delivery log. The app passwords, the
API keys, the masked addresses and the retention rules are filled before the
server starts to read them; the queue, the vacation settings and the delivery
log are filled in the background. Each store is filled apart from the others and
in its own atomic write: the whole file is replaced under its lock, or for the
queue one envelope at a time.

- A record that already holds an identifier is never rewritten, and an account
  that has no identifier gives none. The pass issues no identifier of its own.
- A store with nothing to fill is not written, so a start after the first
  changes nothing.
- A store that cannot be read or written stops its own pass and is logged
  without account names; the other stores go on, and the stopped one runs again
  at the next start.
- A name that was reused before this pass runs hands its old records to the
  account that holds the name now: the pass cannot tell who wrote a record that
  carries no identifier.
- The delivery log is append-only history, so only the files of days before
  today are rewritten, a file over 128 MiB is left as it is, and a line that
  cannot be parsed is copied as it is. A line that is filled is written again,
  with its keys in the order the JSON writer gives them.
- Held submissions of undo send, the per-account folders named by a digest, the
  signed evidence records and the evidence class bindings are not filled: they
  hold no identifier to fill, or cannot take one without breaking an older
  release.
- The blob partitions are not filled either: a partition that records no
  identifier belongs to whoever holds the name, and the first write of an
  account that has one claims it.

### Identifier in the satellite folders

The correspondent store (`correspondents/<sha256(account)>/`) and the
per-account suppression lists (`suppression/accounts/<sha256(account)>/`) are
still named by the digest of the account name, and are still read by name. Each
folder has a file beside it, outside it, named like the folder with
`.account-id` appended (`correspondents/<sha256>.account-id`), holding the
identifier of the account the folder was made for. It is written at `0600`,
through a staging file and a rename, the first time an account that has an
identifier writes to a folder that is still empty. Because it is not inside the
folder, it is not counted toward the daily new-recipient cap and is not listed
as a suppressed address.

A folder whose tag names an identifier other than the one the account holds
now belongs to a previous owner of the name, for example a directory put back
from a copy. It is not inherited. The next write for the account, and the
removal of the account, move the folder and its tag to `correspondents/orphans/`
or `suppression/orphans/` (named `<digest>-<random id>`), and the account starts
with an empty folder. They are kept for the operator to inspect or delete. The
`orphans` folder is made under the data directory and a link in its place that
leads out of it is refused: the write fails and the folder stays where it was.
Reads, the daily-cap count and the dry run of the cap (`preview`) never move
anything: a folder that is not the account's is read as empty, so it grants no
trust to a correspondent and blocks no recipient, until a write sets it aside.

What cannot be attributed is left as it is. A folder without a tag that already
holds entries, or an account without an identifier, is read and written by name
as before and is not tagged: nothing tells whose the entries are. A tag that
cannot be read (not an identifier, or not openable) or a registry that cannot
be read is an error: the write stops, the tag is not overwritten and the folder
is not moved, and a read sees an empty folder. The writes to a suppression
folder, the removal of an entry or of the account, the counting of a bounce and
the sweep of expired entries take a lock beside the folder (`<digest>.lock`,
never removed), so that deciding whose a folder is, setting it aside and
writing into the new one are one step. A tag that cannot be read also stops the
removal of the account, and nothing is moved.

The automatic suppression a bounce writes is named by the sender's address, not
by the account. That list belongs to the address: it is not tagged, it is read
whoever holds the account name now, and a change of holder never sets it aside,
so an address that bounced stays suppressed. The bounce counts under
`suppression/pending/` are the account's: they carry the identifier of the
account that submitted the message (the account the envelope names), so a new
owner of the name does not inherit the counts of the previous one. Mail that no
local account submitted has no account, and its counts are not tagged.

The identifier of an account is read from the registry and kept in memory while
the file keeps the same inode, size and modification time, so a write does not
read and parse the whole registry. Removing the account deletes its own folder
and its tag.

A release that does not know the tag ignores it: it lists and counts only the
contents of each folder, and the tag is a file next to the folders.

## Tenant identifier

Every named `[[tenant]]` holds an internal identifier: a UUID version 7 that the
server gives to the name the first time `serve` starts with it, and never
changes. It is opaque, it is not a secret or a credential, and nobody is asked
for it. The aggregate storage cap, the submission limiter and the suppression
list of a tenant are kept by it, so reordering the `[[tenant]]` blocks changes
nothing about who is charged for what.

It lives in `data_dir/tenant-ids.toml`, not in `mail.toml`. The file has one
`[[tenant]]` row per tenant (`id`, `name`, `created_at`) and one `[[tombstone]]`
row (`id`, `name`, `deleted_at`) for every identifier that was retired. It is
written through a staging file and a rename, at `0600`, under the lock file
`.tenant-ids.lock`, and only when something changed.

- A name the file lists keeps its identifier, wherever its block sits in
  `mail.toml`.
- A name it does not list gets a new identifier.
- A tenant that is no longer in `mail.toml` is retired: its row becomes a
  tombstone, and the identifier is never given again. A tenant that comes back
  under the same name gets a new identifier.
- `epistle storage tenant-ids rename OLD NEW` gives the row of `OLD` the name
  `NEW` and keeps the identifier. Without it, a new name is a new tenant.
- A tenant without a `name` is not written down. It has an identifier made from
  its position in the file for one run, for the limits that live in memory.

A file that cannot be parsed is not treated as empty, because that would hand
out new identifiers and move every suppression list to `orphans/`. The server
logs the problem and does not start until the file is repaired. Removing the
file gives every tenant a new identifier at the next start and moves every list
to `orphans/`. The error does not quote the file, which holds tenant names.

### Suppression lists of tenants

The suppression list of a tenant is kept under
`suppression/tenants/<identifier>/`, one marker file per address. The file
`suppression/tenants/map` holds one `domain<TAB>identifier` line per domain of a
named tenant, and is rewritten whenever the server starts: a domain that left a
tenant stops reaching that tenant's list at once.

When a tenant leaves `mail.toml`, or is renamed without the command above, its
folder is moved to `suppression/tenants/orphans/<identifier>` (with a numeric
suffix when that name is taken). Nothing is deleted, and the folder can be
removed by hand.

A release before the identifiers kept the list under
`suppression/tenants/<SHA-256 of the lower-case name>/`, with `map` naming the
tenant instead. The first start of this release moves that folder to the
identifier's, when the identifier's folder does not exist yet, and writes the
new `map`. When both folders exist, the entries the identifier's folder lacks
are written into it; for an address held by both, the entry that blocks longer
stays, and one added by hand beats an automatic one. The old folder then goes to
`orphans/` under its old name. A marker that holds no entry (empty, cut short
or not text) does not stop the start: it is logged by its file name and stays in
the old folder, which goes to `orphans/` for the operator. A marker that cannot
be read for another reason (permissions, disk) or written stops the start with
an error and leaves both folders as they were, so the start can be repeated
once it is repaired; no entry is dropped. A folder that no tenant
claims goes to `orphans/` under its old name. Two names that differ only in
case shared one such folder; the config now refuses such names.

`epistle stack rollback` puts the lists back in that layout before it puts the
older binary in place, with `mail` stopped: each folder named by identifier
moves to the digest of the tenant's current name (joined to it when it exists),
and `map` is rewritten as `domain<TAB>lower-case name`. If that fails, the
rollback stops and the binary is not changed. It also stops, before it moves
any folder or touches `map`, when `map` names an identifier the registry does
not hold: the domain would otherwise leave its tenant's scope and the older
release would let mail through to the addresses that tenant blocks. It can be
run again, and the
first start of this release moves the folders back to their identifiers. A
release that does not know the identifiers and starts on the new layout without
this step moves the folders named by identifier to `orphans/`, which is a move,
not a delete.

The check never takes a failure for "not suppressed". Only a missing marker or a
missing `map` means that. A marker or a map that cannot be read, or a marker
that holds no entry, stops the check: the queue leaves the message for the next
pass and contacts nobody, and a marketing submission is refused as temporary
(`451` on SMTP, `503 unavailable` on the REST API, `serverFail` on JMAP).
Markers are written whole in one rename, so a reader never sees one half
written.

### What removing an account deletes

Removing an account (`epistle account remove`, `DELETE /api/v1/accounts/{name}`
and SCIM `DELETE /Users/{id}` all run the same removal) deletes everything the
account owns, so that an account created later with the same name inherits
none of it:

- its mailbox directory, with the Sieve scripts, vacation state, ACLs, DAV
  data and the [threads](configuration.md#threads) of its mail (`.threads`,
  `.thread_keys`, `.threads_pending` and their locks, the grouping in `.threads`
  staying in the clear) inside it;
- its blobs, in its partition of `blobs/accounts/` and in the shared pool older
  versions wrote (flat and sharded, with their `.type` and `.owner` sidecars)
  for those whose `.owner` names it, and, with `[storage.blobs]` set to S3, the
  objects of its partition and the shared keys it owns in the bucket. A store
  that cannot be listed, read or deleted from stops the removal; the walk of
  the bucket is bounded by the limits of the backend, so a bucket past them
  stops it too. A partition that records another identifier holds the blobs of
  another account and is left as it is;
- its masked addresses, app passwords and the API keys bound to it;
- its per-account suppression list and correspondent markers;
- the mail it queued and the mail it holds back by undo send, as the queue
  policy says;
- its ban rows and Bayesian rows, when a database is configured;
- its class binding in `class-bindings.json`;
- the refresh tokens granted to it in `oauth_refresh.json`, found both by its
  name and by its identifier (see below), and the retention rules written for
  it alone in `evidence/policy.json` (the rules of its tenant and of the server
  stay, and so do the rules of another account of the same name);
- its JMAP push subscriptions, kept in memory under its name and identifier;
- last, its row in `accounts.toml`, whose identifier is retired with a
  tombstone in the same write.

Before anything is deleted the removal reads the refresh tokens and the
identifiers beside them, the evidence policy and the class bindings: one that
cannot be understood stops it with all the account's data in place. The
reservation of the account stays, and running the removal again, once the file
is repaired, takes it over.

The list is written by hand in `src/directory_store/removal/`. A test there
reads the source of the server, finds the data files its literals name and
fails for one that is neither listed as cleared by the removal nor declared to
hold nothing that belongs to one account, so a store named in a literal cannot
be added and left out. It does not see a file named by a computed string, nor a
directory or memory; for the stores it lists as cleared, each names a test that
seeds the account's records and another account's, removes the account and
looks at both. What stays on purpose: the signed evidence records and the
delivery log (history that cannot be rewritten), the retired identifier in
`account-ids.toml`, aliases the operator wrote that name the account, and the
warm-up history's daily list of accounts with bad replies.

The evidence policy is changed under a lock of its own, `.policy.json.lock`
next to `policy.json`, which `epistle evidence policy set` and the removal both
hold from the read to the write (and the command until the change is recorded
in the chain), so a removal and a change made at once both stay. The server
looks at `policy.json` each time it decides the retention of a message and
reads it again when it is not the file it read, so a rule removed with its
account stops applying at once; when the file cannot be read the rules of single
accounts stop applying and those of the server and the tenants stay, and the
failure shows in `epistle status`.

### OAuth tokens and the identifier

A token of the built-in authorization server is the token of the account that
held its identifier when it was issued, and no other with the same name:

- the access token names the identifier in its `aid` claim. The API (JMAP) and
  the OAUTHBEARER and XOAUTH2 mechanisms of IMAP and SMTP refuse a token whose
  `aid` is not the identifier the account with that name holds now. An account
  that holds an identifier refuses a token that names none, so the tokens issued
  before the identifiers existed stop working when the first start that gives
  the accounts identifiers has run (a client signs in again, or refreshes: a
  refresh family begun before is bound to the account at its first refresh).
  An account of an external directory (SQL, LDAP) holds no identifier, and its
  tokens carry none;
- an authorization code and an approved device grant keep the identifier of
  the account that authorized them, and redeeming one after the account was
  removed, or when a removal of it is pending, is `invalid_grant` and begins no
  family. A grant and a refresh hold `accounts.toml` still from the check of the
  account to the end of the token, so a removal cannot reserve the account in
  between, and the token is signed with the identifier that was checked, not
  one looked up again by name;
- each refresh family keeps the identifier of its account in
  `oauth_refresh_ids.json` next to `oauth_refresh.json`: a map from family to
  identifier, at `0600`. The file is a sibling and not a field of the records
  because the records of `oauth_refresh.json` refuse fields they do not know.
  A refresh with a family begun with another identifier ends the family.
- the same file keeps, for each family, the access tokens it gave that have
  not expired yet, as the SHA-256 of each token's identifier and its expiry
  (at most 64 live per family: a refresh that would make a 65th is refused, so
  none is dropped). Revoking the family, or one of its refresh tokens, and
  ending it by reuse, by its account being disabled, locked, removed or changed
  (password or second factor), writes those into `oauth_revocations.json` in
  the same step that deletes the family, so the access tokens it keeps stop at
  once. A family ended by the cap on families writes nothing, and its access
  tokens stay valid until they expire. If the revocations cannot be written the
  family is kept, and the step is tried again. Access
  tokens given before this version have no entry, so revoking their family does
  not end them before they expire. Each rotation rewrites the whole of
  `oauth_refresh_ids.json`, and every change of the store reads it whole first;
  each entry is about 105 bytes, so a family at the bound adds about 6.7 KB to
  every rotation of any family. A client that refreshes when its access token
  expires keeps about one entry per family. This is a cost in time and disk
  writes, not in correctness.

The effect is a new session for every OAuth client of the server at the first
start of this version, and not only for the ones that change account.

The two files are written one after the other under the lock of
`oauth_refresh.json`, each atomically, in an order a failure cannot hurt: first
the identifiers a step adds, then the store, then the removal of the
identifiers of families that are gone. A failure between the writes leaves, at
worst, an identifier whose family does not exist, which the next step drops;
no failure removes the identifier of a family that is still stored.

A release older than this one reads `oauth_refresh.json` as it always did and
ignores `oauth_refresh_ids.json`; it also ignores the `aid` claim of an access
token, because it reads only the claims it knows. Going back to it needs no
step on these files. While it runs, tokens and families are judged by the name
alone, and the families it begins have no entry; this release binds such a
family to the account that holds it at the family's next refresh. The entries
it leaves behind for families that ended are dropped the next time this release
changes the store.

### Records that carry the identifier beside the name

Some records are keyed by the account name. Each now also keeps the identifier
the account held when the record was written, next to the name and never in
place of it. Reads still go by name; the identifier is compared only where a
read could otherwise hand a former owner's data to a new account of the same
name. An account with no identifier writes none, and a record that has none is
read as it always was.

- The evidence log: an acceptance record carries `account_id` after `account`.
  The field is omitted when the account has no identifier. Records already
  written are not changed. A reader that does not know the field does not skip
  it: it drops the field, writes the record without it, and finds the line it
  wrote different from the line on disk, so it declares the record malformed
  and the chain broken at that record. A release older than this one therefore
  cannot read a chain that holds one, and the transactional mail that chain
  covers cannot go on. `epistle stack rollback` refuses to go back to such a
  release while the chain holds one of these records: it stops before it stops
  a service, prepares a file or puts a binary in place, and the operator has
  to keep this release or wait for one that reads the record.
- Class bindings: `class-bindings.json` refuses fields it does not know, so the
  identifiers live in `class-binding-ids.json` (`0600`), a map from account name
  to identifier. A binding whose recorded identifier differs from the one the
  server knows for the name is not read, so a new account of that name does not
  take the class of the old one. A missing, malformed or unreadable identifiers
  file means every binding is read by name.
- Folder roles: `accounts/<name>/.roles` gains an `account-id<TAB><identifier>`
  line. Its key is not a role, so a release that does not know it skips the
  line. A file whose line differs from the identifier in the account's
  `account.id` records nothing; the next change starts a new file.
- IMAP ACLs: `.acl.account-id` beside each `.acl` holds the identifier and a
  newline. It is a separate file because a release that does not know it would
  read an extra line of `.acl` as an entry. An ACL whose identifier differs from
  the one in `account.id` grants nothing; the next change replaces it.

The daily evidence quota is not stored: it is rebuilt from the day's records
and has no file to carry an identifier.

## Envelope encryption

With `encrypt_at_rest = true` the envelope is sealed like the body, with
ChaCha20-Poly1305 under the same key and a fresh random nonce on every
write, and with the message id as associated data:

```
MAGIC ‖ nonce(12) ‖ ciphertext ‖ tag(16)
```

- An envelope copied over another message's envelope fails to decrypt.
- A changed or truncated envelope fails to decrypt.
- A sealed envelope read with no key loaded fails with "encrypted message but
  no decryption key loaded".

An envelope that fails is never delivered with defaults and never deleted:
it stays in `spool/new/`, the worker logs it on every pass and skips it, and
`epistle status` counts it as unreadable.

### Upgrading from 0.12.0

Envelopes written before encryption are plaintext. They are read as they
are, rewritten sealed on the next read (atomically, through `tmp/`), and
the first edit (an attempt, a hold) writes them sealed too. Bodies written
before encryption stay plaintext until the message leaves the queue.

Turning `encrypt_at_rest` off with the key still configured keeps reading
sealed envelopes; new writes are plaintext.

### Limits

- Encryption protects a stolen disk or backup. Anyone who can write to the
  spool can still put a plaintext envelope in place of a sealed one, since
  plaintext is accepted for the upgrade, and can swap two bodies, since a
  body is not bound to its id.
- 0.12.0 cannot read sealed envelopes. After a downgrade those messages stay
  queued and skipped until the newer version runs again; nothing is
  deleted.

## Mailbox sidecars

A message in an IMAP mailbox keeps its state in files beside its `.eml`:
`<id>.flags`, `<id>.uid`, `<id>.modseq` and `<id>.zone`. The mailbox keeps the
counters `.uidnext` and `.modseqctr`, and the locks `.uid_lock` and
`.modseq_lock`.

- **Synced before the rename.** A flags sidecar is written under a staging
  name, its content is synced, and only then is it renamed to its final name.
  A sidecar renamed without a sync could be left empty by a power cut, and an
  empty flags sidecar reads as a message without flags. The message stays in
  the mailbox, and an empty or cut flags sidecar is logged once per message;
  the messages remembered as logged are kept up to 4096.
- **One sync per command.** A command that writes many sidecars or stamps
  syncs the mailbox once, after its last write, and before it reports success.
  On Linux that is one `syncfs` of the filesystem. Elsewhere the content of
  each staged file is synced before its rename, and the directory is synced
  once, except for the flags of a batch STORE, whose directory is not synced
  there. APPEND, COPY, MOVE, delivery and the UID assignment of a scan work this
  way. A STORE that names more than 16 messages stages every flags sidecar first
  and syncs the mailbox once; a STORE of 16 messages or fewer syncs each sidecar.
- **A mod-sequence for every new message.** Each path that adds a message to a
  mailbox gives it the next mod-sequence of that mailbox, under the mailbox's
  mod-sequence lock that the rename into place runs under: APPEND, delivery,
  COPY and MOVE, JMAP import and create, and the restore from the archive. Two
  new messages of one mailbox become visible in the order of their
  mod-sequences, so a client that asks `CHANGEDSINCE` sees both. A message
  stored before this change has no `.modseq` file and reads as mod-sequence 1,
  as it did before.
- **Failed UID writes are errors.** When the UID sidecar of a message, or the
  counter, cannot be written, the scan that assigns it fails and no UID is
  announced for that message. The next scan continues after the largest UID the
  sidecars hold, so no UID is handed out twice. While the write keeps failing,
  SELECT and STATUS on that mailbox fail, because the scan that opens it cannot
  finish. APPEND still stores the message, and its reply has no APPENDUID code
  when the mailbox cannot be opened. The messages themselves stay on disk.
- **A STORE that fails after its stamps.** In a batch the mod-sequence of each
  message is stamped before the flags are committed. When the commit fails the
  STORE answers `NO [SERVERBUG]`, and the stamped messages keep the new
  mod-sequence with their old flags. That only makes a client fetch them again.
- **Staged leftovers.** A flags sidecar staged by a command that stopped before
  its rename is removed when a later batch STORE opens on the mailbox, once it
  is more than an hour old.
- **Upgrade.** Nothing is converted. A mailbox written by an earlier version
  reads as before until its first change. Its metadata index stays valid until
  the first new message advances the mailbox counter.

## Full-text search index

With `[search] index = true`, each account has an index under
`<account>/.search-index/`: numbered segment files of records, one per message,
each a Bloom filter of the message's folded trigrams (accents and case folded,
no language list). IMAP `SEARCH` uses it to choose which messages to read, then
checks each of them as it does without an index, so the answer is the same. It is
a derived cache: deleting it is safe, and a rebuild writes it again from the
mail. When it is missing, behind or damaged, the search reads the messages.

- Encryption: when encryption at rest is on, the records are sealed with the key
  the account's writes use (its tenant key for a tenant account, the server key
  otherwise). The segment header names that key, and each record is bound to the
  account's stable identifier. A key that changed or is missing, or a copy to
  another account, makes the index unusable: it is discarded and rebuilt. When
  encryption is off, the index is plain, as the mail is.
- Removal: removing a message by any protocol, a retention sweep or a folder
  delete queues a tombstone. While the server runs, the words of a deleted message
  stay in a segment for at most 30 minutes after the background pass records the
  deletion, then compaction rewrites that segment. A moved or copied message gets
  a new id: the old one is tombstoned, and the new one is read by the search
  itself until a rebuild covers it. Removing an account removes its folder, index
  included, and a batch being indexed meanwhile writes nothing.
- Turning it off: `epistle search off ACCOUNT` removes what was built for the
  account. After `[search] index = false`, the server removes every account's
  index when it next starts, keeping the `disabled` markers.
- Coverage: a `manifest` file names the generation of the index and the segments
  it holds. A missing, short or foreign segment sends the search to the messages
  and asks for a rebuild, and a message no segment holds a record of is read by
  the search.
- Backup: `epistle backup` leaves the index out, except the marker that keeps it
  off for an account. After a restore it is built again. Quota counts messages
  only.
- Concurrency: publishing a segment or a marker, compacting and discarding take a
  lock file in the index folder, across processes; the queue of messages waiting
  to be indexed has its own.
- Key changes: a storage key replacement and the move to tenant keys do not
  re-seal the index; they discard it, and the background pass rebuilds it under
  the key in force.
- Format: the segment header names a format version. An index of another version
  does not open and is rebuilt.

### Cost

Cost with `[search] index = true`:

- Storage: about 1.3 KB per message at typical size (a filter sized to the
  message's distinct trigrams, 10 bits each, with framing and encryption), so
  about 260 MB for 200,000 messages. Short messages take at least 64 bytes of
  filter.
- Writes: one fsync per batch of indexed messages; delivery and APPEND only add
  an id to a queue on disk and do not wait for indexing.
- Search: a term of three or more characters reads every segment of the account
  (newest first), checks each filter, then reads only the candidates. The cost is
  proportional to the index size, not the mailbox size; it has not been measured
  on a large mailbox yet.
- Memory: one segment is held at a time; a search keeps the ids it has seen.

A term under three characters, a `NOT`, or an `OR` with a side the index does not
answer is answered by reading the messages, as without an index.

A SEARCH spends at most five seconds in the index, whatever its number of terms;
the terms left after that are answered by reading the messages. While a rebuild
has many messages left (about 10,000), searches read the messages.

An account that would exceed 200 segments is too large for the index: its index
is removed and its searches read the messages. `epistle search status` and
`epistle status` show it; `epistle search rebuild ACCOUNT` tries again.

## `epistle status`

The `spool` area reports whether `encrypt_at_rest` is on and how many spool
paths are looser than owner-only:

```
spool   ok    sealed: yes, loose: 0
```

It only reads: it never changes a mode and never creates the spool. A
non-zero `loose` count is a warning. The `queue` area reads the envelopes
with the configured key and counts the ones it cannot read.

## Envelope versions

Every encrypted file (message bodies, blobs, the spool, TOTP secrets) starts
with one of two magics:

```
version 1:  EPENC1\0 ‖ nonce(12) ‖ ciphertext ‖ tag(16)
version 2:  EPENC2\0 ‖ key id(16) ‖ nonce(12) ‖ ciphertext ‖ tag(16)
```

Version 1 is sealed with the raw server key and names no key; a reader tries
the current server key and then each key in `retired_key_files`, and the tag
decides. Version 2 is what a tenant key writes. The key id is HKDF-SHA256 of
the key under a fixed label, so it names the key without revealing it, and the
cipher key is expanded from the same key under a different label. The header
is part of the associated data, so a header moved onto another file fails to
decrypt. A version 2 file whose key is not loaded fails with the key id in the
message and is never served as plaintext.

The server writes version 1 for everything on the server key, so a downgrade
keeps reading it. Only mail and blobs under a tenant key are version 2, and
`epistle storage tenant-keys migrate --rollback` turns them back into version 1
before a downgrade.

## PostgreSQL account identifiers

Migration `migrations/0010_account_ids.sql` adds nullable UUID `account_id` columns and
non-unique indexes to the Bayes, authentication failure, ban and known-network
tables. Names, ban subjects and primary keys remain unchanged; `directory_account`
is not modified. New writes include the id when the local account registry knows
it. Shared Bayes scopes and accounts without a known id retain NULL.

When `serve` starts with a database, it fills missing ids from the live local
registry in committed batches of at most 1000 rows. Progress logs contain only
batch and row counters. Stopping and restarting resumes from remaining NULLs;
existing ids are preserved. The pass runs before listeners start, and a backfill
error stops startup. No separate operator command is required.
