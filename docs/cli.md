# CLI reference

All administration is done through the `epistle` command. Every command that needs
configuration defaults to `/etc/epistle/mail.toml`. Use `--config <FILE>` to
select another file, for example `epistle account list --config /path/to/mail.toml`.
Run `epistle <command> --help` for the exact flags.

## Resources

Commands take the shape `epistle <resource> <action>`. Every command accepts
`--json` and then prints exactly one JSON document on stdout: a list an
array, a show an object. A change prints one object with `result` (`saved`,
`unchanged`, `dry-run`; `queued` for work the running server picks up,
`done` once a stack command finished, `passed` for a test), `action`, the
fields naming what changed (an account, an address, a label, a new secret
shown once) and `reload` when the command waits for the server: `loaded`,
`no-server`, `timed-out`, `restarted`, `restart-failed`, `restart-needed`,
`deferred` (`--no-restart` was given) or `none`. Notes and errors stay on stderr, and so does the output of the
podup run a command starts, so a failure leaves stdout empty. The commands
whose stdout already is the product take no `--json`: `serve`, `local` and
`mta-sts-serve` (they run until stopped), `export` and `backup create` (the mbox
and the archive), `completions`, `report-abuse`, `mobileconfig`,
`autoconfig` and `autodiscover` (the documents themselves); `stack logs`
refuses it. The older flat forms in the table below take `--json` too and
print what the resource form prints.
Exit codes: `0` done, `1` the operation failed (I/O, database), `2` usage
error or not found (unknown name, rejected input, a destructive action
without `--yes`), `3` refused by policy (a static account, a reached limit,
a setting the change needs that is missing, such as `srs_secret` for a
forward). Policy refusals exited `2` before they had their own code.

| Resource | Actions | Older flat form (hidden, still works) |
|---|---|---|
| `account` | `list`, `show`, `add`, `remove`, `purge-trace`, `password`, `enable`, `disable`, `sign-out`, `address add\|remove`, `quota`, `protocols`, `set`, `save-sent`, `allow-from`, `allow-to`, `deny-from`, `deny-to`, `rules clear`, `find-log-id` | `accounts`, `account-add`, `account-remove` |
| `account forward` | `list`, `add`, `remove` | |
| `account catch-all` | `list`, `add`, `remove` | |
| `account 2fa` | `show`, `enroll`, `recovery regenerate`, `disable` | |
| `app-password` | `list`, `create`, `set`, `rotate`, `rename`, `revoke` | `app-passwords`, `app-password-create`, `app-password-revoke` |
| `api-key` | `list`, `create`, `set`, `revoke`, `rotate` | `api-keys`, `api-key-create`, `api-key-revoke` |
| `suppression` | `list`, `show`, `add`, `remove`, `tenant list\|remove`, `export`, `import` | `suppression`, `suppression --remove ADDR` |
| `boot` | the stack would come back after a reboot: fourteen items, below | a restart policy, the network wait, a drop-in, a mount, an image of a disabled service or a service that is down while the boot unit has not failed is not right | linger, the user manager, the boot unit, its file list, Podman's socket, an image of an enabled service, the port floor or a service that is down after the boot unit failed is not right |
| `warmup` | `status`, `plan`, `start`, `enable`, `disable`, `pause`, `resume`, `set`, `reset` | |
| `domain` | `list`, `show`, `add`, `remove`, `set`, `disable`, `enable`, `alias add\|remove`, `import` | |
| `db` | `upgrade`, `status` | |
| `panel` | `admin-id` | |
| `evidence` | `verify`, `export`, `check`, `key show\|rotate`, `policy show\|set`, `timestamp show\|enable\|disable`, `clock accept`, `acknowledge`, `abandon` | |
| `learning` | `status`, `enable`, `disable`, `reset` | |
| `masked`, `ban`, `queue`, `alias`, `limits`, `relay`, `service`, `dkim`, `tls` | see each section below | |

## Shell completion and man pages

The Debian package installs completion for bash, zsh and fish, and a man page
per command: `man epistle`, `man epistle-account`, `man epistle-account-add`.
Both are generated from the binary at package build time, so they match the
installed version. With a binary installed by hand, print the script yourself:

```sh
epistle completions bash > ~/.local/share/bash-completion/completions/epistle
epistle completions zsh > ~/.zfunc/_epistle   # a directory on your $fpath
epistle completions fish > ~/.config/fish/completions/epistle.fish
```

## Common tasks

Every change is validated before it is written, keeps the comments in
`mail.toml`, accepts `--dry-run`, and restarts `mail` only when it has to.

To run several of them in a row without a restart after each, give every one
`--no-restart` (it works before or after the subcommand). The change is
written and the command says it takes effect at the next restart; its `--json`
result carries `"reload": "deferred"`. Then `sudo epistle stack apply` once:
it recreates the services whose definition changed (published ports, the DNS
credential) and restarts `mail`, so the live SMTP and IMAP connections drop
once instead of once per command. Without a compose stack the option changes
nothing: the command already only says the server must be restarted. Commands
that never restart accept the option and ignore it.

| I want to… | Command |
|---|---|
| [Is it working?](#health-epistle-status-epistle-check) | `epistle status`, `epistle check <area>` |
| [Turn IMAP, POP3, 587… on or off](#service-listeners) | `epistle service list\|enable\|disable` |
| [Accounts: add, password, disable, quota, addresses](#accounts) | `epistle account …` |
| [Connect Roundcube webmail](roundcube.md) | IMAP/SMTP configuration and checks |
| [Aliases and mailing lists](#aliases-epistle-alias) | `epistle alias …` |
| [Domains and domain aliases](#domains-epistle-domain) | `epistle domain …` |
| [Masked addresses](#masked-addresses) | `epistle masked …` |
| [Limits: quota, send rate, connections](#server-limits-epistle-limits) | `epistle limits show\|set\|unset` |
| [Bans and the IP allow list](#authentication-bans) | `epistle ban …` |
| [Who changed what](#audit-log-epistle-audit) | `epistle audit list` |
| [Outbound queue: retry, hold, release](#outbound-queue) | `epistle queue …` |
| [IP warm-up for a new sending address](operations/warmup.md) | `epistle warmup …` |
| [Enrol in the sender panels](operations/providers.md) | `epistle check deliverability` |
| [Send a test message and read the delivery result](#deliverability-test-epistle-deliverability-test) | `epistle deliverability test --account NAME --to ADDRESS --yes` |
| [Evidence of sending: verify, export, check](evidence.md) | `epistle evidence …` |
| [Antispam: DNSBL, greylisting, ClamAV](#antispam-epistle-antispam) | `epistle antispam …` |
| [Attachment policy and checking a message](#attachments-epistle-attachments) | `epistle attachments policy\|check` |
| [Relay through a smarthost](#smarthost-relay-epistle-relay) | `epistle relay …` |
| [DNS provider for DKIM and TLSA](#dns-provider-epistle-dns-provider) | `epistle dns provider …` |
| [Webhook and alerts](#webhook-epistle-webhook) | `epistle webhook …`, `epistle alert …` |
| [SRS secret of each domain](#srs-epistle-srs) | `epistle srs show\|split\|rotate` |
| [Every secret and how it is rotated, and rotating them](#secrets-and-credentials-epistle-rotate) | `epistle rotate --all --dry-run`, `epistle rotate --all`, `epistle rotate --accounts-only` |
| [Blob storage (filesystem or S3)](#blob-storage-epistle-storage-blobs) | `epistle storage blobs …` |
| [Listing what the cleanup would remove](#cleanup-epistle-storage-cleanup) | `epistle storage cleanup [--json]` |
| [Renaming a tenant](#tenant-identifiers-epistle-storage-tenant-ids) | `epistle storage tenant-ids rename OLD NEW` |
| [Keys per tenant and key rotation](#tenant-keys-epistle-storage-tenant-keys) | `epistle storage tenant-keys migrate` |
| [Rotate DKIM, renew TLS, rotate an API key](#rotations-epistle-dkim-epistle-tls-epistle-api-key) | `epistle dkim rotate`, `epistle dkim cleanup`, `epistle tls renew`, `epistle api-key rotate` |
| [Containers: up, logs, update](#stack-epistle-stack) | `epistle stack …` |
| [Backup and restore](#backup-and-restore) | `epistle backup`, `epistle restore` |

## Output

Every `epistle` subcommand splits its output into two streams by purpose:

- **stdout** carries command data or listings. The five data commands below
  never carry an ANSI escape sequence there, no matter the terminal, no matter
  `NO_COLOR`, no matter `CLICOLOR_FORCE`; the property is pinned by
  `tests/cli/cli_stdout_clean.rs`. `clap`'s `--help` and `--version` also write to
  stdout and follow the same precedence, so `--help` may colourise its text
  under `CLICOLOR_FORCE=1` or a real terminal.
- **stderr** carries status, warnings, errors and progress, including the
  spinner of the long commands.

On a terminal, `status`, `check`, `probe`, `verify-dns` and the list commands
draw their state as ✔ (green), ⚠ (yellow) or ✘ (red; dimmed for something
switched off), with aligned columns cut with `…` to the window width, and the
long commands (`backup`, `restore`, `export`, `verify`, `verify-dns`, `probe`,
`status`, `check`, `dkim rotate`, `tls renew`) show a spinner on stderr with the
elapsed time, ending in a ✔ or ✘ row with the total. A command missing its
account, alias, domain or key label offers the existing ones to pick from.
Each stream is decided on its own, and nothing of this happens when that stream
is not a terminal (for the pick, stdin and stderr), when `NO_COLOR` is set, when
`TERM=dumb`, when `CLICOLOR=0`, or with `--json`: the output is then the plain
one scripts read, byte for byte, and a missing argument is a usage error with
exit code 2. `CLICOLOR_FORCE` never turns any of this on in a pipe.

Five commands produce binary or quoted data on stdout and would silently break if
an escape sequence or spinner frame were ever written there, so they are pinned by
`tests/cli/cli_stdout_clean.rs`:

| Command | stdout payload |
|---|---|
| `epistle backup` | A gzip-compressed tar of `data_dir` (and a `pg_dump` when configured). The `pg_dump` is taken inside the `db` service with `podup exec -T db pg_dump` when `<data_dir>/compose/compose.yaml` exists, and through the host `pg_dump` otherwise. |
| `epistle backup create [--encrypt-to FILE]` | The same archive as `epistle backup`, encrypted for the recipient in `FILE` or in `[backup] encrypt_to`. |
| `epistle restore [--identity FILE]` | Replay a backup archive (read from stdin) over `data_dir` and, when a database is configured, into the database. Reads the archive from stdin; a configured database that cannot be loaded is a hard error. |
| `epistle export --account N` | An mbox stream (`From MAILER-DAEMON@localhost` separators). |
| `epistle storage-keygen` | A single base64 32-byte at-rest key. |
| `epistle secret seal` | The sealed form of the secret read from stdin. |
| `epistle oauth-keygen --out F` | Write a PKCS#8 ES256 private key plus the matching public point to `F` (mode 0600, an existing file is refused). The private key is never printed. |

## Prompts and `--yes`

Questions and password prompts go to stderr. stdout carries only command
output, so `--json` stays parseable.

**Passwords.** On a terminal, `account add` and `account password` ask for the
password with echo off, then ask again (`Repeat password`); two different
values are refused with `passwords do not match`. The password policy still
applies (12 to 64 printable ASCII characters, not on the breached list) and the
error names the rule that failed. `account password` checks that the account
exists before it asks: an unknown name fails with `no such account: <name>`,
a static one with the hint to edit the config file. `relay add
--password-stdin` and `webhook set --secret-stdin` also read with echo off on
a terminal. Echo comes back when the read ends, Ctrl-C included.

**Destructive commands.** `account remove`, `account purge-trace`, `account 2fa disable`,
`account 2fa recovery regenerate`,
`app-password revoke`, `app-password rotate`, `relay disable`, `api-key revoke`, `archive purge`, `domain remove`, `domain disable`, `domain alias remove`,
`alias remove`, `masked remove`, `queue remove`, `dns publish`, `dns publish --undo`,
`dns lockdown`, `dns lockdown --undo`, `dkim cleanup`, `learning reset`,
`warmup start`, `webhook disable`, `stack rollback`, `evidence acknowledge`,
`evidence abandon`, `evidence key rotate`, `evidence timestamp disable`, `rotate --all`, `rotate --accounts-only`,
`evidence clock accept` and `restore` ask before they
change anything, and the question names what goes: the account with its masked
addresses and app passwords, the API key's scopes, the queued message's sender
and recipient count, the number of archived entries (`Purge all N archived
entries` when `archive purge` has no `--older-than-days`). Only `y` or `yes`
goes ahead; anything else, Enter included, cancels with exit code 2. `restore`
reads the archive on stdin, so it asks on the controlling terminal. A
`--dry-run` asks nothing.

**Scripts.** Without a terminal (stdin or stderr redirected) nothing is asked.
A secret is read as one line from stdin, as before. A destructive command exits
2 with `<command> was not confirmed; re-run with --yes to apply, or answer the
question on a terminal` and changes nothing; pass `--yes` (`-y`) to go ahead.
On `restore`, `--yes` only answers the question: overwriting a non-empty
`data_dir` or running against a live service still needs `--force`.

`backup`'s `warnings` sink (the externally-referenced paths that are not in the
archive) is also stderr, by the same rule.

Colour (the `error:` and `warning:` prefixes, and clap's usage errors) is
decided once, in this order: `NO_COLOR` set and not empty turns it off;
`CLICOLOR_FORCE` set and not `0` turns it on, even in a pipe; `CLICOLOR=0`
turns it off; otherwise the stream must be a terminal and `TERM` not `dumb`.
`CI` and similar variables play no part. clap gets the same answer as epistle,
so a usage error and an `error:` line are always coloured alike; `--help` and
`--version` apply it to stdout, where they print. To force a specific look in
a script:

```sh
# Coloured status, plain stdout data:
epistle backup > backup.tar.gz

# Plain everywhere, for a log file:
NO_COLOR=1 epistle backup > backup.tar.gz
```

`import` keeps a single progress line on stderr (one tick per message) that
gets cleared when it finishes. When stderr is not a terminal, the progress line
is suppressed and the summary is printed once at the end.

## Service listeners

```sh
epistle service list
epistle service list --json
epistle service enable imaps
epistle service disable imap
epistle service set imap --bind 127.0.0.1
epistle service set api --bind 127.0.0.1 --port 8025
epistle service --config /path/to/mail.toml enable submission
```

`list` shows enabled or disabled state, port, and bind address. Enabled rows use
actual configured sockets, including custom ports; disabled rows show the defaults
that `enable` would use. JSON records contain `name`, `enabled`, `port`, and `bind`,
plus `host` on a container stack where the generated map pins one.

Names are `imap` (143), `imaps` (993), `submission` (587), `submissions` (465),
`pop3` (implicit TLS, 995), `managesieve` (4190), `webdav` (8090), `api`
(loopback, 8025), and the three surfaces of the API that can have a listener of
their own: `jmap` (loopback, 8026), `scim` (loopback, 8027) and `oauth`
(loopback, 8028, which needs an `[oauth]` signing key). IMAP and submission TLS
siblings can be toggled independently. Without a `jmap`, `scim` or `oauth`
listener the `api` listener serves that surface, as it always did. Enabling one
takes the surface off `api`, and disabling it turns the surface off instead of
handing it back: the command writes `[api] surfaces` with the others `api`
serves. A client that called port 8025 for JMAP, SCIM or the OAuth grants has to
move to the new port, or a TLS proxy has to send those paths to it.
`smtp` (25) cannot be disabled because inbound mail needs it.

The web panel is such a client: its webmail and its administration share the one
address it is given, the `api` listener's port, so JMAP cannot be moved for it
alone. On a stack that runs the panel, `service disable jmap`, `service enable
jmap` and an `[api] surfaces` list without `jmap` all leave the webmail without
service. `service disable jmap` and `service enable jmap` warn about it, with
`--dry-run` too, and still make the change; a list written by hand gets no
warning. `service disable api` and a `service set api --port` that moves the
port warn too, with `--dry-run` as well: the first leaves the panel without
service, the second until `stack update` renders the new port.

Edits preserve every other configuration value, use init's comment-free TOML
formatting, and validate through the normal loader before atomically replacing
`/etc/epistle/mail.toml` (or `--config`). Existing TLS and API prerequisites must
be valid. New mail listeners inherit SMTP's bind address; the listeners with no
TLS transport of their own (`api`, `webdav`) start on loopback, so enabling one
publishes nothing until `set --bind` opens it.
An already enabled or disabled service reports no change and exits successfully,
and so does `set` asked for the socket the listener already has.

`set NAME [--bind ADDRESS] [--port PORT]` moves a listener that is already
enabled, so `enable` is what adds one. It refuses a port another enabled
listener answers on, a port 0, and an address the parser does not read; a value
of `--port 70000` is a usage error. Enabling the API creates `[api]` if absent, without asking for or generating
a static token. Labelled keys work independently of `token_hash`. API, WebDAV and
plain HTTP autoconfig have no TLS transport, so `set` refuses an address outside
loopback for these listeners, even when mail certificates are configured in
`[tls]`. Keep them behind a TLS reverse proxy on loopback.

Without a container stack the bind in `mail.toml` is the address the server
binds, so `set` writes the requested one there. With
`<data_dir>/compose/compose.yaml` the two sides split: inside the container the
listener binds the unspecified address of the family the operator named
(`0.0.0.0` for IPv4, `::` for IPv6), because a loopback or private address
there is not one the published mapping can reach, and the requested address
becomes the host side of the generated mapping as `ADDRESS:PORT:PORT`. A
container bind that already answers that family is left alone, so the dual-stack
`::` survives a move to an IPv4 host address. `list` then shows that address in
a `HOST` column, `-` where the mapping still answers on every host address. A
wildcard renders as `PORT:PORT` in both families, because that form listens on
both (`ss` on Podman 6.2.0), while `0.0.0.0:PORT:PORT` listens on IPv4 only;
pasta on Podman 5.4.2 refused both explicit forms. A generated mapping
with no explicit address stays `PORT:PORT`, and the
host address one `set` wrote survives a later `enable`, `disable`, `init` rerun
or `stack update`, since every writer of the map reads it back first. If
`compose.override.yaml` already publishes a port for the same service, `set`
leaves it alone and says that the override merges with the generated map. An
override that replaces the list with `!override` and carries the port of that
listener decides where the port is published, so `set` refuses, names the file,
the line and the entry to change, and leaves the configuration and the
generated map alone. That notice is read out of the file
rather than parsed, so it sees the block form, the flow form (`mail: {ports:
[...]}`) and ranges of ports, in block or inline; it does not see a `ports` key
behind an anchor, an alias or a value a template fills in at run time, and a
file it cannot make sense of reports nothing.

The address has to be one of the host's own: a multicast group, `255.255.255.255`
and a link-local IPv6 address are refused before anything is written, both
wildcards are accepted, and an IPv4-mapped address is written as the IPv4
address it names. A listener the container holds on loopback publishes nothing
and is reported as `set` rather than as `published`. A listener with no TLS
transport of its own (`api`, `webdav`, plain `autoconfig`) is published on
`127.0.0.1` when the generated file names no address for it, so a map rebuilt
without the address one `set` wrote, or an `addr` an operator edited by hand,
puts it on loopback rather than on every address of the host.

`set`, `enable` and `disable` validate and stage both files before replacing
either, and a `compose.yaml` that is a symlink is read through the link and then replaced by a regular file: the file behind the link is left as it was, and the link is not followed for the write, so a path that changes between the read and the rename cannot redirect it. Keep the generated file where the command expects it, or put the symlink on the directory instead.
That write needs write access to that directory. A write error restores the
previous files and verifies their contents and permissions. If restoration
fails, the error names a retained recovery copy, which takes its own
`.service-recovery.*` name and is kept for a week instead of the hour a staged
copy is kept. A command killed between its two renames leaves its
staged copies in the directory of the file it was writing, and the next command
under the lock sweeps and names the ones the configuration directory holds; when
the generated map and `mail.toml` describe different ports, which is what that
kill leaves behind and what a port edited by hand also leaves behind, the
command that reconciles them says so before it writes. Service edits, `dns
provider set`, init reruns, stack writers and `db upgrade` share a
configuration-directory lock through the write and reload; the wait has a
deadline and names the command that holds it. The lock file is created `0600`
by the first command that takes it, so it belongs to the service user or to
root; a lock this command owns is put back to `0600`, and one it can only read
is still a lock, so a lock root created at `0644` keeps two commands apart. A
mode that lets other users write it, and a lock file a third user owns, are
refused with the mode it has and the `chmod` that fixes it.

`--dry-run` prints the diff of `mail.toml`, and on a container stack the
`ports:` change that comes with it. With `--json` the result object carries the
same diff and the map as `ports` with its `current` and `wanted` lists, so a
consumer does not read a stack change as an empty one.

When `<data_dir>/compose/compose.yaml` exists, the generated mail port map is
updated and the mail service is restarted through `epistle stack`. The operator
compose override stays untouched. Host installations print that the server must
be restarted. Status messages go to stderr; listings go to stdout. Running under
sudo delegates to the service account, like the other administration commands.

## Health (`epistle status`, `epistle check`)

```sh
epistle status            # one line per area
epistle status --json
epistle check tls         # one area, with its findings
epistle check dns --json
```

`status` runs every check and exits 1 if any area is `fail` (`warn` does not
change the exit code). `check <area>` runs one area and lists what it found.
Nothing sends mail or authenticates, and every network operation gives up
after 5 s. `--config` defaults to `/etc/epistle/mail.toml`.

| Area | `ok` | `warn` | `fail` |
|---|---|---|---|
| `config` | file loads | restart pending: `mail.toml` is newer than the `mail` container's start (needs the compose stack; skipped with a note otherwise); a directory under `<data_dir>/accounts/` with files in it belongs to no account of any origin (`mail.toml`, `accounts.toml`, the SQL directory, LDAP): the finding names it and the command that deletes it, `epistle account purge-trace NAME`; an origin that cannot be read is a warning too, and no directory is named; on a split stack, a certificates configuration that does not name every hosted domain of `domains.toml` (`epistle stack update` writes it again) | does not load |
| `ports` | the same check as `epistle probe`: every enabled listener answers on loopback with its greeting (SMTP `220`, IMAP `* OK`, POP3 `+OK`, ManageSieve `OK`, HTTP status line), and TLS listeners present the configured certificate | no listeners | a listener refuses, is silent, greets wrongly or presents another certificate, or `podup ps` does not list a running `mail` container (during a restart, for example) |
| `tls` | the certificate and key load and belong together, 21 days or more left, hostname in the certificate, the TLSA record (when DNSSEC publishes one) matches it. When the certificate can be read, the last item, `key-exchange`, is always `ok` and says which [key exchange](security.md#what-protects-what) is in force, from the setting and the installed TLS provider; a running server took its own when it started | under 21 days, under 14 days with nothing renewing it (no `[acme]`), the certificates container is down or does not settle (a split stack renews in it), a certificates container the compose file does not name is still running, the TLSA lookup failed, the server refused the `[tls]` files on disk and keeps the previous certificate, a configured `[tls]` file is outside the directories `compose.yaml` mounts in `mail`, or the certificate and key do not belong together and were written less than a minute ago | under 7 days, expired, or hostname not in the certificate; unreadable certificate or key; a key that does not match the certificate; a TLSA record that does not match the certificate in use |
| `dns` | published records match | a lookup was inconclusive, a public address is listed in a DNS blocklist or its blocklist lookup failed (`[own_ip_blocklist]`), or `dkim-rotation.json` is unreadable and the server signs with the last good state in `dkim-rotation.json.bak` | a record is missing, or the published DKIM `p=` is not the public key of the key actually signing (the rotation state in `<data_dir>/dkim-rotation.json` when present, else `[dkim] key_file`) |
| `db` | `[database]` connects and answers `SELECT 1` (or is not configured) | | cannot connect within 5 s |
| `api_keys` | every key has a distant expiry and a narrow reach, and each `scim` key has an associated domain | a key has no expiry, expires within 14 days or has expired, holds every scope (a legacy key), holds `read` or `write` (both management and mail), holds a write scope or `send` with no domain, account or usable `--ip-cidr`, is a `scim` key with no domain, or holds only a scope 0.14.0 had no name for (`ban`, `health`, `key`, `credentials`, `audit:read`), which a rollback to 0.14.0 refuses until a release that names it is back (a key with one half of `read` or `write` is refused there too, and `stack rollback` prepares them all before it puts the old binary back). `key` is new in 0.16.0: 0.15.0 refuses the whole store while any key holds it, so revoke such a key with 0.16.0 before going back (the same holds for a key with `credentials` or `audit:read` and any release without that scope); findings identify the label and scopes. The store has no creation or last-use timestamps | |
| `antivirus` | clamd answers `PING` with `PONG` and reports its signature age (or is not configured) | `VERSION` fails | no `PONG` |
| `antispam` | something is wired in: greylisting, or the `[database]` features (Bayes, reputation, persistent bans, greylist persistence), or the clamd scanner; each feature is listed | no `[database]`: those four features are off and the finding says so; with nothing at all wired in the summary says antispam is off | |
| `queue` | oldest queued message under 4 h | over 4 h | over 24 h |
| `disk` | 10% or more free on the filesystem holding `data_dir` | under 10% | under 5%, or under 25 MiB free (SMTP then answers 452) |
| `spool` | no file or directory under `<data_dir>/spool/` is looser than owner-only; the finding also says whether messages are sealed (`encrypt_at_rest`) | a file or directory is looser than owner-only | the spool cannot be scanned, or the storage encryption cannot be set up |
| `storage_keys` | every key loads; each tenant shows the key that protects it (its own key id, or the server key) | tenant keys are loaded but `tenant_keys` is off, a retired key is still configured, or a `storage tenant-keys migrate` run is unfinished | a key file is missing, unreadable, readable by others, or shared by two owners |
| `resources` | the `mem_limit` values in `compose.yaml` add up to 85% of the host's `MemTotal` or less, and the message memory budget fits the `mail` container's `mem_limit` | the limits add up to more than 85% of `MemTotal` (the finding names the two largest and the `epistle stack resources set` command that brings the sum under it, never below what the service needs: for `mail` five messages of `max_message_size` and 256 MiB), `/proc/meminfo` is unreadable, or a configured `message_memory_budget` (or one raised to `max_message_size`) would take more than 70% of the `mail` limit when full, at about 3 times its size | |
| `clock` | the kernel reports the host clock disciplined by a time source (`adjtimex`, with `timedatectl show -p NTPSynchronized` when the syscall is refused), and the external probe is off, or every valid offset is below `warn_seconds` | the clock is not synchronised, or neither probe could tell; the finding gives the fix and nothing is changed; a valid offset reaches `warn_seconds`, or one or two readings are valid below it | no reading is valid, or a valid offset reaches `fail_seconds` |
| `evidence` | the last verification of the evidence is under an hour old and found nothing to flag | the server has not verified yet, timestamp tokens are pending or failing, timestamps are disabled, a task reported an error, the last verification took half of the time it is given or more, or it is older than an hour | transactional mail is held (clear it with `epistle evidence acknowledge` once understood), or the status cannot be read |
| `subid` | the ranges `glyndor-epistle` holds in `/etc/subuid` and `/etc/subgid` overlap no other account's | `glyndor-epistle` has no range in a table | a range overlaps another account's; the finding names that account and the shared interval (see [Moving an overlapping range](#moving-an-overlapping-subordinate-id-range)) |
| `warmup` | one finding per receiver group (cap, sent today, deferred and bounced share, verdict, next cap, waiting); also `off` when the warm-up is not running | a group's verdict is `very_bad`; the warm-up is off while the address looks new and 200 or more recipients went out today or are queued (see [warm-up](operations/warmup.md)); the warm-up files cannot be read | |
| `deliverability` | every sender panel is enrolled (the list in `[deliverability] enrolled`) | one finding per panel the operator has not enrolled in, for a provider the server has delivered mail to (`[deliverability] remind = false` turns it off): the panel, what it is and where it lives (see [sender panels](operations/providers.md)) | |
| `argon2` | always: it shows the argon2id cost configured in `[auth]` for new password hashes (memory, iterations, parallelism; a running server takes it when it starts); informational | | |
| `second_factor` | no account has two recovery codes or fewer left | one finding per account low on recovery codes, and one for `second_factor.toml` when it cannot be read; accounts of an external directory are not listed | |
| `updates` | the newest release is running in a list that names its day, the check is off, or no check has been made yet ("unknown" when the only checks so far got no list that could be read or trusted, or when the list is older than 180 days) | a release exists, or no check has succeeded for 14 days ("could not check since ...") | a release that fixes a security problem, more than 7 days old, is not running |
| `app_passwords` | no app password has gone 180 days without a sign-in ([last use](#app-password-protocols-and-last-use)) | one finding per app password that has; the files, the last use among them, cannot be read | |

The `boot` area reads, without starting or changing anything, what the next
reboot depends on, as `glyndor-epistle`. Each item is `ok`, `warn` or `fail`
and the message carries the command that fixes it:

1. `linger`: `/var/lib/systemd/linger/glyndor-epistle` exists (`fail`; `sudo loginctl enable-linger glyndor-epistle`).
2. `user manager`: `user@<uid>.service` is active and `/run/user/<uid>` exists (`fail`).
3. `boot unit`: `podup-epistle.service` is installed, enabled and its last result is `success` (`fail`).
4. `unit files`: the `-f` list inside the unit equals the files the stack runs from now (`fail`).
5. `podman socket`: `podman.socket` is enabled and active (`fail`).
6. `restart policy`: no enabled service has the policy `no` (`warn`).
7. `network wait`: the unit orders itself after `podman-user-wait-network-online.service`, systemd loads it and `network-online.target` is active (`warn`).
8. `port addresses`: a listener bound to an address that is neither the wildcard nor loopback has that address owned by a physical interface, or the account's user manager is ordered after the unit that creates it (`wg-quick@<name>.service` for a WireGuard interface); otherwise it is a `warn` that names the interface and prints the drop-in that fixes it. An address on no interface now is a `warn` too (`warn`).
9. `port floor`: `net.ipv4.ip_unprivileged_port_start` is at or below the lowest port the listeners use, both now (`/proc/sys`) and in the configuration systemd applies at the next boot (`systemd-analyze cat-config sysctl.d` and `/etc/sysctl.conf`) (`fail`; a configuration that cannot be read is `warn`).
10. `mounts`: `data_dir` and the container storage exist, and no `/etc/fstab` mount that covers them is missing from the mount table (`warn`).
11. `images`: every image `compose.yaml` names is in the account's container storage, because the unit starts with `--pull never` (`fail` for an enabled service, `warn` for one with `profiles`; `sudo epistle stack update`, the command that pulls).
12. `retry drop-in`: `podup-epistle.service.d/10-epistle.conf` is beside the unit and holds what epistle writes, so a start that fails is tried again; absent, different, left behind after `[boot] restart_on_failure = false`, or refused by a systemd older than 244, it is `warn` (`sudo epistle stack start`).
13. `order drop-in`: `/etc/systemd/system/user@<uid>.service.d/glyndor-epistle-boot.conf` holds what epistle writes now, so the user manager starts after the network and the sysctl; absent or different it is `warn`, and only root writes it (`sudo epistle stack start`).
14. `services`: every enabled service of the stack has a running container. Judged once the boot unit is no longer `activating` (a unit still starting is a `warn` that says so). Each service that is down is named with its state and exit status, the last line the unit's journal has about it, and the command that starts it: `sudo epistle stack start <service>`, or `sudo epistle stack up` when it has no container. `fail` when the unit finished with a result other than `success`, `warn` otherwise (a service stopped on purpose is down too). A service with `profiles`, and a job that exited 0 under the policy `no`, are not expected to run.

Where there is no `compose.yaml` the area is `ok` with no items. The unit
repairs say `sudo epistle stack start`, which starts the containers that exist
without recreating them and installs the unit. `epistle init`, `stack up` and
`stack update` print this summary at their end, and `status --json` carries it
under `boot`.

The `clock` area adds two read-only probes. The host probe asks the
kernel via `adjtimex`, with `timedatectl show -p NTPSynchronized` when
the syscall is refused; the area is `ok` when the kernel reports a
disciplined clock, `warn` when it does not or when neither probe can
tell. The external probe is the [clock_external] block: three
independent sources, a diagnostic median of the three valid readings,
configurable warn/fail thresholds (defaults 1 s / 5 s). The area
surfaces one line naming how many sources were authenticated over NTS,
then one line per source, the external verdict, and the diagnostic median.
The verdict uses the largest absolute valid offset, so any drifting peer
can cause `Warn` or `Fail`. The smear diagnostic
surfaces a `warn` when two authenticated sources agree within 100 ms and
a plain one differs from their midpoint by more than 250 ms (a typical
operator-visible signature of a leap-second smear on the plain server).
The probe runs only when the area is reached, never writes the host
clock, and uses no state between runs.

The three defaults, `nts.netnod.se`, `nts.time.nl` and `ptbtime2.ptb.de`
(all NTS), are three operators in three countries, so every offset of a
default run is authenticated, with a diagnostic median that is insensitive
to one drifting source. This median does not exclude that source from the
verdict. `time.cloudflare.com` and `time.google.com` are not in the default
list; either can be added as a plain `ntp` entry. The
list and the protocol per source are both yours to set, and a host that
answers NTS on your network can be configured as `nts`. The two ports the probes
dial are `4460/tcp` (NTS-KE, RFC 8915) for the `nts` sources and
`123/udp` (NTPv4, RFC 5905) for the plain ones; both must be reachable
from the host that runs `epistle status`. The full run is capped at
`2.1 s` and each source at `2 s` for the whole probe, so a server that
answers the key exchange slowly cannot buy a second budget; a hung
server is reported, never retried. A whole NTS exchange costs a dial, a
TLS handshake, a key exchange and the authenticated poll, so it comes
close to the `2 s` per-source budget. A source that misses
the budget is reported as a timeout and the run loses its diagnostic
median. One or two healthy readings give `warn`; no valid readings or any
valid offset at or above the fail threshold gives `fail`. The budget
itself is a constant in the binary, not a setting. With no route to those
ports the probe stays red, and `enabled = false` in `[clock_external]`
turns it off so the area reports the switch instead.

The probe is read-only: nothing writes the host clock, and a Warn or
Fail from this area never produces a `clock_drift_exceeded` event
(`metrics.clock_drift_exceeded` only ticks on the host-jump probe,
which the kernel's existing time source catches). Configure chrony or
systemd-timesyncd for the host, and point that daemon at the servers of
one provider: a host daemon fed by two providers that smear differently
disagrees every night. The external probe is the opposite case on
purpose. It takes one host per provider, reports a diagnostic median,
and uses the largest absolute valid offset for its verdict. Smear
detection is diagnostic too; every valid reading still affects the verdict.

`--json` prints one object keyed by area, each `{"status", "detail", "items"}`,
where `items` lists the findings (`name`, `status`, `detail`). A finding about two account folders with one name
also has `folders`, described in [storage.md](storage.md#two-folders-with-one-name).

`probe` and `check ports` try `::1` for a listener bound to `::`. If that
connection is refused or times out, they try `127.0.0.1` on the same port,
so IPv4 ports published by the container stack work from the host. Output
reports the address that answered. A `0.0.0.0` bind uses `127.0.0.1`.

When the generated compose file exists and the configured PostgreSQL socket
directory is absent on the host, `check db` runs inside `mail`, using the config
path from its compose command, and `status` asks `mail` for its `db` area while
every other area is checked from the host. If `mail` is stopped, run
`epistle stack up`.

### Moving an overlapping subordinate id range

Packages up to 0.10.1 gave `glyndor-epistle` the fixed block
`100000-165535`, which `useradd` also gives the first regular user on Debian
and Ubuntu. Newer packages pick a free block on install, and on upgrade the
postinst moves a block the account shares with another one:

1. It picks a free block of the same size with the allocator a fresh install
   uses, within `SUB_UID_MIN`/`MAX` and `SUB_GID_MIN`/`MAX`.
2. `epistle move-subids` stops the podup unit, its update timer and the
   account's Podman API units, runs `podman system migrate` so the pause
   process lets go of the old mapping, then stops the account's user manager
   (`user@<uid>.service`) and anything it left behind. `usermod` refuses to
   change the ranges of an account with a running process, so the move stops
   here, naming the processes, if any is left.
3. It rewrites only the account's lines in `/etc/subuid` and `/etc/subgid`
   with one `usermod` call and checks every other line came through
   unchanged.
4. It shifts the owner of every file in the old block by the same offset:
   image layers, container directories and named volumes (the database among
   them) under the account's home and Podman runtime directory, and the
   storage, volume and `data_dir` paths when they live elsewhere. Set-id bits
   and file capabilities, which `chown` clears, are put back. A tree is
   shifted only when it is a directory, not a link, owned by the account or
   by an id of its block, with no directory above it that anyone but root and
   the account can change. `/`, `/etc`, `/usr`, `/var`, `/home`, `/root`,
   `/boot`, `/srv` and `/opt` are never shifted. A `data_dir` or storage path
   that fails these checks stops the move before anything changes.
5. It starts the user manager again (linger brings back the units enabled for
   it) and whatever else was running.

Any step that fails undoes the ones before it, and the message says the old
ranges are back in place. A move that was killed half way leaves a journal in
`/var/lib/epistle-subid/journal`, a directory only root can enter. When the
first move creates that directory, its parent is synced too, so the new name
survives a power loss. The next run undoes it before it tries again, and the postinst runs that run whether or
not the two tables still overlap, so `sudo dpkg-reconfigure epistle` finishes
an interrupted move. A journal that an earlier version wrote to
`/var/lib/glyndor/epistle/.subid-move` is not read: `epistle move-subids` and
`epistle check subid` report it, and it can be removed once the ranges are
checked. To run the move again, for example after freeing room in
`/etc/login.defs`:

```sh
sudo dpkg-reconfigure epistle
sudo epistle check subid
```

## Running the server

| Command | What it does |
|---|---|
| `epistle serve` | Bind the configured listeners and run. |
| `epistle serve --role mail\|certs` | Run one half of a stack whose certificate work has its own container (see [the split plan](operations/container-split.md)). `mail` binds the listeners, renews nothing and reloads the ACME pair from `<data_dir>/acme` when it changes; `certs` binds nothing and runs only the ACME renewal with `dns-01` through `[dns]` and the TLSA refresh, with the account key read from `secrets/acme_account.key` beside data_dir. `certs` reads its own configuration, `<data_dir>/certs-config/mail.toml`, which epistle writes from the one `mail` serves and which holds no account, password hash, API token hash or DKIM key path. `certs` refuses to start without `[acme] challenge = "dns-01"` and a `[dns]` provider. The default, `all`, is both in one process. |
| `epistle mta-sts-serve --policy-dir DIR --cert FILE --key FILE [--listen ADDR]` | Serve the public MTA-STS policy over HTTPS. |
| `epistle config-check` | Validate the configuration and exit. Values an older release accepted that the current rules refuse (`public_ipv4`, `public_ipv6`, an alias `list_id`) are ignored with a warning rather than failing; any other validation error fails, and so it does for `backup`, `restore`, `stack rollback` and `serve`. `status` alone still reads such a file and reports the reason in its `config` area. |
| `epistle verify` | Check on-disk data integrity (run before an upgrade). An accounts directory, a folders directory or a mailbox directory that exists but cannot be read is reported as a problem, and the command exits 1. A link in one of those places is not followed and is not reported. With `[storage.blobs]` set to S3 it also sets each existing usage ledger again from the listing of the bucket (see [quota and expiry with S3](configuration.md#quota-and-expiry-with-s3)); a listing that fails exits 1. |
| `epistle local --dir DIR [--port-base N]` | Self-contained loopback test harness. NOT a deployment: see below. |
| `epistle init` | First-run setup: answers, keys, config. See below. |

On SIGTERM (or SIGINT) `epistle serve` stops accepting connections and lets
the open ones finish for up to 25 seconds: an SMTP client in the middle of a
transaction gets its reply for the message and then `421 4.3.2`, an idle one
gets the `421` at once, and IMAP sessions get `* BYE server shutting down`
once their current command is done (also out of IDLE). The generated compose
file gives `mail` a 30 second `stop_grace_period`, so podup does not kill it
before the drain ends.

## Server limits (`epistle limits`)

```sh
epistle limits show
epistle limits show --json
epistle limits set quota 5G
epistle limits set submission-rate 120
epistle limits set submission-rate --tenant acme 200
epistle limits set queue-give-up 12h
epistle limits set queue-retry-base 5m
epistle limits set queue-concurrency 16
epistle limits set queue-per-domain-concurrency 4
epistle limits set queue-backoff 1m,5m,15m,1h
epistle limits set quota --domain example.org 10G
epistle limits set submission-rate --domain example.org 50
epistle limits set submission-rate --domain example.org 50 --json
epistle limits unset quota --domain example.org
epistle limits unset submission-rate --tenant acme
epistle limits set quota 10G --dry-run
epistle limits unset quota
```

`show` prints each effective value with `default` or `configured`. Disabled
rate caps and the protocol-specific connection defaults are shown explicitly.
Values equal to a built-in default are marked `default`, even when configured.
An unset `message-memory-budget` has no fixed default: `show` prints
`auto (409 MiB from the mail container limit)`, the budget the server derives
from the `mem_limit` of `mail` in `compose.yaml` (or `auto (204 MiB, no mail
container limit found, 1g assumed)`), marked `derived`, and `--json` gives its
bytes with `"source": "derived"`. The running server reads its cgroup instead,
which `podup` sets from that same `mem_limit`.
`show` also lists the limits the server hard-codes (`fixed`) and marks a floor
the RFC makes mandatory `must`; [Limits and standards](limits.md) has the full
table.
`unset` removes the field so its built-in default applies again. With
`--json`, `show` also lists every per-domain override and every named tenant
in addition to the global dials.

`set` and `unset` accept `--domain <NAME>` (quota or submission-rate) and
`--tenant <NAME>` (submission-rate only); combining the two is refused.
`set --json` and `unset --json` write a one-line JSON confirmation on stdout
instead of the human-readable status line, so a pipeline can audit which
dial just moved. Either way the command restarts the mail service to apply
the change, or says the server must be restarted when it runs outside the
stack.
`set submission-rate 0` is refused: the server reads zero as no limit, and
`unset` is how a limit is removed.

| Key | Value |
|---|---|
| `quota` | Bytes per account, default 5 GiB; `0` means no limit and shows as `unlimited`. |
| `submission-rate` | Recipients per minute per account, default disabled, across SMTP, `POST /api/v1/send` and JMAP; see `submission_rate_limit_per_min` in the configuration reference for what counts and the replies. |
| `new-recipients-per-day` | New recipients per account in a rolling 24 hours, default disabled. |
| `queue-give-up` | Queue age before bouncing, default 5 days. |
| `queue-retry-base` | Wait after a recipient's first failed attempt, doubling after each failure, default 1 minute, at least 1 minute. |
| `queue-retry-cap` | Longest wait between attempts, default 1 hour, not below `queue-retry-base`. |
| `queue-delay-warning` | Message age of the "delivery delayed" DSN, default 4 hours, below `queue-give-up`. |
| `inbound-rate-per-ip` | Inbound messages per minute per client block (IPv4 address, or IPv6 /64), default disabled. |
| `inbound-rate-per-sender` | Inbound messages per minute per envelope sender from one client block, default disabled. |
| `max-connections-per-listener` | Concurrent connections, default depends on the protocol. |
| `max-recipients` | Recipients one message may name, on SMTP, REST send and JMAP submission, default 100. Not below 100 (RFC 5321 §4.5.3.1.8), and `limits set` refuses less. |
| `max-message-size` | Per-instance cap, default 25 MiB. Applied to SMTP, JMAP `Email/set` create, JMAP upload body limit, REST `POST /api/v1/send`. Refused above `message-memory-budget`. |
| `max-connections-per-ip` | Concurrent connections per client IP (IPv6: per /64) on each SMTP listener, default 20. Extra connections get `421 4.7.0` and are closed. |
| `message-memory-budget` | Shared byte budget every SMTP `DATA` / `BDAT` reservation draws from, by default a fifth of the `mail` container's memory limit (at least `max-message-size`, at most 1 GiB); one client may hold a quarter of it. Refused below `max-message-size`. `0` disables the cap. |
| `max-connections-per-account-per-ip` | Authenticated connections one account may hold from one client IP on the IMAP, POP3 and JMAP listeners together, default 10. Extra ones get `NO [LIMIT]`, `-ERR [IN-USE]` or `429` and are closed. |
| `max-connections-per-account-total` | Authenticated connections one account may hold across every client IP on the same listeners, default 50. |
| `min-data-rate` | Minimum average rate of one inbound message, in bytes per second (`K`/`M`/`G` suffixes), default 10240 (a 25 MiB message has about 43 minutes). Measured over the whole `DATA` or `BDAT` transaction, time between chunks included; below it the client gets `421 4.4.2` and is disconnected. `0` turns it off and shows as `disabled`. |
| `data-rate-grace` | Time from the start of a message before `min-data-rate` applies, once per transaction, default 120 seconds, between 1 second and 1 hour. |
| `junk-command-limit` | Commands without progress (`NOOP`, `RSET`, `VRFY`, unknown commands, a repeated `EHLO`, a `RCPT TO` naming a recipient the transaction already has, an empty `BDAT` chunk, `AUTH` response lines) one SMTP session may send before `421 4.7.0` and a disconnect, default 100, never reset during the session; refused commands count against the same limit since the last accepted message. `0` turns it off and shows as `disabled`; otherwise between 10 and 10000. |
| `max-session-time` | How long one SMTP session may last before `421 4.4.2` at the next command boundary, default 1800 seconds; a message body being received is never cut. `0` turns it off and shows as `disabled`; otherwise between 1 minute and 1 day. |
| `preauth-timeout` | How long an IMAP, POP3 or ManageSieve client gets, from the start of the connection, to sign in, default 60 seconds, between 5 seconds and 1 hour. One deadline covers the TLS handshake and everything before authentication; slow bytes and repeated cheap commands do not extend it. A signed-in session is not held to it. It acts as at most 600 seconds on POP3 and 1800 on IMAP, their idle timeouts. |
| `max-mailbox-connections-per-ip` | Concurrent connections one client (IPv6: per /64) may hold on each IMAP, POP3 and ManageSieve listener, default 200 (ManageSieve 40, whose listener holds 100). Extra ones get `* BYE`, `-ERR` or `BYE` and are closed. Behind a proxy or a bridge network every client shares one address, so raise it there. `0` is the default, not "no limit", and `limits set` says so. |
| `max-http-connections` | Concurrent connections each plain-HTTP listener (API and JMAP, WebDAV, autoconfig without TLS, ACME, metrics) serves, default 1024. Extra ones get `503` and are closed. `0` is the default, not "no limit", and `limits set` says so. |
| `max-http-connections-per-ip` | Concurrent connections one client (IPv6: per /64) may hold on each plain-HTTP listener, default 256, over the same `503`. `0` is the default, not "no limit", and `limits set` says so. |
| `masked-addresses-max` | Masked addresses per account, default 100. |
| `known-network-window` | Time a successful sign-in keeps a network on the list that lets a banned account in from it, default 30 days (`known_network_window_secs`); see [Authentication bans](#authentication-bans). |
| `first-time-sender-delay` | First-time sender delay, default 0 seconds. |
| `greylist-delay` | Greylist deferral window, default 0 seconds. |
| `queue-concurrency` | Outbound SMTP conversations at once, default 8, between 1 and 1024 (`[queue] concurrency`). |
| `queue-per-domain-concurrency` | Outbound conversations at once with one recipient domain, default 2, between 1 and `queue-concurrency` (`[queue] per_domain_concurrency`). |
| `queue-backoff` | Holds of a destination that asks to slow down, comma-separated durations, one per deferral in a row, default `1m,5m,15m,1h` (shown in seconds), 1 to 16 steps of 1 second to 1 day (`[queue] backoff_steps`). |

Sizes accept whole bytes or binary suffixes `K`, `M`, `G`, `T` (case insensitive);
`5G` means 5 GiB. Durations accept whole seconds or `s`, `m`, `h`, `d`, `w`.
Counts accept whole non-negative integers. Values must fit the configuration
field and TOML integer range. Zero retains each setting's server semantics:
it disables sender delays and masked addresses, and selects the built-in
queue window or connection caps. Use `unset` to disable an optional rate cap.

`--config <FILE>` works before or after the action and defaults to
`/etc/epistle/mail.toml`. Updates preserve every other TOML key and validate
before atomic replacement, keeping comments, ordering, permissions, and
ownership. `--dry-run` prints the validated unified diff without writing or
restarting. Domain overrides are supported for quota and submission-rate. A changed file triggers
`epistle stack restart mail` when `<data_dir>/compose/compose.yaml` exists;
otherwise a status message asks for a server restart. Restart failures leave
the saved limit in place and return the stack's exit code. Unchanged values
leave the file untouched and do not restart the service.

## Sealed credentials (`epistle secret`)

```
epistle secret seal < secret.txt
epistle secret seal --all [--dry-run] [--json]
epistle secret unseal [--dry-run] [--json]
```

`seal` reads one secret from stdin and prints its sealed form, `enc:v1:...`, to
be written where the plain value would be, in `mail.toml` or in a secret file.
It needs a `[storage]` key.

`seal --all` rewrites every inline credential and every secret file under the
directory of the configuration file, each atomically and with its mode kept, and
seals again what a key in `retired_key_files` sealed. It lists what it leaves:
`${VARIABLE}` references, plain files outside that directory (a sealed one is
sealed again wherever it is when its key is retired), the database password
file, and the DNS credential while the certificates container runs. A file that
one of these also names, directly or through a link, is left for every setting
that names it, and so is a plain secret file with more than one hard link, or one sealed under
a retired key. When a secret is, or may be, still sealed under a retired key at
the end of the run, a `warning` line (`retired_key_needed` with `--json`) names
it: keep the key.

A secret setting that names the configuration file or a storage key file, under
any path or link, stops `seal --all` and `unseal` before they write anything. A
run cut short is finished by running it again.

`unseal` writes every sealed value and file in the clear again, wherever the file
is. It writes nothing when a sealed secret file gives its group or others any
permission: restrict that file to `0600` first. Both take `--dry-run`, which
lists and writes nothing. See
[Sealed credentials](security.md#sealed-credentials).

## `epistle search`

```text
epistle search status [ACCOUNT] [--json]   per account: enabled, messages, behind, indexed, partial, needs_rebuild, damaged, too_large, waiting, error
epistle search rebuild ACCOUNT [--json]   ask for a rebuild now; the background pass runs it
epistle search on ACCOUNT [--json]        keep the index for the account; a rebuild follows
epistle search off ACCOUNT [--json]       stop keeping it and remove its index files
```

`rebuild` returns at once and prints the job id; progress shows in `status`. A
second `rebuild` while one runs is refused with the running job's id. With
`--json`, `rebuild` prints one object with `result`, `action` (`rebuild`),
`account` and `job`; `on` and `off` print `result` (`saved`, or `unchanged` when
the index was already in that state), `action`, `account` and `enabled`. A
rebuild is also started on its own when an index is damaged, torn or not yet
built, so the command is a tool, not a requirement. The index is kept only with
`[search] index = true`.

`behind` counts the messages the index does not cover yet: queued, or not reached
by a pending rebuild. The disk check lists each account that has an index folder,
with its size in bytes and its state: `off`, `rebuilding`, `needs rebuild`,
`ready` or `not built`.

`waiting` is `true` for an account whose identifier is not written yet (its directory appeared while the server ran): the index waits for it and the row is not `damaged`.
`error` is the reason an account cannot be used, as text (`null` otherwise): a missing encryption key is not `damaged` and not `waiting`, because it stays until the key is loaded. With `waiting` or `error` set, `messages` counts only what could be read: 0 does not mean that the account has no mail.

## Audit log (`epistle audit`)

`epistle audit list` prints the events [`[audit] keep_days`](configuration.md#audit)
keeps, newest first, with the filters of [`GET /api/v1/audit`](api.md#audit-log):
`--event`, `--key`, `--account`, `--domain`, `--from`, `--to` and `--limit` (50
by default, at most 500). One line per event: time, event, key label, account
pseudonym and domain; `--json` prints the events whole, as one array. With
`keep_days` at `0` it says so on stderr and lists nothing. It reads the files of
the data directory, with no server needed. The events are those the server
logged and those of the commands that change an account or an app password.

```sh
epistle audit list --account ana --from 2026-03-01
```

## Smarthost relay (`epistle relay`)

```sh
epistle relay list [--json]
epistle relay show [--account NAME | --domain DOMAIN] [--json]
epistle relay add --host smtp.example.net --starttls --username mailer --password-stdin < pass.txt
epistle relay add --host smtp.example.net --tls implicit --username mailer --password-stdin < pass.txt
epistle relay add --domain example.net --host relay.example.net --port 2525
epistle relay remove [--account NAME | --domain DOMAIN]
epistle relay disable [--account NAME | --domain DOMAIN] [--yes|-y] [--dry-run]
epistle relay enable [--account NAME | --domain DOMAIN] [--dry-run]
epistle relay test [--account NAME | --domain DOMAIN]
```

Each command edits one `[[transport]]` rule with `kind = "relay"`. Without
`--account` or `--domain` it addresses the default route. `add` creates the rule or
updates it in place. `--tls starttls|implicit|opportunistic` says how the
connection is encrypted (see [`[[transport]]`](configuration.md#transport));
`--starttls` is the same as `--tls starttls`, the two flags do not mix, and
without either the rule is opportunistic. The port defaults to 465 with
`--tls implicit`, 587 with `--tls starttls` and 25 otherwise. `--username` needs
`--tls starttls` or `--tls implicit` (credentials never cross plaintext) and the password
on stdin as one line; it is stored inline in the 0600 configuration file and
`show` and `list` print only `set` or `unset`. A re-run without `--password-stdin`
keeps the stored password when the user is unchanged. `list` prints
`starttls=yes` for a STARTTLS rule and `tls=implicit` or `tls=opportunistic`
for the others, `show` does the same, and `--json` carries both `starttls` and
`tls`. A domain or account that
already has a `fail` or `direct` rule is refused.

`disable` writes `enabled = false` on the rule and keeps everything else, the
password included. It warns on stderr where the mail will go and asks first; off a
terminal it needs `--yes` (exit 2 without it). After the restart the rule is never selected: its mail goes
by the next rule that matches, or direct to the recipient's MX when none does,
so it leaves from this server's own address, and a rule switched off no longer
counts as a warm-up relay. `enable` takes the key out again. Both say `unchanged`
when the rule is already that way and refuse a selector with no relay behind it
with exit 2. `add` on a disabled rule updates it and leaves it disabled. `show`
and `list` print `enabled` (`list` marks a rule that is off).

`test` connects to the smarthost (through `--socks-proxy` when set), sends EHLO,
upgrades with STARTTLS (or, with `tls = "implicit"`, starts with the TLS
handshake and prints a `TLS` step) and authenticates when configured, then QUITs. It never
starts a mail transaction and gives up after 10 seconds. When `AUTH` is refused it
prints the relay's own text, which the queue and its reports never keep; the user
name is blanked, and a reply that repeats the password keeps only its codes. All commands accept
`--dry-run` (print the diff, write nothing) and `--config FILE`.

## DNS provider (`epistle dns provider`)

```sh
epistle dns provider show [--json]
epistle dns provider set cloudflare --zone example.org --token-env CF_TOKEN
epistle dns provider set route53 --zone example.org --access-key AKIA... \
  --secret-key-env AWS_SECRET --hosted-zone-id Z123
epistle dns provider set manual --zone example.org
epistle dns provider unset
epistle dns provider unset --zone client.example
epistle dns provider test
```

`set` rewrites the entry for its `--zone`, so switching provider never leaves an old
credential behind. A zone that has no entry yet is added: the first extra zone turns
the single `[dns]` table into `[[dns]]` tables (see
[`configuration.md`](configuration.md) §`[dns]`), and every other entry, its token
and its mount in the generated compose file are left as they are. A token file that
two entries share is mounted once and stays mounted while one of them reads it.
`set` and `unset` write the generated compose file under the lock beside it
(`.compose.yaml.lock`), the same one `stack update`, `stack resources set` and
`stack certs` take, so one waits for the other and none loses the other's
change.
On a stack that runs the certificates container the credential goes into `certs`
and never into `mail`: a `mail` service that still carried the token mount or
forwarded the token variable loses it, and the container of every service the
change touches is recreated, so the change takes effect at once. An override
that hands the credential back to `mail` is named in a warning: the override is
merged with the generated file, so what it carries is what the container has.
The configuration `certs` starts with (`<data_dir>/certs-config/mail.toml`) is written again from the saved configuration under the same lock, so the recreated container reads the new `[dns]` entries.
`--store-token` keeps `secrets/dns_provider_token` for a configuration with one zone and
uses `secrets/dns_provider_token_<zone>` (dots as underscores) once there are several, so
replacing one token never overwrites another. `unset` removes every entry; `unset --zone`
removes the one for that zone, takes its token file mount and its variable out of the
generated compose file unless another entry still reads them, and refuses a zone that has none. `show`, `check` and `test`
report every entry: `show --json` prints a list when there are several entries, and
`check` prints each line with the zone in front (its `--json` is a list of
`{zone, provider, report}`). The provider name and the settings it needs are checked the way
the loader builds the provider; a setting the provider does not use is refused.
Secrets are never passed on the command line: name an environment variable
(`--token-env`, `--secret-key-env`, `--consumer-key-env`) or a 0600 file
(`--token-file`, `--credentials-file`). The variable must be visible to the
service account that runs the server.

| Provider | Settings |
|---|---|
| cloudflare, bunny, desec, digitalocean | `--token-env` or `--token-file` |
| namecheap | token source, `--client-ip` (the IPv4 address Namecheap allows) |
| dnsimple | token source, `--account-id` |
| spaceship, godaddy, porkbun | `--access-key`, `--secret-key-env` |
| ovh | `--access-key`, `--secret-key-env`, `--consumer-key-env`, optional `--endpoint ovh-eu\|ovh-ca\|ovh-us` |
| route53 | `--access-key`, `--secret-key-env`, `--hosted-zone-id` |
| gcloud | token source, `--credentials-file` |
| rfc2136 | token source (TSIG key), `--key-name`, `--endpoint HOST:PORT`, optional `--algorithm` |
| manual | none (records are printed for you to publish) |

`show` prints where each secret comes from and `set` for an inline value, never
the value. `test` lists the zone's records through the provider (a read only call,
10 second limit) and reports the count. Every mutation accepts `--dry-run` and
`--config FILE`.

On a generated stack, `set` also writes the Compose file, so the credential
reaches the container: a `--token-file` is mounted read-only into `mail` at the
same path, a `--token-env`, a `--secret-key-env` and a `--consumer-key-env` are forwarded as
`${NAME}`, and the mount and the environment entries the previous setting left behind are
removed. `mail` is recreated so the new mount is in the container. `--dry-run` previews the
configuration change and the Compose change, and writes neither. The preview
hides the credentials of the configuration over the TOML tree, so a value that
spans several lines is hidden whole.

## DNS lockdown (`epistle dns lockdown`)

```sh
epistle dns lockdown [<domain>] [--dry-run] [--yes] [--json] [--dmarc reject] [--strict-alignment]
epistle dns lockdown [<domain>] --undo [--dry-run] [--yes]
```

Publishes the anti-spoofing records for the domain (the `[dns]` zone by
default): DMARC one step stricter per run, a null SPF and null MX on
every name that is not declared as sending (any depth, any record type, the
parents of names, the apex; `[dns_publish] senders` declares the senders),
and a wildcard null SPF. Subdomains delegated to
other nameservers (NS records) are left alone. `--strict-alignment` also sets
`adkim=s` and `aspf=s` in the DMARC record. It asks first; `--yes`
skips the question. `--undo` removes what earlier runs published. See
[`docs/dns.md`](dns.md#locking-the-zone-against-spoofing).

## DNS publish (`epistle dns publish`)

```sh
epistle dns publish [<domain>] [--dry-run] [--yes] [--json]
epistle dns publish [<domain>] --undo [--dry-run] [--yes] [--json]
```

Publishes the records `epistle dns-records` prints through the `[dns]`
provider: it reads every zone, prints the plan (create, update, remove,
present, adopted, kept, conflict, gone, skipped), asks, and writes. A record
somebody else wrote is never replaced or removed, a DMARC record is never
replaced by a weaker one, delegated names are left alone, and a provider that
cannot list its zone stops the command before it writes anything. What it
wrote goes into a ledger per zone under `<data_dir>/dns-publish/`, which is
what `--undo` withdraws. Without a provider it refuses and points at
`epistle dns-records`. See
[`docs/dns.md`](dns.md#publishing-the-record-set).

A group of records `[dns_publish] skip` names (see
[`configuration.md`](configuration.md#dns_publish)) is not published: the plan
lists it under "Skipped by configuration", and a record epistle published
earlier is removed from the zone and forgotten in the ledger, like a record
the configuration no longer needs. `--undo` withdraws it too.

## Blob storage (`epistle storage blobs`)

```sh
epistle storage blobs show [--json]
epistle storage blobs set fs
epistle storage blobs set s3 --endpoint https://s3.us-east-1.amazonaws.com \
  --bucket mail-blobs --region us-east-1 --access-key-id AKIA... --secret-env S3_SECRET
```

Chooses where uploaded JMAP blobs live: `fs` (under `<data_dir>/blobs/`, the
default) or an S3-compatible bucket. The secret access key is referenced with
`--secret-env VAR` or `--secret-file FILE` (0600), never given inline, and `show`
prints only where it comes from.

**Switching does not migrate existing blobs.** Blobs stored in the previous backend
stay there and stop being served, and the command says so every time the backend
changes. Moving from `fs` to `s3` is refused while `<data_dir>/blobs/` holds any
file, unless you pass `--force`. Leaving S3 cannot be checked from here, so it is
never refused. Supports `--dry-run` and `--config FILE`.

## Cleanup (`epistle storage cleanup`)

```sh
epistle storage cleanup [--json]
```

Lists what the hourly cleanup of Trash, Junk and Rejects would remove now: one
line per account and folder with mail past its retention, tab separated
(account, folder, days, messages), and the total on the error stream. It never
removes anything. The server does, once an hour, on a clock its time reference
believes; this command has no such reference, so it judges by the clock of the
machine it runs on and says so. Without `[storage.cleanup]` nothing is removed
and it says that. The retention rules are in
[`[storage.cleanup]`](configuration.md#storagecleanup).

## Tenant identifiers (`epistle storage tenant-ids`)

```sh
epistle storage tenant-ids rename OLD NEW [--dry-run] [--json]
```

Keeps a tenant's internal identifier, and what is kept by it (its suppression
list, its limit counters), when its `name` changes. Without it a new name is a
new tenant: the old tenant is retired and its suppression list is moved to
`suppression/tenants/orphans/`.

The order is: change `name` in `mail.toml`, run the command with the old and the
new name, restart the server. The command checks that `mail.toml` has a
`[[tenant]]` named `NEW` and none named `OLD`, and that `tenant-ids.toml` in the
data directory holds an identifier for `OLD` and none for `NEW`. If the server
already started with `NEW`, that name holds a new identifier and the command
refuses; the old list is then in `suppression/tenants/orphans/`. `--dry-run`
checks everything and writes nothing. `--json` prints
`{"action", "dry_run", "from", "to", "id"}`. Supports `--config FILE`. More in
[Renaming or removing a tenant](configuration.md#renaming-or-removing-a-tenant).

## Tenant keys (`epistle storage tenant-keys`)

```sh
epistle storage tenant-keys migrate [--dry-run] [--json]
epistle storage tenant-keys migrate --rollback [--dry-run] [--json]
```

Re-encrypts stored mail under `<data_dir>/accounts/`, account blob partitions
under `<data_dir>/blobs/accounts/` (including owners with no mailbox directory),
and the legacy flat and sharded shared blob pool. Every physical copy is
covered, including a flat copy shadowed by a sharded one. Shared blobs use their
`.owner` sidecar to select the account's target key; an encrypted shared blob
with no valid owner stops the run before rewriting starts.

The target is the tenant key when every address of the account is in that
keyed tenant, or the current server key otherwise. `--rollback` moves everything
back under the server key in the format a release without tenant keys reads.
The command loads static accounts and `accounts.toml`; it refuses unresolved
owners, including SQL/LDAP-only or removed accounts. Supply an authoritative
account snapshot in those file-backed sources before migrating. `--dry-run`
only counts local files and still requires store exclusion.

Each file is rewritten beside the original, read back and opened under the new
key before a rename puts it in place, keeping its name, mode and date. A run
cut short leaves every file readable. Run the same command again: the journal
at `<data_dir>/rekey-journal.json` preserves its direction and diagnostic
progress, but every account is re-scanned against the current keys and files,
including accounts previously marked complete. The journal is removed on
completion.

A folder under `accounts/by-id` that no link leads to, or a set-aside one
(`<id>.aside-*`), that holds content stops the run before anything is written,
also when the run resumes from the journal, and the message names the folders.
Content means any file other than the name record `.account-name`, so a folder
with no name record that holds mail stops it too. Start the server once so that it hands them in, or move them
away by hand. A folder without content does not stop it.
A `--dry-run` stops the same way, which is the right answer for a dry run: it tells the operator what the run would meet before anything is done.

Stop the stack first. Migration holds an exclusive store-wide lock through the
whole run, including TOTP resealing. Server startup, competing migrations and
offline mail writers refuse access until it finishes. It also refuses forward
migration with tenant keys configured but `tenant_keys` off, rollback with
`tenant_keys` still on, or a run in the other direction while a journal remains.
With no tenant key configured a forward run rotates the server key for local
mail and blobs and reseals TOTP secrets. Plaintext files are left as they are.
Supports `--config FILE`.

**S3 is not supported by migration.** Every S3 migration, rollback and dry run
is refused before local files or the journal change. Configuration also rejects
`tenant_keys = true` with S3 blobs until a backend-aware migration exists.
Server-key-only S3 writes remain supported. If an older configuration already
wrote encrypted objects to S3, retain all keys and a release that can read their
envelopes; do not discard retired keys or downgrade on the strength of a local
file pass. Turning tenant writes off does not roll those objects back.

## Updates (`epistle updates`)

```sh
epistle updates check [--json]
epistle updates disable [--dry-run]
epistle updates enable [--dry-run]
```

Once a day, at a random minute, the server reads a signed list of releases and
compares it with its own version ([what is sent](security.md#update-check)). It
is on by default; `disable` turns it off. It only tells, in `epistle status` and
the server log: nothing is downloaded or installed.

`check` asks now and prints whether a release exists, its note, whether a
release this server lacks fixes a security problem, the day the list was made
(a list older than 180 days reads as unknown, never as up to date), and the command that
upgrades with the package system of the host (apt, dnf, zypper or pacman). A
distribution package may reach its repository after the release exists. It
exits `1` when the list cannot be read or is not accepted, and `3` when the
check is off or the configuration is in an [`epistle local`](#epistle-local-test-harness)
directory, which asks for nothing. `disable` writes `[updates] check = false`
([configuration](configuration.md#updates)); `enable` takes it out again. The
configuration is validated, and the stack is restarted as after other edits.
With `--json`, `check` prints the same answer as one object; `list_date` is the
day the list was made, as `YYYY-MM-DD`.
`--config FILE` selects another file.

## Webhook (`epistle webhook`)

```sh
epistle webhook show [--json]
epistle webhook set https://hooks.example/mail --secret-stdin < secret.txt
epistle webhook unset
epistle webhook disable [--dry-run]
epistle webhook enable [--dry-run]
epistle webhook test
```

Manages the `[webhook]` section. The URL must be `https`, or `http` on a loopback
address (`127.0.0.1`, `::1`, `localhost`), and cannot carry credentials. The signing
secret arrives on stdin as one line and is stored inline in the 0600 configuration
file; `show` prints only `set` or `unset`. `set` without `--secret-stdin` keeps a
secret that is already configured. `unset` is refused while an alert still posts
to the webhook. A URL that names a private destination (a loopback address, a
private or link-local network) is refused by the server unless the section says
`allow_private_webhooks = true`; `set` writes that key when the URL needs it, and
`show` says whether it is on.

`disable` writes `enabled = false` into the section and keeps the URL and the
secret: after the restart no event is posted, alerts with `--webhook` included, and the warning on stderr lists which ones (`message_received`, `delivery_failed`, `metric_alert`, `dkim_rotation_failed`, `outbound_virus`, the warm-up reports) and the alerts that go quiet. While an alert posts to the webhook, `disable` asks first and off a terminal needs `--yes` (exit 2 without it), like `webhook unset` refusing. `config-check` warns about an alert whose webhook is off.
`enable` takes the key out again. Both say `unchanged` when the webhook is
already that way and refuse with exit 3 when no webhook is configured (a setting the command needs is missing; so is `unset` while an alert posts to the webhook, exit 3). `set`
keeps a disabled webhook disabled. `show` prints `enabled` and `allow_private_webhooks`.

`test` posts one `test` event (see [configuration](configuration.md)), signed like
any other, and reports the HTTP status. It fails on a non-2xx answer, a connection
error, or no answer within 10 seconds. Supports `--dry-run` and `--config FILE`.

## Alerts (`epistle alert`)

```sh
epistle alert list [--json]
epistle alert show bounce-storm [--json]
epistle alert disable bounce-storm [--dry-run]
epistle alert enable bounce-storm [--dry-run]
epistle alert add bounce-storm --metric bounced --op '>=' --threshold 50 \
  --window 5m --webhook --email ops@example.org --cooldown 1h
epistle alert remove bounce-storm
```

Manages the `[[alerts]]` rules. A rule compares how much a counter grew over each
`--window` against `--op` and `--threshold`, and notifies by webhook, email, or both
(`--email` can repeat). Quote the operator: `>=`, `>`, `<=`, `<` or `==`. Durations
take `s`, `m`, `h`, `d` or `w`; the cooldown defaults to `1h`. The metric must be one
of the counters in [configuration](configuration.md#alerts); an unknown name lists
the valid ones. `--webhook` needs a configured webhook, names are unique, and `add`
never overwrites a rule: remove it first. Supports `--dry-run` and `--config FILE`.

`show` prints one rule (`--json` gives the object `list` gives for it). `disable`
switches a rule off without removing it: it writes `enabled = false`, and after the
restart the rule takes no samples and never fires. `enable` takes the key out again.
Both say `unchanged` when the rule is already that way, and refuse an unknown name
with exit 2. `list` marks a rule that is off, and every JSON row has `enabled`.

## SRS (`epistle srs`)

```sh
epistle srs show [--json]
epistle srs split [--dry-run]
epistle srs rotate example.org [--dry-run]
```

Each hosted domain signs the sender of the mail it forwards with a secret of its own (`[[srs_domain]]`, see [configuration](configuration.md#srs_domain)), so an address made for one domain is not valid for another.

- `show` lists every domain as `own` (it has an `[[srs_domain]]`), `shared` (it signs with `srs_secret`) or `none`. No secret is printed.
- `split` writes a new secret for each hosted domain without one. `srs_secret` stays configured and keeps verifying the addresses made before the split; remove it after 14 days. `status` and `config-check` warn while two or more domains still share `srs_secret`.
- `rotate DOMAIN` replaces that domain's secret and keeps the old one as `previous_secret`, which still verifies the addresses it signed; remove it after 14 days. Refused for a domain with no secret of its own.

`domain add` and a first `init` write the new domain's secret; `domain remove` removes it.

## Secrets and credentials (`epistle rotate`)

```sh
epistle rotate --all --dry-run [--json]
epistle rotate --all [--yes|-y] [--json]
epistle rotate --accounts-only [--dry-run] [--yes|-y] [--json]
```

`--dry-run` lists every kind of secret and credential the server holds, so that nobody has to read ten pages to know which ones exist after a compromise. For each one it says where it is stored, how it is rotated and how it is revoked, and who does it:

- `epistle`: one command of `epistle` does it on this server, and the row names it.
- `operator`: the operator does it, by hand or at the provider (a DNS token, the database password, the relay password). `epistle` cannot mint or revoke those.
- `not supported yet`: `epistle` cannot do it yet. The row links the issue and says what to do meanwhile. Today that is the storage key (re-encrypting the existing mail under a new key).

The list is a registry in the code, and a test fails the build when a secret field is added to the configuration without an entry in it, so a new secret cannot be left out of the procedure. `--dry-run` changes nothing and reads no configuration, so it works on a server whose configuration does not load. `--all` is required. `--json` prints one object with an `entries` array.

Without `--dry-run` the command rotates what this server can rotate by itself, in this order:

1. every API key in `api_keys.toml` gets a new secret (scopes, domains, expiry and range stay; an evidence class follows the key to its new secret);
2. every app password gets a new secret, and an evidence class bound to it follows the new secret;
3. the secret of the server's `[webhook]` is replaced;
4. every `[[srs_domain]]` gets a new secret, the old one kept as `previous_secret` so the return addresses already out keep verifying for 14 days;
5. every account in `accounts.toml` that holds a password or a TOTP secret is reset (below);
6. the server is asked to rotate the `[dkim]` key and every `[[dkim.domain]]` key a `[dns]` entry publishes at, as `dkim rotate` and `dkim rotate --domain` do; it makes the keys and publishes their records within a minute;
7. the mail service is restarted when the configuration changed or accounts were reset (`The server must be restarted.` without a stack, and `--no-restart` leaves it for `epistle stack apply`).

**The reset of the accounts.** Each account's password is replaced by the hash of a random secret nobody is given, and its SCRAM verifier and TOTP secret are deleted. From then on it signs in nowhere: IMAP, POP3, SMTP AUTH, JMAP, ManageSieve, WebDAV, the API and the panel refuse it as they refuse a wrong password, whatever the proof (password, app password, SCRAM, OAuth token, client certificate), and an API key bound to it gets `403`. It keeps its mail and keeps receiving. An administrator unlocks it by setting a new password (`epistle account password N`, the panel or the API); an account that had a second factor also needs a new one, enrolled from the panel or the API (`POST /api/v1/accounts/N/totp`), or removed on purpose with `epistle account 2fa disable N`. A static `[[accounts]]` password, the SQL directory and `[ldap]` are not reset; the notes name them. `epistle rotate --accounts-only` runs this step and the restart alone, with the same journal; with `--dry-run` it lists the accounts it would reset and writes nothing. A cut run of one form is finished by the same form before the other starts.

Before it changes anything it checks what each step will check, so a refusal (a DKIM rotation state that cannot be read, a store that cannot be read) stops the command with nothing changed. A DKIM key the server would not rotate yet is not a refusal: the `[dkim]` key when it already rotated today, and a domain's key while the selector its last rotation replaced is still published. The command leaves that key alone and says so in the notes, with the date after which `dkim rotate --domain` works again, and rotates everything else. Then it asks once, naming what stops working: every client of an old API key or app password, and the webhook receiver until it has the new secret. Without a terminal it is refused with exit code 2 unless `--yes` is given. At the end it prints the new API key, app password and webhook secrets once (the SRS secrets never leave the server), what was queued, and what is left to the operator: the notes about what this server could not rotate (a `[dkim]` key no `[dns]` entry publishes, a webhook secret read from the environment, a tenant's `[tenant.webhook] secret`, domains on the shared `srs_secret`, the static `[api] token_hash`), and every registry row the command does not carry out, with how to do it. `--json` prints one object: `steps` (each `kind`, `item`, `owner` and `result`: `rotated`, `queued`, `reset`, `gone` or the restart's `reload`), `secrets`, `reload`, `accounts_reset`, `notes`, `then` and `remaining`.

**A run cut short is continued, not repeated.** Each step first writes to a journal, `<data_dir>/rotate/journal.json`, the value it will leave (the hash of the new secret, or the DKIM selector in service), then makes the change, then marks itself done. A new secret is written to `<data_dir>/rotate/secrets.json` before the store or the file that will hold its hash changes. Both files are owner-only, and until the run finishes the new secrets stay in `secrets.json`, so finish an interrupted run soon. Of `<data_dir>/rotate/` a backup archives only `last-run.json`, never the journal, the secrets or their staging copies. A backup is refused while a rotation runs and while a `journal.json` is there, from the first step until the report is written, since the steps of such a journal would be restored without their secrets. A run that was cut short leaves its `journal.json` behind with no run alive, and the refusal then says to finish it with `epistle rotate --all`, after which the backup can be taken (and, on a server that has run a rotation before, a rotation is refused while a backup reads the data directory). If the command is killed, or a step fails, the next `epistle rotate --all` asks to continue the same run: a step whose value is already on disk is marked done without being applied again, so no secret is rotated twice and none is left with a hash whose secret nobody was given. A step whose new secret is missing from `secrets.json`, as after a backup restored without that file, is made again with a new secret, and a step already done whose API key, app password or webhook secret is gone from the secrets file is rotated again, unless every step of the journal is done; an SRS secret already in place stays as it is, since it never leaves the server. An API key revoked, or an SRS domain removed, after the run planned it is left out, with a note, since the revocation or the removal already did its job; its step is listed with the result `gone`. An app password whose label no longer exists, because it was revoked, renamed or removed with its account after the run planned it, is left out the same way, with a note, and its step is listed with the result `gone`; a renamed one keeps its hash and is not rotated under its new label, so the rest of the run goes on. A journal whose steps are all done is finished as it is: its secrets were printed before the run removed them, so none is made again. The run stops at the first failure and names the step. When every step is done and the secrets are printed, the journal is kept as `last-run.json` and the secrets file is deleted, so the next `rotate --all` is a new rotation. Each step carries an id (a UUID v7) under which its new secret is kept, so two credentials whose account or label holds a `:` never share one. A journal written by an earlier release has no ids and is continued as long as no two of its steps would keep their secret under the same name; if two would, the command stops before it changes anything, and the credentials of those steps have to be rotated by hand. A journal this version cannot read stops the command; it is not replaced. Two runs at once are refused.

## Web panel (`epistle panel`)

```sh
epistle panel admin-id [--json]
```

Shows the admin id of the web panel: the `{id}` of its admin area, served at
`/app/{id}`. `init` and `stack update` generate it once, when the stack runs the
panel, and keep it from then on (see "The panel's key" in `docs/api.md`). The id
is alone on stdout; the path `/app/<id>`, to append to the address the panel is
served at, and a reminder go to stderr. With `--json` stdout is one object with
`admin_id` and `path`, and stderr stays empty.

The id is not a cryptographic secret, since the session and the admin role are
the barrier, but it is not public either: this is the one command that prints
it. It is absent from every plan, report and `--json` output of the other
commands, from `epistle status` and from the logs. Do not post it, link it from
a public page or paste it into a ticket.

With no id yet (the panel is not installed or the stack was not updated since),
the command exits 2 and says how to get one. A file at the id's place that holds
anything but a lower-case UUID v4 is an error that names the file and not its
content.

## Domains (`epistle domain`)

```sh
epistle domain list
epistle domain list --json
epistle domain show example.org
epistle domain show example.org --json
epistle domain add new.example.org
epistle domain add new.example.org --dry-run
epistle domain add notifications.example.org --send-only
epistle domain add inbound.example.org --receive-only
epistle domain remove old.example.org [--yes|-y]
epistle domain disable example.net [--yes|-y] [--dry-run]
epistle domain enable example.net [--dry-run]
epistle domain set example.org [--quota 10G | --no-quota] [--submission-rate 50 | --no-submission-rate] [--send-only | --receive-only | --full] [--dry-run]
epistle domain alias add alias.example.org example.org
epistle domain alias remove alias.example.org [--yes|-y]
epistle domain import [--yes|-y] [--dry-run]
```

The hosted domains, their roles, their switches and the domain aliases live
in `<data_dir>/domains.toml` (see
[configuration](configuration.md#the-domain-state-file)), not in the
configuration file. Every command below that changes them writes that file
and nothing else, except `remove`, which also archives the removed domain's
key directory (see [DNS](dns.md)); the running server reloads it within a few seconds, so no
command restarts `mail`. The command waits for the reload the way `account`
commands do, and the JSON result's `reload` is `loaded`, `no-server` or
`timed-out`. The first change, or the first start of `serve`, writes the file
from `domains`, `domain_aliases` and the role lists of the configuration file;
after that, edits to those lists in the configuration file are ignored, the
server says so in its log, and `domain import` copies them in again. Only
`set --quota` and `set --submission-rate` still edit the configuration file
and restart `mail`, since the per-domain limits live there.

On a split stack (the certificates container runs), a change that adds or
removes a hosted domain or an alias says on stderr that the certificates
container learns it at the next `epistle stack update`: that container reads
its own copy of the names, which `stack update` writes again (see
[splitting `mail` into containers](operations/container-split.md)). `set`
changes neither, so it prints no such line.

`list` writes every configured domain with the domains that target it
(`ALIASES TO`) and the domains it targets (`ALIASES FROM`). `show` writes
the alias edges plus the accounts and aliases that route mail through
the domain, so the operator can see what depends on it before removing
it. Both name the domain's role (`ROLE`; `full`, `send-only`, `receive-only` or `disabled`). JSON records
contain `domain`, `enabled`, `role`, `aliases_to`, `aliases_from`, `accounts`
and `aliases`.

`disable` switches a domain off without removing it: the domain's `enabled`
becomes `false`, and once the server reloads the file mail for it is rejected at RCPT
exactly like mail for an unknown user (a permanent 550, so senders get a
bounce, not a retry), and no account may send as an address in it (SMTP
submission, the API and JMAP all refuse). Accounts, mailboxes, aliases and DKIM
keys stay. Its DNS changes to say the same: the publisher replaces the MX with
the null MX and the SPF with `v=spf1 -all`, sets the DMARC policy to `reject`
and retires the DKIM, MTA-STS, TLS-RPT and client-locator records it wrote
(see [`dns.md`](dns.md#domain-roles)); `enable` puts them back. A mailbox is still reachable by the account's own
name over IMAP and POP3, but logging in with an address in the disabled domain
fails, because that address no longer resolves. Mail already in the outbound
queue with a sender in the domain is accepted mail and is still delivered; the
command says how many messages that is, and `queue remove` drops one.
Autoconfig and autodiscover stop answering for the domain, and
`GET /api/v1/domains` names it under `disabled`. `masked add` refuses a
disabled domain (exit 2), and `account add` and `alias add` create an address
there with a warning on stderr that it receives and sends nothing until the
domain is enabled. `disable` asks first (see
[Prompts and `--yes`](#prompts-and---yes)), refuses an unknown domain with
exit 2, and refuses to switch off the last enabled domain of a server that
has listeners (exit 3, a rule of the server). `enable` switches it back on,
with the role it had. Both report `result` `unchanged` when the domain is
already in that state, and the JSON result carries `domain` and `enabled`.

`set` writes the per-domain default storage quota (`domain_quotas`) and the
per-domain submission rate in messages per minute
(`domain_submission_limits`). It commits both limits and the role together
in `<data_dir>/domains.toml`, also used by the management API; the configuration
file stays read-only and the file watcher applies the change. `limits show`
reads these effective overrides. Name
at least one of `--quota`, `--no-quota`, `--submission-rate`,
`--no-submission-rate`, `--send-only`, `--receive-only` or `--full`; a flag left
out keeps its value, and `--no-…` removes the override. `--send-only`,
`--receive-only` and `--full` set the domain's role (see below); they cannot be
given together. A zero rate is refused (it would lift the limit; use
`--no-submission-rate`), and so is an unknown domain. The JSON result carries
`domain` and what it touched (`quota`, `submission_rate`; `null` once
removed; `role`). `show` prints both overrides.

A domain has a role, `full` by default. `add --send-only` and `set
--send-only` give it the `send-only` role; `set --full` takes it back. A send-only domain only sends mail, so its DNS is SPF, DKIM, DMARC
(without `rua=`) and MX: no MTA-STS, TLS-RPT, SRV, `autoconfig` or
`autodiscover` record. `dns-records`, `domain add`, `srv-records`,
`verify-dns`, `status` and the automatic publisher all read the same set, so
what is printed is what is checked and what is written; `verify-dns` shows the
omitted records as `skipped`. Changing the role changes what is expected, and
the publisher retires only the records its ledger says it wrote. `domain
remove` drops the role with the domain. See [`dns.md`](dns.md#domain-roles).

`add --receive-only` and `set --receive-only` give the domain the
`receive-only` role: a domain has one role. A receive-only domain only receives mail, so
its DNS carries the null SPF (`v=spf1 -all`), a `reject` DMARC policy and no
DKIM key, and nobody may send as an address in it: SMTP submission, the API and
JMAP refuse, and a forward, a Sieve redirect or a vacation reply for mail to it
is dropped. A domain that neither sends nor receives is not a role: use
`disable`, which wins over both lists and also gives it the null MX.

`add` validates the name with the loader's rule for a domain name (a name
with a trailing dot, a space or a look-alike script is refused, and a Unicode
name is refused with the ASCII form to write instead), stores it lowercase and
prints the DNS records the operator must publish for the new domain. It
refuses when the domain is already configured, when it is a domain alias or
the target of one, or when the server would refuse the result. The new domain
also gets an SRS secret of its own, kept in the state file.

With `[dkim]` configured, `add` also gives the new domain a DKIM key of its
own: the Ed25519 key (and the RSA key, when `[dkim]` signs with one) is written
`0600` under `<data_dir>/keys/dkim/<domain>/`, and the domain's entry in the
state file names it with the selectors `own<day>` and `ownrsa<day>`, which are not the
ones `[dkim]` publishes, so the new record never replaces the one the default
key is still published under. The records `add` prints are that key's. A key
of the domain's own means a leaked key signs only as that domain.
`--shared-dkim-key` keeps the old behaviour (the domain signs with the
`[dkim]` key, which `config-check` and `status` then report). A domain the
configuration file already names in `[[dkim.domain]]` keeps that key.
`--dry-run` shows the entry and writes no key. The running server loads the
new key and the new secret when it reloads the file, and signs the domain's
mail with them from then on. `remove` moves the domain's key directory to
`<data_dir>/keys/dkim/removed/<domain>-<timestamp>` and keeps its `selectors`
file, so the selectors it used stay reserved (see [DNS](dns.md)); the archive
is yours to delete once the record is gone from DNS; an entry of the configuration file for
a domain that is no longer hosted is ignored. The records are published by the
DNS reconcile loop on its next run, which reads the hosted domains again each
time; the key's rotation is scheduled at the next start of `serve`.

`remove` walks every account (static `[accounts]` plus `<data_dir>/accounts.toml`),
every `[alias]` and its members and senders, every domain alias, every
masked address on disk, the catch-all domains of every account (static and
dynamic), `[acme] domains` and every `[[tenant]]`. If any of
those still uses the domain, the command fails with a message that lists each
offender by category (`account alice@example.org`, `alias team@example.org`,
`domain_aliases maps alias.example.org to example.org`,
`masked address ...`, `account bob catches example.org`). The file is only
written after every offender has been cleaned up.

`domain alias remove` drops a single key. Both removals ask first (see
[Prompts and `--yes`](#prompts-and---yes)).

`domain alias add` adds a domain alias. The target must already be a
configured domain; the alias name must not be another alias or a configured
domain.

`import` replaces the hosted domains, roles, switches and aliases of the state
file with what the configuration file declares, after asking (see
[Prompts and `--yes`](#prompts-and---yes)). A domain that stays keeps the key
and the secret it was given; a domain that would go is refused while something
still uses it, as `remove` is. A state file that does not parse, which stops
the server and every command from loading, is moved aside to
`domains.toml.bad` and replaced.

Every change runs under the same lock as the other data-directory stores,
checks that the server would load the result, and replaces the file
atomically, owner-only. A change that changes nothing writes nothing and
reports `unchanged`. Secrets never appear in `show`/`list` output, and
`--dry-run` prints the unified diff of the state file, with the SRS secret
hidden, without writing.

## Aliases (`epistle alias`)

```sh
epistle alias list
epistle alias list --json
epistle alias show team@example.org
epistle alias add team@example.org alice@example.org bob@example.org
epistle alias add team@example.org alice@example.org --sender ceo@example.org --list-id team.example.org --visible
epistle alias remove team@example.org [--yes|-y]
epistle alias member add team@example.org carol@example.org
epistle alias member remove team@example.org bob@example.org
epistle alias sender add team@example.org ceo@example.org
epistle alias sender remove team@example.org ceo@example.org
epistle alias enable team@example.org
epistle alias disable team@example.org
epistle alias add team@example.org alice@example.org --dry-run
```

`list` writes every `[[alias]]` with its enabled state and visibility
(default `hidden`, `visible` only with `--visible` on add). `show`
writes `address`, `members`, `senders`, `hidden`, `list_id` and
`enabled`. When `senders` is empty, `show` prints `(any member)` instead
of an empty string so the operator is not misled.

`add` writes one alias. The address must not already be used
by another alias, by an account (static `[accounts]` or `<data_dir>/accounts.toml`),
or by a masked address (`<data_dir>/masked.json`). The address must also
live in a configured domain. Members and senders must be valid email
addresses; at least one member is required.

`remove` drops the whole row, after asking. `member add|remove` and
`sender add|remove` edit one entry on an existing alias; `member remove`
refuses to leave an alias with no members (use `alias remove` for that).
`enable` and `disable` toggle the disabled flag in `<data_dir>/aliases.json` through
`AccountStore::set_alias_enabled`. The dynamic store is hot-reloaded by
the 2 s file watcher, so the change takes effect without a restart and
without going through the config engine.

Aliases are kept in `<data_dir>/address-aliases.toml`, written with the same
rules and the same lock as `POST /api/v1/aliases`, and the running server
reloads the file within seconds. The `[[alias]]` tables of the configuration
file are the seed: they are copied into the file at the first write or the
first start of `serve`, and edits to them afterwards are reported and not
applied. Through the command the members may be addresses the directory
cannot route to; the API takes only accounts of this server.

`enable` and `disable` write `<data_dir>/aliases.json` and do not touch the
alias file. `--dry-run` prints the diff of the alias file without writing.

### Who may write to an alias

```sh
epistle alias rules allow-from team@example.org example.org partner@example.net
epistle alias rules deny-from team@example.org '*.spam.example.net'
epistle alias rules allow-from team@example.org partner@example.net --remove
epistle alias rules clear team@example.org [--list allow-from|deny-from]
```

An alias has the two lists about senders, `allow-from` and `deny-from`, with
the entries and the meaning described for `epistle account allow-from`: an
empty `allow-from` accepts everybody, a sender on a non-empty one must also
have passed SPF or DKIM, a `deny-from` entry wins, and a refusal is a `550
5.7.1` at `RCPT TO`. They apply besides the lists of each member account, so
mail to the alias is refused when the alias or any of its members refuses the
sender. An alias does not send mail, so it has no `allow-to` or `deny-to`.
`show` prints the lists once the alias has any, and `--dry-run` prints the diff
of the alias file. The rules are written to `<data_dir>/address-aliases.toml`
with the alias; a release that predates them refuses a file in which an alias
has rules, so clear them (`rules clear`) before going back to such a release.

## Antispam (`epistle antispam`)

```sh
epistle antispam show
epistle antispam set greylist-delay 5m
epistle antispam set clamd-socket /run/clamav/clamd.sock
epistle antispam set clamd-on-found reject
epistle antispam set clamd-on-error defer
epistle antispam set scan-authenticated off
epistle antispam set first-time-sender-delay 1m
epistle antispam set clamd-timeout 30
epistle antispam set clamd-max-size 26M
epistle antispam set subjectpass on
epistle antispam set llm-uncertain-low 0.3
epistle antispam set llm-uncertain-high 0.9
epistle antispam unset greylist-delay
epistle antispam add dnsbl-zones zen.spamhaus.org
epistle antispam remove dnsbl-zones zen.spamhaus.org
epistle antispam add dnsbl-zones zen.spamhaus.org --dry-run
```

`show` writes every key and its current value. The three DNSBL list
keys (`dnsbl-zones`, `dnsbl-domain-zones`, `dnsbl-url-zones`) print as
`<key>\t<comma-separated values>\tconfigured` (or `(empty)\tdefault`).
The LLM block fields (`llm-endpoint`, `llm-model`, `llm-api-key-env`)
print as `set`/`unset` only, the values are secrets and never appear
on stdout.

Besides the DNSBL lists, the keys are `greylist-delay` and
`first-time-sender-delay` (durations such as `5m`; whole seconds also work), `clamd-socket`,
`clamd-on-found` (`quarantine` or `reject`), `clamd-on-error` (`accept` or
`defer`), `clamd-timeout` (whole seconds, default 30), `clamd-max-size` (bytes or a
`K`, `M`, `G`, `T` suffix), `scan-authenticated` and `subjectpass` (`on` or `off`),
the LLM block (`llm-endpoint`, `llm-model`, `llm-api-key-env`) and the band
`llm-uncertain-low` and `llm-uncertain-high` (numbers from 0.0 to 1.0, low below high).

`set <key> <value>` writes one key. For list keys the value replaces
the whole list; for every other key exactly one value is accepted.
`unset <key>` removes the key. `add <key> <value>` and `remove <key> <value>`
edit one entry on the three DNSBL lists. SubjectPass `on` requires a
`[database]` section (the uncertain band needs the Bayesian score);
`clamd-socket` is refused when `[scanner_hook_url]` is already set,
surfacing the loader's exact refusal message.

Every action preserves the rest of the file, validates before writing,
and follows the same restart policy as the other resources. Secrets are
never accepted as command-line arguments (the LLM endpoint and model
live in the config, and the API key is the name of an environment
variable the server reads at startup). `--dry-run` prints the validated
unified diff without writing or restarting.

### Sender reputation (`epistle antispam reputation`)

```sh
epistle antispam reputation list [--limit N] [--offset N] [--json]
epistle antispam reputation show DOMAIN|ADDRESS [--json]
epistle antispam reputation reset DOMAIN|ADDRESS
```

Lists, shows and resets the sender reputation tallies kept in PostgreSQL. A key
is a domain, or a full address for a domain in `reputation_shared_domains`. Each
count is faded to the moment it is read, by `reputation_half_life_days`. `reset`
removes the tally and the hourly spam cap its networks held for that key; the
next message is judged afresh. Needs `[database]`. What is counted is set out in
[configuration.md](configuration.md) under `[antispam] reputation`.

### DNS blocklist test (`epistle antispam dnsbl test`)

```sh
epistle antispam dnsbl test
epistle antispam dnsbl test spamhaus.org --json
```

Probes the configured DNS blocklists now with their test entries and prints the
state of each and what each entry answered. The optional argument is a zone as
configured or its public label; lists are printed by public label only. Nothing
is paused or saved. A zone named in `[dnsbl_health] skip_zones` is probed too,
and marked as skipped by the periodic probe. With `--json` the result is
`{"probes": [{"zone", "list", "state", "skipped", "must_be_listed", "must_not_be_listed"}]}`,
each of the last two `{"name", "answers"}`, with `answers` `null` when the
lookup failed. See [`[dnsbl_health]`](configuration.md#dnsbl_health).

## Attachments (`epistle attachments`)

```sh
epistle attachments policy show
epistle attachments policy show --json
epistle attachments policy set mode quarantine
epistle attachments policy set macros quarantine
epistle attachments policy set block-extensions docm xlsm
epistle attachments policy set allow-extensions svg --dry-run
epistle attachments policy unset allow-extensions
epistle attachments check suspicious.eml
epistle attachments check suspicious.eml --json
epistle attachments check suspicious.eml --strict
```

`policy show` prints one `key<TAB>value` line per key in effect: `mode`,
`macros`, `encrypted-archives`, `block-extensions`, `allow-extensions`, and
the built-in `always-dangerous` list no allowance can cover.
`allow-only-extensions` and `allow-mime-types` follow when those lists have an
entry. `--json` prints the same as one object, the lists as arrays.

`policy set <key> <value>` writes one key into `[attachments]`; for the two
extension lists the values replace the list and are stored without the dot
and in lower case. `policy unset <key>` restores the default. Each edit is
validated before it is written: an always-dangerous extension in
`allow-extensions` is refused with the loader's message. With `--json`,
`set` and `unset` print the result object of the other configuration edits
(`result`, `action`, `key`, for `set` the `value` stored, and `reload`);
`--dry-run` prints the diff instead, inside the object under `--json`. The
mail service is restarted as for the other configuration edits.

`check <file.eml>` inspects one message with the policy in the
configuration and delivers nothing. For every attachment it prints the
name candidates, the declared types, the real type and the reasons, then
the verdict (`deliver`, `flag`, `quarantine` or `reject`, with the reasons
that decided it) and whether a submission of that message would be
refused (never, when `scan_authenticated` is off). With `mode = "off"` the
parts are still judged, and the verdict is `deliver`. Names and types come from the sender: the text output shows
control and formatting characters as `\u{202e}` escapes, and `--json`
escapes every character outside ASCII. A file over `max_message_size` is
refused before it is read (exit `2`; an unreadable file exits `1`). Run
with `sudo`, the file is copied for the service account up to 25 MiB, the
default message size, so a larger message has to be checked by running the
command as the service account. A link is refused, not followed. The
exit code is `0` whenever the message was judged, whatever the verdict;
with `--strict` it is `3`, a refusal by policy, when the verdict is
`quarantine` or `reject`, so a script can gate on it and tell it from an
unreadable file (`1`) or a bad argument (`2`). `--json` prints the same
object either way. See [attachments.md](attachments.md) for what is detected.

## Stack (`epistle stack`)

Install the signed repository with the [installer](https://apt.glyndor.net/install/epistle).
With the repository configured, the production sequence is:

```sh
sudo apt install epistle
sudo epistle init
sudo epistle stack up
sudo epistle stack ps
```

Init writes `/etc/epistle/mail.toml` and
`<data_dir>/compose/compose.yaml`. Stack defaults to that config path;
`--config F` selects another file and works before or after the subcommand.
When invoked as root, init and every administration command that takes
`--config` run as `glyndor-epistle`, using its home directory and rootless
Podman environment. This includes account, password, API key, backup,
archive, and configuration-reading commands. The service manager runs
`serve` and `mta-sts-serve` directly; key generation, token hashing, help,
version, and the local test harness use the invoking user. If its user runtime
is absent, run `sudo loginctl enable-linger glyndor-epistle` and retry.
Use absolute paths for file arguments when invoking administration commands with sudo.

A file or directory you name on such a command does not have to be readable
by `glyndor-epistle`. Run as root, epistle copies the inputs (`init
--answers`, `import --maildir`, and `migrate`'s `--password-file`, `--ca-file`
and `--from`) into a private directory the account owns, and moves the
outputs (`migrate --passwords-out`, `export --maildir`) to where you asked
once the command succeeds, owned by root and readable only by it. The copy is
removed when the command ends. Symbolic links and special files are refused,
and a copy is bounded: 16 MiB for a file, 64 MiB for a Mox configuration
directory, and 4 GiB for a Maildir to import, which would otherwise take
twice its size on the data disk. For a larger Maildir, make it readable by
`glyndor-epistle` and run the import as that account. Run as root, `export
--maildir` writes into a missing directory or an empty one owned by root, and
stops, keeping nothing, if the export would leave its filesystem with less
than 5% free. An output that is a link, a hard link, or not owned by
`glyndor-epistle` is refused rather than copied. The paths in
`dns provider set` and `storage blobs set` are stored in the configuration
for the server to read, so those files must be readable by the account where
they are.

Stack requires podup 8.6.1 or newer, which in turn requires Podman 6.2.0 or newer. A failed podup command stops the
sequence and its exit code becomes epistle's exit code.

| Command | What it does |
|---|---|
| `sudo epistle stack up` | Runs `podup up -d --remove-orphans`, then `podup autostart install` to enable and start the project's user service, and writes the [boot drop-ins](#boot-drop-ins). The orphans go with it: a container the compose file no longer names still holds the DNS credential and the ACME account key. It returns after starting; the service brings the stack back after reboot. On a stack that runs the certificates container it also puts the ACME account key where that container reads it: a key that is nowhere, or two copies that differ, stops `up` with a message naming the paths instead of starting a container that cannot renew. Once the stack is up it waits for `certs` to settle, judged the way `stack certs` judges it (two `podup ps` looks fifteen seconds apart, with the same start in both); a failure says what the two looks saw and exits non-zero. The copy of the account key under `<data_dir>/acme`, which `mail` can read, is removed only once `certs` holds the key. |
| `sudo epistle stack down` | Runs `podup autostart uninstall`, then `podup down`, and removes both [boot drop-ins](#boot-drop-ins). Database volumes and bind-mounted data are kept. |
| `sudo epistle stack ps [--json]` | Lists running services as a table or JSON. |
| `sudo epistle stack logs [--tail N \| --all] [--since WHEN] [--until WHEN] [--merge \| --no-merge] [--raw] [--follow] [SERVICE]` | Shows the last 200 lines of every service (or of `SERVICE`), where `podup` alone prints each service from its beginning. `--tail N` changes the number of lines per service and `--all` shows each log whole. `--since` and `--until` take a duration such as `10m` or `1h30m`, or a time such as `2026-11-15T08:00:00`. When more than one service is shown the lines are interleaved in time order, each with its time; `--no-merge` prints one service after the other instead, and `--merge` interleaves even a single service, which adds the time. A message longer than 500 characters is cut and says how many bytes were left out; `--raw` prints it whole. A line is never held whole in memory, so a container that prints megabytes without a newline does not exhaust it. `--follow` streams the services in the order the lines arrive, still cut unless `--raw`. It has no `--json` form. |
| `sudo epistle stack restart [SERVICE]` | Restarts the stack or one service, then checks the boot unit like `apply`. |
| `sudo epistle stack apply` | Applies what commands run with `--no-restart` left waiting: `podup up -d` to recreate what changed, then one restart of `mail`. |
| `sudo epistle stack stop [SERVICE]` / `sudo epistle stack start [SERVICE]` | Stop or start the whole stack, or one service, without removing containers. `stop` leaves the autostart unit as it is. `start` starts the containers that exist and never recreates, builds or pulls, and then installs the boot unit if it is missing, disabled or out of date. `stack stop mail` is how to take the mail server down for `epistle restore` while the database stays up to receive the dump. |
| `sudo epistle stack update` | Renders `compose.yaml` again with this release's code, shows what changed and replaces it, then runs `podup up -d` so only changed services are recreated. In default mode it also restarts `mail`, and `certs` when the stack runs it, if `up` did not recreate them, so they run the host binary the new .deb installed, and fails unless each started during the update and reports the installed version (a service whose definition, with `compose.override.yaml` merged in, no longer mounts the host's `/usr/bin/epistle` anywhere is left out of both, and the update says which); in custom image mode it runs `podup pull` first. Before any of that it dumps the stack's database to `<data_dir>/backups/pre-<version>-<timestamp>-<id>.sql.gz` (unless an earlier attempt at this version kept that dump and has neither come back healthy nor been rolled back, which is then used and no new one is taken; otherwise the dumps an earlier attempt left are removed first), where `<id>` is a UUID v7 that keeps two dumps taken in the same second apart (mode 0600, the newest three `pre-*` dumps kept while the update runs, and the oldest dump of each version never pruned; an attempt at another version that is still pending keeps its dump), because the new server migrates the schema when it starts; a failed dump stops the update before anything changes. On a stack that runs the certificates container, the update then writes `<data_dir>/certs-config/mail.toml` again from the configuration `mail` serves, so a missing or stale file is regenerated before the compose file that mounts it; `certs` reads the file at start, so when `up` did not recreate the container the update restarts `certs` (whether or not this run changed the file) and then waits for it to settle. A stack whose compose file predates the read-only mount of `<data_dir>/certs-config` in `mail` has `mail` stopped first, and it comes back with the new mount. Afterwards it waits up to five minutes for `mail` to report healthy and runs the `config`, `ports` and `db` checks of `epistle status`; on a stack that runs the certificates container it also waits for `certs` to settle, judged the way `stack certs` judges it (two `podup ps` looks fifteen seconds apart, with the same start in both), and runs the `tls` check as well, since that is the check that reports the container; a failure names the area and exits non-zero, and the apt upgrade prints it framed with the rollback command. When all of that passes, it deletes the `pre-<version>-*` dumps it took (a dump `db upgrade` took stays) and the images the previous compose file named and the new one does not, such as an older ClamAV digest or the version-tagged epistle image of a stack created by an earlier release. An image is removed only when no container of the service account uses it, so one that is still in use, or that carries another name, stays and the update says so; a failed update keeps the dumps and the images. Data and volumes are kept. Before it writes the new file it moves the storage and OAuth signing keys out of data_dir (when the configuration is a symlink, the file it points to is the one that is updated and the link stays), and once `db` runs it takes SUPERUSER away from an `epistle` role an older release created (see [the container stack](operations/container.md#the-database-roles)). |
| `sudo epistle stack resources [--json]` | Lists each service's `mem_limit` and `pids_limit` from `compose.yaml`, and their sum. Does not run `podup`. |
| `sudo epistle stack resources set SERVICE [--memory SIZE] [--pids N] [--json]` | Changes the limit of `mail`, `db`, `clamav` or `freshclam` (`SIZE` is a whole number with `k`, `m` or `g`) in `compose.yaml`; `mail` is refused less than five messages of `max_message_size` and 256 MiB (381 MiB at the default 25 MiB), so the budget derived from its limit holds one message, where `init` records answered limits, so `stack update` keeps it. The running container keeps its old limit until `sudo epistle stack update` recreates it. `set` and `stack update` take the same lock on `compose.yaml` (`.compose.yaml.lock` beside it), so one waits for the other and neither loses the other's change. |
| `sudo epistle stack certs enable\|disable [--yes]` | Asks before it changes anything (`--yes` skips the question). `enable` moves the ACME renewal, the TLSA refresh and the DNS credential into a `certs` container and recreates `mail` without the credential or the ACME account key; it refuses a configuration without `[acme] challenge = "dns-01"` and a `[dns]` provider, and it refuses a DNS credential it cannot read and an install with no ACME account key anywhere, before it touches the stack. The account key is copied to `secrets/acme_account.key` beside data_dir and the copy under `<data_dir>/acme` is removed only once `mail` and `certs` are up; a failure puts the previous `compose.yaml` back. No command creates an account key: a key that is nowhere is refused, because a new key is a new account with the authority. The compose file is rewritten under the lock beside it (`.compose.yaml.lock`), the same one `stack update`, `stack resources set` and `dns provider set` take, so one waits for the other and none loses the other's change. `enable` also writes the configuration the `certs` container starts with (and, on a stack that already runs `certs`, writes it again when it is missing or stale and restarts the container), `<data_dir>/certs-config/mail.toml` (mode 0600, no password hash, no API token hash, no DKIM key path), before the compose file that mounts it; `disable` deletes it, copies the key back and returns to one `mail` that renews. See [the split plan](operations/container-split.md). |
| `sudo epistle stack rollback [--to VERSION] [--yes]` | Asks before it changes anything (`--yes` skips the question; without a terminal and without `--yes` it exits 2). Puts back the binary the last upgrade replaced (the preinst keeps the two newest under `/var/lib/epistle-rollback`, root:root mode 0700) and, when the new release already migrated the schema, restores the first dump `stack update` took before the restart for that version. A stack running the certificates container is first returned to one `mail` with `stack certs disable`, since an older binary may not know `serve --role`. See [Rolling back an upgrade](#rolling-back-an-upgrade). |

### Boot unit: what starts the stack, and what each command does

A reboot only starts the containers that exist. The user unit
`podup-epistle.service` (installed by `podup autostart install`) runs
`podup up -d --no-build --pull never`, so nothing is built, pulled or
recreated at boot, and an image that is not in the account's container
storage makes the start fail. A version change is `sudo epistle stack update`,
the only command that pulls.

| Command | Containers | Boot unit |
|---|---|---|
| `stack up` | Creates what is missing and recreates what changed in `compose.yaml`; containers that exist and match are only started | Always installs it |
| `stack start` | Starts the existing containers, recreates nothing | Installs it, without starting it, when missing, disabled, not loaded or out of date |
| `stack apply`, `stack update`, `stack restart`, `stack certs enable\|disable`, `db upgrade`, a service edit that recreates a container | As each documents | Same check as `start`, once the command has succeeded |
| `stack stop`, `stack down` | Stop (`down` also removes) | `down` removes it and its drop-ins; `stop` leaves them; neither checks it afterwards |

The check reads the unit, compares the compose files it lists with the ones
the stack runs from now (`compose.yaml` and `compose.override.yaml` when it
exists), and installs the unit only when it differs, with `podup autostart
install --no-start` followed by `systemctl --user enable`. It never starts the
unit (the `enable --now` of a plain `autostart install` would run its `up -d`
at once, which can recreate a container whose definition changed), and its
only podup call is that install: it never runs `up`, `build`, `pull`,
`restart` or `down`. A stack taken down with `stack down` has no unit until
the next `stack up`.

#### Boot drop-ins

Two drop-ins harden the unit. Neither has an `Exec` line, so the unit keeps
running `up -d --no-build --pull never` and a reboot never builds, pulls or
recreates anything. Both are idempotent (a file that already holds the text is
not touched) and both are removed by `stack down`. The retry drop-in is
written wherever the unit is checked (`stack up`, `start`, `update`, `apply`,
`restart`, `certs enable|disable`, `db upgrade`); the order drop-in by `sudo
epistle` for `stack up`, `start`, `update`, `apply`, `restart`, `certs` and
`init`, and only once the command succeeded and the unit exists.

| Drop-in | Where | What it does | Who writes it |
|---|---|---|---|
| Retry | `~glyndor-epistle/.config/systemd/user/podup-epistle.service.d/10-epistle.conf` | `Restart=on-failure`, `RestartSec=30s`, `StartLimitIntervalSec=0` (the retry never gives up) and `TimeoutStartSec=15min`, because a `oneshot` unit otherwise waits for ever. `Restart=` on a `oneshot` unit needs systemd 244; an older one is left alone and `status` says so. | The service account. `[boot] restart_on_failure = false` removes it. |
| Order | `/etc/systemd/system/user@<uid>.service.d/glyndor-epistle-boot.conf` | The account's user manager `Wants=network-online.target` and starts `After=network-online.target systemd-sysctl.service`, and `RequiresMountsFor=` the `data_dir` when it is on a mount of its own. A user unit cannot be ordered against a system unit, and the manager is one. | Root only: `sudo epistle` writes it from the process that hands over to the account, after the command succeeded. Run as the account it writes nothing and `status` warns. `[boot] order_after_network = false` removes it. |

`apt purge epistle` removes the system drop-in; the user one goes with the
account's home. The `boot` area of `epistle status` shows both.

A port published on an address that something else creates at boot, such as the
interface of a WireGuard tunnel, needs one more drop-in that epistle cannot
write for you, because it does not know which unit creates the address. The user
manager of the account starts after the network and the sysctl and after nothing
else, so the boot unit can run before the address exists and fail with `Cannot
assign requested address`. The retry drop-in then tries again every 30 seconds,
but ordering avoids the failed start. The `port addresses` item of the `boot`
area names the interface and the unit, and prints the drop-in:

```ini
# /etc/systemd/system/user@<uid>.service.d/glyndor-epistle-address.conf
[Unit]
After=wg-quick@wg0.service
Wants=wg-quick@wg0.service
```

Run `sudo systemctl daemon-reload` after writing it. When the boot unit has
failed for this reason, the `boot unit` item quotes the journal line.

Keep container customizations in
`<data_dir>/compose/compose.override.yaml`. Init preserves this file and its
permissions. Every stack invocation passes `-f compose.yaml`, then
`-f compose.override.yaml` when it exists; later values override the base.
Init regenerates the base file on reruns, and so does `stack update`: it
takes the database choice, a custom mail image, the DNS token forwarding and
the config path from the existing `compose.yaml`, and the published ports
from the listeners in the config. Anything else edited in `compose.yaml` is
replaced, so keep it in the override. Add or remove an override and the next `stack start`, `apply`, `update` or
`up` records the current file list in the autostart unit.

The default compose file runs the host's `/usr/bin/epistle`
(provided by the `.deb`, a statically linked musl binary) bind-mounted
read-only into the digest-pinned `gcr.io/distroless/static-debian13:nonroot`
base. An explicit `image` in the init answers lets the operator select a
custom mail image instead (the host binary is then not mounted). The
generated base records which mode the file is in via `x-epistle-managed-image`:
true for the default host-binary shape, false for a custom image.

The optional web panel comes from the `epistle-panel` package, which installs
one file, `/usr/share/glyndor/epistle-panel/image`, holding the image
reference `ghcr.io/glyndor/epistle-panel:<version>` (a tag, no digest). `init`
and `stack update` read that file: it must hold exactly that repository and a
plain tag on one line, and anything else stops the run with an error naming the
file. `services.panel` in the answers file overrides the package: `false` keeps
the panel out of a stack that has the package, `true` makes `init` fail when the
package is missing, and a missing key leaves the package to decide. The choice
is kept in `x-epistle-panel` in `compose.yaml`, so `stack update` keeps it.
The panel needs the management API: with the package installed and
`services.api` off, `init` and `stack update` say so and add no panel.

With the package installed and the API on, the stack runs a `panel` service
beside `mail`. It is the panel's own image, hardened like the others: a
read-only root file system, every capability dropped, `no-new-privileges`, the
uid 65532 the image declares, a tmpfs `/tmp`, and the limits
`[resources.panel]` sets (512 MiB and 128 processes by default). Its three
files — the API key, the session secret and the admin id — reach it as
read-only compose secrets under `/run/secrets`, and it reads them through
`EPISTLE_API_TOKEN_FILE`, `EPISTLE_PANEL_SESSION_SECRET_FILE` and
`EPISTLE_PANEL_ADMIN_ID_FILE`, so no secret is ever in the environment. Its
healthcheck asks the runtime for its own sign-in page
(`http://127.0.0.1:7587/`), because the image carries no shell and no curl.

**The panel shares the mail container's network namespace**
(`network_mode: "service:mail"`), and that is what lets it reach the API: the
management API binds `127.0.0.1` inside the mail container, where it is closed
to the network by design, and no container in a network of its own reaches the
host's loopback. So the panel talks to the API on `127.0.0.1` of that
namespace, and to nothing else of the host's own services. The API sees every
panel request from one address, `127.0.0.1`.

The panel's own port is published by the mail container, which owns that
namespace: a container that shares another container's namespace cannot
publish a port of its own, so `compose.yaml` carries
`127.0.0.1:7587:7587` in the `ports:` array of `mail` while the panel runs.
The port is on the host's loopback because the panel serves plain HTTP: TLS is
the operator's reverse proxy, the same reason the API and WebDAV are published
on loopback. The panel's address is therefore `http://127.0.0.1:7587`, and
its admin area is at `/app/<id>` (see `epistle panel admin-id`).

Apt upgrades refresh the stack only when `podup-epistle.service` exists
and is enabled for `glyndor-epistle`. Failures print a warning and leave
the package installed; retry with `sudo epistle stack update`. Stacks
disabled with `stack down` stay disabled until `stack up`.

### What the package does on install and upgrade

The rpm and pacman packages run no script and leave this to
`sudo /usr/lib/epistle/setup`; see
[rpm and pacman packages](operations/packages.md).

The `postinst` of the `.deb` runs on every install, upgrade and
`dpkg-reconfigure epistle`. It creates the `glyndor-epistle` account and its
directories, adds the subordinate id ranges, turns on linger, enables the
account's `podman.socket`, applies the port floor and, on an upgrade of an
enabled stack, runs `epistle stack update`. Each step does only what is still
missing, so running the script again is safe.

Some steps depend on something that finishes a moment later: the lock that
`usermod` takes on `/etc/subuid`, a name service that has not caught up with a
new account, and the user manager that linger starts in the background
together with its bus (`/run/user/<uid>/bus`). The script tries those steps up
to five times, two seconds apart, and waits up to ten looks (about eighteen
seconds) for the user manager before it enables the socket or updates the
stack. `epistle move-subids` does the same for the lock and for the manager it
restarts.

A step that still fails does not stop the others and does not fail apt. The
script prints one line on stderr that names what failed and the command that
repeats it, and exits 0, so dpkg marks the package as installed even though
that step did not happen. What stays undone is exactly what the line names;
nothing is rolled back. When the account cannot be created, everything that
needs it is skipped (directories, subordinate ids, linger, the Podman socket,
the stack update) and the package is configured without them: running
`sudo dpkg-reconfigure epistle` repeats the whole script once the cause is
gone, and `epistle init` refuses to continue until the account exists. A
directory that already exists is never changed: when its owner is not
`glyndor-epistle` or its mode is looser than the one the package uses (`0700`
for the state directories, `0750` for `/etc/epistle`), the script prints the
`chown` and `chmod` that fix it.

Apt shows these lines at the end of the upgrade:

| Message starts with | What it means | What to run |
|---|---|---|
| `could not create the glyndor-epistle account` | `adduser` failed five times; the steps that need the account were skipped. | `sudo dpkg-reconfigure epistle` |
| `could not create <dir>` | `install -d` failed five times. | `sudo dpkg-reconfigure epistle` |
| `<dir> is owned by ... with mode ...` | An existing directory has another owner or a looser mode. Nothing was changed. | The `chown` and `chmod` in the message |
| `could not add the subuid/subgid ranges` | `usermod` found `/etc/subuid` or `/etc/subgid` locked, or failed for another reason (see the line above it). | `sudo dpkg-reconfigure epistle` |
| `no free block of 65536 subordinate ids` | `/etc/login.defs` leaves no room for a block. It is reported once and not retried. | `epistle check subid` |
| `loginctl enable-linger glyndor-epistle failed` | `logind` did not accept the request. | `sudo loginctl enable-linger glyndor-epistle` |
| `/run/user/<uid> does not exist` or `the user manager of glyndor-epistle did not answer` | The manager had not started when the wait ended, so the socket was not enabled or the stack was not updated. | `sudo systemctl start user@$(id -u glyndor-epistle).service`, then `sudo epistle stack update` |
| `could not enable the Podman API socket` | The manager answered but refused the unit. | `systemctl --user enable --now podman.socket` as `glyndor-epistle` |
| `the stack did not come back healthy after this upgrade` | `epistle stack update` failed; the error above the frame says which check. | `sudo epistle stack update`, or `sudo epistle stack rollback` |
| `podup-epistle.service exists but is not enabled` | The upgrade did not update the stack, and the stack does not start at boot. | `sudo epistle stack start`, then `sudo epistle stack update` |
| `could not look up the uid of glyndor-epistle` | The account is missing or the name service did not answer. | `getent passwd glyndor-epistle`, then `sudo dpkg-reconfigure epistle` |

An upgrade to 0.18.0 signs every OAuth client of the server out: an access
token issued before it carries no `aid` claim, and it stops authenticating as
soon as the server has given the accounts an identifier, which happens at the
first start of the server after the update. Each client authenticates again; a
refresh begun before the update still works, because the family is bound to
the account at its first refresh. The tokens of IMAP and SMTP (OAUTHBEARER and
XOAUTH2) are the same.

To diagnose an upgrade that printed one of these, read the lines above it in
the apt output, then `systemctl status user@$(id -u glyndor-epistle).service`
and `journalctl -u user@$(id -u glyndor-epistle).service -b` for the manager,
and `sudo epistle status` for the stack. `epistle init` does not repeat those steps: it ends with the `boot`
summary, which reports linger, the user manager, the unit and the port floor
with the command that fixes each one, and it does not refuse to continue.
The same report is `sudo epistle check boot`.

### Rolling back an upgrade

`sudo epistle stack rollback` checks the root-owned store at
`/var/lib/epistle-rollback` before asking or stopping `mail`. Every parent must
be root-owned and protected from group or other writers, and the store must
have mode 0700. The version it selects is a directory in the store, and the
binary and its SHA-256 manifest inside it must be regular root-owned files
without group or other write permission. Links are rejected, and the digest
must match before the command proceeds. Before it asks anything, it reads the
evidence chain: a release older than 0.18.0 cannot read an acceptance that
carries the identifier of an account, because it drops the field and then
finds the record different from the line on disk, so the rollback is refused
while the chain holds one of them, and nothing is stopped, prepared or
replaced. It asks for confirmation,
stops `mail`, compares the migrations in the database with those in the oldest
`pre-<this version>-*.sql.gz` dump, and restores the dump only when the schema moved past it. It then copies the
kept binary over `/usr/bin/epistle` with one rename and starts `mail` on it.
Its closing message says whether the database was restored or kept.
If there is no dump from before this version, or the restore fails, nothing
is rolled back and `mail` starts again on the current binary.

The package creates the store on install or configure and saves the replaced
`/usr/bin/epistle` on upgrade as one directory per version holding the binary
and its digest. It stages that pair in an exclusive random temporary directory,
checks it, and moves it into the store with a single rename, so a copy that
fails never replaces the one already saved. It keeps the two newest versions
until the upgrade is verified: when `stack update` succeeds inside the
postinst, the postinst removes the saved generations and any staging directory
left in the store, leaving files it did not create alone, and says so on stderr.
An upgrade whose stack update failed, was skipped or found the stack switched
off keeps its copies, so a failed upgrade can still go back. A problem that
shows up after a verified upgrade has no rollback left; the dumps are gone with
it.
The version it saves has to be digits and dots, the only shape `stack rollback`
can select, so a name carrying a Debian revision, a tilde or a colon is
refused with a warning instead of taking a slot no listing can choose; so is
a part of twenty digits or more, because the command reads each part into a
64-bit integer and a part that long may not fit (the package refuses the whole
length rather than work out which ones do). A binary whose digest matches a
copy already saved is not saved again under the next name: after a manual
`stack rollback` dpkg still lists the newer version, and saving those older
bytes under it would label them with a release that is gone and push a real
copy out of the store. The upgrade says so on stderr. The same happens when you
reinstall the same binary (`apt install --reinstall`, or a package that only
changes Debian metadata): no new copy is saved and the line is the only trace.
Copies from the old `/var/lib/glyndor/epistle/rollback/` layout are ignored and
never installed, including when owned by root. If only legacy copies exist,
rollback remains unavailable until an upgrade saves a trusted copy in the new
store. The package warns when it finds legacy copies, and removes them together
with the new store's generations once a stack update has verified the upgrade.
Purging the package removes
the new store. Database dumps live under `<data_dir>/backups`, where
`stack update` can write them as the service account, and it deletes them
itself once the update is verified.

Limits:

- dpkg still lists the newer version as installed, so the next `apt
  upgrade` replaces the binary again. Hold the package with `sudo apt-mark
  hold epistle` until a fixed release, or install the older package with apt
  when the archive still has it.
- Whatever the database took after the dump (new accounts, flags, queue
  state) is gone once the dump is restored. Message files on disk are kept.
- Only the binary and the database go back; the compose file stays as
  `stack update` rendered it.
- The store is trusted only through a plain path: `/`, `/var` and `/var/lib`
  must be real directories owned by root, not links, and not writable by group
  or other. On a host where one of them fails that check (a `/var` that is a
  link, for example), the preinst does not create or fill the store. It prints `could not prepare the root-owned rollback store; rollback is
  unavailable` on stderr and the upgrade goes on, so the only trace is that
  line in the apt output. `sudo epistle stack rollback` then refuses with the
  reason. Check `/var/lib/epistle-rollback` before relying on rollback on such a
  host.

### Moving PostgreSQL to a new major

A release can pin a newer PostgreSQL major in `deploy/images/Dockerfile`. A
new major cannot open the old one's cluster, so `stack update` keeps the db
image the stack runs and says so; the move is a separate, explicit step:

```sh
sudo epistle db upgrade
```

It stops `mail`, counts the rows of every table, dumps the database into
`<data_dir>/backups/pre-db-upgrade-<old>-to-<new>-<timestamp>-<id>.sql.gz`, stops
`db`, switches its image, starts it, loads the dump in one transaction and
counts again. The images from PostgreSQL 18 on keep each major's cluster in
its own directory of the `epistle-pgdata` volume. When the counts match, the
whole stack starts on the new major; on any failure the old image and its
untouched cluster come back and `mail` starts again.

The stock images refuse to initialise a new major while the old major's
cluster is in the volume: `postgres:19rc2` stopped with `Error: in 18+, these
Docker images are configured to store database data in a format which is
compatible with "pg_ctlcluster"` beside an 18 cluster. With them the move
fails at the `db` health check and PostgreSQL 18 comes back on its own data,
leaving the dump, the pulled image and an empty `/var/lib/postgresql/19/docker`.

Then it waits up to five minutes for `mail` to report healthy and runs the
`config`, `ports` and `db` checks of `epistle status`, as `stack update` does.
When they pass, it removes what only the way back needed: the old cluster (the
data directory the old server reported before the move, with its emptied major
directory, such as `/var/lib/postgresql/18/docker` and
`/var/lib/postgresql/18`), the dump it took, and the old PostgreSQL image when
no container uses it. A directory outside the volume, or one the new cluster
overlaps, is kept and the command says so; so is anything a removal fails on,
without failing the upgrade. When `mail` or a check fails, the command exits
non-zero with the database already on the new major, and keeps the old
cluster, the dump and the image, naming where they are.

While the move runs, the command keeps a record in `<data_dir>/db-upgrade.json`
(mode 0600), written before `mail` stops and removed once the new major is
verified or the old one is back. It names the two majors, the dump taken and the
compose file as it was before the move. A run that is cut short, by a dropped
SSH session, a reboot or an out-of-memory kill, leaves the record behind:
`epistle serve` and every `stack` command that starts, restarts or recreates mail (`up`, `update`, `apply`, `restart`, `start`, `recreate`, `certs`, `rollback`) refuse to run while it is there, and `ps`, `logs`, `stop` and `down` still run,
and the next `sudo epistle db upgrade` first puts PostgreSQL back from it and
then starts the move again. The command holds SIGINT, SIGTERM and SIGHUP from
the record until it is removed, so a stop signal ends it once the move has
finished.

### Looking at the database

```sh
epistle db status [--json]
```

Prints the PostgreSQL version, the size of the database in bytes, the number of
user tables, the connections to it and the connection limit. It runs one
`SELECT` over the server's own catalogues in the `db` container (`podup exec`),
changes nothing, reads no table, and gives up after 15 seconds. The JSON result
is `database`, `version`, `size_bytes`, `tables`, `connections` and
`max_connections`. With no `[database]` in the configuration, or no stack to ask,
it exits `3`; a query that fails or answers with something else exits `1` and
prints nothing on stdout. Maintenance that rewrites data, a manual `VACUUM` or a
second backup command next to `epistle backup`, is not offered here.

## Backup and restore

`epistle backup --config F` writes a gzip-compressed tar to stdout
(the same archive the `Backup` table at the top of this document
describes) and `epistle restore [--force] [--dry-run] [--yes|-y] [--max-size SIZE] --config F`
replays one back onto the data directory. `--dry-run` lists the
entries the restore would write and changes nothing: it creates no folder
and keeps no copy of the archive. Without it,
`restore` asks on the terminal first; `--yes` answers that question and
never stands in for `--force`. Every restore that is not a dry run takes the
store lease exclusively, so it is refused while the server runs, also with
`--force`. If an account folder cannot be linked to its name at the end, the
command exits 1 and names the folder: the files are restored, and starting
the server finishes the links. Both detect the container stack by looking for
`<data_dir>/compose/compose.yaml` and route the database work
through `podup exec -T db` in that case, so the same command line
works on the host and inside the container deployment:

- **host** (no compose file): the host `pg_dump`/`psql` is invoked
  directly. The password reaches the child through the `PGPASSWORD`
  environment variable (read from `[database] url` or `[database]
  password_file`), never through argv, so the secret is never visible
  through `/proc/<pid>/cmdline`. A missing or empty `password_file`,
  a non-zero exit, empty output, or output that does not end with
  pg_dump's closing marker (`-- PostgreSQL database dump complete`) is
  a hard error: the run exits non-zero with a one-line stderr message
  that names the cause. A dump cut short with a clean exit status is
  refused too, so a truncated `database.sql` never reaches the archive. A host
  restore runs `psql -v ON_ERROR_STOP=1 -X -f -` on the same transaction as the
  container restore (`BEGIN;`, the dump, `COMMIT;`), and counts it only when
  `psql` prints the `COMMIT` tag.
- **container** (compose file present): the dump runs through
  `podup -f <compose> exec -T db sh -c <script>`. Restore sends the SQL to
  `psql -f -` on the standard input of that exec, inside a transaction the
  stream carries itself: `BEGIN;`, the dump, `COMMIT;`. While the restore
  reads the archive, the dump is copied to a file of its own in the staging folder
  of the restore (`.epistle-restore-staging` inside `data_dir`, the file mode
  `0600`); `psql` reads it from there, and nothing is written in the `db`
  container. The copy is removed when the restore returns, also when it fails or
  stops on a signal. The dump holds the credential hashes of every
  account. `psql` is not run with
  `-1`, because `psql -1` commits whatever it was given when the input ends:
  a sender that died after a whole statement would leave a prefix of the dump
  committed with exit status 0. With the transaction in the stream, the server
  rolls the work back when the connection ends without the `COMMIT;`. The
  restore counts only when `psql` exits 0 and its last output line is the
  `COMMIT` tag; an exit 0 without it is an error that says the dump was
  rolled back. `psql` runs as the container user through the same shell, with
  `-v ON_ERROR_STOP=1 -X`; it cannot run as root, because the password
  mounted in `db` is readable by the container user alone. Each script reads
  `/run/secrets/epistle_db_password` into `PGPASSWORD` inside `db` before
  executing the client. `POSTGRES_PASSWORD_FILE` is read by the image
  entrypoint during initialization, not by libpq. The host argv contains the
  shell script and secret path, never the password value, and the host
  process does not load the password. Restore stops at the first SQL error
  and rolls back the transaction. The script runs `exec psql`, so a signal
  that reaches the process in the container reaches `psql` and aborts the
  transaction instead of the idle wrapper shell. A `SIGTERM` sent to `podup
  exec` itself does not reach `psql` (measured with podup 6.0.0): the
  statement in progress finishes, and the connection then ends without
  `COMMIT;`.

With a compose file present, both commands act on the stack's own database
(role and database `epistle` over the socket of `db`) and nothing else. If
`[database] url` names any other database, `backup` and `restore` refuse with
an error before they touch anything, instead of dumping or overwriting the
stack's database in its place. To back up an external database, move the
compose directory away, or point `url` at the stack's database.

One restore at a time writes a data directory. A restore locks the directory
before it checks that it can take the archive and keeps the lock until it
ends, so a second restore into it is refused, with a message that names the
directory, also with `--force`. A restore that dies releases the lock.
`--dry-run` takes none.

A restore keeps the `compose/compose.yaml` already in place and does not apply
the archived one, because an archive taken before an upgrade may name an older
database image. The restore says so in its status output.

The archive's `database.sql` has to end with the closing marker `pg_dump`
writes, as the backup requires; a restore refuses one that does not before it
touches anything. The marker only catches a truncated dump: it is plain text,
so whoever writes an archive can write it too. The SQL is replayed as it is,
by `psql`, with the rights of the `epistle` database role (and `psql` runs its
own backslash commands from the file), so restore only archives you made or
that come from a source you trust. The database is loaded before the files are laid down, and
the archive is checked against `data_dir` first. Before anything is written, the whole archive is read once, which compares the checksum and the length its gzip trailer records: a damaged or cut archive is refused, and a large archive costs one extra read of it. `--max-size SIZE` sets the most the archive may expand to and the most it may record as its own size: a byte count, or a count with K, M, G or T (1 TiB by default). An archive past it is refused before anything is written, and the refusal names the option. Data after the end of the gzip member is refused too. A dump that `psql` rejects
therefore leaves both the database and the files as they were. When the load
ends without a `psql` exit (the exec was cut), the message says it is not
known whether the dump was committed and points at `epistle db status`. If the
files fail after the database loaded, the message says so, and running the
restore again with `--force` finishes the job.

The restore never writes the SQL to a file, on the host or in the `db`
container, so a restore that is killed leaves nothing behind to remove.
Before podup 6.0.0 it did: `podup exec` did not forward stdin, so the dump
was staged and copied in with `podup cp`.

### What lives in the tar

The archive is a faithful snapshot of `data_dir`, **including the live
private-key material**: DKIM signing keys (`dkim-*.key` / `.pem`), the
ARC seal key, the at-rest message-encryption key file, `log-pseudonym.key`,
and the per-account credential store. Treat the archive the way you would
treat the keys themselves: store it offline, encrypt it at rest, restrict
who can read it, and never leave a copy on a shared host. Delete the
archive file once `restore` has been verified.

`backup` reads the data directory while the server runs. A file that is removed
before its turn comes (a message delivered and then removed, for example) is
left out of the archive, and the backup reports how many it left out.

Neither `backup` nor `restore` holds the mail store in memory: each file is
read, or written, as the archive reaches it. The database dump is written to a
file of mode `0600` beside `data_dir` (inside `.epistle-restore-staging` when
the parent cannot be written), checked for its closing marker there, and
removed when the backup returns, also on an error or a stop signal. A backup
refuses to start a dump with less than 64 MiB free on that filesystem. A
restore holds the dump in memory. A restore reads the archive twice, so it decompresses it
twice, and it first copies the archive to a file beside `data_dir`. That copy
takes as much disk space as the archive. When the parent of `data_dir` cannot be
written, as when `data_dir` is a mount point, the copy goes into a
`.epistle-restore-staging` folder inside `data_dir` instead; `backup` leaves that
folder out of the archive. The copy is removed when the restore returns, and the
folder with it. A restore that is killed before then leaves a `.epistle-restore-*`
file there, which holds the archive's credentials, and the operator deletes it by
hand.

A write that a killed process did not finish leaves a temporary file beside its
destination. The server removes, at start, those whose name is used only once
(`<name>.<id>.tmp` and the like) once they are an hour old, from the data
directory and the folders it writes into. One with a name that is used again,
such as `.rekey-journal.json.tmp`, stays until the next write replaces it. An
`.epistle-restore-*` file that a killed restore left beside a destination stays
too, and the operator deletes it by hand. The server leaves the WebDAV trees,
`compose/`, `secrets/` and any folder of the operator's alone. An `epistle init` killed while it writes a credential can leave a
temporary file under `secrets/`, which the operator deletes by hand.

Restore writes every credential at `0600` regardless of what the
archive recorded: the private-key material, everything under `secrets/`,
`accounts.toml`, and the per-account credential stores. An archive that
captured a permissive umask (or that was tampered with) cannot bring
one back group- or world-readable. The root `config.toml` keeps its
owner bits and loses every group and other bit, so a co-tenant on a
shared host cannot read or edit the live config. Every other file lands
at the mode the archive recorded (always masked to the lower 9 bits, so
`setuid` / `setgid` / sticky bits never survive a round-trip).

Every directory the restore creates lands at `0700`, whatever umask the
host runs with, and so does `data_dir` itself when the restore is the
one that created it. A `data_dir` the operator already had keeps the
mode they gave it.

Over a live mailbox, a restore whose archived UID counter (`.uidnext`) is
lower than the one in place would hand out UIDs that IMAP clients already
hold for other messages. Such a folder gets a new, larger UIDVALIDITY, so a
client discards what it cached for the folder and resyncs it. A folder whose
counter does not go back keeps its UIDVALIDITY. A folder with no UIDVALIDITY
on disk gets one from the clock when its counter goes back. An archived
counter that is not a number, or one longer than 64 bytes, refuses the restore
before anything is written. Every file is synced to disk before the restore
reports success.

### Encrypted archives

```sh
epistle backup keygen --out backup.key
epistle backup create --encrypt-to backup.key.pub > mail.backup
epistle backup verify --identity backup.key < mail.backup
epistle restore --identity backup.key --config mail.toml < mail.backup
```

`backup keygen` writes two files, the identity (`backup.key`, mode 0600) and
the recipient (`backup.key.pub`), and prints the recipient's fingerprint, which
each archive made for it carries. The server needs only the recipient, named
with `--encrypt-to` or as `encrypt_to` under `[backup]`. `backup verify` reads
an archive on stdin, encrypted or not, and writes nothing.

When root runs `restore --identity`, the identity is copied to a private
directory in the service account's home for that run. The copy is removed at
the end of the run and on Ctrl-C; after a power cut, the next epistle command
run by root removes it. The operator's key file is checked before a root-run
command copies it: the identity must give group and others no access; the
recipient must not be writable by group or others, and its directory must not
be either unless it has the sticky bit; and the owner must be root or the
service account.
In a root run that is the service account, so an owner it does not recognise
is told to `chown root`, which is always accepted. A link is refused, not
followed. The refusal happens before anything is copied.

The identity is the only thing that opens those archives. Keep it, and a copy
of it, somewhere other than the server: **if it is lost, the backups are lost**.
See [encrypted backups](operations/backups.md).

## `epistle mta-sts-serve`

Run a second instance of the same binary for the public policy endpoint:

```sh
epistle mta-sts-serve --policy-dir /var/lib/epistle/mta-sts \
  --cert /etc/epistle/mta-sts-cert.pem --key /etc/epistle/mta-sts-key.pem \
  --listen 0.0.0.0:8443
```

`--listen` defaults to `0.0.0.0:8443`. Make this listener reachable on public
HTTPS port 443 at `mta-sts.<domain>`. The certificate must cover that hostname
for every served domain; a certificate covering only the mail hostname is
insufficient. The command needs no mail configuration or database.

`GET` and `HEAD` at `/.well-known/mta-sts.txt` read `DIR/mta-sts.txt` on each
request and return `Content-Type: text/plain; charset=utf-8` with
`Cache-Control: max-age=<policy max_age>`. Other paths and a missing policy
return an empty 404. Other methods on the policy path return 405 with
`Allow: GET, HEAD`. Invalid policy contents or read failures other than a
missing file return an empty 500.

TLS 1.2 and 1.3 are enabled. The HTTP request line and headers together are
limited to 8 KiB, and each connection has a 30-second lifetime including the
TLS handshake. Certificate and key file changes are checked on new
connections. Valid replacements take effect without restarting; an invalid
replacement retains the previous certificate and is retried on the next
connection.

Configure [`[mta_sts] policy_dir`](configuration.md#mta_sts) on the ordinary
`serve` process to write the shared policy directory at startup. After changing
the policy configuration, restart `serve` and republish the `_mta-sts` TXT
record printed by `dns-records`; its ID is derived from the policy content.

## `epistle local` (test harness)

`epistle local --dir <DIR> [--port-base 10000]` is a complete server that touches
nothing outside `--dir` and the loopback interface. It exists so anything that
needs persistent external effects (the coming `init`, DNS publishing, ACME)
can be exercised against a single `127.0.0.1` server without a domain, DNS
records or certificates. It is its own subcommand and not a flag of `serve`,
because a flag is something that gets left on in production.

What it does:

- Identity is fixed: hostname `mail.local.test`, one domain `local.test`.
  `.test` is reserved by RFC 6761 and never resolves, so nothing here can reach
  a real zone.
- Every listener binds `127.0.0.1` only. There is no option for another
  address. Ports are `port-base + {25, 587, 465, 143, 993, 8025}` for SMTP,
  submission, submissions, IMAP, IMAPS and the management API. `--port-base`
  must keep every port inside `1024..=65535`; a value outside the range is a
  usage error that names the computed port.
- The first run on an empty or missing `--dir` creates, all `0700`/`0600`:
  a marker file `.epistle-local`, a `data/` directory, a self-signed
  certificate and key for `mail.local.test`, a DKIM Ed25519 key, a
  `mail.toml` that `epistle config-check` accepts, and one account
  `user@local.test` whose password is generated from the system CSPRNG and
  stored as argon2id.
- A later run on a `--dir` that carries the marker REUSES everything byte
  for byte (same key, same certificate, same password hash). A `--dir` that
  exists, is not empty, and has no marker is refused with
  `<DIR> is not empty and was not created by "epistle local"` and no writes.
- Outbound delivery is held: mail submitted for a recipient outside
  `local.test` stays in the spool, no outbound SMTP connection is ever
  opened, and there is no `[database]` section. The flag is internal to
  `Config` (`hold_outbound`) and `serde` cannot set it; only `epistle local`
  sets it.
- On start it prints to STDERR: a first line that says `epistle local:
  starting`, followed by the directory, the six `127.0.0.1:<port>`
  endpoints, the account name, and the password ONLY on the run that
  generated it, with a line saying it is shown once. The summary uses
  `starting` because `serve` does not hook the operator from "bound" to
  "first failure" and `epistle local` does not add that hook here. stdout
  stays empty.

This is a test harness, not a deployment. There is no ACME, no DNS lookups at
startup, no DNSBL, no greylisting, no `[database]`, and the configuration
generated by `epistle local` is not a template for production.

## `epistle init` (first-run setup)

`epistle init` walks the operator through the values needed to bring a fresh
host up. The same flow drives the interactive assistant and the non-interactive
`--answers FILE` path: every question is a field on `Answers`, every answer is
validated by the same rule, and the assistant repeats a question with the same
text the file would have rejected it with.

The command shapes are:

| Command | What it does |
|---|---|
| `epistle init` | Interactive: walk through every question. |
| `epistle init --answers FILE` | Non-interactive: read the answers from a TOML file. It must be a regular file, not a symlink, and a file with an inline `dns.token` must not be readable by group or others (mode `0600`); prefer `dns.token_file`. |
| `epistle init --answers FILE --dry-run` | Print the plan, write nothing. |
| `epistle init --print-answers` | Print the answers template on stdout. |

On a terminal, setup asks inline questions in seven numbered steps. Each question
explains its purpose and what Enter selects. Options accept a number or the option
name. Invalid entries show the rejected value, the rule and a valid example, then
ask the same question again. The proposed paths are the package defaults,
`/var/lib/glyndor/epistle/data` and `/etc/epistle/mail.toml`. A review of the selected
settings and the file plan precedes an explicit confirmation. The final report
lists created or reused files, their locations and the next commands.

Accepted ordinary answers are checkpointed in
`$XDG_STATE_HOME/epistle/init-draft.json`, or
`$HOME/.local/state/epistle/init-draft.json` when the state variable is absent.
The directory is private (`0700`) and the file is `0600`. After Ctrl+C, run
`epistle init` again to accept the offer to resume. Resumed answers are validated
again, and confirmation is always asked again. Passwords are requested after
confirmation, never written into the draft or printed, and must be entered again
when resuming. Guided automatic mode accepts a DNS credential file or environment
variable reference instead of an inline token. Credential references are requested
again after interruption and are not saved in the draft.

In automatic mode the last step publishes the records the written configuration
needs through the `[dns]` provider, with the same run as `epistle dns publish
--yes`: missing records are created, records somebody else wrote are left and
listed as conflicts, and the ledger is started under `<data_dir>/dns-publish/`.
A step that cannot publish (a credential that cannot be read yet, a zone the
provider cannot list) does not undo the install: the report says why, and
`epistle dns publish` or the server's reconcile loop (`[dns_publish]`)
publishes later.

Without `--answers`, only a run whose stdin and stderr are both terminals and that
carries no `--json` gets the guided steps. Every other run, a pipe, a redirected
stderr or `--json`, keeps the plain questions this command shipped with: they go to
stderr and are read from stdin until it ends, so a script can still answer them and
the machine result still goes to stdout. `--answers FILE` remains the way to supply
every value up front; that path keeps its existing validation and output.
`NO_COLOR` and `TERM=dumb` suppress question colours while keeping terminal
input available. The answers file uses the TOML field names from `--print-answers`;
a missing required key fails validation before setup files are written.

Exit codes are `0` (done or nothing to
do), `1` (a step failed after effects were applied; the report names which
step), and `2` (nothing was touched, either because the answers were invalid or
because a precondition stopped the run before any effect: the existing config
could not be parsed, a required key pair was incomplete, and so on).

What this build does:

- lays the answers down under `<data_dir>/keys/` (`0700`) with mode `0600` on
  every key file: DKIM Ed25519 (`s1.pem`), DKIM RSA (`s2.pem`), and the OAuth
  public key; the at-rest storage key, the
  OAuth signing key and, with the database, the PostgreSQL admin password go to
  `secrets/` beside data_dir instead (see [the container
  stack](operations/container.md#what-each-container-may-do)); a key that already exists
  is reused, never regenerated, whatever the answers say, and one an older
  release left under `keys/` is moved; with more than one domain, the first
  signs with `s1.pem`/`s2.pem` and every other domain gets a key of its own
  under `keys/dkim/<domain>/`, named by a `[[dkim.domain]]` entry (only in a
  configuration `init` creates: running it again on one that exists keeps the
  `[[dkim.domain]]` entries the file has and adds none);
- writes the configuration file at `config_path` (also `0600`) through a
  staging path that `Config::load`s the candidate before renaming, so a config
  that does not validate never reaches its destination;
- generates a self-signed certificate under `<data_dir>/keys/cert.pem` and
  `keys/key.pem` so the produced config validates out of the box;
- writes the public endpoint (the `autoconfigs` listener on port 443) into the
  configuration, so the `autoconfig.<domain>` and `autodiscover.<domain>` names
  the DNS records point at answer, and writes the `[mta_sts] policy_dir`
  (`<data_dir>/mta-sts`) the public MTA-STS policy is written to and served
  from. With `[acme]` on, the certificate asked for covers the mail hostname
  and the `autoconfig.`, `autodiscover.` and `mta-sts.` names of every hosted
  domain, because a client verifies the certificate against the name it asked
  for and not against the name the CNAME points at. The end of the run lists
  what was turned on and the one edit that turns each thing off;
- creates the parent directory of `config_path` with mode `0750` when it
  does not exist (a fresh install has no `/etc/epistle/`), and prints it
  as a plan step so the operator sees it before confirming;
- creates the first mail account when one is given (the assistant asks right
  after the domains; an answers file uses an optional `[first_account]` table
  with `address`, `display_name`, `password_file`, `role_aliases` and the
  optional `fbl_mailbox`). The
  password is typed twice with echo off, or read from the first line of
  `password_file` (`-` reads it from stdin); it is never written in the
  answers file. With `role_aliases` (the default), `postmaster@` and `abuse@`
  of every domain become aliases of that account, so `config-check` no longer
  warns about the missing `postmaster@` (RFC 5321) address. With `fbl_mailbox`
  (the assistant asks for it and Enter skips; nothing is assumed), that
  address in one of the domains also becomes an alias of the account and
  `[reports] fbl_mailbox` names it, and the end of the run prints the
  enrolment steps of the providers' complaint feedback loops (see
  [`[reports]`](configuration.md#reports)). The alias is
  written in the form the server stores, so a domain given with non-ASCII
  letters appears in punycode (`postmaster@xn--...`), and an address that an
  account or a masked address already holds is left alone;
- prints the plan before the confirmation, and a report on stderr listing what
  was reused, what was written, and what was skipped; the report is also
  printed when a later step fails, so the operator can see what is already
  on disk before fixing the failure.
- proposes the public addresses from the host's own interfaces, keeping only
  global ones (the rule `public_ipv4`/`public_ipv6` must pass, so no private,
  loopback, link-local, ULA, CGNAT or documentation address): the assistant
  shows a detected address as the default (empty accepts it, `none` skips the
  field, anything typed replaces it), and an answers file that leaves an
  address out gets the detected one, reported on stderr. An address the file
  names is never replaced, and `public_ipv4 = "none"` (or `public_ipv6`) says
  there is no address of that family: detection never overrides it, and with
  both families settled the interfaces are not read. Behind NAT the host has
  no global address, and a one-line hint says to set the public one by hand;
- ends with the reverse DNS (PTR) of each public address, on stderr, after a
  successful run and after `--dry-run`. Each line says whether the PTR names
  the hostname and the hostname resolves back to the address, points
  elsewhere, is missing, or could not be looked up; a missing or wrong PTR
  names what to ask the hosting provider for, since the record lives in the
  address owner's zone. The block never changes the exit code: a missing PTR
  is reported, not fatal. `epistle verify-dns` runs the same check later.

### Why a self-signed cert

In production, TLS material for the mail listeners comes from ACME (the
`[acme]` section) or from an operator-supplied PEM. `init` is the
first-run setup, before either has had a chance to run: the operator has
not yet proven control of the hostname to a CA, and they have not yet
chosen where their long-lived PEM lives. Without a cert, however, the
generated config cannot pass `epistle config-check`: the listener schema
mandates `[tls]` for every IMAP, IMAPS, ManageSieve and POP3S listener,
and `[tls]` mandates both `cert_file` and `key_file` paths. `Config::load`
does not check that those paths point to existing files, so the config
would technically validate, but the listeners would refuse to bind at
runtime with no usable material.

`init` therefore generates a self-signed pair in `<data_dir>/keys/`,
references it from the produced `[tls]`, and lists the step in the plan
so the operator sees it. The pair is generated once and reused on every
subsequent run (same never-regenerated rule as the DKIM and OAuth keys);
the operator replaces it with an ACME-issued or hand-rolled PEM when
they wire up `[acme]` or update `tls.cert_file` / `tls.key_file` to
point elsewhere.

With `[acme]` on, that pair is what the server presents until the
authority answers. The certificate the authority issues is written to
`<data_dir>/acme/cert.pem` (its key to `<data_dir>/acme/key.pem`), the
running server reloads it in memory, and the next start presents it in
place of the `[tls]` pair. `init` leaves the ACME path empty on purpose:
a self-signed certificate written there reads as valid until the year
4096, so the renewal loop would see nothing due and never ask the
authority for the real one.

Re-running with the same answers is a no-op for every file that already
matches: the keys are reused, the config is reported `identical, not touched`,
and the file mtime does not change. A run that changes every answer the
operator can change (hostname, domains, services, mode) does not regenerate a
single key.

A re-run keeps the values the configuration already sets in `[tls]`, `[dkim]`
and `[acme]`, such as a `client_ca`, a certificate or key path, a DKIM selector
or an ACME directory, even where they differ from the ones `init` would write.
`[acme] domains` gains the names `init` asks for and keeps the ones it has, so
a name the operator added stays listed, except a name of a domain the
configuration no longer hosts: a re-run that drops a domain from `domains`
drops that domain's names from `[acme] domains` too, so the configuration still
loads. A key file `init` wrote under the old `data_dir` (`keys/cert.pem`,
`keys/key.pem`, `keys/s1.pem` or `keys/s2.pem`) moves to the new `data_dir` when
a re-run changes `data_dir`; any other path the operator set stays where it is.
To have `init`'s other values back, the operator sets them by hand.

An `init` that stops part way (killed, or a step that failed once the keys were
written) leaves what it had finished and no `mail.toml`: the keys, the
self-signed pair and the passwords are in place, because each file is written
whole under a temporary name and renamed, so none is ever half written. Run the
same command again. The keys are reused byte for byte, the missing files are
written, and nothing needs to be deleted first. Do not delete the storage key
to "start clean": it encrypts what is already stored. Every answer is checked
before the first file is written, so a refusal of the answers (an unset
variable in a path, an address already in use) leaves nothing behind; only a
failure of the disk or the process itself can stop a run after the keys.

What this build does **not** do (other parts of `init`, deliberately out of
scope here):

- a management-API credential: `services.api = true` in the answers file writes an
  API listener and
  an empty `[api]` section. Create labelled keys with `epistle api-key create`.
  Operators who want a static token may set `token_hash` themselves using
  `epistle token-hash`. `epistle status` treats "no static token configured"
  as a good state. No current SCIM or OAuth route needs the static token;
  see [the API guide](api.md#turn-it-on).

## DNS records and listener probes

| Command | What it does |
|---|---|
| `epistle dns-records [--json]` | Print the DNS records this deployment should publish: SPF, DKIM, DMARC, MTA-STS, MX, and a DANE TLSA record when a certificate is present. Reads the configuration only; nothing is queried or changed. A group `[dns_publish] skip` names is not published, so it holds no record in the list; the groups are named on stderr. The management API lists the same set at `GET /api/v1/dns/records` ([DNS in the API guide](api.md#dns)). |
| `epistle verify-dns [--json]` | Look the same records up in DNS and report drift. Read-only. The exit code is `0` when everything was verified, `1` when a record is missing or wrong, and `3` when nothing wrong was seen but a check could not be made; `--json` says the same in `result` (`ok`, `drift`, `unknown`), and `ok` is true only for `ok`. `[mx_expected]` names the exchangers of a domain behind a gateway. See [DNS](dns.md#what-verify-dns-reports). `GET /api/v1/dns/verify` returns the same `--json` result ([DNS in the API guide](api.md#dns)). |
| `epistle probe [--json]` | Dial each enabled listener on loopback and read its greeting. Exits 0 when every listener answers and 1 when one is down or greets wrongly. A plain IMAP, SMTP or ManageSieve listener at its connection cap answers its refusal line, which counts as answering: its line reads `ok <kind> <addr>: at its connection limit`, and `--json` marks it with `"at_limit": true`. It is the container healthcheck, and the `ports` area of `status` runs the same check. |

All three take `--config FILE`.

## Keys and tokens

| Command | What it does |
|---|---|
| `epistle dkim-keygen --out F` | Generate an Ed25519 DKIM key and print the DNS record value. |
| `epistle dkim-keygen --rsa [--bits 2048\|4096] --out F` | Generate an RSA DKIM key (in process, no external program) and print the `k=rsa` record. The RSA `p=` value is large enough to need 255-octet TXT splitting; the printed record is already in the form a zone file accepts. |
| `epistle storage-keygen` | Print a fresh base64 32-byte key for at-rest message encryption (`[storage]`). |
| `epistle oauth-keygen --out F` | Generate the ES256 key pair for the built-in OAuth server: the base64 PKCS#8 private key for `[oauth] signing_key` and the matching public point for `[oauth] public_key`, written to `F` (mode 0600, an existing file is refused). The private key is never printed. |
| `epistle token-hash` | Read a bearer token on stdin, print the `sha256:<hex>` for `[api] token_hash`. |

The API keys made with `epistle api-key` open the HTTP API, described in the [HTTP API guide](api.md).

## Rotations (`epistle dkim`, `epistle tls`, `epistle api-key`)

| Command | What it does |
|---|---|
| `epistle dkim show [--json]` | The DKIM key in service (selector, key file, rotation time, next scheduled rotation, previous selector and when it retires, the RSA selector in service, from `state` or `config`, with the RSA selector a rotation retires or moves to) and whether the published TXT of each signing domain matches it. A domain with a `[[dkim.domain]]` key is listed under `overrides` and checked against the key it signs with: the one its own rotation put in service, or the entry's before its first rotation. `stale_records` lists the records of the shared key still published at a domain that has a key of its own (an unfinished `dkim split`; the text form says `split incomplete`). `keys` (one `key <domain>: ...` line per hosted domain in the text form) names the selector each domain signs with and, for a domain on the `[dkim]` default, the other domains that sign with the same key (`shared_with`), so a shared key is visible. Reads the same rotation state as `serve`, `dns-records` and `verify-dns`; an unreadable state file is an error, never a silent fallback to the configured key. A rotation the server began and has not finished is listed with its selector (`in_progress` in JSON), or with the reason it is being withdrawn. Every time it prints (when the key rotated, when the next rotation is due, when the previous selector retires, when the rotation began, when it was requested) is an RFC 3339 UTC instant such as `2026-12-31T23:59:59Z`; `--json` keeps the epoch seconds. |
| `epistle dkim rotate [--dry-run]` | Rotate the Ed25519 key now, and with dual signing the RSA key in the same step (new selector `rsa<day>`). Refuses what the server refuses: no `[dkim]` or `[dns]`, a signing domain outside every `[dns]` zone, a provider that cannot be built, a second rotation on the same UTC day. With the certificates container on, the DNS credential is in that container and this host never reads it, so the command does not refuse for a credential it cannot build: the request it queues is served by the server, which publishes the records through the hand-off the two containers share. Domains with a `[[dkim.domain]]` key are not signing domains of the default key. `--dry-run` prints the selectors and the TXT names and changes nothing. `--domain D` rotates `D`'s own `[[dkim.domain]]` key instead, to `own<day>` (and `ownrsa<day>` when the entry dual-signs; `x2`, `x3` after the name when it is taken), and only that domain's records are written. It refuses what the server's rotation of `D` refuses: no `[[dns]]` entry that can publish at `D`, an unreadable rotation state of `D`, and a rotation while the selector the last one replaced is still in its overlap window (the refusal gives the date it retires; after it the rotation retires it first). A domain that signs with the `[dkim]` key is refused and pointed at `dkim rotate` without `--domain`. The request goes to `<data_dir>/keys/dkim/<D>/rotate.request`. |
| `epistle dkim split [--dry-run] [--wait SECONDS] [--restarted] [--finish [--skip-overlap-check]]` | Give every domain that signs with the `[dkim]` key a key of its own, for installs made before each domain had one. One domain keeps `[dkim]` (the first in `domains` that signs with it); each other gets an Ed25519 key (and an RSA one when `[dkim]` signs with both) under `<data_dir>/keys/dkim/<domain>/`, with the selectors `own<day>` and `ownrsa<day>` (`...x2`, `x3` when the shared key is published under that very name: a new record never replaces one a key that is still signing is published under). The records are published through `[dns]` for the domains inside its zone and printed for the rest (`publish by hand: ...`); the command then asks a resolver (about every 5 seconds, `--wait` seconds in all, default 120, `0` asks once) until every record shows the right key. When the wait ends with records still missing, the command asks the zone's own nameservers what they serve and names the cause under each `not visible yet` line: `the zone's authoritative servers publish it; the host's resolver holds a cached negative answer (good for up to N s)`, `the zone's authoritative servers publish it; the host's resolver does not show it`, `the zone's authoritative servers do not agree: some publish it and the rest do not answer with it`, `no authoritative server of the zone publishes it: the record has not reached the zone` or `the zone's authoritative servers could not be asked, so the reason is unknown`. The cause is reported, not acted on: the signature still switches only when the host's resolver shows the record. Only then does it write the `[[dkim.domain]]` entries (after recording the move, and the shared key's selectors, in `<data_dir>/dkim-split.json`) and restart the server, so no message is ever signed with a key receivers cannot look up, a published record counts only if a verifier could use it (the same key and type, no `h=`/`s=` that excludes it, no repeated tag), one run at a time per data directory (a lock file beside the state, taken in the `data_dir` the run acts on, even if the configuration changes while it waits; a second one is refused), and a run that stops before that changes nothing about signing: running it again reuses the keys. `--dry-run` prints the plan and makes no key, publishes nothing and writes nothing (not even the lock file: it waits for a run in progress and creates no file). Refused while a rotation is in progress. The shared key is still published at the domains that left it, so whoever holds it can still sign as them: the report lists those records with their full names (`stale after the switch: s1._domainkey.b.example.org ...`, and `stale_records` in `--json`; it covers the configured pair, the selector in service and the one a rotation is retiring), and `dkim show`, `status` and `check` warn `split incomplete` while any is published, and say so when they could not check (`stale_unchecked` in `dkim show --json`). `--finish` is the follow-up, and it removes nothing it has not shown to be the shared key's. A record counts as the shared key's only when its `p=` is the public key of a key this host knows is the shared one (the configured pair, the selector in service, the one a rotation retires); any other record at the name is printed as `not ours, left alone` and kept, and a record is deleted with the exact value that was read. A lookup that fails, or a record with no `p=` to compare, makes the command fail (exit 1) before it removes anything: "could not read" is never taken for "gone". The domain's own record must resolve with its own key first. The server must be confirmed to run the new key: `split` records that only when the restart it makes succeeds. Without a stack, or if the restart failed, it says `NOT confirmed` and exits 4, running `epistle dkim split` again repeats the restart, and `epistle dkim split --restarted` records one you made by hand; until then `--finish` retires nothing, and `--skip-overlap-check` does not lift that. A domain that is split again starts over (the earlier restart does not count for the new key), and a record of a move with no `[[dkim.domain]]` entry in the file is never confirmed. With several `[[dns]]` zones each record goes through the entry that serves its name, and the other names are printed. The 14-day overlap runs from that confirmed restart (`dkim-split.json`); a domain with no recorded move, or one whose overlap has not passed, is refused with an error that names the record (and the date), unless `--skip-overlap-check` is given, which retires them anyway and warns. `--finish` also retires the shared key's selectors that the split recorded and a later rotation has since dropped from the rotation state. Every value of the shared key at a name is removed, one by one and by exact value (`delete_exact`), and then the resolver is asked again (every 5 seconds for `--wait` seconds): the command fails (exit 1) if the shared `p=` is still visible, or if a record that is not ours at that name is gone. Google Cloud DNS (a change whose deletions must match exactly), Route 53 (one batch that deletes the record set as read and creates it again without the value, refused by Route 53 if the set changed in between) and RFC 2136 (an UPDATE that names the RDATA) remove a value without being able to take another record with it, and Bunny, Cloudflare, DigitalOcean, DNSimple, OVH, Porkbun and Spaceship match the value in their own listing and delete that one record by id. deSEC and GoDaddy replace the whole record set with what they read and Namecheap rewrites the zone, none with a precondition, so a record added or changed between their read and their write would be lost. For all of those, and for a domain outside every `[[dns]]` zone, the records are printed as `remove by hand: NAME VALUE` and nothing is deleted. A record whose shared key's file is missing from this host cannot be told from somebody else's, so it makes the command fail rather than count as "not ours". It only ever looks at domains that have a `[[dkim.domain]]` entry, so the domain that kept the `[dkim]` key never loses its record; `--dry-run` lists what it would remove and what is held. `--json` gives `keeps`, `moves` and `stale_records` with `result` `split`, `waiting` (with `missing` and, per missing record, its `causes` entry: the `name`, the `cause` (`cached-negative`, `not-shown`, `partly-served`, `not-served` or `unknown`) and the `negative_ttl` the resolver gave) or `dry-run`, and for `--finish` `retired` and `manual` with `result` `retired`. |
| `epistle dkim cleanup [--dry-run] [--yes]` | List the `dkim-ed<day>.key` and `dkim-rsa<day>.key` files and `ed<day>._domainkey` and `rsa<day>._domainkey` TXT records of the signing domains that neither the active, the previous, a pending nor a configured selector (`[dkim]` or `[[dkim.domain]]`) uses (left by crashes in older releases), ask for confirmation and queue their removal. `--dry-run` only lists; `--yes` skips the question. Refused when the rotation state cannot be read, and nothing is queued when the server does not rotate keys for this configuration. The TXT records are only removed by the server that serves the request, and only if it can read the zone: with the certificates container on it holds no DNS credential, so the records are not checked, the command says so (`TXT records not checked`, `records_unchecked` in `--json`), leaves them published and exits with a failure; the leftover key files are removed all the same, because they are found from the rotation state alone. |
| `epistle tls show [--json]` | The certificate the server presents (the ACME pair when `[acme]` is set and `<data_dir>/acme/{cert,key}.pem` is usable, otherwise the previous ACME pair `<data_dir>/acme/prev/{cert,key}.pem` when that one is an issued certificate that has not expired, otherwise the pair the `[tls]` section names, otherwise the bootstrap pair `init` wrote in `<data_dir>/keys/`): subject, names, issuer, expiry as an RFC 3339 UTC date (for example `2026-12-31T23:59:59Z`), days left, and `acme` or `static` as the source. JSON adds `not_after_utc` and keeps the epoch-second `not_after` field. The time a renewal was requested for is an RFC 3339 UTC instant as well. `serve`, `probe` and this command resolve it the same way. |
| `epistle tls renew [--force]` | Ask the server to renew the ACME certificate. Without `--force` nothing is queued while the ACME pair is usable, its certificate is issued by an authority, and it is outside its `renew_before_days` window. An unusable pair or a self-issued certificate is due regardless of that window. |
| `epistle api-key rotate LABEL` | Replace the secret of an API key and print the new one once. Scopes, domains, expiry and CIDR stay; the old secret stops working in the same write, when the running server's file watcher reloads `api_keys.toml`. |

`dkim rotate`, `dkim cleanup` and `tls renew` do not rotate, remove or issue
anything themselves. The running server is the only writer of DKIM keys, DNS
records and the ACME account, so these commands drop a request file in the data
directory (`dkim-rotate.request`, `dkim-cleanup.request`, `acme/renew.request`,
and `keys/dkim/<domain>/rotate.request` for `dkim rotate --domain`)
and the server serves it within a minute through the same code as the scheduled
rotation, removing the file on success. A cleanup removes only what is still
unused when the server serves it. A request survives a failed publication or issuance (the reason is in
`dkim-rotate.error` or `acme/renew.error` and in `show`), and a stopped server
serves it at its next start. A scheduled certificate renewal that fails leaves
its reason in `acme/renew.error` too, until a renewal succeeds or nothing is due.
DKIM signing switches in process as soon as the
new TXT records are published, so no restart is needed. A forced DKIM rotation
retires an older previous selector first, since the state holds only one.

## Accounts

Changes to a dynamic account (`<data_dir>/accounts.toml`) reach the running
server within seconds, no restart. A static account (`[[accounts]]` in
`mail.toml`) is refused with a hint to edit the config file.

Addresses, domains and account names are stored in lowercase whatever you type: `account add Alice` creates `alice`, with a note on stderr to use the lowercase form from now on.

### Public keys

| Command | What it does |
|---|---|
| `epistle account keys add NAME FILE` | Add an OpenPGP or S/MIME public key. A private key is refused. Exits 2 when the file is not taken and 3 when the account holds as many keys as it may. |
| `epistle account keys list NAME [--json]` | Kind, fingerprint and addresses of each key. |
| `epistle account keys remove NAME FINGERPRINT` | Remove a key. |

What is taken and how keys are found: [`[wkd]`](configuration.md#wkd).

### Account names and addresses are two rules

An account name and a mail address are checked by different rules, and they stay different.

- **The account name** is also the folder name under `<data_dir>/accounts/`: lowercase ASCII letters, digits and hyphens, not starting with a hyphen, at most 64 characters. A dot is refused, and so is `_`, a space or any non-ASCII character. A new account cannot be named like a UUID (`8-4-4-4-12` hexadecimal digits), which is kept for identifiers; an account that already has such a name keeps working and `epistle status` lists it under `config`. Loading static configuration and SQL/LDAP directory rows does not distinguish existing accounts from newly added rows; those sources continue to accept UUID-shaped names. The status warning inspects static and dynamic accounts. One rule (`src/util/account_rule/mod.rs`) serves every command and endpoint that creates an account.
- **The address** follows RFC 5322 and 5321: a dot inside the local part is fine (`torre.control@example.org`), not at its start or end, not twice in a row. Stored in lowercase.

Only `epistle init` turns one into the other: it derives the name from the address, with dots becoming hyphens (`torre.control@example.org` gives the account `torre-control` and keeps the address as typed). Nothing else derives a name. `account add torre.control --address torre.control@example.org` is refused, naming the `'.'`, before the password is asked; `account add torre-control --address torre.control@example.org` works and the account sends and receives as `torre.control@example.org`.

| Where | Account name | Address, alias or member |
|---|---|---|
| `epistle init` | derived from the address (dots to hyphens); refused when the local part cannot give a name | as typed, lowercase, must be in a served domain |
| `epistle account add N --address A` | `N` must obey the name rule, refused naming the character, nothing derived | any RFC 5322 address in a served domain, dots allowed, not one an alias or a masked address already holds |
| `epistle account address add N A` | `N` must exist | same as above |
| `epistle alias add`, `alias member\|sender add` | an alias has no name | any RFC 5322 address; the alias address must be in a served domain and unused |
| `POST /api/v1/accounts` | `name` obeys the name rule, `400` naming the character | `addresses` as above, dots allowed |
| SCIM `POST /scim/v2/Users` | `userName` obeys the name rule, `400` naming the character, never derived from `emails` | `emails` as above, dots allowed |
| `[[accounts]]` in `mail.toml` | the loader refuses a name that breaks the rule | `addresses` as above |

| Command | What it does |
|---|---|
| `epistle account list [--aliases] [--json]` | List every account, static and dynamic, with its addresses. `--aliases` also shows, under each account, the address aliases that deliver to it (see below). |
| `epistle account add N --address a@b [--address …] [--display-name TEXT]` | Create a dynamic account. On a terminal the password is asked twice with echo off; piped, it is read from stdin (one line). |
| `epistle account set-name N TEXT` | Set the person's name used as sender name (JMAP identity, `/api/v1/send` From), kept as written; `""` clears it. |
| `epistle account remove N --queue discard\|drain [--yes\|-y]` | Remove the account and everything it owns: mailbox, masked addresses, app passwords, API keys bound to it, OAuth refresh tokens, per-account suppression, queued mail (`discard` drops it, `drain` leaves it for delivery). Prints the counts removed. Asks first. Refused while a removal of the same account is running, from this command or in the server; one that stopped half way is finished by running the command again. |
| `epistle account purge-trace N [--yes\|-y]` | Delete what a name left behind after its account went away (cut from `mail.toml`, dropped from the SQL or LDAP directory): `accounts/N`, `blobs/accounts/N`, the correspondent markers, the per-account suppression list, the app passwords and API keys bound to N, and the masked addresses owned by N (enabled or not), so a new account of that name starts with none of them. An empty directory is not a trace. `account add` and the API refuse a name that still has any of these, and say which; this is the way to clear it, or choose another name. `N` is taken as written (no lowercasing), so a SQL or LDAP name such as `J_Smith` or `john.doe` can be purged; put `--` before a name that starts with `-`. Refused while any account of any origin holds the name (`Alice` holds `alice`), and when an origin cannot be read, so a name is never purged on a guess. **Needs the server stopped**: it takes the store exclusively, so no account can be created while it runs, and says so when the server or another offline write holds it. Asks first. |
| `epistle account password N` | Change the password (asked twice with echo off, or one line from stdin). The account is checked before anything is read. Sessions opened with the former password end. |
| `epistle account disable N` / `enable N` | A disabled account keeps its mailbox but rejects authentication like an unknown login. |
| `epistle account sign-out N` | End the open sessions and tokens of N, without changing its password, second factor or app passwords. A session ends at its next check, as after a disable. Only accounts kept by the server can be signed out this way; a configuration, SQL or LDAP account is refused. |
| `epistle account address add\|remove N a@b` | Add or remove a delivery address. The last address cannot be removed. `add` is refused when the address would put the account in a [tenant](configuration.md#tenant) that already holds its `max_accounts`. |
| `epistle account quota N SIZE\|none` | Storage quota (`500M`, `10G`, `1T`, at most `8388607T`, what the account file can hold); `none` falls back to the domain, then the server default. |
| `epistle account protocols N LIST\|all` | Restrict sign-in to some protocols (`imap,smtp,api,webdav`); `all` clears it. |
| `epistle account set N --default-class CLASS` | The [mail class](evidence.md) granted to the account's mail when neither the request nor the credential names one: `transactional`, `marketing`, `personal`, or `none` to clear it. |
| `epistle account set N [--send on\|off] [--receive on\|off]` | Turn sending and receiving on or off for the account, independent of `disable` (sign-in) and of `protocols`. Both are on by default, and a switch left out keeps its state. `--default-class` does not combine with them. Dynamic accounts only; a static one carries `send` and `receive` keys in the configuration. `show` and `list --json` report both. |
| `epistle account save-sent N on\|off` | Save a copy of every message the account sends into its `Sent` folder. Default on; `off` is the per-account opt-out. The app-password override (`app-password create --save-sent`) wins when set. |
| `epistle account allow-from N ENTRY... [--remove] [--dry-run]` | Accept mail to the account only from these envelope senders. `ENTRY` is an address (`user@example.com`), a domain (`example.com`, that domain only) or its subdomains (`*.example.com`), in any case. An empty list accepts everybody. A sender on the list must also have passed SPF or DKIM, or be a local account that signed in; that is only known after the message arrived, so a recipient that lists its senders is left out of an unverified message at the end of the data (no notice, the other recipients still get it) and the refusal is sent when none is left. A sender that is not on the list is refused at `RCPT TO` with `550 5.7.1`, before any data, so nothing is stored and no bounce is sent. The lists apply to every sender, local ones included, and to the null sender `<>`, which is on no list. `--remove` takes entries off, `--dry-run` prints the lists the command would leave and writes nothing. Dynamic accounts only. |
| `epistle account allow-to N ENTRY... [--remove] [--dry-run]` | Let the account send only to these recipients over SMTP submission. A recipient that is not on the list is refused at `RCPT TO` with `550 5.7.1` naming the recipient, so the message never reaches the queue; `POST /api/v1/send` answers `403 recipient_not_allowed` and JMAP `EmailSubmission/set` `forbiddenToSend` for the same recipient. An empty list allows every recipient. |
| `epistle account deny-from N ENTRY... [--remove] [--dry-run]` | Refuse mail to the account from these envelope senders, with the same reply. A deny entry wins over an allow entry. Same entries as `allow-from`, and the same as `senders.deny` of an account `[[antispam_scope]]`, which it replaces; unlike that key, it also refuses accounts of this server that sign in. |
| `epistle account deny-to N ENTRY... [--remove] [--dry-run]` | Forbid the account to send to these recipients. Same effect as `senders.deny_recipients` of an account `[[antispam_scope]]`, which it replaces. |
| `epistle account rules clear N [--list allow-from\|allow-to\|deny-from\|deny-to] [--dry-run]` | Empty the four lists of the account, or only the one named. |
| `epistle account show N [--json]` | Public view: log id (the pseudonym of the account identifier, `acct-` and 32 hex characters; the name-derived form of 12 until the account has one), the account identifier (`id`, or `unset` until the server has given one), addresses, disabled, send, receive, quota, protocols, and the at-rest key that protects its new mail (owner and key id, with the reason when a tenant account stays on the server key), and `allow_from`, `allow_to`, `deny_from` and `deny_to` (as arrays under `rules` with `--json`) when the account has any. Works for static accounts. Never a secret. |
| `epistle account find-log-id acct-…` | Map a log pseudonym back to its account. Takes both forms: `acct-` and 32 hex characters (derived from the account identifier) is looked up in the identifier registry and also finds an account that was removed, printed as `name (removed)` and listed under `removed` in `--json` (`accounts` holds only the ones that still exist); `acct-` and 12 hex characters (derived from the name, as older releases wrote it) is matched against the account names and addresses. A pseudonym that matches nothing prints nothing and exits 2. |
| `epistle account forward list\|add\|remove N [ADDR]` | Also send the account's mail to `ADDR`. Refuses the account's own addresses, an invalid address, and any forward while neither `srs_secret` nor an `[[srs_domain]]` is set (without SRS the copy fails SPF at the next hop). |
| `epistle account catch-all list\|add\|remove N [DOMAIN]` | Deliver mail for unknown users of `DOMAIN` to the account. `DOMAIN` must be a configured domain (not an alias) that no other account catches. |
| `epistle account 2fa show N [--json]` | Whether a TOTP secret is enrolled (never the secret). |
| `epistle account 2fa enroll N` | Print the `otpauth://` URI, ask for the first code and only then put the factor in force, in place of any other. Prints ten recovery codes, once. With `--json` the URI goes to stderr. Without a terminal the code is read from stdin. |
| `epistle account 2fa recovery regenerate N [--yes\|-y]` | Replace the recovery codes and print the new ones, once. Asks first. Of two replacements at once the later one is in force, and the codes the other printed do not work. |
| `epistle account 2fa disable N [--yes\|-y]` | Remove the TOTP secret; the password alone signs in again. Asks first. |
| `epistle audit list [--event E] [--key LABEL] [--account NAME] [--domain D] [--from DAY] [--to DAY] [--limit N] [--json]` | Read the stored [audit events](#audit-log-epistle-audit), newest first. |
| `epistle app-password list [--account N] [--json]` | App passwords (label, expiry as an RFC 3339 UTC instant, IP restriction, protocols, when made, last use), never the secret. `--json` keeps the epoch second. |
| `epistle app-password create N LABEL [--expires-at EPOCH] [--ip-cidr CIDR] [--save-sent on\|off] [--class CLASS] [--protocols LIST]` | Create an IMAP/SMTP app password; prints it once. The label is 1 to 64 characters without control characters. `--class` (`transactional`, `marketing` or `personal`) is the [mail class](evidence.md) granted to mail sent with this credential. `--save-sent` overrides the account-wide setting for this credential (`on` opts the credential in even if the account is off; `off` opts it out even if the account is on). `--protocols` limits [what it opens](#app-password-protocols-and-last-use). Dynamic accounts only. |
| `epistle app-password set N LABEL --protocols LIST\|all` | Change the protocols it opens; the secret and the other settings stay. |
| `epistle app-password rotate N LABEL [--yes\|-y] [--dry-run]` | Replace the secret and print the new one once. The label, expiry, address range and `save-sent` setting stay; the old secret stops working in the same write, and the running server picks the change up from the file within a few seconds (`reload` says `loaded`, `no-server` or `timed-out`). Asks first, because every client using the old secret stops working. `--dry-run` checks that the credential exists and prints no secret. |
| `epistle app-password rename N LABEL NEW_LABEL [--dry-run]` | Give the credential a new label; the secret and the settings stay, so clients keep working. Refuses a label that is taken (exit 2). `previous_label` in the JSON result holds the old one. |
| `epistle app-password revoke N LABEL [--yes\|-y]` | Revoke it. Asks first. |
| `epistle api-key list [--json]` | API keys: label, expiry (RFC 3339, `--json` keeps the epoch), CIDR, scopes, domains, bound account and `auto_submitted` setting. Never the key. JSON adds `"auto_submitted": true` only for enabled keys, preserving the existing object shape for disabled keys. |
| `epistle api-key create LABEL --scope S [--scope …] [--domain D] [--account N] [--expires-at WHEN \| --expires-in 90d] [--ip-cidr CIDR] [--class CLASS] [--auto-submitted]` | Create a key; prints it once. `--ip-cidr` is an allowlist of one CIDR for the client address. `--class` (`transactional`, `marketing` or `personal`) is the [mail class](evidence.md) `/api/v1/send` grants to mail the request gives none. `--auto-submitted` makes `/api/v1/send` add `Auto-Submitted: auto-generated` when the request omits that header; it is off by default and a request value always wins. `WHEN` is an epoch, a date, an RFC 3339 instant or a duration; no key expires unless one is given, and `status` warns about the ones that do not (see [Expiry is opt-in](api.md#expiry-is-opt-in)). Scopes: `manage:read`, `manage:write`, `mail:read`, `mail:write`, `send`, `scim`, `alias`, `credentials`; `read` and `write` are still taken and open both the management and the mail scope, with a warning. `--domain` confines it to domains. `--account` binds it to one account (static or dynamic): it then reaches only JMAP, `/api/v1/send`, `/api/v1/deliveries` and that account's suppression list, cannot hold `manage:read`, `manage:write`, `scim`, `alias` or `credentials`, and takes no `--domain`. |
| `epistle api-key set LABEL --auto-submitted on\|off` | Change whether `/api/v1/send` adds `Auto-Submitted: auto-generated` when the request omits that header. Other settings and the secret stay unchanged. |
| `epistle api-key set LABEL --scope S [--scope …]` | Replace the scopes of a key, for example to split one that holds `read` or `write`. The secret, domains, expiry, network and account stay unchanged; an account-bound key refuses the management scopes. |
| `epistle api-key revoke LABEL [--yes\|-y]` | Revoke a key. Asks first. |
| `epistle api-key rotate LABEL` | New secret, same scopes and settings; prints it once. |

`account list --aliases` hangs under each account the `[[alias]]` entries (the
ones `epistle alias list` shows) that have one of the account's addresses as a
member, as `  alias team@example.org`. An alias with members in several accounts
appears under each of them, and a disabled one is kept and marked `(disabled)`.
Members that are not an address of a local account get no row of their own;
when an alias has no local account among its members at all, the list ends with
`N aliases deliver to no local account; see them with `epistle alias list``
instead of dropping them silently. Domain aliases (`domain alias`) are not
mixed in. With `--json`, each account gains an `aliases` array of
`{"address", "enabled", "hidden"}` objects (the keys of `alias show --json`);
without the flag the output, text or JSON, is exactly what it was.

### App password protocols and last use

An app password opens every protocol its account may use, unless it is limited
with `--protocols`, on `app-password create` or later with `app-password set`.
The names are those of the account's `allowed_protocols`: `smtp`, `submission`,
`submissions`, `imap`, `imaps`, `pop3s`, `manage-sieve`, `web-dav` and `api`
(`managesieve` and `webdav` are read too). `send-only` stands for `smtp`,
`submission` and `submissions`, and `all` lifts the limit. An unknown name, an
empty list and `api` beside `send-only` are refused. In the account's list
`submission` opens ports 25, 587 and 465, while in an app password's list each
name opens only its own port.

Each SMTP listener judges its sign-ins as its own protocol: port 25 as `smtp`,
port 587 as `submission` and port 465 as `submissions`, and records them so. So
an app password limited to `submission` alone does not open port 465, and one
limited to `submissions` alone does not open port 587: name both for a client
that uses both ports. An app password whose only
submitting protocol is `smtp` is accepted with a warning: it sends at once
through port 25, once TLS is active.

What the credential opens is its own list and the account's together. Naming a
protocol the account may not use is accepted with a warning, because the
account's list can change later. `api` is accepted and warned about too: an app
password never opens the API. A right secret on a protocol the list does not
hold is answered exactly like a wrong one. A change applies from the next
sign-in, and to every WebDAV, CalDAV and CardDAV request.

The last sign-in of each app password (time, client address and protocol) is
kept in `app_password_use.json` under `data_dir`, apart from the credentials.
It is written after the sign-in, at most once an hour for each credential and
protocol, so a later sign-in within that hour, from any address, is not shown.
Only successful sign-ins count. `app-password list` shows it, with the time the
credential was made (unknown for one made before this was recorded), and the
`app_passwords` area of `epistle status` lists those unused for 180 days. The
address is personal data: it appears in these listings only,
and goes with the credential when it is revoked. Losing the file loses history
and nothing else. A file that cannot be understood is reported by
`epistle status`, which then lists nothing as unused; the next sign-in starts
the history again, and an app password with no use in it counts its 180 days
from no earlier than that.

A release older than 0.20.0 does not read the protocol list and opens every
protocol the account may use with a limited app password. `epistle stack
rollback` names the limited ones before it asks.

## Mail in and out

| Command | What it does |
|---|---|
| `epistle export --account N [--maildir DIR]` | Export an account's mailboxes as an mbox stream on stdout, or as a Maildir tree where `Work/Project` is the Maildir++ folder `.Work.Project`. A message or a mailbox that cannot be read or decrypted (a missing or wrong key, an I/O or permission error) is named on stderr and counted, the export carries on with the rest, and the command exits 1. A folders directory that cannot be read, and a link among the folders (which is not followed), is named the same way. A link to a retired identifier or to another holder's folder ends the command with an error before any output is written. A message removed while the export runs is left out without a failure. |
| `epistle import --account N [--maildir DIR]` | Import an mbox stream from stdin, or a Maildir tree. Maildir++ folders become nested folders: `.Work.Project` is `Work/Project`. An entry over the message size limit (`max_message_size`, the same limit the server applies to what it receives) is refused, named and counted, the import carries on with the rest, and the command exits 1. An entry the store cannot take (a full disk, a quota, a permission error) is named and counted the same way, and the import carries on: a full disk makes it read and try to store every remaining entry before it exits 1. A link inside a Maildir that leads outside it is not followed: it is named and counted as a failure, and a link that stays inside is imported. The first 20 failures are named, the others counted. An account name that is not one plain directory name is refused before anything is read: the reason goes to stderr, nothing is printed on stdout (not even the JSON result), and the command exits 1. |
| `epistle migrate imap --account N --host H --user U` | Copy a remote IMAP account, resumably. See [migration](operations/migration.md). |
| `epistle migrate mox --from DIR` / `migrate stalwart --from FILE` (a v0.15 `config.toml`, or the plan file `stalwart-cli snapshot` exports from v0.16 and later) | Import domains, accounts, aliases and DKIM keys. Needs `--passwords-out FILE` (a new file, mode 0600, one `account<TAB>password` line per new account) or `--password-reset`, except with `--dry-run`. `--merge` keeps what already exists and adds the rest; `--json` prints the plan and the changes. |
| `epistle queue` | List the outbound delivery queue (same as `queue list`). See [Outbound queue](#outbound-queue). |
| `epistle delivery list [--recipient ADDR] [--account NAME] [--since WHEN] [--until WHEN] [--status S] [--limit N] [--json]` | Read the per-recipient delivery log: one record per delivered, failed, suppressed or canceled recipient, and one per deferred recipient for each distinct reply, at most eight per recipient (a retry deferred for the same reason adds none), newest first, at most `N` records (default 100, at most 100000; a larger value is a usage error). The log is read a line at a time, so memory does not grow with the size of a day's file, and days outside `--since`/`--until` are not opened. `--since` and `--until` take an RFC 3339 time or a duration such as `24h` or `7d` counted back from now; `--since` after `--until` is refused, and so is a filter given empty (`--account ""`): it is a usage error (exit 2), never "no filter". `--status` (also `--outcome`) is `delivered`, `deferred`, `failed`, `suppressed` or `canceled`. Metadata only, never a subject or body. The time of each record is an RFC 3339 UTC instant; `--json` keeps the epoch second. `epistle delivery` alone is `delivery list`. Needs `[storage] delivery_log_days` above 0. |
| `epistle delivery show ID [--json]` | Every record of one message, oldest first. `ID` is the spool id of the `SPOOL` column of `delivery list`. The time of each record is an RFC 3339 UTC instant; `--json` keeps the epoch second. The remote host and its reply are escaped for the terminal. Exits 2 for an id that is not a UUID or that has no record. |
| `epistle delivery export [filters] [--limit N] [--json]` | The records that pass the same filters as `list` as CSV: `time,outcome,spool_id,account,from,recipient,remote,reply,attempt`, time as RFC 3339 UTC, newest first, at most `N` records (default 10000, at most 100000). A field a spreadsheet would run as a formula (the reply of a remote server can begin with `=`) is written with a leading apostrophe. With `--json` the records are the objects `list --json` prints, `extra` included. |
| `epistle suppression list [--account SENDER] [--json]` | List suppressed (hard-bounced) recipients. A recipient suppressed by a bounce also shows, tab separated, when and the remote reply that proved the address bad, and, for an entry with a lifetime (`[queue] suppression_days`, 90 by default), `until` and when it ends (`--json` adds an `until` key to those rows only). |
| `epistle suppression add ADDR [--account SENDER] [--reason TEXT]` | Suppress a recipient by hand. Mail queued for it is dropped without a bounce on the next delivery pass. With `--account` it applies to that sender only. `--reason` is kept with the entry and shown by `list`, `show` and `export` (at most 512 characters, no control characters; the default says it was added by hand). Adding an address already present succeeds without replacing its stored reason or time; JSON output reports `unchanged`. Exits 1, printing nothing, when the entry could not be written. |
| `epistle suppression remove ADDR [--account SENDER]` | Deliver to the recipient again. |
| `epistle suppression show ADDR [--account SENDER] [--json]` | One entry: the address, the list it is in, when and why, and when it ends if it has a lifetime. Exits 2 when the address is not suppressed in that list or its entry has ended. |
| `epistle suppression tenant list TENANT [--json]` | The addresses suppressed for a tenant (`[queue] suppression_scopes` with `tenant`), in the same tab-separated lines as `suppression list`, with the end of each entry that has one. |
| `epistle suppression tenant remove TENANT ADDRESS [--json]` | Deliver to the address again for that tenant. |
| `epistle suppression export [--account SENDER] [--json]` | Write the list as CSV on stdout: a header `address,since,reason`, then one entry per line with the time as RFC 3339 UTC. A field that begins with `=`, `+`, `-` or `@` (after any apostrophes) is written with one more leading apostrophe so a spreadsheet does not run it as a formula, and `import` takes exactly one off, so a value that really starts with an apostrophe survives the round trip. With `--json`, one array of `{address, since, reason}`. |
| `epistle suppression import FILE [--account SENDER] [--reason TEXT] [--dry-run] [--json]` | Suppress every address of a file in the form `export` writes, or a plain list with one address per line. UTF-8 text of at most 16 MiB and 100000 entries; blank lines and lines starting with `#` are skipped. The whole file is checked first: one bad line refuses it with exit 2, naming the first ten bad lines, and nothing is written. An address that is already suppressed keeps its entry. The time must be a real RFC 3339 time (`2026-02-30T00:00:00Z` is refused); the file must be a regular file, a named pipe or a device is refused. `--reason` is the reason for lines that give none. The result counts `added`, `already` and `duplicates` (an address repeated in the file); `--dry-run` counts and writes nothing. If a write fails part way the error says how many entries were written; running the import again skips them. Run as root, the file is read through a private copy like the other input files. |
| `epistle report-abuse` | Read an offending message on stdin, print an RFC 5965 ARF report to send to the sender's abuse address. |
| `epistle reports [--days N]` | Summarise the DMARC aggregate and TLS-RPT reports that arrived for the hosted domains over the last `N` days (default 7). Per policy domain: reporters seen, total rows, and failing rows by `source_ip` (DMARC) or failing sessions by `result_type` and `sending_mta_ip` (TLS-RPT). Reads the JSONL store under `data_dir/reports/`; never writes to it. |

For `migrate imap`, `data_dir` and its migration state must be owned by the
process's effective user, including during `--dry-run`. Run the migration as the
account that owns the data directory; group write permission alone is insufficient.
Parents of `data_dir` may be symbolic links. The final `data_dir` component and
entries under `migrate/<account>` must not be symbolic links.
One migration per account runs at a time: the run holds
`migrate/<account>/.lock` and a second run waits 30 seconds for it before it
stops with the name of that file. A dry run writes nothing, so it takes no lock
and never waits.
Recovery uses a private temporary disk index with a fixed metadata workspace, so
large local mailboxes do not require an in-memory identity set. Free disk space is
still required; an index failure retains the saved progress. Recovery bounds each
decoded local message by the configured `max_message_size`, independently of the
source response literal limit.

An interrupted batch is replayed from the first UID the folder listed, matching
pending copies against the local mailbox.
What an earlier run already confirmed is not downloaded again: every remote
folder keeps a ledger of the messages it has handed over next to its progress
file in `data_dir/migrate/<account>`, the replay skips whatever the ledger
confirms, and only the rest is matched against the local mailbox. A message you
deleted or moved after an interruption therefore does not come back, as long as
the ledger holds it. The ledger holds the identity of each confirmed message,
40 bytes per message, so two identical messages in the source still end up as
two copies here. It is written and synchronized before the checkpoint that
confirms the batch, so it never claims a message that is not stored locally, and
a copy left behind by a cut is dropped on the next run. A change in UIDVALIDITY
discards the ledger with a warning and reads the folder again from the start. A
ledger that cannot be read stops the run without removing anything, and the
message names the file to delete to copy the folder again. Already confirmed
local messages do not need fresh durability barriers unless the saved state
marks a batch in progress.

A record can only be appended above the UID the ledger already reaches, because
its records rise in UID order and a lookup binary searches them. A message a
replay confirms below that UID is therefore left out of the ledger, and from
then on only the match against the local mailbox protects it: if you delete it
there, a later replay brings it back. A message the source stops marking
`\Deleted` is confirmed that way.

A migration a version without a ledger started carries on with it: that version
kept only the progress file, so the new ledger starts empty and confirms nothing
about what was already copied. A later run that is cut and then replayed
downloads that prefix once more and matches it against the local mailbox, so a
message deleted there in the meantime can come back once. Deleting
`migrate/<account>` discards the progress and the ledgers of every folder, which
is how a full copy of the account is forced.

UID windows start at 10000 and double across empty ranges, keeping sparse UIDNEXT
values from causing a long sequence of empty queries. Each folder/run permits at
most `32 * (EXISTS + 1)` listing commands. A final bounded query checks UIDs at
and above UIDNEXT in case the source underestimated it. Without UIDNEXT, up to 16
messages arriving after EXAMINE are accepted and the discrepancy is logged;
larger counts are refused.
A limit or inconsistent-count error retains completed window checkpoints; run the
same command again to resume. While a batch is in progress every local message
stays a candidate for matching, not only the ones newer than the checkpoint.
A dry run saves no checkpoints.

## Outbound queue

`epistle queue <action>` inspects and steers the outbound spool in
`data_dir/spool`. The running server picks up every change on its next queue
pass, with no restart: the worker re-reads each entry from disk before it
decides whether to attempt it.

| Command | What it does |
|---|---|
| `epistle queue list [--json]` | One line per message (id, attempts, sender, recipients, `held`), or a JSON array with the envelope and last error. |
| `epistle queue show <id>` | Envelope, attempts, next attempt, held state and the last delivery error. The next attempt and the time the entry has been held for are RFC 3339 UTC instants. Never prints the message body. |
| `epistle queue retry <id>\|--all` | Make the next attempt happen now, skipping the backoff. The attempt count is kept, and a held entry stays held. |
| `epistle queue hold <id>\|--all` | Never attempt the entry until it is released. |
| `epistle queue release <id>\|--all` | Let a held entry be attempted again. |
| `epistle queue destinations [--json]` | The recipient domains and exchanger hosts on hold because they asked to slow down, and the relays on hold because they refused `AUTH` (`relay host:port`, followed by what the rule matches), as the spool shows them: until when (an RFC 3339 UTC instant), after how many deferrals in a row, and the reply. `epistle queue list` names them too. |
| `epistle queue release-destination <domain>\|<host>\|<relay>\|--all` | Make every recipient waiting for that hold due at once, its run of deferrals forgotten; the running worker picks it up at its next scan. |
| `epistle queue undo list [--json]` | The messages the send delay (`[queue.undo_send]`) still holds, before anything is delivered: id, sending account and seconds left. Never prints the message. |
| `epistle queue undo cancel <id>` | Cancel a held message so nothing of it is ever delivered. A message already handed on is refused; use `queue remove` on its queue entry. |
| `epistle queue remove <id> [--yes\|-y]` | Delete an entry without delivering or bouncing it (same as `DELETE /api/v1/queue/{id}`). Asks first; `--yes` skips the question. |

A held entry is not attempted and its time on hold does not count toward the
give-up window below, so a message parked for a week is not bounced on its first
attempt after release. A hold that arrives while the worker is already
delivering that entry takes effect for the next attempt.

## Deliverability test (`epistle deliverability test`)

```sh
epistle deliverability test --account alice --to check@mail-tester.example --yes
```

Sends one message from a hosted account to an address you name, and prints what
the outside will make of it. It is for a new server: the question after the
install is whether SPF, DKIM, DMARC and the reverse name hold from the real
sending address, and this answers it without leaving the terminal. The
destination is always yours, for example the single-use address a
deliverability test service gives you; the command never picks one.

The message is a short plain note from the account's first address, signed
with the DKIM key the server signs that domain with, and queued in the spool. The running server delivers it from its real
sending address within its next queue scan, which is every 30 seconds.
`--wait SECONDS` (default 90, at most 600) is how long the command looks in
the delivery log for the result.

The report has three parts (with `--json`, one JSON document; without `--yes`, `--json` prints `would_send`, the account and the two addresses):

- `signing`: `signed` when the message went out with the server's own DKIM signature, `no_key` when no `[dkim]` key is configured for the sending domain, and `failed` when a key is configured but the signature could not be produced; the last one exits 1, because the test then measures a message the receiver treats as unauthenticated.
- `delivery`: `delivered`, `deferred`, `failed`, `suppressed`, `canceled`,
  `queued` (no record yet) or `unlogged` (the delivery log is off, see
  `[storage] delivery_log_days`), with the remote host, its answer as logged,
  and what it means in plain words, including the enhanced status code
  (RFC 3463) and the provider cause the queue recognizes. A message the remote
  accepted is `delivered`: that says the receiver took it, not that it reached
  the inbox instead of the spam folder. A deferral is not a failure; the queue
  retries it.
- `checks`, each `pass`, `warn`, `FAIL` or `unknown`: `spf` (the message's
  sender and domain from each public address of the server, with the host name
  as the EHLO name), `dkim` (a signature for the sending domain verifies
  against the key published in DNS), `dmarc` (SPF or DKIM passes aligned with
  the From domain, and the policy published), `ptr` (the reverse name of each
  public address is the EHLO name and resolves back) and `tls`. The TLS version
  and certificate the receiver saw are not recorded by the delivery log, so
  `tls` is always `unknown`.

The public addresses are `public_ipv4` and `public_ipv6` from the
configuration, or what the host name resolves to when they are not set.

| Case | Result |
|---|---|
| No `--yes` | Shows what it would send and stops, exit 2. Nothing is queued and nothing is recorded. |
| The account is unknown, disabled or has sending switched off, or its address is on a domain this server does not host or does not send for | Refused before anything is written, exit 2 for an unknown account and 3 for the rest. |
| The destination is not an address, or is on a domain this server hosts | Refused, exit 2: mail to a hosted domain is delivered locally and says nothing about the outside. |
| A test was queued less than a minute ago | Refused, exit 3, with the time the next one is allowed. The bound is one per minute per server, kept in `deliverability-test.json` in the data directory under a lock, so two runs that start together cannot both pass. |
| A check fails or the message was refused for good | Exit 1, after the whole report. |

`--json` prints the same report as one object. Remote answers are escaped before
they reach the terminal. A new address has no reputation, so what a first test
shows says little about steady state; [`epistle warmup`](operations/warmup.md)
explains the ramp.

The message is queued without an evidence record: it is a test, not mail whose
sending is to be proved. It is stored for the sending domain's tenant and with
the account, so the delivery log, the webhook and a bounce find it.

## Masked addresses

`epistle masked <action>` manages an account's masked addresses from the shell.
They are stored in `data_dir/masked.json`; the running server reloads that file
within a couple of seconds, so no restart is needed. Writes go through the same
code as the API, so the `masked_addresses_max` cap applies. An account that does
not exist is refused.

| Command | What it does |
|---|---|
| `epistle masked list <account> [--json]` | One line per address (address, label, `enabled` or `disabled`), or a JSON array. |
| `epistle masked add <account> [--label L] [--domain D]` | Mint a new address and print it. The label is at most 64 bytes. The domain defaults to that of the account's first address; `--domain` must be a configured domain. |
| `epistle masked remove <account> <address> [--yes\|-y]` | Delete the address. Asks first; `--yes` skips the question. |
| `epistle masked disable <account> <address>` | Stop delivery to the address (it is refused like an unknown user) without deleting it. |
| `epistle masked enable <account> <address>` | Deliver to it again. |

## Authentication bans

With the container stack, `ban`, `account remove` and `account purge-trace` also run inside the `mail` service when the configured database socket directory is absent on the host: `ban` and `account remove` through `podup exec` in the running container, `purge-trace` in a one-off container of `mail` (`podup run`) that does not start the server, so it needs `mail` stopped (`epistle stack stop mail`) and is refused while it runs. Credentials
stay in the mounted config and password file, never in the exec arguments.

`epistle ban <action>` manages the shared authentication ban store: the client
addresses refused after repeated failed logins, plus a few operator controls.
It needs `[database]`, because the bans live in PostgreSQL
(`auth_ban`, `auth_failure`, `auth_allow`). The server reads those tables on every
authentication check, so a change made here applies to the running server at once,
with no restart. Without `[database]` the command prints that bans are kept in
memory by the running server and are not manageable from the CLI, and exits 1.

| Command | What it does |
|---|---|
| `epistle ban list [--json]` | Active bans: subject (`ip:<addr>`, where an IPv6 client appears as its /64, `cidr:<net>/<prefix>`, `pair:<login>|<client>` or `account:<login>`), reason, and when each one ends, as an RFC 3339 UTC instant. `--json` keeps the epoch second. |
| `epistle ban add <ip\|cidr> [--for 24h]` | Ban an address or network by hand. `--for` takes a number and a unit (`s`, `m`, `h`, `d`, `w`); the default is 24h. Refused for an address on the allow list. |
| `epistle ban remove <ip\|cidr\|subject>` | Lift the ban now and clear its failure counter, so the next failure starts from zero. Takes an address or network (for an IPv6 address, the /64's counter goes too) or any subject exactly as `ban list` prints it. Quote a `pair:` subject, because the shell reads `\|` as a pipe. Lifting a pair or an account clears that subject only. Exits 1 if there was neither a ban nor a failure record. |
| `epistle ban remove --account <login> --ip <addr>` | The same for a pair ban, named by its parts. An IPv6 address names its /64. |
| `epistle ban allow list [--json]` | Addresses and networks that are never banned. |
| `epistle ban allow add <ip\|cidr>` | Never ban this address or network. |
| `epistle ban allow remove <ip\|cidr>` | Take it off the allow list. |

The allow list is the table `auth_allow` (migration `0006_auth_allow.sql`), so it is
shared by every listener and editable while the server runs. An allow-listed client
is never banned, whatever bans exist, and its failed logins are not counted toward
a ban. It does not change the per-connection limit that SMTP applies to one
connection (three failed attempts close it), which keeps no state between
connections. A network ban (`add 203.0.113.0/24`) covers every address in it;
`add 203.0.113.9/32` is the same ban as `add 203.0.113.9`.

The management API does the same through `/api/v1/bans` and `/api/v1/bans/allow`, with the
`ban` scope and a narrower reach (see [Bans in the API guide](api.md#bans)). The command has no
count and no limit on how wide a block is; a key has both.

## Learning from the user's moves (`epistle learning`)

An account's Bayesian corpus learns from what its user does: a message moved
or copied into Junk is spam, a message moved out of Junk to anywhere but Trash
is ham, and `$Junk` / `$NotJunk` say the same (the rules and the limits are in
`docs/configuration.md`). `epistle learning` shows what each corpus has learned
and switches it. It needs `[database]`, because the counters and the switch live
in PostgreSQL; without it the command exits 3. A change reaches the running
server at its next lesson, with no restart. With the container stack it runs
inside `mail` like `ban`.

| Command | What it does |
|---|---|
| `epistle learning status [ACCOUNT] [--json]` | Per account: `learning` on or off, `spam` and `ham` learned (a message counts again when its verdict changed), `unlearned` (earlier verdicts taken back), `repeated` (decisions that changed nothing), `refused` (the account holds as many token rows as it may), `throttled` (it spent the day's tokens), `messages` (rows in the record), `token-rows`, `unrecorded` (messages the corpus holds that the record does not: taught before the record existed or by the server itself, they count again if the user moves them and cannot be taken back) and the `corpus-spam` and `corpus-ham` the corpus holds from any source. Without an account, every account that has learned or been switched off, at most 10000 (a note on stderr says when the list was cut); an account that never learned reads as on with zero counters. |
| `epistle learning enable ACCOUNT [--dry-run] [--json]` | Let the account's decisions teach its corpus (the default). |
| `epistle learning disable ACCOUNT [--dry-run] [--json]` | Stop them. What the corpus already learned stays. |
| `epistle learning reset ACCOUNT [--dry-run] [--yes] [--json]` | Drop the corpus and the record of the account and zero its counters; the on/off switch stays as it was, so an account switched off remains off. It scores with the shared corpus again until it holds 200 ham and 200 spam of its own. Needs `--yes` off a terminal. |

The account must exist (exit 2 otherwise), for `status` too only in the sense that
an unknown name reads as zero. Lessons dropped by the per-command, per-account queue
share, per-minute, per-day or worker-time limits are counted by the server in
`mail_bayes_training_dropped_total`, and lessons lost for another reason in
`mail_bayes_learning_unreadable_total`, `mail_bayes_learning_failed_total` and
`mail_bayes_learning_refused_total`; none of these is per account.

## Expunged-message archive

Active only when `[storage] deleted_retention_days` is set to a positive value.
With retention off, an expunge deletes the on-disk files immediately and no
archive directory is created. With retention on, an expunge moves the message
into `<account>/.archive/`, and an hourly sweeper drops entries older than the
configured window.

The removals that archive under retention are an IMAP `EXPUNGE`, `UID EXPUNGE` and `CLOSE`, the `[storage.cleanup]` rules, a POP3 `DELE` (committed at `QUIT`), a JMAP `Email/set` destroy, an IMAP `DELETE` of a folder, and a JMAP `Mailbox/set` destroy with `onDestroyRemoveEmails`. A folder's messages are archived in steps of 500, and the folder goes once it is empty. When a message cannot be archived it stays where it is and the client is told the removal failed (IMAP `NO`, JMAP `notDestroyed`, POP3 `-ERR`); after a POP3 `-ERR` at `QUIT` the connection closes, and the messages not removed stay for the next session. A JMAP `Mailbox/set` destroy whose folder cannot be archived answers `serverFail` (a folder that does not exist keeps `notFound`). A second removal finishes the work. An account's removal takes its archive too.

| Command | What it does |
|---|---|
| `epistle archive list <ACCOUNT>` | List every archived message for an account (id, mailbox, RFC 3339 time). |
| `epistle archive restore <ACCOUNT> <ID>` | Re-append an archived message to its original mailbox (or INBOX when that mailbox is gone), then remove it from the archive. |
| `epistle archive purge <ACCOUNT> [--older-than-days N] [--yes\|-y]` | Delete archived entries. Without `--older-than-days`, every entry for the account is purged; with it, only entries older than the threshold. The sweep uses the same threshold. Asks first, saying "all" when there is no threshold; `--yes` skips the question. |

## Client autodiscovery

These print documents the operator publishes so clients configure themselves
from just an email address and password. Thunderbird autoconfig and Microsoft
Autodiscover can also be served **live** by adding an `autoconfigs` listener
(HTTPS on 443, or `autoconfig` for plain HTTP behind a proxy; see the
[configuration reference](configuration.md)) and pointing the
`autoconfig.<domain>`/`autodiscover.<domain>` subdomains at it. The same
listener serves the Apple profile at `/mobileconfig?email=<address>`.

| Command | What it does |
|---|---|
| `epistle srv-records` | Print the RFC 6186 SRV records to publish in DNS. A configuration that skips the `client-locators` group prints none of them. |
| `epistle autoconfig [--domain D]` | Thunderbird autoconfig XML, host at `autoconfig.<domain>/mail/config-v1.1.xml`. |
| `epistle autodiscover [--domain D]` | Microsoft Autodiscover v1 XML, host at `autodiscover.<domain>/autodiscover/autodiscover.xml`. |
| `epistle mobileconfig --account N` | Apple `.mobileconfig` profile for a user to install on iOS/macOS. |

## Outbound retry policy

The queue retries transient failures with exponential backoff (1m, 2m, 4m, …
capped at 1h). It gives up by **message age** — `queue_give_up_secs` (default 5
days) — not by attempt count, so a recipient whose server is down for hours does
not lose mail. A single "delivery delayed" warning DSN is sent at ~4h
(`queue-delay-warning`). Each
recipient has its own outcome and retry schedule: one refused or slow recipient
does not hold back or duplicate the others.

The first wait and the cap are set with `queue-retry-base` and
`queue-retry-cap`. Each wait is spread by a random ±20%, so mail for a
destination that comes back does not all retry in the same second.

The remote reply is read by its enhanced status code (RFC 3463), or by its
basic code when it has none:

| Reply | Outcome | Suppressed |
|---|---|---|
| 5.1.x (bad mailbox, bad domain), 551, 553, answering the recipient's own `RCPT TO` or the final dot of a lone recipient | bounced now | yes |
| Null MX (RFC 7505) from the MX lookup, no reply of a server | bounced now | no |
| 5.2.1 mailbox disabled, other 5.x.x, bare 550 or 554 | bounced now | no |
| X.2.2 mailbox full, bare 552 | retried until the message expires, then bounced | no |
| 5.3.4 / 5.2.3 message too big | bounced now | no |
| 5.7.x policy, authentication, spam | bounced now, counted in `mail_outbound_policy_rejected_total` and logged with the remote host | no |
| 4.x.x | retried | no |

A suppressed address is dropped without retrying (clear it with
`epistle suppression remove`). A 5.7.x refusal is about the sending side
(IP or domain reputation, SPF, DKIM, DMARC), not the address.
