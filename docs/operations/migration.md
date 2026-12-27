# Migrating to epistle

Moving a mail service has two halves: the configuration (domains, accounts,
aliases, DKIM keys) and the mail itself. epistle imports the first from Mox or
Stalwart, and copies the second from any IMAP server, again and again until the
old server is switched off.

| Source | Configuration | Mail |
|---|---|---|
| Mox | `epistle migrate mox --from DIR` | `epistle migrate imap` per account |
| Stalwart up to 0.15 | `epistle migrate stalwart --from FILE` | `epistle migrate imap` per account |
| Stalwart 0.16 and later | `epistle migrate stalwart --from PLAN` (a snapshot you export) | `epistle migrate imap` per account |
| Any other IMAP server | by hand (`epistle domain add`, `epistle account add`) | `epistle migrate imap` per account |

## The order that keeps mail flowing

1. **Import the configuration.** Run the import with `--dry-run` first: it
   prints what would be created and changes nothing.
2. **Copy the mail** of every account with `epistle migrate imap`. This can take
   hours for large mailboxes and can be interrupted and run again.
3. **Cut DNS over.** Point MX at epistle and publish what `epistle dns-records`
   prints. DKIM records do not change when the import kept your selectors.
4. **Copy again.** Once the old server stops receiving mail, run the same
   `epistle migrate imap` commands once more. Each copies only what arrived
   since the last run.
5. **Hand out passwords and enable the accounts** (see below).

## From Mox

```sh
epistle migrate mox --from /home/mox/config --dry-run
epistle migrate mox --from /home/mox/config --passwords-out /root/mox-passwords.txt
```

`--from` is the directory holding `mox.conf` and `domains.conf`. The reader
follows the configuration format of Mox v0.0.17. It imports:

- every domain, written in Unicode in Mox and stored here in its ASCII form;
- every account with its addresses, its full name, and a `@domain` destination
  as the domain's catch-all;
- every alias, with its members;
- the DKIM keys of the selectors listed under `Sign`, with the same selectors.

Mox's DMARC and TLS report addresses, MTA-STS policy, routes, rulesets and web
handlers are not imported; the output lists the ones it found. A
configuration file larger than 16 MiB, or with more than 500000 entries
(values and empty blocks, list items included), is refused.

## From Stalwart

```sh
epistle migrate stalwart --from /opt/stalwart/etc/config.toml --dry-run
epistle migrate stalwart --from /opt/stalwart/etc/config.toml --password-reset
```

The reader follows Stalwart v0.15.5, the last release configured by a TOML
file. It imports the DKIM signatures (`[signature.*]`, with the key inline or as
`%{file:PATH}%`) and, when `storage.directory` names a `memory` directory, its
principals: individuals become accounts, groups and `email-list` addresses
become aliases. Accounts in an `internal` (RocksDB), SQL or LDAP directory are
not read; create them with `epistle account add` and copy their mail with
`migrate imap`.

### Stalwart 0.16 and later

From 0.16 `config.json` only points at the database and every setting lives
there as typed objects, so there is no file to read and epistle does not open
Stalwart's database or run its binary. Export the objects with Stalwart's own
tool, on the old server, as a plan file (NDJSON):

```sh
stalwart-cli --url https://mail.example.org --user admin snapshot \
  Domain Account MailingList DkimSignature --include-secrets --output plan.ndjson
epistle migrate stalwart --from plan.ndjson --dry-run
```

`--include-secrets` is what puts the DKIM private keys in the file. The
management API masks secrets unless the `includeSecrets` setting of
`SystemSettings` is on, so turn it on, reload, take the snapshot and turn it
off again. Treat `plan.ndjson` like the keys it holds and delete it after the
import. Without secrets everything else is still imported and each DKIM key
is listed as skipped.

What is imported:

- domains (a disabled domain is imported enabled and noted);
- user accounts with their name, description and enabled aliases;
- groups, whose members become an alias per group address, and mailing lists,
  with their recipients, as hidden aliases;
- a domain's catch-all address, as the catch-all of the account that owns it;
- the `active` DKIM1 signatures (`ed25519-sha256` and `rsa-sha256`) whose key
  is in the file, under the same selector.

What is not: passwords (the same rule as below), alias domains, DKIM2 and
rotating (non-active) keys, keys read from a file or variable, roles beyond a
note for administrators, tenants and every setting, rule and listener. The
output names the object types it saw and left out. Include every object type
you want in the `snapshot` command: an account whose `Domain` is not in the
file is skipped with that reason.

Settings changed in Stalwart's web admin live in its database in every
version and are not imported.

## What both imports do

- **Nothing is overwritten.** An existing domain, account or alias stops the
  import. `--merge` keeps those as they are and adds the rest.
- **Anything planned and not done is named.** A domain the server refuses (for
  example a name that is invalid, or one that is already a domain alias or
  target) stops the import before anything is written, and the command exits
  non-zero. An account the server refuses, or an alias that fails after the
  domains were added, is listed as `not done`: the rest of the import is still
  written, and the command exits non-zero. When `domains.toml` or
  `address-aliases.toml` exists in the data directory (the server creates them
  when it starts), the import adds its domains and aliases to those files,
  which the running server reads, rather than to the configuration file.
- **Only local members.** An alias member that is not an account of this server
  (an external address, say, or an account the import skipped) is left out and
  noted, so nothing is delivered to a member that cannot receive it. An alias
  with no such member is not created.
- **Passwords cannot be carried over**: the old server keeps its own hashes.
  Every imported account is created disabled for login. With
  `--passwords-out FILE` each gets a random temporary password, written to that
  new file (mode 0600); with `--password-reset` nobody knows it and you set one
  with `epistle account password NAME`. Then `epistle account enable NAME`.
- **DKIM keys** are saved under `data_dir/dkim-migrated/<domain>/` (mode 0600)
  and never printed. Every imported domain keeps signing with the key it had,
  under the same selector, so its published records stay valid. Without a
  `[dkim]` block the first imported domain's keys become the default, which
  also signs any domain added later; every other domain with different keys
  gets a `[[dkim.domain]]` entry (see the configuration reference). An existing
  `[dkim]` default is kept, and each imported domain gets its own entry. A
  domain that had only an RSA key signs with the default, and the import says
  so: publish the default's record (`epistle dns-records`) for it before the
  cutover.
- Names the account store cannot hold (an account called `Mail Admin`, say) are
  reported and skipped, never renamed.

## Copying mail over IMAP

```sh
epistle migrate imap --account alice --host mail.old.example \
    --user alice@example.com --password-file /root/alice.pw
```

The local account must exist. The remote password comes from `--password-file`
(its first line; keep it mode 0600) or stdin, never from the command line.

- **Connection.** TLS on port 993 by default. `--starttls` uses port 143 and
  refuses a server that does not offer STARTTLS. `--ca-file PEM` trusts a private
  CA or a self-signed server. `--insecure-skip-verify` (encrypted but not
  authenticated) and `--insecure-plaintext` exist for servers on a trusted
  network and print a warning every time.
- **Folders.** Every folder is copied, with the remote hierarchy separator
  turned into `/`. Special-use folders land in the local `Sent`, `Drafts`,
  `Trash`, `Junk` and `Archive`. Virtual folders such as Gmail's All Mail are
  skipped unless named exactly in `--folders`. `--folders` takes patterns with
  `*`; a leading `!` excludes: `--folders '*' --folders '!Trash'`. A name that
  cannot be stored locally is reported and skipped. Every folder the run puts
  in the account is subscribed, so a client that lists only the subscribed
  mailboxes (Roundcube and many others) shows them without any setup.
- **Messages.** Flags and the received date (INTERNALDATE) are kept. Messages
  marked `\Deleted` on the old server are not copied, and nor are messages over
  the local size limit (25 MiB); the summary counts both.
- **Resuming.** Progress is kept per local account, remote user and host, and
  remote folder, in `data_dir/migrate/<account>/`. A run copies only messages
  newer than the last one copied. After an interruption the folder is replayed
  from its first UID, but the messages a previous run confirmed are not
  downloaded again: a ledger next to the progress file records the identity of
  every confirmed message, and a replay skips them and matches only the rest
  against the mailbox. A message you deleted or moved while the run was
  interrupted is not brought back, as long as the ledger holds it. A message the
  source stops marking `\Deleted`, and the prefix of a migration a version
  without a ledger started, are confirmed by a replay below the UID the ledger
  already reaches, so the ledger leaves them out and only the match against the
  mailbox protects them. If the old server renumbers a folder (its UIDVALIDITY
  changes), the ledger is discarded and the folder is read again, with each
  message checked against the mailbox by Message-ID and size, so nothing is
  stored twice. A listed message that the server returns without its body, or
  that is expunged between the listing and its fetch, holds its folder at that
  UID: the run exits non-zero and the summary names the folder and the UID. The
  folder's progress stays below that UID, so each later run replays the folder
  from its first UID. The replay skips the confirmed messages without
  downloading them, but it reads the local mailbox again, which costs a full
  pass over the folder on every run until the server returns the message. Keep
  `--host` and `--user` the same between runs: they name the progress files and
  the ledgers.
- **One run at a time.** The lock is held per local account, not per source, so
  two different old servers cannot be migrated into the same account at once:
  the second run waits 30 seconds and then stops. One lock covers the whole run
  because each run counts the bytes the account already stores once, at its
  start, and two runs of the same account would each decide from their own
  count.
- **Limits.** The run stops with an error when the next message would exceed
  the account's quota; raise it and run again to continue.
- **Data directory owner.** `data_dir` and the `migrate/<account>` directories
  below it must belong to the user that runs epistle, and a dry run checks this
  too, because it reads the same progress files and ledgers. The check applies to
  dry runs on purpose: those files decide what a real run skips, and in a
  directory owned by someone else that user could swap them between the two.
  The error names `data_dir`. Run the migration as the owner
  of the data directory, or change the owner, rather than expecting a dry run to
  get past it.
- **Total time.** The run stops after 24 hours. The timer only fires while the
  run waits on the network, so the scan of the local mailbox after an
  interruption checks the deadline between messages itself, but the write of one
  message and the first read of a ledger do not: a ledger is read once, in 64
  KiB steps, when its folder is opened, and a file over 1 GiB is refused before
  that read. The count of local messages that comes before the scan and the
  final sync of the mailbox directories do not check the deadline either, and
  take time in proportion to the number of files in the mailbox directory. A
  deadline that passes during any of those ends the run when it finishes, so
  the overshoot is the time to read one ledger, store one batch or walk the
  directory once, not the time to scan the whole mailbox.
- **Output.** One line per folder with messages, bytes and rate; `--dry-run`
  lists each folder and how many messages it would copy; `--json` prints the
  summary as one object.

A broken or hostile server cannot make the copy hold unbounded data: lines,
literals, the bytes held for one batch, the number of responses and every wait
are capped, and a message larger than the server declared is refused.
