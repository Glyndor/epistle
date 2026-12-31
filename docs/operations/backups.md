# Encrypted backups

`epistle backup` writes one archive of the mail to stdout. With a recipient it
is encrypted before it leaves the process, so it can be stored on a disk or a
service that must not read the mail.

## Setting it up

```sh
epistle backup keygen --out backup.key
```

This writes `backup.key`, the identity, and `backup.key.pub`, the recipient,
and prints the fingerprint of the recipient.
Copy the recipient to the server and name it in the configuration:

```toml
[backup]
encrypt_to = "/etc/epistle/backup.key.pub"
```

The recipient is refused unless it is owned by root or by the account running
the command, is not writable by group or others and is not in a directory
group or others can write without the sticky bit; the identity needs the same owner and
no access for group or others.

**Move the identity off the server and keep a second copy of it somewhere
else.** The server never needs it to make a backup, nothing else can open the
archives, and there is no way to recover it: a lost identity is a lost backup.

The identity file holds the key in the clear. Whoever has it reads every
archive made for it.

## Making and checking a copy

```sh
epistle backup create --config mail.toml > mail.backup
epistle backup verify --identity backup.key < mail.backup
```

`backup verify` reads the whole archive and writes nothing. Run it where the
identity is, not on the server.

The store's at-rest key and the files the configuration names outside
`data_dir` are not in the archive; `backup` lists the latter on stderr. Keep
them separately too.

## Restoring

```sh
epistle restore --identity backup.key --config mail.toml < mail.backup
```

A wrong identity is refused before anything on disk changes, with the
fingerprint the archive was sealed for and the one of the identity given. Each
archive carries that fingerprint in the clear: it opens nothing, but shows that
two archives were made for the same recipient. An archive sealed by a newer
format is refused by name: restore it with that version or later. An archive that is
changed, reordered or cut short is refused, and the server is left as it was.
Remove the identity from the server once the restore is done.

A new identity does not open older archives: keep each identity for as long as
the archives made for it.
