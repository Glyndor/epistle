# Input validation rules

Every value an operator or a client types is checked by a rule. This page lists
each rule, the one place in the code that defines it, the entry points that call
that definition, and why the rule exists. The tests that keep the entry points in
agreement are listed at the end.

A rule is one of three kinds:

- **Safety**: it keeps a value from reaching a file name, a log line, a terminal
  or a protocol frame as something other than itself.
- **Standard**: an RFC fixes the shape or the limit.
- **Habit**: the project chose it so names stay short and plain. A habit can be
  relaxed without breaking a standard, and a change to one is a deliberate decision, not a
  side effect.

## Rules

| Rule | Definition | Kind | Entry points |
|---|---|---|---|
| Local part of an address | `util::validation` (`ATEXT`, `is_atext`, `MAX_LOCAL_PART`), read by `smtp::address::Address::parse` | Standard (RFC 5321 section 4.1.2, RFC 6531), plus Safety for controls and U+2028/U+2029 | SMTP `MAIL FROM` and `RCPT TO`, IMAP and SMTP sign-in names, `epistle account`, `alias`, `domain`, `suppression`, `[[accounts]]`, `[[alias]]` and `forward` in `mail.toml`, SCIM `userName` and `emails`, API v1 `send`, JMAP `Email/set` addresses |
| Case of an address | `util::address::normalize` for what is stored and looked up, `Address::parse` for the envelope | Safety (one spelling per mailbox) | Every address is lowercase wherever epistle holds it: the SMTP envelope, the queue, `/api/v1/send` and JMAP `EmailSubmission/set` envelopes, and every stored address and lookup. The headers and the body of a message are never rewritten. |
| Whole address | `util::validation::MAX_ADDRESS`, `Address::parse` | Standard (RFC 5321 section 4.5.3.1) | Same as above |
| Domain name | `domain::normalize` (A-label, lowercase, at least one dot, `MAX_DOMAIN`, `MAX_LABEL`, confusable check) | Standard (RFC 1035, RFC 5890) plus Safety (look-alike scripts) | `domains`, `domain_alias`, tenants and ACME names in `mail.toml`, `epistle domain` and `dns`, `epistle init` (answers file, guided and assistant), DNS provider zones, the address parser |
| Host name | The domain rule. `mail.toml` trims, lowercases and drops trailing dots first, and wants the ASCII form on disk | Standard | `hostname` in `mail.toml`, `epistle init` |
| Account name, creation | `util::account_rule::check_new` (the rule on the next row, and not shaped like a UUID: 8-4-4-4-12 hexadecimal digits) | Safety (it is a directory name; the UUID shape is kept for identifiers) | `epistle account add`, the management API `POST /accounts`, SCIM `POST /Users`, account import (`epistle migrate`), `epistle init` (derived from the address) |
| Account name, existing | `util::account_rule::check` (lowercase ASCII letters, digits, hyphen; not starting with a hyphen; 64 characters) | Safety (it is a directory name) | `[[accounts]]` in `mail.toml`, removal and other operations on an account that exists. An account that already has a UUID-shaped name stays valid. Loading static configuration and SQL/LDAP directory rows does not distinguish existing accounts from newly added rows; those sources continue to accept UUID-shaped names. The status warning inspects static and dynamic accounts. |
| Account directory component | `util::path_component::AccountName` (plain path component, wider than the account rule because SQL and LDAP rows may name accounts `J_Smith`) | Safety | Every module that builds a path under `<data_dir>/accounts/`, including external directory rows |
| Credential label | `util::label_rule` (1 to 64 characters, no control character, no invisible or bidirectional formatting character as `util::validation::is_invisible_format` defines it, no space at either end) | Habit, plus Safety for what reaches a terminal or a log | `epistle app-password create` and `rename`, `epistle api-key create`. No HTTP route creates either |
| Masked address label | `directory_store::masked` (at most 64 bytes; must hold a letter or a digit; it is slugified into the address) | Habit | `epistle masked`, API v1 masked addresses |
| Sieve script name | `managesieve::store::is_valid_name` (`MAX_NAME_BYTES`, NFC, no slash, backslash, control or bidirectional character) | Safety plus Standard (RFC 5804, RFC 5198) | ManageSieve, JMAP `SieveScript` |
| Mailbox name | `util::mailbox_path::valid_folder` (`DELIMITER`, `MAX_DEPTH`, `MAX_DISK_NAME_LEN`) | Safety (it becomes a directory) plus Standard (RFC 3501 modified UTF-7 on the wire) | IMAP `CREATE`, `RENAME`, `SUBSCRIBE`, JMAP `Mailbox/set`, API v1 mailboxes |
| IMAP control characters in quoted strings | `imap::command::parse` (`has_refused_control`) for command lines, and `imap::session::commands::literal_args` for literals | Standard (RFC 9051 QUOTED-CHAR, which allows a TAB) plus Safety (CR, LF and NUL end a line or a log record) | IMAP command lines and literals: a TAB is kept inside a quoted string and refused anywhere else. Mailbox names still refuse a TAB under the mailbox name rule above. |
| Display name | `directory_store::display_name::validate_new` (a name an account is given), `validate` (recipients and `[[accounts]]`) | Safety (header and log injection) | `epistle account`, `epistle init`, `[[accounts]]`, the store, API v1 `send`, vacation replies |
| Password | `password::Policy` | Safety | `epistle account`, the management API, SCIM, `epistle init` |
| Network range | `cidr::Cidr::parse` (an address or a block; a zero prefix is refused where it would trust or ban everyone) | Standard (RFC 4632, RFC 4291) | API key and app password `--ip-cidr`, `trusted_proxies`, `epistle ban`, the per-IP limits |
| Memory size | `util::validation::is_memory_size_shape` and `parse_memory_size` (a whole number of `k`, `m` or `g`) | Habit (the compose file spelling) | `epistle stack resources`, `[resources]` in the init answers, the SMTP memory budget |
| Data directory | `Config::validate_data_dir` (absolute) for `mail.toml`; `epistle init` adds a refusal of `$`, control and invisible characters and a `..` above the root | Safety (compose interpolates `$`; terminals print the path) | `data_dir` in `mail.toml`, `epistle init` |
| Sizes of messages, attachments, scripts and queues | `docs/limits.md` and the catalog in `cli::limits::catalog` | Standard where an RFC sets the floor, Habit otherwise | SMTP, IMAP, JMAP, API, ManageSieve |

## Differences kept on purpose

The tests below name each of these as a cell, so a new difference turns the build
red instead of going unnoticed.

- `mail.toml` accepts `Mail.Example.NET.` and ` mail.example.net ` for `hostname`
  because it tidies the value before it checks it. `epistle init` and the domain
  rule refuse both. Only the tidied value is stored.
- `mail.toml` refuses a non-ASCII host name and says which A-label to write.
  `epistle init` accepts the U-label and stores the A-label.
- `epistle init` refuses a data directory with `$`, a control character or a
  `..` above the root. `mail.toml` only needs an absolute path.
- An account name typed with capitals is converted to lowercase by the store and
  refused by the rule when read as typed (deliberate: the store normalises, the rule does not).
- The directory component rule is wider than the account rule on purpose.
- An envelope sender from an unauthenticated connection to the receiving listener may
  have a local part up to the 254-octet whole-address limit, and the queue reuses that
  address as sender or as bounce recipient with the same bound. Identities, authenticated
  submission, the submission listener and recipients keep the 64-octet local-part limit.
  A forward whose SRS sender would exceed 254 octets is not sent and is reported back
  to the sender. A bounce sent to an SRS address with a local part over 64 octets is
  refused at RCPT TO.

## What a refusal says

A refusal that reaches a person names the value, the rule it breaks, and a value
that would be accepted:

```
account name "torre.control": '.' is not allowed in an account name, which has
lowercase letters, digits and hyphens only; use a hyphen; for example "torre-control"
```

The value is cut to a short length and printed with escapes, so a control
character in it cannot move the cursor of the terminal that shows it, and a long
value cannot flood a log. A secret is never part of a refusal: passwords and keys
are not echoed, and the credential label rules apply to a label, which is not a
secret.

A protocol reply (ManageSieve `NO`) states the rule, with the limits the store
enforces, and an example, but not the value, because the client already holds it.

## Tests

- `tests/contracts/validation_matrix.rs` and `tests/contracts/validation_matrix/` drive each rule
  through every entry point from a table of boundary cases and fail when two
  entry points disagree: accounts, addresses, domains, single labels, Sieve
  names, passwords, display names, CIDR, mailbox names, memory sizes, credential
  labels (`labels.rs`), host names (`hostname.rs`) and data directories
  (`data_dir.rs`).
- Each definition has unit tests beside it (`util/label_rule/tests/base.rs`,
  `util/account_rule/tests/base.rs`, `cidr/tests/base.rs`, `util/validation/tests/base.rs`).
