# Configuration

`epistle` is configured with a single TOML file, passed to
every command with `--config`:

```sh
epistle serve --config /etc/epistle/mail.toml
epistle config-check --config /etc/epistle/mail.toml   # validate without starting
```

The file must be owner-only — the server refuses to load a file that is group-
or world-readable:

```sh
chmod 600 /etc/epistle/mail.toml
```

Validation is **fail-closed**: an unknown key, an invalid value, insecure
permissions, or an undefined `${VAR}` reference all abort startup rather than
run with a questionable setup.

## Secrets

Keep secrets out of the file. Any `${VAR}` is substituted from the process
environment when the file is loaded, and a referenced variable that is unset
fails the load (never a silent empty value):

```toml
[database]
url = "postgres://mail:${MAIL_DB_PASSWORD}@db/mail"
```

Substitution happens before the TOML is parsed, so a substituted value must not
contain TOML metacharacters (`"`, newlines, and `\` inside a double-quoted
string) — percent-encode such characters in a connection URL. A file that does
not parse is reported with the line and the column of the error, counted in the
text after the `${VAR}` values are substituted, and with its message, in which
each value is replaced by its `${VAR}` reference, also where the parser shows it
escaped. The source line is not shown.

A secret setting, or the content of a secret file, may also be
`enc:v1:<base64>`: the secret sealed under the `[storage]` key, as
`epistle secret seal` prints it. It applies to `srs_secret`,
`[[srs_domain]] secret` and `previous_secret`, `[[transport]] password`,
`[dns] token`, `access_key`, `secret_key`, `consumer_key`, `token_file` and
`credentials_file`, `[webhook] secret` and `[tenant.webhook] secret`,
`[ldap] bind_password`, `[oauth] signing_key` and `signing_key_file`,
`[database] url` and `password_file`, and
`[storage.blobs] secret_access_key_file`. A sealed value that cannot be opened
stops the start with the name of the setting. The `enc:v1:` prefix is reserved
in these settings and files: a text that begins with it and does not open is
never used as the secret, and a secret that really begins with it is sealed with
`epistle secret seal` like any other. A secret file is a regular file of at most
64 KiB. See
[Sealed credentials](security.md#sealed-credentials).

## Top-level keys

| Key | Type | Default | Meaning |
|---|---|---|---|
| `hostname` | string | — (required) | FQDN the server identifies as (EHLO, TLS, HELO/PTR). One consistent name for all outbound. |
| `public_ipv4` | IPv4 | unset | Public IPv4 the hostname resolves to. Required by `verify-dns` to check the PTR and confirm the address matches the published A record; absent leaves `verify-dns` to look it up on the fly. Loopback, link-local, RFC 1918, carrier-grade NAT (`100.64.0.0/10`, RFC 6598), multicast, broadcast and the documentation ranges are refused by `epistle init` and by validation: only a global unicast address is accepted. A value already in the file that fails the rule (an older release accepted more, for example a site-local `fec0::` address) does not stop the server from starting: it is ignored, as if unset, with a warning that names the value and says what to do, in the log, in `epistle config-check` and in `epistle status`. |
| `public_ipv6` | IPv6 | unset | Same for IPv6, including the way a value in the file that fails the rule is ignored with a warning. Publishing SPF for a host that also has AAAA without listing the v6 makes mail sent over IPv6 fail SPF. |
| `calendar.default_timezone` | string | `"UTC"` | Zone of floating times and all-day events in calendars that name none, see [`[calendar]`](#calendar). |
| `data_dir` | path | — (required) | Absolute path where all server state lives (mail, spool, suppression, …). |
| `domains` | list | `[]` | Domains this server accepts mail for. Required once any listener is configured. A domain needs at least one dot: `localhost` and `intranet` are refused, because RFC 5321 §2.3.5 keeps unqualified names out of an SMTP transaction and mail for them cannot be delivered on the public internet. Seeds the [domain state file](#the-domain-state-file), which wins once it exists. |
| `domain_aliases` | table | `{}` | `alias → target`: mail to `user@alias` is delivered as `user@target`. Seeds the [domain state file](#the-domain-state-file). |
| `mx_expected` | table | `{}` | `domain → exchangers`: the hosts the MX of a domain names instead of `hostname`, for a domain behind an inbound gateway, for example `[mx_expected]` with `"example.org" = ["gw.example.net"]`. `verify-dns` and `status` accept a domain whose MX names one of them, and `dns-records` lists them, each at priority 10. `dns publish` writes a single exchanger; with several it reports a conflict and writes none, for you to add them by hand. The SPF record wanted for such a domain is `v=spf1 a:<hostname> mx -all`, since `mx` no longer reaches the server. A domain with no entry, or an empty one, has `hostname`; a disabled domain keeps the null MX. Each domain and exchanger must be a DNS name, and a domain is listed once. The MTA-STS policy the server publishes still names `hostname`: see [`dns.md`](dns.md#behind-an-inbound-gateway). |
| `disabled_domains` | array | `[]` | Entries of `domains` that are switched off: mail for them is rejected like mail for an unknown user and nobody may send as an address in them. Accounts, mailboxes and DKIM keys are kept; its DNS says the same (null SPF, null MX, a `reject` DMARC policy, no DKIM, MTA-STS, TLS-RPT or client locator, see [`dns.md`](dns.md#domain-roles)). Every entry must be in `domains`, once; with listeners configured at least one domain must stay enabled. Seeds the [domain state file](#the-domain-state-file); `epistle domain disable\|enable` edits that file. |
| `send_only_domains` | array | `[]` | Entries of `domains` that only send mail (the `send-only` role): the DNS they need is SPF, DKIM, DMARC without `rua=`, and MX, with no MTA-STS, TLS-RPT, SRV, `autoconfig` or `autodiscover` record. Every other domain is `full`. Every entry must be in `domains`, once. Seeds the [domain state file](#the-domain-state-file); `epistle domain add --send-only` and `domain set --send-only\|--receive-only\|--full` edit that file. |
| `receive_only_domains` | array | `[]` | Entries of `domains` that only receive mail (the `receive-only` role): nothing is sent as them, so no account may send as an address in them (SMTP submission, the API and JMAP refuse, and a forward, a Sieve redirect or a vacation reply for mail to them is dropped), and their DNS carries the null SPF, a `reject` DMARC policy and no DKIM key. Every entry must be in `domains`, once, and not in `send_only_domains`. A domain that neither sends nor receives goes in `disabled_domains`, which wins over both lists. Seeds the [domain state file](#the-domain-state-file); `epistle domain add --receive-only` and `domain set --receive-only\|--send-only\|--full` edit that file. |
| `dnsbl_zones` | list | `[]` | DNS blocklist zones (RFC 5782) screened against unauthenticated clients. Empty disables the IP screen. |
| `dnsbl_domain_zones` | list | `[]` | Right-hand-side blocklist zones queried with the envelope sender's domain (RFC 5782 §2.3). Empty disables the sender-domain screen. |
| `dnsbl_url_zones` | list | `[]` | URI blocklist zones queried with the host of every URL found in the message (RFC 5782 §2.3). The screen reads the decoded text of every text part, including text parts of attached messages, walked as the content filter walks them, within 256 KiB of decoded text, at most 50 unique hosts and nesting of 32 levels; a message past a limit is screened with the hosts found so far and the rest is not read. Text is read in the charset it declares when the decoder knows it (UTF-8, US-ASCII, ISO-8859-1, windows-1252, ISO-8859-15), in UTF-16 both byte orders, and as its raw bytes otherwise, so UTF-7 and other charsets are read as raw bytes only. Attachments that are not text are not read. A message read in part counts in `mail_url_scan_incomplete_total`. Empty disables the URL-host screen. |
| `first_time_sender_delay_secs` | int | `0` | Delay a first-time (no-reputation) unauthenticated sender before accepting. Requires `[database]`. `0` disables. |
| `greylist_delay_secs` | int | `0` | Seconds an unseen (client, sender, recipient) triplet is greylisted (451) before a retry is accepted. `0` disables. Every recipient of a message has a triplet of its own, and one that is new defers the message. How clients are grouped and how long a triplet lives are `greylist_mask_v4`, `greylist_mask_v6` and `greylist_lifetime_secs` in [`[antispam]`](#antispam-clamd-scanner-and-bayesian-thresholds); a peer in `[smtp] trusted_networks` is never greylisted. |
| `srs_secret` | string | unset | Server-wide secret for Sender Rewriting Scheme on forwarded mail (SPF survives the next hop). Signs every domain that has no `[[srs_domain]]` of its own, and keeps verifying the addresses it signed. Absent disables SRS for those domains; an empty one, or one shorter than 16 characters, fails the load. See [`[[srs_domain]]`](#srs_domain). |
| `quota_bytes` | int | 5 GiB | Default per-account mailbox quota (RFC 9208), used when an account has no per-account or per-domain quota. Absent means 5 GiB; `0` means no limit, here and in `domain_quotas` or an account's own `quota_bytes`. IMAP QUOTA, JMAP `Quota/get` and `epistle limits show` report the same limit (none when it is `0`). Enforced on every path, measured as IMAP QUOTA reports it (archived mail included): IMAP APPEND answers `NO [OVERQUOTA]`; SMTP refuses a full mailbox at `RCPT TO` with `452 4.2.2` for that recipient only, and a message that would overfill one is accepted for the other recipients with a DSN to the sender, or refused with `452 4.2.2`, as at `RCPT TO`, when it fits none, so the sender retries; in that case the other recipients stored in the same attempt get a second copy on the retry, a duplicate accepted over a copy that is lost; `POST /api/v1/send` answers `507 mailbox_full` and JMAP `EmailSubmission/set` `overQuota`, with nothing queued. |
| `domain_quotas` | table | `{}` | `domain → bytes`: default mailbox quota for accounts in a domain (overridden by a per-account `quota_bytes`). `0` means no limit. |
| `submission_rate_limit_per_min` | int | unset | Recipients an authenticated account may submit per minute, on SMTP, `POST /api/v1/send` and JMAP `EmailSubmission/set` together: one budget per account whatever the protocol, app password or sender address. A message costs one unit per recipient: on SMTP every `RCPT TO` the server accepted, on the API every `to`, `cc` and `bcc` address, on JMAP the envelope `rcptTo` or, without an envelope, the deduplicated `To`, `Cc` and `Bcc` (RFC 8621). It is charged once, when the message is accepted, all of it or none: a transaction ended by `RSET`, a message over the limit and one refused on the way out cost nothing. Over the limit: SMTP `450 4.7.1 sending rate limit exceeded; retry later` (at `MAIL FROM` once the budget is spent, at the end of the data when the message has more recipients than are left), REST `429` `rate_limited` with the message `sending rate limit exceeded; retry later`, JMAP `SetError` `rateLimit` with the same description. Absent disables it (the default); `epistle limits` refuses `0`, which the server reads as no limit. Changes apply when the server restarts. |
| `new_recipients_per_day` | int | unset | Cap on first-time recipients an authenticated account may write to in a rolling 24h window. Refused: SMTP `450 4.7.1 too many new recipients today; retry tomorrow`, REST `429 rate_limited`, JMAP `tooManyRecipients`. While a configured cap cannot be checked, submissions are deferred: SMTP `451 4.3.0`, REST `503 unavailable`, JMAP `serverUnavailable`. Absent disables the cap (the default); it stays disabled until the operator sets it (`epistle limits set new-recipients-per-day <N>`). |
| `default_feedback_id` | bool | `true` | Write a `Feedback-ID` of the sending domain and the class on a submission that carries none (`epistle:<class>:<domain>`). `false` leaves the field to the client. See [headers](headers.md#identification-headers). |
| `default_list_unsubscribe` | bool | `true` | Give a bulk `transactional` submission a `mailto:` `List-Unsubscribe` naming the sender, when it has none. Marketing mail is left alone (it must carry a one-click unsubscribe) and personal mail never gets one. Nothing on the server answers the address it points at: it is the sender's own mailbox, and the sender's own tooling has to act on it. `false` turns it off for every class. |
| `bulk_recipients` | int | `20` | Recipients above which a `transactional` submission counts as bulk for `default_list_unsubscribe`: `20`, the default, means twenty-one or more. A notice to a handful of people is correspondence, not bulk mail. Refused below `1`: it is a count of recipients, and zero would make every transactional submission bulk. For no unsubscribe at all, turn `default_list_unsubscribe` off. |
| `default_list_id` | bool | `true` | Write the `List-Id`, `List-Post` and `List-Unsubscribe` of the list the envelope sender speaks for, when that sender is a `[[alias]]` with a `list_id`. The first two replace whatever the client wrote; a `List-Unsubscribe` the client already sent is kept, one-click included. `false` leaves them to the client. |
| `tls_hybrid_key_exchange` | bool | `true` | Offer the hybrid post-quantum key exchange X25519MLKEM768 in TLS, ahead of X25519, secp256r1 and secp384r1, which stay for peers without the hybrid and for TLS 1.2. A top-level key only, since a process has one TLS provider. Read when the process starts, so a change takes effect at restart. `false` installs no hybrid provider; set it if an old server or middlebox fails on the larger handshake. The database connection never uses the hybrid. See [what protects what](security.md#what-protects-what). |
| `system_auto_submitted` | bool | `true` | Write `Auto-Submitted: auto-generated` on the mail the server generates itself: bounces and delay notices, alert emails, DMARC and TLS-RPT reports. `false` leaves the field out of that mail, failure and delay notices among them, so nothing marks those as generated and the null return path is what keeps a bounce from looping. The abuse report builder does not read this switch and always writes `auto-generated`, and the report `epistle report-abuse` prints carries no `Auto-Submitted` at all. A vacation reply is always `auto-replied (vacation)` and is not affected. |
| `system_auto_response_suppress` | bool | `true` | Write `X-Auto-Response-Suppress: DR, NDR, RN, NRN, OOF, AutoReply` on server-built bounces, delay notices, alerts, DMARC and TLS-RPT reports. Independent of `system_auto_submitted`; `false` omits it. Abuse reports do not carry it. REST uses its own opt-in field. |
| `x_epistle_header` | bool | `true` | Write `X-Epistle: 1` on every submission, on all three paths. It names the software the message left. The value is fixed: it carries no version and no version field sits beside it, and a client cannot write or change it. `false` leaves the field out. |
| `organization_header` | bool | `true` | Write the `Organization` of the sending domain on a submission, using `domain_organization`. The configured value replaces whatever the client wrote. `false` leaves the field alone. |
| `domain_organization` | table | `{}` | `domain → name`: the `Organization` each domain publishes (RFC 2369). The key is a DNS name, the value printable ASCII with no control character. A domain with no entry gets no `Organization` from the server. |
| `domain_submission_limits` | table | `{}` | `domain → recipients/min`: per-domain override for `submission_rate_limit_per_min`, counted and refused the same way. An account picks up its own domain's entry when one is set; otherwise the server-wide default applies; otherwise no limit. The domain is taken from the account's own addresses (the same walk `domain_quotas` performs), not from the first configured domain; an account with addresses in several limited domains gets the strictest entry. Edited through `epistle limits set submission-rate --domain <NAME> <N>`. |
| `inbound_rate_limit_per_ip_per_min` | int | unset | Max messages an unauthenticated client block may start per minute. The client block is an IPv4 address, or the /64 of an IPv6 address, the grouping the connection cap uses. Sessions that authenticate are charged against the submission limiters instead; bounces (null sender) are not charged against the per-sender limit. A send over the cap is deferred with `450 4.7.1 too many messages from this client; retry later`; the temporary code lets a real burst (a mailing list, a resend after an outage) retry rather than bounce. Absent disables the per-IP limit. |
| `inbound_rate_limit_per_sender_per_min` | int | unset | Max messages a single envelope sender may start per minute from one client block (lowercased reverse path, with the client block as above). The same sender from another block has a budget of its own. Excludes the null sender used by bounces. A send over the cap is deferred with `450 4.7.1 too many messages from this sender; retry later`. Absent disables the per-sender limit. |
| `masked_addresses_max` | int | `100` | Per-account cap on server-generated masked email addresses (the disposable aliases at `POST /api/v1/accounts/{name}/masked`). `0` turns masked addresses off (every request is refused); the request that would go above it returns `409 conflict`. |
| `max_message_size` | int | 25 MiB | Per-instance message-size cap; `0` means the default. Not below 64 KiB: RFC 5321 §4.5.3.1.7 makes 64K octets the least a server may accept. A smaller value in the file is raised to 65536 bytes when it loads, with a warning that names both values, in the log, in `epistle config-check` and in `epistle status`; `epistle limits set max-message-size 64k` writes the floor into the file, and `limits set` refuses anything smaller. It may not exceed the effective `message_memory_budget` unless the budget is `0`: the server refuses to start (and `epistle limits set` refuses the change) rather than accept a size it could never receive. The same number is the SMTP `SIZE` extension value, the `MAIL FROM` SIZE parameter cap, the per-line running size check, the end-of-DATA check, the per-chunk BDAT cap, the JMAP upload route's body limit, the JMAP `Email/set` create builder cap, and the REST `POST /api/v1/send` body limit. The cap is advertised in EHLO `SIZE` and the JMAP Session resource (`maxSizeUpload`, `maxSizeAttachmentsPerEmail`). Oversize is refused with `552 5.3.4 message exceeds maximum size` (SMTP), the JMAP `limit` problem (`maxSizeUpload`), or the REST `413 message_too_large`. |
| `max_connections_per_listener` | int | per-protocol | Max concurrent connections per listener, at most 1000000; excess are answered and closed: SMTP with `421 4.7.0 too many connections, try again later`, IMAP, POP3 and ManageSieve with their listener-full line. Absent uses the built-in default (SMTP 1000, IMAP 500, POP3 500, ManageSieve 100). The mail listeners and the HTTPS autoconfig listener keep 4 places beyond the cap for loopback peers, so the container's own health check still gets in while remote clients hold every place. |
| `max_connections_per_ip` | int | 20 | Max concurrent connections from a single client IP per SMTP listener (IMAP, POP3, ManageSieve and plain HTTP have their own, below). A peer over the cap is answered `421 4.7.0 too many connections from your address` and closed; the per-listener semaphore still bounds the total. An IPv6 client is counted by its /64, and an IPv4-mapped address as the IPv4 address. No peer is exempt. `0` uses the built-in default. Behind a proxy or NAT that hides the client address (Podman rootless bridge networking reports every client as one gateway address) every client shares one count. |
| `message_memory_budget` | int | derived | Shared byte budget every SMTP `DATA` / `BDAT` reservation draws from. When the cap is exhausted a new transaction is refused with `452 4.3.1 insufficient system resources; try again later` (a refused `BDAT` chunk is still read and discarded). A `BDAT` chunk is charged as its octets arrive, like a `DATA` body, never for the size it announces, so a client that announces a large chunk and sends it slowly holds only what it has sent. One client (an IPv4 address or an IPv6 /64) may hold at most a quarter of the budget, and never less than one message of `max_message_size`. An accepted body stays counted until its delivery is over; reservations are released on every path that drops the body (reply, `RSET`, `EHLO`, disconnect, timeout, panic). Must be at least `max_message_size`. `0` disables the cap (every reservation succeeds, the historical unbounded behaviour). Unset, it is a fifth, in whole MiB, of the memory the `mail` container may use (its cgroup v2 `memory.max`, else the `mem_limit` of `mail` in the generated `compose.yaml`, else 1 GiB), at least `max_message_size` and at most 1 GiB: a message in flight peaks at about 2.9 times its body, so a full budget costs about three times its size, 60% of the limit. A set budget whose triple is more than 70% of that limit is kept, with a warning at start-up and in `epistle status` (area `resources`). See [Sizing](operations/container.md#sizing). |
| `min_data_rate` | int | 10240 | Minimum average transfer rate of one inbound message, in bytes per second. The clock runs over the whole transaction: from the `354` of `DATA`, or from the first `BDAT` chunk, until the final dot or the `LAST` chunk. The time between chunks counts, commands sent in it and replies the client leaves unread included, and octets past `max_message_size` buy no time. Once `data_rate_grace` is over, a client whose average since that start is below the floor gets `421 4.4.2 transfer too slow, closing connection` and is disconnected; its memory reservation is released at once and its per-IP slot when the connection closes (a client that does not read the 421 is dropped when the 300 s write timeout runs out). At the default a 25 MiB message has about 43 minutes. `0` turns the check off (only the 300 s idle timeout per read remains). At most 1 GiB/s. |
| `data_rate_grace` | int | 120 | Seconds from the start of a message transaction before `min_data_rate` applies, given once per transaction, not per chunk. Between 1 and 3600. |
| `junk_command_limit` | int | 100 | Commands without progress one SMTP session may send before it gets `421 4.7.0 too many commands without progress, closing connection` and is disconnected (the same default as Postfix). Two counts share the limit. Commands that never move a message count for the whole session: `NOOP`, `RSET` and `VRFY` whatever their reply, unknown commands (`EXPN`, `HELP`, `ETRN`), a repeated `EHLO` or `HELO` (the one after the banner and the one after `STARTTLS` are free), a `BDAT 0` chunk that is not `LAST`, a `RCPT TO` naming a recipient the transaction already has, and every `AUTH` response line; a delivered message or a successful login does not reset them, and a logged-in session has the same limit, so a client that sends `RSET` before each message reconnects after about a hundred. Refused commands (syntax errors, refused `MAIL` and `RCPT`, commands out of sequence) count only since the last message the server accepted (after every check on its body), as Postfix forgives earlier errors once a message is received: a relay delivering a list with many recipients that no longer exist keeps its connection while its messages are accepted, and a client that only collects refusals is cut. Runs of consecutive refusals are bounded separately (20). `0` turns it off; otherwise between 10 and 10000. |
| `max_session_time` | int | 1800 | Seconds one SMTP session may last. Past it the client gets `421 4.4.2 session time limit reached` and is disconnected at the next command boundary: while the server waits for a command or an `AUTH` response line, or before it runs one. A message body being received (`DATA`, or the chunks of a `BDAT` transaction) is never cut, since `min_data_rate` bounds it; the command after it is, except `QUIT`, and a client whose body ended past the limit has one 300 s idle timeout to send it. `0` turns it off; otherwise between 60 and 86400. |
| `preauth_timeout` | int | 60 | Seconds an IMAP, POP3 or ManageSieve client gets, from the start of the connection, to sign in. One deadline covers the TLS handshake, every command and every literal (or `AUTHENTICATE` response) before authentication; bytes arriving slowly and a stream of harmless commands (`NOOP`, `CAPABILITY`) do not move it. At the deadline IMAP answers `* BYE idle timeout` and ManageSieve `BYE`, POP3 closes. A signed-in session is not held to it: it gets the idle timeout of its protocol (30 minutes IMAP and ManageSieve, 10 minutes POP3) for each command, counted from the moment the server starts waiting for it, and `IDLE` keeps its own limit. A client that signs in with a very slow password hash or over a very slow link needs a longer value. From 5 to 3600, but on IMAP and POP3 the phase never outlasts the idle timeout of the protocol, so a value above 600 acts as 600 on POP3 and above 1800 acts as 1800 on IMAP. ManageSieve uses the configured pre-authentication deadline without this idle-timeout cap. |
| `max_mailbox_connections_per_ip` | int | 200 (ManageSieve 40) | Max concurrent connections one client may hold on each IMAP, POP3 and ManageSieve listener. A client over the cap is answered `* BYE too many connections from your address` (IMAP), `-ERR [SYS/TEMP] too many connections from your address` (POP3) or `BYE "too many connections from your address"` (ManageSieve) and closed before any handshake or session is set up; a listener that is full gets `... too many connections, try again later`, and a loopback peer, which is the container's own health check, takes one of the 4 places kept beyond the cap. On the implicit-TLS ports (993, 995) the line arrives in clear, ahead of a TLS handshake that never starts. An IPv6 client is counted by its /64, an IPv4-mapped address as the IPv4 address, and no peer is exempt. The count is released when the connection ends, however it ends. `0` uses the default. A mail client keeps several connections open (three to six, one per folder it watches with `IDLE`), so at four per device and two devices a user holds about eight: 200 serves about 25 active users behind one address, and an office or a mobile carrier sharing one address with more people needs a higher value. 200 is also 40% of the IMAP and POP3 listener (500), so three such addresses can fill it. ManageSieve defaults to 40 because its listener holds 100 and a script editor keeps one or two connections: a cap above the listener's would never act. A value you set applies to the three protocols alike. Behind a proxy or NAT that hides the client address, and with a bridge network or `rootlessport` instead of `pasta` (Podman rootless reports every client as one gateway address), every client shares one count and the ceiling of the listener falls from 500 connections to this value, about 25 users: raise it to about the listener's `max_connections_per_listener`. |
| `max_connections_per_account_per_ip` | int | 10 | Max concurrent authenticated connections one account may hold from one client IP, on the IMAP, POP3 and JMAP listeners together. Applied after sign-in: a connection over the cap is answered `NO [LIMIT]` (IMAP), `-ERR [IN-USE]` (POP3) or `429` (JMAP) and closed. `0` uses the default. The singular `max_connections_per_account` is refused. |
| `max_connections_per_account_total` | int | 50 | Max concurrent authenticated connections one account may hold across every client IP, on the same listeners and with the same replies. `0` uses the default. |
| `max_recipients` | int | 100 | Recipients one message may name, on SMTP (advertised as `LIMITS RCPTMAX`), `POST /api/v1/send` and JMAP `EmailSubmission/set`. Not below 100, the least RFC 5321 §4.5.3.1.8 lets a server offer, and at most 10000. |
| `known_network_window_secs` | int | 30 days | Seconds a successful sign-in keeps an (account, network) pair on the list that lets a banned account sign in from a network its owner has used before. A network not used within the window falls back to the refusal an unknown one gets. Requires `[database]`; see [Banned account, known network](security.md). |
| `max_http_connections` | int | 1024 | Max concurrent connections each plain-HTTP listener serves, at most 1000000: the API and JMAP, WebDAV, autoconfig without TLS, the ACME responder and metrics. A connection over the cap gets `503 Service Unavailable` with `Connection: close` and is closed without reading its request. `0` uses the default. A JMAP push (WebSocket) connection keeps its place in both this cap and `max_http_connections_per_ip` for as long as the socket is open, not only until the upgrade. A panel or proxy that carries the sockets of many users from one address needs `max_http_connections_per_ip` raised to match. |
| `max_http_connections_per_ip` | int | 256 | Max concurrent connections one client may hold on each plain-HTTP listener (API, JMAP, WebDAV, autoconfig without TLS, ACME, metrics), answered with the same `503`, and on each listener that terminates TLS in the server (autoconfig over HTTPS, MTA-STS), where the connection is closed before any TLS handshake so no `503`/`BYE`/`-ERR` is ever written. The cap uses the TCP peer address from the socket, never a forwarded header, so the server never reads `X-Forwarded-For` before admission and `[api].trusted_proxies` does not affect it: the only way to share it is to actually be the same source address. An IPv6 client is counted by its /64 (the /48 a single subscriber receives usually lives in the same /64) and an IPv4-mapped address as the IPv4 address. No peer is exempt. `0` uses the default. The plain-HTTP and TLS caps share this key and value. A reverse proxy or the panel in front of the API is one client for all its users, so raise this to the listener cap (`max_http_connections` for plain HTTP, `max_connections_per_listener` for the autoconfig listener over HTTPS and MTA-STS) when the listener only talks to it; behind a proxy every connection looks like the proxy, so a small default (256) is one user per proxy connection and a single proxy saturating the cap is a denial of service for everyone behind it. The MTA-STS default of 32 (one eighth of the listener default of 256) covers a single resolver fleet refetching at the same time; raise it for a fleet. |
| `queue_give_up_secs` | int | 5 days | Outbound give-up window: undelivered mail older than this is bounced. A delay-warning DSN is sent once at `queue_delay_warning_secs`. |
| `queue_retry_base_secs` | int | 60 | Wait after a recipient's first failed attempt; each later wait doubles up to `queue_retry_cap_secs`. Every wait is spread by a random ±20% so mail deferred together does not all retry in the same second. At least 60. The default is short on purpose (a first temporary failure such as greylisting clears in minutes), so running on it logs nothing; a value you set below 1800 (the 30 minutes RFC 5321 §4.5.4.1 recommends) logs one warning at start with the value, the floor and the default. |
| `queue_retry_cap_secs` | int | 3600 | Longest wait between attempts for one recipient. Not below `queue_retry_base_secs`. |
| `queue_delay_warning_secs` | int | 4 hours | Message age at which the one "delivery delayed" DSN is sent for the recipients still pending. Below `queue_give_up_secs`. The warning says when the next attempt is due and the earliest time the server gives up; it and the failure report add a plain English explanation. |
| `scanner_hook_url` | string | unset | External HTTP scanner for unauthenticated inbound mail. Mutually exclusive with `antispam.clamd_socket`. What a failed call does and how long it may take are `scanner_hook_on_error` and `scanner_hook_timeout_secs` in [`[antispam]`](#antispam-clamd-scanner-and-bayesian-thresholds). |
| `antispam` | section | unset | Unix socket clamd scanner. See the settings below. |
| `ldap` | section | unset | LDAP or Active Directory backend for logins and recipients no local account claims. Absent disables it. See [`[ldap]`](#ldap). |
| `antispam_llm` | section | unset | LLM-assisted screening for unauthenticated mail whose Bayesian score lands in an uncertain band. Absent disables the hook. |
| `subjectpass` | section | disabled | Signed token for the uncertain Bayesian band: when no LLM verdict decides a message in the band, the server refuses it with `550 5.7.1` and a token the sender can put in the `Subject:`, and accepts the resend that carries it. Requires `[database]`. Disabled by default (changes what remote senders see). See [`[subjectpass]`](#subjectpass). |
| `log_format` | `text`\|`json` | `text` | Log output format. The level filter is the `RUST_LOG` environment variable (default `info`); with it unset, the resolver's DNSSEC validator (`hickory_net::dnssec`, which logs whole responses for every unsigned zone) is off, and epistle writes one debug line per TLSA lookup instead. A `RUST_LOG` you set is used as written: `RUST_LOG=info,hickory_net::dnssec=warn` brings the library back. |
| `rules` | array | `[]` | Delivery rules that route or flag locally delivered mail by sender/header. |
| `limits` | table | `{}` | Caps on addresses, aliases, lists, list members, API keys, app passwords, sessions and message size, for the whole server. See [`[limits]` and `[[limit_scope]]`](#limit_scope). |
| `limit_scope` | array | `[]` | The same caps for one tenant, domain or account; each may only tighten the scope above it. Empty changes nothing. |
| `antispam_scope` | array | `[]` | Antispam settings for one tenant, domain or account, on top of the server-wide sections: sender and recipient lists and stronger attachment settings. Empty changes nothing. See [`[[antispam_scope]]`](#antispam_scope). |
| `updates` | table | checks once a day | The daily look for a newer release. See [`[updates]`](#updates). |
| `alerts` | array | `[]` | Metric alerts: rules that fire a webhook or email when a counter crosses its configured threshold over a sample window. |
| `tenant` | array | `[]` | Tenant definitions: named groups of domains with optional aggregate caps on accounts, domains, storage and submission rate. Empty means no tenancy is in effect. See [`[[tenant]]`](#tenant). |

## The domain state file

The hosted domains, the role of each, whether it is switched on and the
domain aliases and overrides set through `epistle domain set` or the management
API are kept in `<data_dir>/domains.toml`, so they can change while
`/etc/epistle` stays read-only for the server. `epistle domain` and the
`/api/v1/domains` routes write it, under the same lock as `accounts.toml`, and
the running server reloads it within a few seconds, as it reloads
`accounts.toml` and `api_keys.toml`. Nothing restarts `mail`.

```toml
[[domain]]
name = "example.org"
role = "full"          # full, send-only or receive-only
enabled = true

[aliases]
"example.net" = "example.org"
```

- **The configuration file is the seed.** While the file does not exist,
  `domains`, `domain_aliases`, `disabled_domains`, `send_only_domains` and
  `receive_only_domains` are read from the configuration file as before. The
  first start of `serve`, or the first `epistle domain` change, writes the file
  from them. From then on the file wins and those keys are not read.
- **Editing those keys afterwards does nothing.** The file records a digest of
  what it was made from; when the configuration file's lists no longer match
  it, `serve`, `config-check` and `status` say that the change is ignored.
  `epistle domain import` copies the lists in again (it asks first, and
  refuses to drop a domain that is still in use).
- **What stays in the configuration file.** `[[dkim.domain]]`,
  `[[srs_domain]]`, `domain_quotas`, `domain_submission_limits`,
  `[acme] domains` and `[[tenant]]` keep applying to the domains the file
  hosts; an entry for a domain it no longer hosts is ignored. A domain added
  with `epistle domain add` carries the DKIM key and the SRS secret made for it
  (`dkim` and `srs_secret`); an entry of the configuration file for the same
  domain wins. A domain's optional `[domain.limits]` table replaces its quota
  and submission-rate overrides from the configuration. An empty table clears
  both overrides; an absent table inherits them. `domain set` and the API write
  this table atomically with the role, without writing `/etc/epistle`.
- **Reloads are checked.** A file that does not parse, or that gives a
  configuration the server would refuse at start, is not loaded: the running
  domains stay and the log says why. At start, such a file stops the server
  with the file named; fix it, or run `epistle domain import`.
- **Live and at the next start.** A reload reaches mail acceptance, who may
  send as a domain, logins, DKIM signing with the domain's own key, SRS,
  autoconfig and autodiscover, the management API and the DNS reconcile loop.
  The rotation schedule of a new domain's own key follows at the next start of
  `serve`. In a split stack the certificates container learns the hosted names
  at the next `epistle stack update`, so what it accepts to publish for a new
  domain, and what it renews for a name under it, follows then; `epistle domain`
  says so when it applies (see [splitting `mail` into containers](operations/container-split.md)).
- The file holds secrets and is written `0600`. Back it up with the data
  directory; `epistle backup` includes it.

## `[backup]` encrypted backup archives

| Key | Type | Default | Meaning |
|---|---|---|---|
| `encrypt_to` | path | unset | The recipient file `epistle backup keygen` wrote. `epistle backup` then encrypts every archive for it. The matching identity file is not named here: keep it off the server, because without it no archive can be restored. See [encrypted backups](operations/backups.md). |

## `[antispam]` clamd scanner and Bayesian thresholds

The Bayesian filter reads the words of every script. The text is put into Unicode normalisation form NFKC and lowercased, and words are separated at spaces and punctuation as before. A run of Han, Hiragana, Katakana, Thai, Lao, Khmer or Myanmar, which has no spaces between its words, is counted as its overlapping pairs of characters, and a single Han character is a word of its own. Latin text is counted as it was, except that a combining mark that makes no accented letter is left out of the word. A lesson learned before this reading was introduced keeps the reading it was counted with, and is taken back with that reading.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `clamd_socket` | path | unset | Unix socket for clamd, for example `/run/clamav/clamd.sock` on a shared volume. Setting it enables scanning of unauthenticated inbound mail, and of what local accounts submit (see `scan_authenticated`). Cannot be combined with the top-level `scanner_hook_url`: only one scanner per server. |
| `clamd_on_found` | `quarantine` or `reject` | `quarantine` | Quarantine a detected message in the Rejects mailbox, or reject it during SMTP delivery. Other values are invalid. |
| `clamd_on_error` | `accept` or `defer` | `accept` | What a scan clamd could not run does. `accept` lets the message through unscanned; `defer` answers `451 4.7.1 content scan unavailable, try again later`, inbound and on submission, so the sender retries and nothing passes unscanned. A message clamd can never take (see `clamd_max_bytes`) is refused for good with `552 5.3.4`, not retried. A submission that gets no turn at the scanner in time is answered `451` whatever this is set to, and is never sent unscanned. `epistle init` writes `defer` into a new configuration with clamd; an existing configuration without the key keeps `accept`. |
| `clamd_timeout_secs` | integer | `30` | Deadline in seconds for the entire connection, write, and reply exchange. A submission waiting for the scanner can wait up to about twice this, plus a few seconds: one deadline for its turn and one for the answer. Zero fails the load while `clamd_socket` is set. |
| `clamd_max_bytes` | integer | `26279936` (25 MiB + 64 KiB) | Messages above this size are not sent to clamd. With `clamd_on_error = "accept"` they are accepted unscanned; with `defer` they are refused with `552 5.3.4 message too large for the content scan`. The size counts the trace and authentication headers the server adds, so `defer` requires at least `max_message_size` + 64 KiB (the configuration is refused otherwise). A message exactly at the limit is scanned. While `clamd_socket` is set, a value below 64 KiB (65536) fails the load, zero included: that is the room the server needs for its own headers. |
| `scan_authenticated` | boolean | `true` | Also scan what this server's own accounts send: SMTP submission after AUTH, `/api/v1/send` and JMAP `EmailSubmission/set`, to local and remote recipients alike. A detection is always refused, whatever `clamd_on_found` says. Only the antivirus runs on that mail, never the Bayesian filter, reputation, DNSBL or greylisting. On the antivirus it has an effect only with `clamd_socket` set; the attachment policy applies to the submissions it covers with or without clamd. |
| `bayes_junk_at` | float in `[0.0, 1.0]` | `0.95` | Score at or above which an unauthenticated message is delivered to the recipient's Junk mailbox with `X-Spam-Status: Yes` and the score in `X-Spam-Score`. Authenticated mail is never scored this way. A corpus below `MIN_TRUSTED_MESSAGES` (200) ham AND spam does not decide anything: a threshold acts only on a trained corpus: the account's own, or the shared one for an account with too little of its own, an alias or a list. |
| `bayes_reject_at` | float in `[0.0, 1.0]` | unset | Score at or above which an unauthenticated message is refused during DATA with `550 5.7.1 message rejected as spam`. Absent disables the rejection path (default). When set, must be at least `bayes_junk_at` so the rejected band is a subset of the junked one. |

| `scanner_hook_on_error` | `accept` or `defer` | `accept` | What a call to `scanner_hook_url` that fails does: the connection breaks, the deadline passes, the answer is over 64 KiB, it is a redirect (never followed) or it is not a JSON verdict. `accept` lets the message through unscanned (what the hook always did); `defer` answers `451 4.7.1 content scan unavailable, try again later`, so nothing passes unscanned while the scanner is down. A verdict the hook does not know (`"action": "maybe"`) is an answer, not an error, and accepts. |
| `scanner_hook_timeout_secs` | integer | `30` | Deadline of one call to `scanner_hook_url`, from 1 to 120; the sender's connection waits it out. Outside the range the file is refused. |
| `greylist_mask_v4` | integer | `32` | Leading bits of an IPv4 client address that greylisting tells apart, from 24 to 32. `24` makes the hosts of one /24 share a triplet, so a sender whose retry leaves from another of its outgoing servers is recognised. Below 24 the file is refused: a wider group lets a neighbour's retry release a stranger's message. The default keeps every stored triplet valid. |
| `greylist_mask_v6` | integer | `128` | The same for IPv6, from 48 to 128. `64` treats a subscriber network as one client. |
| `greylist_lifetime_secs` | integer | `86400` | How long a triplet is remembered, from 3600 to 2592000 (30 days). It has to be at least the longest greylist delay of the server or of any scope, or a triplet would be forgotten before it could be accepted: the file is refused. A longer lifetime keeps a sender that mails rarely from being greylisted again each time. |
| `reputation` | boolean | `true` | The sender reputation runs whenever `[database]` exists. It is judged and counted only for a **verified** sender: the envelope domain when SPF passed for it, else the domain of an aligned DKIM signature that passed. A sender nobody verified is neither screened nor counted, so nobody can spend the reputation of a domain they do not control. **Counted as spam**, for mail refused or quarantined by its content: a Bayes reject or a Bayes verdict of Junk, a reject or a quarantine of the scanner hook (clamd included). **Counted as ham** only when the message is delivered to the inbox. **Not counted**: a message a user moves into or out of Junk, greylisting, rate limits, deny lists, SPF, DMARC and DKIM failures, a full mailbox, a DMARC quarantine, the quarantine the reputation itself makes, and the DNS blocklists, including the URL and sender-domain zones: their refusal comes before the sender is verified, so there is no identity to count it under and the refusal stands uncounted. Mail from a sender that `senders.allow` favours is neither screened nor counted against. At most one spam observation per source network (a `/24` of IPv4, a `/64` of IPv6) and identity per hour, kept in the database so a restart does not reset it. A sender the reputation judges is quarantined to Rejects, never refused. A `false` neither records nor consults it. A domain listed in `reputation_shared_domains` is kept per full sender address. |
| `reputation_min_observations` | integer | `3` | Observations a domain needs before its reputation is judged, from 3 to 1000. Fewer than 3 is refused: a domain would be quarantined on a single bad message. |
| `reputation_half_life_days` | integer | `30` | Days after which a tally has lost half its weight, from 1 to 365. A tally fades when it is read and when it is written, counted from its last write, so a domain whose tally was spent recovers on this schedule. Existing tallies fade the same way. Server only. |
| `reputation_shared_domains` | list of domains | `[]` | Domains whose reputation is kept per full sender address instead of per domain, so a large mailbox provider shared by many senders is not judged as one sender. An entry is a domain, compared whole, or `*.example.net`, which names every subdomain of `example.net` but not `example.net` itself. Compared in lower case. Server only, empty by default. Check the senders of a shared domain with `epistle antispam reputation list`. |
| `senders` | table | empty | Allow and deny lists of senders and recipients for the whole server, the widest scope of [`[[antispam_scope]]`](#antispam_scope): `allow`, `deny` and `deny_recipients`, with the entry shapes and rules given there. Empty by default: no sender is favoured or refused by name. |

```toml
[antispam]
clamd_socket = "/run/clamav/clamd.sock"
clamd_on_found = "quarantine"
clamd_timeout_secs = 30
clamd_max_bytes = 26279936
```

Epistle sends the raw message using clamd's
[INSTREAM protocol](https://docs.clamav.net/manual/Usage/ClamdProtocol.html).
It decompresses nothing locally. Set `MaxScanSize` and `MaxRecursion` in
`clamd.conf` to bound decompression, and enable `AlertExceedsMax yes` so
exceeding those limits yields a detection handled by `clamd_on_found`.
Set `StreamMaxLength` at least as high as `clamd_max_bytes`; when clamd
answers `INSTREAM size limit exceeded. ERROR` the message is treated as too
large, like one over `clamd_max_bytes`, because every retry gets the same answer.
See the [clamd configuration reference](https://github.com/Cisco-Talos/clamav/blob/main/docs/man/clamd.conf.5.in).

Scanner errors, missing sockets, malformed replies, and timeouts increment
`scanner_clamd_failed`, and the message follows `clamd_on_error`: accepted
unscanned with `accept`, refused for now with `451 4.7.1` with `defer`. A
message too large for clamd (over `clamd_max_bytes`, or answered with
`INSTREAM size limit exceeded. ERROR`) increments `scanner_clamd_skipped`
instead and is never deferred, since a retry would be just as large: it is
accepted unscanned with `accept`, and refused for good with `552 5.3.4` with
`defer`, which is what keeps "nothing passes unscanned" true. The Prometheus names are
`mail_scanner_clamd_failed_total` and `mail_scanner_clamd_skipped_total`.
Failure warnings are limited to one per minute per hook; detections log the
signature and message size without message content.

With `scan_authenticated` on, a message an account submits is scanned before
it is routed. A detection refuses it: `554 5.7.1 message rejected: virus
detected (<signature>)` on SMTP, `422` with the code `virus_detected` on
`/api/v1/send`, and a `forbiddenToSend` SetError with the same text as its
`description` on JMAP. Nothing is stored or queued. The server logs the
account's pseudonym and the signature, counts it in `outbound_virus`
(`mail_outbound_virus_total`), and fires the `outbound_virus` webhook event,
because an account sending malware is usually a compromised one. A clamd
that cannot be reached follows `clamd_on_error` here too: with `defer` the
submission gets `451 4.7.1` on SMTP and `503` with the code
`scan_unavailable` on `/api/v1/send`.

Every scan that fails is also recorded in `<data_dir>/clamd-health.json`,
and the first one that works again closes the record. `epistle status` reads
it: while scans keep failing, the antivirus area warns with how many failed,
since when, and whether that mail was accepted unscanned or deferred, even
if clamd answers `PING` at that moment.

## `[search]`

```toml
[search]
index = false
```

`index` turns the full-text search index on for the server. It is off by
default: an upgrade starts nothing by itself. While it is off, nothing is
created, read or queued for the index, and existing index files are not used.

Turn it on with `index = true` and restart. Each account is then indexed in the
background; the existing mail is read in bounded passes (2,000 messages per
pass, 200 messages per second in the process), so a large store takes a while
and delivery goes on meanwhile. A search answers completely during that time:
messages the index has not reached are scanned. Turn it off for the server with
`index = false`, which removes every account's index at the next start, or for one
account with `epistle search off ACCOUNT`, which removes its index files at once.

Unknown keys under `[search]` are refused.

The `epistle_search_messages` metric (gauge) counts the records written to the
indexes.

## `[attachments]` attachment policy

| Key | Type | Default | Meaning |
|---|---|---|---|
| `mode` | `off`, `flag`, `quarantine` or `reject` | `flag` (`epistle init` writes `quarantine`) | What a disguised or dangerous attachment does: a warning header, the Rejects mailbox, or `550 5.7.1` during SMTP. |
| `macros` | `allow`, `flag` or `quarantine` | `flag` (`init`: `quarantine`) | Office documents with VBA macros, never above `mode`. |
| `encrypted_archives` | `allow`, `flag` or `quarantine` | `flag` | Archives no scanner can read, never above `mode`. |
| `block_extensions` | list | empty | Extensions treated as dangerous on top of the built-in list. |
| `allow_extensions` | list | empty | Extensions taken off the dangerous list, for names only. The always-dangerous ones are refused. It is not a list of what may pass and restricts nothing: that is `allow_only_extensions`. |
| `max_attachment_bytes` | integer | unset | Largest single attachment, in bytes after decoding. A larger one is the finding `attachment-too-large`, handled as `mode` says. Unset means no cap. Applies to what accounts submit too, when `mode` quarantines or rejects. |
| `block_mime_types` | list | empty | Declared MIME types (`application/pdf`, or `image/*` for a whole family) that are the finding `blocked-mime-type`. The declared type is what the sender wrote; the bytes are judged by the other findings. |
| `allow_mime_types` | list | empty (no restriction) | When it has an entry, an attachment whose declared type is not on it (`type/subtype` or `type/*`) is the finding `type-not-allowed`, handled as `mode` says. It lifts no block. |
| `allow_only_extensions` | list | empty (no restriction) | When it has an entry, an attachment whose names do not all end in one of these extensions, or that has no name, is the finding `type-not-allowed`. It lifts no block: `allow_extensions` is what takes an extension off the dangerous list. Bounce and signature parts are not judged (see [attachments.md](attachments.md#letting-only-some-types-pass)). |

What each finding means, what `allow_extensions` can and cannot do, and the
residual risks are in [attachments.md](attachments.md).

## Listeners

Each `[[listeners]]` opens one service. Listeners bind to **loopback by
default** — external exposure is opt-in via `addr`.

```toml
[[listeners]]
kind = "smtp"
addr = "0.0.0.0"   # default: 127.0.0.1
# port = 25        # default: the service's IANA port
```

| `kind` | Default port | Notes |
|---|---|---|
| `smtp` | 25 | Inbound mail from other servers. STARTTLS when `[tls]` is set. |
| `submission` | 587 | Authenticated client submission, STARTTLS. |
| `submissions` | 465 | Authenticated submission over implicit TLS. Requires `[tls]`. |
| `imap` | 143 | IMAP4rev2 with mandatory STARTTLS. Requires `[tls]`. |
| `imaps` | 993 | IMAP4rev2 over implicit TLS. Requires `[tls]`. |
| `pop3s` | 995 | POP3 over implicit TLS (no plaintext POP3). |
| `manage-sieve` | 4190 | ManageSieve (RFC 5804), STARTTLS before auth. Requires `[tls]`. |
| `api` | 8025 | Management HTTP API. Requires `[api]`. Also serves JMAP, SCIM and the OAuth grants unless they have a listener of their own or `[api] surfaces` leaves them out ([below](#api)). |
| `jmap` | 8026 | JMAP on a listener of its own, taken off `api`. Requires `[api]`. |
| `scim` | 8027 | SCIM 2.0 on a listener of its own, taken off `api`. Requires `[api]`. |
| `oauth` | 8028 | The OAuth grants (`/oauth/*`) on a listener of its own, taken off `api`. Requires `[api]` and an `[oauth]` `signing_key` or `signing_key_file`. |
| `metrics` | 9090 | Prometheus metrics at `GET /metrics`. |
| `acme` | 80 | ACME HTTP-01 challenge responder. Needed only with `[acme] challenge = "http-01"` (the default). |
| `autoconfig` | 8091 | Serves Thunderbird autoconfig, Microsoft Autodiscover and the Apple profile (`/mobileconfig?email=`) over plain HTTP, for a deployment that keeps its own TLS proxy. |
| `autoconfigs` | 443 | The same documents over HTTPS with the server certificate, so `autoconfig.<domain>`/`autodiscover.<domain>` need no proxy. Requires `[tls]`; the certificate (or `[acme] domains`) must cover both names. |
| `web-dav` | 8090 | WebDAV (RFC 4918) files + CardDAV (RFC 6352) addressbooks + CalDAV (RFC 4791) calendars. HTTP Basic auth as the mail account; each account is confined to its own tree. Run behind a TLS proxy. |

Plaintext listeners (`submission` 587, `web-dav` 8090, `api` 8025, `jmap` 8026, `scim` 8027, `oauth` 8028, `autoconfig` 8091, `metrics` 9090) are accepted without a `[tls]` block ONLY when bound to a loopback address. When `addr = 0.0.0.0` (or any non-loopback address) and `[tls]` is unset, a warning is emitted at validate time.

`[tls]` does not encrypt `api`, `web-dav` or `autoconfig`: those three carry plain HTTP and the mail certificate is not offered on them. Configuring `[tls]` leaves them in plaintext, so the way to expose them is a TLS reverse proxy in front of a loopback listener, which is where they belong. `epistle service enable` gives them loopback for that reason, on a host install as much as on the container stack, `epistle service set <name> --bind <address>` refuses any address outside loopback, and the generated compose map publishes them on `127.0.0.1` even when nothing narrowed it explicitly.

### A listener on a private interface

`addr` is resolved in the network namespace `serve` runs in. On the
container stack that is the container's namespace, so `addr = "10.0.0.1"` (a
WireGuard address of the host, say) names an address the container does not
own: the bind fails with `EADDRNOTAVAIL` and `serve` stops starting. Only `::`
gets a fallback to another address, and it does not need one.

What keeps a listener off the public interfaces is the **published port** on
the host, and a private `addr` does not do it. `epistle init` publishes every
non-loopback listener as `<port>:<port>` and gives a loopback listener no
`ports:` entry at all. The three listeners with no TLS transport are the
exception: the map publishes them on `127.0.0.1` unless it names another
address, so `api` arrives as `127.0.0.1:8025:8025` and not as `8025:8025` on
every host address.

An install that still carries an older map has those three published wide, and
the next command that writes the map takes them off every address of the host:
`epistle service enable`, `epistle service disable`, `epistle service set`, an
`epistle init` rerun and `epistle stack update` all re-render it, so an upgrade
can be what cuts a service off. The command that does it names the service and
the port on stderr, or in the `init` report, so the loss of reachability is
never silent. That is deliberate: a listener with no TLS transport reachable
from the internet is one more thing to expose, and the way to expose it is
`compose.override.yaml` as below, behind a TLS reverse proxy. A concrete
address the map already names, such as `10.0.0.1:8025:8025`, is left alone: the
rule is about a wildcard, not about a decision. Set the listener to `addr = "0.0.0.0"` (the container
side) and pin the host side in `<data_dir>/compose/compose.override.yaml`,
which survives both an `init` rerun and `stack update`. A plain `ports:` list
there is **merged** with the one `init` writes, so `8025:8025` and
`10.0.0.1:8025:8025` would both be requested and the engine fails with
"Address already in use". The `!override` tag replaces the list, so it has to
carry every port the stack publishes, the mail ones included:

```yaml
services:
  mail:
    ports: !override
      - "25:25"
      - "143:143"
      - "465:465"
      - "587:587"
      - "993:993"
      - "10.0.0.1:8025:8025"
```

After this the API answers on `10.0.0.1:8025` and nowhere else. `epistle stack
update` and `epistle probe` check the API on the loopback of the host, so they
report `5 of 6 listeners answer` even though the stack is running as intended.

Keys meant for that listener should carry `--ip-cidr` and `--expires-at`, and
each key should hold only the scopes its program uses. `--ip-cidr` is matched
against the address the server sees on the socket, so a `mail` service that is
not on `network_mode: "pasta"` (a bridge, and rootless Podman on a bridge
funnels every connection through `rootlessport`) filters on the container's
address instead of the client's. `epistle api-key create`, `epistle api-key
list` and `epistle status` say so when they see it.
[Exposing the API on a private interface](api.md#exposing-the-api-on-a-private-interface)
has the whole case.

### Public-install firewall

A public install has to let inbound TCP through the host firewall (or fronting load balancer) on every port a real client has to reach. The defaults `init` ships on a public hostname:

| Port | Protocol | Required for |
|---|---|---|
| 25 | SMTP | Inbound mail from other servers. |
| 80 | HTTP | Certificate issuance with `[acme] challenge = "http-01"` (the default): the HTTP-01 challenge responder (`acme` listener). Open to the public internet, the CA connects from outside. Not needed with `tls-alpn-01` or `dns-01`. |
| 143 | IMAP+STARTTLS | Mail clients that negotiate TLS on connect. |
| 443 | HTTPS | The public endpoint (`autoconfigs` listener): the Thunderbird autoconfig document, the Microsoft Autodiscover document, the Apple `.mobileconfig` profile and the public MTA-STS policy. `init` writes the listener and the certificate that covers the three names. |
| 465 | Submissions | Mail clients that use implicit TLS for submission. |
| 587 | Submission+STARTTLS | Mail clients that submit with STARTTLS. |
| 993 | IMAPS | Mail clients that use implicit TLS for IMAP. |

Optional ports the operator turns on with a `[[listeners]]` entry of the matching `kind`: `995` (`pop3s`), `4190` (`manage-sieve`), `8090` (`web-dav`), `8025` (`api`, the loopback management API). `epistle init` writes those entries from the `[services]` table of its answers file (`pop3`, `managesieve`, `webdav`, `api`); that table belongs to the answers file, and `mail.toml` has no `[services]` table. The plain `autoconfig` listener (`8091`) is for a deployment that keeps its own TLS proxy in front of those names.

With the default `http-01` challenge, port 80 has to be open even when no certificate renewal is in flight: the first certificate and every renewal are validated through the same responder, so closing it means the first certificate never lands. Port 80 is needed only with `http-01`. With `tls-alpn-01` the CA connects to port 443 instead, and with `dns-01` it connects to nothing on this host (see [`[acme]`](#acme)).

## Sections

### `[mta_sts]`

Configure the policy published for this server's own mail domains:

```toml
[mta_sts]
policy_dir = "/var/lib/epistle/mta-sts"
mode = "testing"
max_age = 604800
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `policy_dir` | path | unset | Directory where `serve` writes `mta-sts.txt` at startup. Unset disables writing. `epistle init` writes `<data_dir>/mta-sts`. |
| `mode` | `testing`, `enforce`, or `none` | `testing` | Enforcement mode announced to sending mail servers. |
| `max_age` | unsigned integer | `604800` | Policy cache lifetime in seconds. |

The file contains `version: STSv1`, the selected mode, an `mx:` line naming
the configured `hostname` (the same host used in DNS MX records), and
`max_age`. All configured domains share this policy. Startup creates the
directory if needed and replaces the file atomically with permissions 0644.
A write failure aborts startup.

The `_mta-sts` TXT record printed by `epistle dns-records --config FILE` uses
a content hash for its `id=` value. Identical policy contents keep the same ID;
changing the mode, hostname, or cache lifetime changes it. Restart `serve`
after changing these settings and publish the regenerated DNS records.

The policy is fetched from `https://mta-sts.<domain>/.well-known/mta-sts.txt`,
so it has to be served on port 443 under a certificate that covers
`mta-sts.<domain>`, even when the CNAME points to the mail hostname. The
public endpoint of the server (the `autoconfigs` listener) serves it when
`policy_dir` names a directory: the same port 443 that answers the client
setup documents answers the policy. `epistle init` writes both the
`autoconfigs` listener and a `policy_dir`, and asks the authority for a
certificate that covers `mta-sts.<domain>` (and `autoconfig.<domain>` and
`autodiscover.<domain>`) of every hosted domain.

A deployment that serves the policy elsewhere (behind a proxy of its own)
uses [`epistle mta-sts-serve`](cli.md#epistle-mta-sts-serve) with the same
policy directory. Its default bind address is `0.0.0.0:8443`. Supply the
certificate and its private key with `--cert` and `--key`.

### `[tls]`
TLS material, shared by all transports. Required by `submissions`/`imap`/`imaps`/`manage-sieve`; enables STARTTLS on `smtp`/`submission`.

Without `[acme]` the pair is yours to renew (certbot, a Cloudflare origin certificate, one you made). The server looks at both files every minute and, when either changed, loads the new pair, checks that every certificate of the chain parses and that the key belongs to the certificate, and only then puts it in service on the listeners that take it: SMTP, submission, IMAP, POP3, ManageSieve and `autoconfigs`. The API, WebDAV, `autoconfig`, `acme` and `metrics` listeners carry plain HTTP and never take this pair (see the note above). Open connections keep the certificate they started with; no restart is needed. A pair that does not load (half written, a key from another certificate, a broken chain, a file that cannot be read) is logged once, reported by `epistle status`, and the certificate in service stays until the files form a valid pair. A file that cannot be read is tried again every minute. Another tool may own the files: see [who must be able to read them](storage.md#certificates-another-tool-renews). SCRAM-SHA-256-PLUS follows the new certificate. Replace the files by writing them beside and renaming them over the old ones when you can; the server retries a pair it caught mid-write as soon as the files change again.

With `[acme]` the pair named here is the bootstrap `init` generates (`<data_dir>/keys/`): the server presents it until the authority issues the certificate, and the issued pair takes its place at `<data_dir>/acme/`. A server whose ACME certificate is not on disk yet starts with that bootstrap pair instead of exiting.

The DANE TLSA record (`_25._tcp.<hostname>`, `3 0 1 <sha256 of the certificate>`) changes with the certificate. When a `[dns]` provider is configured, the server publishes the new record through it, as ACME renewal does. The record is published in the zone that holds the mail hostname, not in a zone named after it: the provider is asked which zone holds the name (the longest one below it), so a hostname under the zone apex (`mail.example.org` inside `example.org`) is published in `example.org`. A provider that cannot answer the question of which zone holds the name stops the search: the record is not written in another zone. Without a provider, or when the provider refuses, the server logs a warning with the record to publish by hand. `epistle status` fails the `tls` check while a DNSSEC-signed TLSA record does not match the certificate in use, and warns when the certificate expires within 14 days and nothing renews it. With `[acme]`, ACME renews and reloads its own pair and the files are not watched.

| Key | Meaning |
|---|---|
| `cert_file` | PEM certificate chain. |
| `key_file` | PEM private key. |
| `client_ca` | PEM trust anchor for verifying TLS **client** certificates. When set, a client may authenticate with a certificate via SASL `EXTERNAL` (the account comes from the certificate's verified email SAN); clients without one fall back to password auth. Absent disables client-certificate auth. Requires a static certificate (not available under ACME, like SCRAM-SHA-256-PLUS). |

### `[dkim]`
Outbound DKIM signing. Ed25519 is primary; an RSA selector is also required from version 0.10 on so receivers that verify RSA alone still see a valid signature. Until then the server warns at startup and on `epistle config-check` / `epistle verify-dns` when the RSA pair is missing; the warning names `epistle dkim-keygen --rsa` as the remedy.

Key rotation is **automatic and always on** when a `[dns]` provider is configured: the server rotates the signing key every **90 days** and keeps the previous selector's TXT published for a **14-day overlap** so in-flight mail still verifies. A new key starts signing only after the system resolver shows its TXT record, with that key, for every signing domain; the server checks for about an hour, and if the record never shows it withdraws the new selector, keeps signing with the current key, and reports it in `epistle dkim show`, the log and the `dkim_rotation_failed` webhook event. The interval is a property of the server, not a per-deployment preference, and is fixed in code (aligned with the 90-day TLS certificate cycle). When `[dns]` is absent, rotation cannot publish the new selector's TXT and is therefore inactive; a notice is logged once at startup.

With the certificates container on (`epistle stack certs enable`, see [splitting `mail` into containers](operations/container-split.md)), the rotation keeps running: the keys stay in `mail` and the records are written by the container that holds the DNS credential, through the hand-off directory `<data_dir>/dns-handoff` the two containers share. `mail` asks for a record to be published or withdrawn, `certs` performs it and answers whether it happened, and a request that is not answered within a minute is taken back: the rotation withdraws what it published, the key in service keeps signing, and the next tick finishes the rotation when the other container answers. The other container refuses anything that is not a DKIM key record of a domain this installation serves, so the request cannot be used to rewrite the zone. The other container takes the names of the hosted domains from the configuration it starts with, not these selectors: the selectors set under `[dkim]` and `[[dkim.domain]]` are not carried to it, and a request for one of them is refused there, while the selectors of the rotation are accepted.

A rotation survives a crash or a kill at any step. It is written to `<data_dir>/dkim-rotation.json` as `pending` before its key exists, and the next tick (or start) either finishes it, reusing the key already written, or withdraws its TXT records and key file; the current key signs until the new one is committed. A rotation that never put a key in service leaves no state file behind: a `dkim-rotation.json` that names no key is read as an absent state, not as a corrupt one, and the configured key keeps signing. `epistle dkim show` lists a rotation in progress. Every save of the state is synced to disk and keeps the state it replaces as `dkim-rotation.json.bak`. If the state cannot be read, the server signs with the key the `.bak` names (its TXT is still published), logs a warning, `epistle status` reports it, and rotation stays stopped until the file is restored, for example by copying the `.bak` over it. Key files and TXT records that no rotation names, left by crashes in older releases, are logged when the rotation task starts and removed only through `epistle dkim cleanup`.

With `rsa_selector` and `rsa_key_file` set (dual signing), each rotation also replaces the RSA key: a new 2048-bit key (made in process, as `epistle dkim-keygen --rsa` does) under its own selector `rsa<day>`, written to `<data_dir>/dkim-rsa<day>.key`. Both keys are journaled in the same `pending` entry, published and confirmed in every signing domain, and switch together in the one save that commits the rotation, so the server never signs with one new key and one that receivers cannot look up yet. If either key cannot be made, published or seen in DNS, the whole rotation is withdrawn and both current keys keep signing. The RSA key a rotation replaces stays published for the same 14-day overlap and is then retired with the previous ed25519 selector. The first rotation replaces the configured RSA key, whose file and TXT record are left in place, the same as the configured ed25519 key; `dkim-rotation.json` names the RSA key in service from then on, and a state file written by an older release, without RSA entries, still loads. Turning dual signing off withdraws a rotation in progress that covered RSA, and the next rotation retires the RSA key the state named. There is no command to go back to an earlier key once a rotation is committed.

| Key | Meaning |
|---|---|
| `selector` | Ed25519 selector (the `s=` tag). |
| `key_file` | Ed25519 private key (PKCS#8 PEM); generate with `epistle dkim-keygen`. |
| `rsa_selector` | RSA selector. Required from the version above; a startup warning is logged before that whenever the field is absent. |
| `rsa_key_file` | RSA private key paired with `rsa_selector`. Required from the version above. Generate with `epistle dkim-keygen --rsa`. Automatic rotation replaces this key under an `rsa<day>` selector (see above); the configured pair is used until the first rotation. |
| `rotate_days` | **Deprecated.** Ignored. Kept so existing configs keep parsing; a one-shot warning is logged at startup when present. Will be removed in a future release. |
| `rotate_overlap_days` | **Deprecated.** Ignored. Same backward-compatibility note as `rotate_days`. |
| `signature_expiry_secs` | Optional. Seconds a signature stays valid after it is made. Unset (the default) writes no `t=` or `x=` tag, so the signatures are the same as before. When set, each signature carries `t=` (when it was made) and `x=` (`t=` plus this value), and a receiver that checks `x=` refuses the signature after that time, so the message fails DKIM there. The value must be between `3600` (one hour) and `31536000` (one year); anything else stops the configuration from loading. Set it above `queue_give_up_secs` (default 5 days, `432000`): the queue keeps retrying mail for that long, and a signature that expires first would make the later attempts fail DKIM. A value below `queue_give_up_secs` is accepted and logged once at startup as a warning. The setting applies to the default key and to every `[[dkim.domain]]` key, and it is read at startup, like the other `[dkim]` keys. |

#### `[[dkim.domain]]`
Per-domain keys. A domain listed here signs with its own key instead of the `[dkim]` default, so one domain's key can be replaced, or kept from another server, without touching the others; every other domain keeps the default. `epistle init` (for every domain after the first) writes these entries itself, and `epistle domain add` names the key it makes in the [domain state file](#the-domain-state-file), with the key files under `<data_dir>/keys/dkim/<domain>/`, so a new install has one key per domain; an entry here wins over the state file's for the same domain; an install made before that has the entries it had, and none are added to it. The signer picks the key of the signature's `d=` domain and never another domain's. `epistle dns-records`, `verify-dns`, `status` and `dkim show` show each domain's own selector and record.

```toml
[dkim]
selector = "mail"
key_file = "/etc/epistle/dkim/mail.pem"

[[dkim.domain]]
name = "example.net"
selector = "net2024"
key_file = "/etc/epistle/dkim/example.net.pem"
rsa_selector = "net2024r"
rsa_key_file = "/etc/epistle/dkim/example.net.rsa.pem"
```

| Key | Meaning |
|---|---|
| `name` | A domain in `domains` or `domain_aliases`, compared without regard to case. Listing a domain the server does not host, or the same domain twice, is a configuration error. |
| `selector`, `key_file` | Ed25519 selector and key, as in `[dkim]`. |
| `rsa_selector`, `rsa_key_file` | Optional RSA pair, set together, as in `[dkim]`. |

**Two domains never share a key.** An entry that names a key file another entry or `[dkim]` already names is a configuration error, and the message names both owners. When the server starts, and in `epistle config-check` and `epistle status`, the public keys inside the files are compared as well, so a copy of one key under two names, or a link to it, is refused the same way (`config-check` exits 1, `status` fails the `config` check, and `serve` does not start). The one sharing that is only a warning is the one older installs have: several domains with no entry, all signing with the `[dkim]` key. Nothing changes for them when the server is upgraded; `config-check`, `status`, the log at start and `epistle dkim show` list the domains on that key (`shared with` in `dkim show`), and `epistle dkim split` gives each its own.

The keys are read when the server starts, like the default key: an unreadable or invalid file stops the start, and a changed key or a new entry takes effect after a restart. Per-domain keys rotate on their own, every 90 days with a 14-day overlap like the default, each domain with its own state in `<data_dir>/keys/dkim/<domain>/rotation.json`. A domain rotates when a `[dns]` entry can publish at it; one that no entry reaches keeps its key and is named once in the log at start, and it holds back neither the other domains nor the default key. The new key is made under `own<day>` (and `ownrsa<day>` when the entry dual-signs) in the domain's key directory, its record is published, and the domain signs with it only once a resolver shows the record with the new key; otherwise the rotation is withdrawn and the key in service keeps signing. The selector a rotation replaced stays published for 14 days and is then retired. The key the entry names is never retired and its file never removed, so the entry stays valid: its record stays published. A domain's first rotation counts its 90 days from the entry's key file, so a key `init`, `domain add` or `dkim split` just made is not replaced at once. A restart signs with the key the domain's rotation state names, and a state that cannot be read (and has no readable `rotation.json.bak`) stops the start. To rotate one domain now, run `epistle dkim rotate --domain <name>`. `epistle dkim cleanup` never offers a listed key or its record for removal. With the certificates container on, a per-domain rotation publishes through the same hand-off as the default key's, and the same rule holds: the record is written by the container that holds the DNS credential, and a request that is not answered in time is taken back while the key in service keeps signing.

### `[api]`
Management API (consumed by `epistle-panel`). Serving requires an `api` listener
and an `[api]` section; `token_hash` is optional. Without it, bearer-protected
routes accept only labelled keys from `api_keys.toml`. No current route becomes
unreachable: SCIM accepts `scim` keys and OAuth uses account credentials or
codes. See [the API guide](api.md#turn-it-on).

| Key | Meaning |
|---|---|
| `token_hash` | Optional `sha256:<hex>` (from `epistle token-hash`) or legacy argon2id PHC string. Omit for labelled keys only; an empty string is invalid. |
| `trusted_proxies` | Optional CIDR list for trusted reverse proxies. Default `[]`. See below. |
| `admins` | Optional list of account names allowed to authenticate to the admin panel (via `POST /api/v1/auth/verify`) and the accounts only a key that is not confined may change (a key confined to domains gets `403` on them, and the same answer as for any other refused write). Write each name exactly as the directory stores it: an entry grants the account of the same spelling or of its lowercase form (`Ops` grants `ops`; `alice` does not grant `Alice`; `Alice` grants both `Alice` and `alice`), and a confined key is refused every spelling of a listed name. Take account names, not addresses: an entry that is not an account name, such as `ops@example.org`, names no local account and protects none; it is warned about at startup (only when no LDAP or SQL directory is configured, since those may hold names the local rule refuses). Empty (default) means no account can administer the panel and no account is protected by the rule. |
| `event_streams_per_key` | Streams of `GET /api/v1/events` one API key may hold open, 1 to 1024. Default `4`. The next one is refused with `429` and `Retry-After`. |
| `event_streams_per_server` | Streams of `GET /api/v1/events` the server holds open in all, 1 to 65536. Default `64`. |
| `event_stream_max_secs` | Seconds a stream of `GET /api/v1/events` stays open before the server closes it and the client reconnects, 60 to 86400. Default `3600`. |
| `limiter` | The limits on failed bearer sign-ins and on password checks, the `[api.limiter]` table below. |
| `surfaces` | Optional list of the surfaces besides management that the `api` listener serves: `"jmap"`, `"oauth"`, `"scim"`. Absent serves every surface that has no listener of its own, which is what 0.14.0 did. `[]` serves management only, so JMAP, SCIM and OAuth are off unless a `jmap`, `scim` or `oauth` listener serves them. A surface that has a listener of its own cannot be listed: it is served in one place, and the configuration is refused with a message that names both. The panel's webmail calls JMAP on the `api` listener, so on a stack that runs the panel, a list without `"jmap"`, or a `jmap` listener, leaves the webmail without service. |

#### `[api.limiter]`
Failed bearer attempts are counted per client (an IPv4 address or an IPv6 /64)
in a sliding window; a client that spends its budget is answered `429` until
the window ends, before its token is looked at. An absent table keeps every
default. Each value has a bound on the weak side that the loader enforces.

| Key | Meaning |
|---|---|
| `max_failures` | Failed attempts one client may make per window. Default `20`. Floor: `1` to `100`. |
| `window_secs` | The window, in seconds. Default `60`. Floor and ceiling: `30` to `3600`. |
| `network_factor` | An IPv6 /48 may fail this many times a client's budget, which is what stops a client rotating through the /64s of one allocation. Default `8`. Floor: `1` to `32`. |
| `global_max_failures` | Failures from all clients in a window after which failing requests answer `429` instead of `401`; a valid token is never refused because of it. Default `2000`. Floor: `100` to `20000`. |
| `max_concurrent_hashes` | Argon2 checks of the configured bearer token that run at once. Default `2`. Bounds: `1` to `64`. |
| `hash_queue` | Argon2 checks that may wait for a turn; the next one is told `429`. Default `64`. Bounds: `1` to `4096`. |

`trusted_proxies` is an optional list of IPv4 and IPv6 CIDR networks, empty by
default. Invalid CIDRs stop configuration loading. For example:

```toml
[api]
token_hash = "${API_TOKEN_HASH}"
trusted_proxies = ["192.0.2.10/32", "2001:db8:100::/48"]
```

Trust only the addresses of reverse proxies under your control. The proxy must
append the address it connected from to `X-Forwarded-For`, or replace the header
with the actual client address. When the TCP peer is trusted, Epistle validates
the whole header and scans its addresses from right to left, taking the first
address outside `trusted_proxies`. A missing or malformed header, or a chain
containing only trusted addresses, uses the TCP peer. An untrusted peer's header
is ignored. IPv4-mapped IPv6 client addresses are canonicalized to IPv4.

A universal prefix (`0.0.0.0/0` or `::/0`) is refused at load time: a `/0`
tricks the server into treating every direct peer as a trusted proxy, so a peer
that sets its own `X-Forwarded-For` would pick the address the server uses for
limits, audit and credential IP checks. Duplicates are dropped, and the list is
capped at 1024 entries to bound the cost of the linear lookup on every
forwarded address.

This address is used for API authentication limits, credential IP restrictions,
audit events, OAuth password bans and device grant counters. IPv6 clients still
share their /64 budget. The default empty list preserves socket-based attribution.
Restart the server after changing `trusted_proxies`.

Authentication-window `429` responses include `Retry-After`, the remaining
seconds rounded up. OAuth `429 slow_down` responses include the wait until
blocking grants expire or the next allowed poll. Password bans retain their
ordinary authentication failure response.

### Domain-confined API keys (multi-tenancy)

A key in `api_keys.toml` may carry a `domains` list, on top of its scopes:

```toml
[[keys]]
label = "tenant-a"
hash = "sha256:..."
scopes = ["read", "write"]
domains = ["a.example"]
```

Create one with `epistle api-key create --domain a.example` (repeat the
flag for more). The key then sees only those domains in `GET /domains`,
only the accounts that live entirely inside them in `GET /accounts`, and
is refused on any account or address outside them.

Absent or empty, `domains` means every configured domain — which is what
every key did before the field existed, so an upgrade never narrows a key
that is already deployed. The configured `token` is never confined.

Two rules are worth knowing before you rely on this:

- An account holding an address in two domains belongs to both tenants and
  is therefore out of scope for a key confined to either one. Deleting it,
  or resetting its password, would reach a domain the key was not given.
- A refusal answers `404`, not `403`. A key confined to one tenant must not
  be able to enumerate another tenant's account names by reading the status
  code, so an account it may not touch looks exactly like one that does not
  exist.

SCIM obeys the same confinement. A key with `scim` and `domains` lists, reads,
creates, replaces, patches (including `active` and `password`) and deletes only
the accounts that sit entirely inside its domains. An account outside them
answers `404` on every `/scim/v2/Users` route, and a `POST` or `PUT` that names
an address outside them is refused with `400`. A `userName` that is malformed or already held by an account outside the key's domains answers the same `400` (`userName is not available`), so a tenant cannot probe the other tenants' names; a name held inside its own domains still answers `409`. Moving an account to a domain of another tenant at its `max_accounts` cap answers `409`. Before 0.12.2 SCIM ignored
`domains`, so a key meant for one tenant reached all of them: if you issued
`scim` keys with `--domain`, rotate them and review the accounts they changed.

A confined key holds to the same rule on every route that has per-tenant
data, not only on the accounts routes:

| Route | For a key confined to some domains |
|---|---|
| `GET /api/v1/status` | `domains` and `accounts` count only what the key covers; `queue_size` is left out because the queue is shared |
| `GET /api/v1/queue`, `DELETE /api/v1/queue/{id}` | only entries whose sender is in the key's domains; an entry with an empty sender (a bounce) is for unconfined keys; any other entry answers `404` |
| `GET`, `POST /api/v1/suppression`, `DELETE /api/v1/suppression/{address}` | the shared list answers `403`; `?account=` works for an account the key covers and answers `404` for any other |
| `/api/v1/accounts/{name}/masked`, `.../archive` | `404` unless the account is covered, unknown accounts included |
| `POST /api/v1/auth/verify` | checks only the passwords of covered accounts; any other login answers `valid: false` without the password being tried |
| `POST /api/v1/accounts`, `POST /scim/v2/Users` | a name that is malformed or held outside the key's domains gives the same `400`, so the answer does not reveal other tenants' names |

Before 0.12.2 these routes ignored the key's domains. If you handed out keys
with `domains`, treat them as having had access to the whole server and rotate
them. `src/api/tests/keys/rules.rs` lists every route with the rule it
follows, and fails when a route is added without one.

### What each key scope reaches

Scopes are independent: holding one does not grant another.

- `mail:read`: the JMAP Session, every JMAP method that returns account data
  (`*/get`, `*/query`, `*/changes`, `*/queryChanges`, `Identity/get`,
  `Quota/get`, `SieveScript/validate`), downloads, the WebSocket and the event
  source.
- `mail:write`: JMAP `*/set` and `Email/copy`, and uploads.
- `manage:read`: the `GET` routes of the management API.
- `manage:write`: the mutating routes of the management API.
- `send`: JMAP `EmailSubmission/set` and `POST /api/v1/send`.
- `scim`: `/scim/v2`.
- `credentials`: replace the password and turn off the second factor of an
  account that is not an administrator; `manage:write` does these too.

A management scope never opens JMAP and a mail scope never opens the management
API (the delivery log and the suppression list take either). A key that only
sends or only writes therefore cannot read the mailbox; give it `mail:read` too
if the client needs to. Keys made before 0.15.0 with `read` or `write` hold both
the management and the mail scope of their kind until they are changed with
`epistle api-key set LABEL --scope ...`.

### `POST /api/v1/send`

Mail sent here takes the same path as SMTP submission: DKIM-signed for the
sender's domain, delivered at once to local recipients, queued for the rest.
The response's `queued` id names the queue entry.

| Field | Meaning |
|---|---|
| `from`, `from_name`, `to`, `cc`, `bcc`, `reply_to`, `sender`, `subject` | Addresses and subject. `bcc` is envelope only. `sender` must be an address the account owns, like `from`. |
| `text`, `html` | Bodies; both make a `multipart/alternative`, text first. |
| `attachments`, `inline` | `[{name, content_type, data, content_id}]`, `data` in base64. An empty `content_type` is detected. `inline` parts need `content_id` and go into `multipart/related` with the HTML. An attached `message/rfc822` is written unencoded with CRLF line ends. |
| `in_reply_to`, `references` | `<id@domain>` message ids, space separated. |
| `importance` (or `priority`) | `high`, `normal` or `low`: writes `Importance` and `X-Priority`. |
| `list_unsubscribe`, `list_unsubscribe_post` | `mailto:` and `https://` URLs; `true` adds the RFC 8058 one-click header (needs an `https://` URL). |
| `auto_submitted`, `feedback_id` | `Auto-Submitted` (RFC 3834 values) and `Feedback-ID`. |
| `auto_response_suppress` | boolean, default `false`: writes `X-Auto-Response-Suppress: DR, NDR, RN, NRN, OOF, AutoReply` when true, independently of the server mail setting and `auto_submitted`. |
| `headers` | Custom headers, `X-` names only. |

A control character in any of these is refused with `400`. A message over
25 MiB once encoded is refused with `413 message_too_large`.

### JMAP `Email/set` create

A new Email is built from `textBody`, `htmlBody` and `attachments` (inline
parts with a `cid` go beside the HTML in `multipart/related`), or from an
explicit `bodyStructure`, with the same MIME builder as `/api/v1/send`. Text
comes from `bodyValues` by `partId`; octets by `blobId`, from an upload or
from a stored message or one of its parts. `bcc` is kept on the stored
draft only: `EmailSubmission/set`, like SMTP submission, removes the Bcc
header before sending and keeps those recipients on the envelope.
`Content-*` headers on the Email
itself, `bodyStructure` together with the body lists, more than one part in
`textBody` or `htmlBody`, or a part with both or neither of `partId` and
`blobId` are refused with `invalidProperties`; a message over 25 MiB with
`tooLarge`. The Session's `maxSizeAttachmentsPerEmail` is the attachment
size that still fits 25 MiB once base64-encoded (about 18 MB).

### Uploaded blob storage

JMAP uploads live under `<data_dir>/blobs/accounts/<account>/`, sharded two
levels deep by the **last** four characters of the blob id:
`blobs/accounts/<account>/ab/cd/<id>`, with the `.type` and `.owner` sidecars
beside the payload. The shared pool older versions wrote (`blobs/ab/cd/<id>`
and the flat `blobs/<id>`) is still read, and the `.owner` sidecar ties each
of those blobs to its account.

A partition records the identifier of the account it belongs to, and an account
that takes the name later does not read it and cannot upload into it. An account
removal takes that record away. When a removal and an upload ran at once, or a
removal was cut short, the record can stay over an empty partition: the server
corrects it as it starts, once no account holds the identifier it names, so such
an account can upload again after the next start.

The shard comes from the end of the id rather than the start because blob ids
are UUIDv7, whose first 48 bits are a timestamp — every blob written in the
same era shares its leading characters, so sharding on them would file almost
everything into one bucket while looking sharded.

There is no migration. A blob written by an older version stays where it is
and is still read, still counted against quota, and still reclaimed; only new
blobs are written into the per-account partition. Nothing needs to be moved and
nothing needs configuring.

### IMAP COMPRESS=DEFLATE

Advertised in `CAPABILITY` and enabled per connection by `COMPRESS DEFLATE`
(RFC 4978). There is nothing to configure: a client that asks gets a deflate
stream in both directions for the rest of the connection, and one that does
not is unaffected.

The compression context is kept for the whole connection rather than reset
per message, which is where the saving comes from — IMAP repeats the same
command names, flag names and header keys endlessly. The tagged `OK` for the
command itself travels uncompressed, as the RFC requires. A second `COMPRESS`
on the same connection answers `NO [COMPRESSIONACTIVE]`: restarting the
context underneath a client that is already decoding would desynchronise it.

### IMAP failure response codes

IMAP failures carry the response codes from RFC 5530. The code comes first
and the existing human-readable text follows, so clients that ignore codes
keep seeing the same explanation. This behaviour is always enabled.

| Code | Meaning |
|---|---|
| `[AUTHENTICATIONFAILED]` | `LOGIN` or `AUTHENTICATE` rejected the credentials. An unknown user and a wrong password produce the same response. |
| `[NONEXISTENT]` | The requested mailbox or message does not exist. `APPEND` and `COPY` to a missing mailbox keep `[TRYCREATE]`, which RFC 9051 defines for them. |
| `[ALREADYEXISTS]` | `CREATE` or `RENAME` found a mailbox with the requested name. |
| `[CANNOT]` | The server does not allow the operation, such as changing a read-only mailbox or using an unsupported SASL mechanism. |
| `[NOPERM]` | The mailbox ACL denies the operation. |
| `[CLIENTBUG]` | The client sent a malformed command, invalid arguments or invalid literal framing. |
| `[SERVERBUG]` | The server failed while storing or reading mailbox data. |
| `[UNAVAILABLE]` | A temporary dependency is unavailable; the client can retry later. |
| `[OVERQUOTA]` | The operation would exceed the account's storage quota. |
| `[PRIVACYREQUIRED]` | The operation requires TLS, usually `STARTTLS` before `LOGIN`. |

A command sent in the wrong state is answered with `BAD`: commands that need
authentication say `not authenticated`, and commands that need a selected
mailbox say `no mailbox selected`. Extension-specific codes such as `[LIMIT]`,
`[TOOBIG]`, `[CLOSED]`, `[UIDREQUIRED]` and `[COMPRESSIONACTIVE]` remain available where
their protocol defines them. A reply carries one code, so a failed `SELECT`
that closed the previous mailbox answers `[CLOSED]`.

### IMAP mailbox names and folders

Folders nest. The hierarchy delimiter is `/`, so `Work/Project` is the
folder `Project` inside `Work`, and `INBOX/Receipts` lives under the inbox.
Each level is ASCII letters, digits, space, `-`, `_` and `.`, plus any
non-ASCII character (clients without UTF-8 send it in modified UTF-7, RFC
3501 §5.1.3). A level cannot be empty, start with `.` or end with a space.
A name has at most 16 levels and 128 bytes per level, and at most 255 bytes
on disk.

| Command | Behaviour |
|---|---|
| `CREATE a/b/c` | Also creates `a` and `a/b` when they are missing. A trailing `/` is dropped. |
| `DELETE a` | Refused with `NO [HASCHILDREN]` while `a` has folders under it; delete those first. |
| `RENAME a x/y` | Moves `a` and every folder under it to `x/y`, creating `x`. A folder cannot move under itself. |
| `LIST` / `LSUB` | `%` stops at one level. `\HasChildren`/`\HasNoChildren` come from the folders that exist. A missing level with folders under it is returned `\Noselect \HasChildren` where `%` stops at it (`\NonExistent` under LIST-EXTENDED), and LSUB returns an unsubscribed level above a subscribed folder as `\Noselect`. LIST-EXTENDED takes several patterns and `SUBSCRIBED`, `REMOTE` and `RECURSIVEMATCH` (with `CHILDINFO`). |

Every folder is one directory under `<data_dir>/accounts/<name>/folders/`
whatever its depth: the name with each `/` written as `&AC8-` (the modified
UTF-7 spelling of `/`), so `Work/Project` is `folders/Work&AC8-Project/`.
A folder name can never contain `&AC8-` itself, so each directory maps back
to exactly one name, and folders created before nesting existed need no
migration. JMAP shows the same tree through `parentId`, as does the `tree`
of `GET /api/v1/accounts/{name}/mailboxes`; Sieve `fileinto` and routing
rules accept nested names, and `epistle export --maildir` writes
`Work/Project` as the Maildir++ folder `.Work.Project` (an import reads a
`.` in a Maildir++ folder name as a level).

### IMAP mailbox ids

`OBJECTID` (RFC 8474) gives every mailbox an id that `SELECT` and `EXAMINE`
send as `MAILBOXID` and that `STATUS (MAILBOXID)` and `LIST ... RETURN
(STATUS (MAILBOXID))` repeat. The id is a UUID v4 written without hyphens, in
lower case: 32 characters from `0-9a-f`, with no prefix. Each mailbox records
its own in a `.mailbox-id` file inside its message directory, owner-only, the
first time anything asks for it. The file is written once and never changed,
so the id stays the same after a restart and after `RENAME`, which carries the
file with the folder. `DELETE` removes the file with the folder, so a mailbox
created again under the same name gets another id. A mailbox made by an older
version has no file and gets its id the first time it is opened. A restore
from a backup that predates the file does the same.

A `.mailbox-id` file that cannot be read or does not hold a UUID is never replaced
or worked around: `SELECT`, `EXAMINE`, `STATUS (MAILBOXID)` and `LIST ... RETURN
(STATUS (MAILBOXID))` answer `NO` with `mailbox id unavailable` until the file
is fixed or removed (a removed file is written again on the next open).

Before this version the id was `M` followed by the mailbox's UIDVALIDITY. A
client that kept that value sees a new mailbox with a new id on its next
`SELECT` and reads it again from scratch; nothing is lost on the server. The
JMAP `Mailbox` id is not changed by this and still follows the folder name.
`EMAILID` and `THREADID` are the message UUID and did not change.

### IMAP FETCH limits

A `FETCH` answer is built in memory. Past 32 MiB it stops between messages
and answers `NO [LIMIT]`, so the client asks for the rest in another command.
The items asked of one message are capped too, at 32 MiB or the message plus
64 KiB, whichever is larger: a command that names more than that (the same
body many times, or overlapping sections of a large message) answers
`NO [LIMIT]` and sends nothing of that message.

### IMAP annotations

`SETMETADATA` keeps at most 16 KiB per value, 100 entries and 64 KiB per
mailbox (and for the server level), and 1 MiB per account. A larger value
answers `NO [METADATA MAXSIZE 16384]`, and too many annotations
`NO [METADATA TOOMANY]`; the command then stores nothing. Annotations stored
over a bound by an earlier release stay readable and can be removed or made
smaller.

### IMAP keywords

`SELECT` advertises the system flags (`\Seen`, `\Answered`, `\Flagged`,
`\Deleted`, `\Draft`) plus every user keyword currently in use in the
mailbox, and `PERMANENTFLAGS` carries the same plus `\*` so STORE may
introduce new keywords. The keywords per message are persisted on the
sidecar next to the message body, and round-trip through FETCH, SEARCH
and STORE without change.

`SEARCH KEYWORD <atom>` and `SEARCH UNKEYWORD <atom>` match by atom,
case-insensitively (RFC 9051 §2.3.2). A keyword is an atom: no
leading `\`, no `(` `)` `{` `%` `*` `"` `]` `\`, no spaces, no
control bytes, at most 64 bytes. A message carries at most 32
keywords; STORE and APPEND reject more with `BAD` so the sidecar
stays bounded.

Reserved keywords the server keeps constants for are `$Junk`,
`$NotJunk`, `$Forwarded`, `$Phishing`, and `$Important`. Clients
can use any other valid atom too. `$Junk` is the spam signal:
IMAP STORE that crosses the `$Junk` boundary trains the
account's Bayesian scope (see below).

### JMAP keyword round-trip

JMAP `Email/set` accepts any `$keyword` value on a `keywords` patch;
the four fixed JMAP keywords (`$seen`, `$answered`, `$flagged`,
`$draft`) map to their IMAP system flags, and every other `$atom`
is preserved as a `Flag::Keyword`. `Email/get` renders the keyword
list back through the same mapping, so a custom `$keyword` set on
a message round-trips through set+get without loss. `\Deleted` is
intentionally not exposed on the JMAP side (RFC 8621 §4.1.1: J
MAP has a separate `isDeleted` boolean).

### JMAP incremental sync

`Email/changes`, `Mailbox/changes`, `Thread/changes` (RFC 8620 §5.2) and
`Email/queryChanges`, `Mailbox/queryChanges` (§5.6) answer from a
per-account change journal that IMAP, POP3, SMTP delivery and JMAP all
write, so a flag set over IMAP shows up in `Email/changes`. The journal
lives at `<data_dir>/accounts/<name>/.jmap_changes` (with `.jmap_state`
and `.jmap_lock`); it is trimmed to its newer half past 1 MiB.

- `maxChanges` pages end on an intermediate `newState` with
  `hasMoreChanges: true`; following them loses nothing.
- `Mailbox/changes` sets `updatedProperties` to the four count
  properties when only counts moved. A rename is the old id destroyed
  and the new one created (a mailbox id is its name).
- `Email/queryChanges` covers `Email/query` with no filter or only
  `inMailbox`, sorted newest first (no sort or `receivedAt`
  descending); `Email/query` reports `canCalculateChanges: false` for
  anything else. `Mailbox/queryChanges` covers every `Mailbox/query`.
- `cannotCalculateChanges` answers a malformed state, a state of another
  type or account, one older than the trimmed journal, and one ahead of
  it. `epistle restore` never brings back the journal header
  (`.jmap_state`), so after a restore every JMAP client resyncs once
  instead of trusting positions the restore rewound. The header names the
  journal's generation with a UUID; a state carries it, so a state from
  another generation or another account is refused. A journal started with a
  numeric generation keeps it, and the `Mailbox` states clients hold stay
  valid; `Email` and `Thread` states from before [threads](#threads) do not.
- Push over an event source (RFC 8620 §7.3) is served at
  `/jmap/eventsource?types=..&closeafter=..&ping=..`. It reads the same
  journal once a second for every account the key reaches, sends a
  `state` event when one moved and a `ping` (1 to 300 seconds) when idle,
  and ends once the key or its account stops being valid. No event ids
  are sent; a reconnecting client catches up with `/changes`. One
  credential holds at most 4 streams open at once; the next answers 429
  with the JMAP `limit` error.

### Threads

A message is given its thread when it is stored, and keeps it: a later
message never moves it, and one that links two threads does not merge them.
A message joins the thread of the first message it references (`References`,
or `In-Reply-To` without it) that the account holds with the same base
subject, or a thread that already referenced the same ids under that subject,
which covers a parent that arrives after its replies. Otherwise it starts a
thread named by its own id. A copy or a move of a message (IMAP `COPY` and
`MOVE`, a JMAP change of mailbox or `Email/copy` inside the account) and a
restore from the archive stay in the thread of the source.

Each account keeps its threads in `<data_dir>/accounts/<name>/`:

- `.threads`: one line per message, its id and the id of its thread. It is
  the only record of them, so keep it with the mail in backups.
- `.thread_keys`: digests of the `Message-ID`, the references and the base
  subject of each message, which find the thread of the next one. With
  encryption at rest every line is sealed like the mail of the account. A
  line that can no longer be opened, after a key was removed, is worked out
  again from the message.
- `.threads_pending`: copies not yet written to `.threads`.
- `.threads_pending_taken`: the copies being written there; one is left only
  when the server stops meanwhile, and is taken up again.
- `.threads_lock`, `.threads_pending_lock`: the locks of the two.

SMTP delivery, IMAP and command line imports store a message even when its
thread cannot be saved (the lock stays busy for a quarter of a second, or the
disk refuses the write); the warning is logged once per mailbox, and the thread is
saved by the next JMAP read. JMAP never answers with a thread that is not
saved. `Email/set` create and `Email/copy` store nothing in that case. A
message that cannot be read or decrypted gets a thread of its own, saved
like any other, so load every key before the server starts.

Mail stored before threads were saved gets them when the server starts with
an API listener, in the background and parents before replies, or at the
first JMAP read that needs them. The `threadId` of an older reply changes
with that upgrade, once, so `Email` and `Thread` states issued before answer
`cannotCalculateChanges` and a client fetches again.

One JMAP call gives a thread to at most 500 of the messages that lack one, the
emails it names among them. While an account has more than that and the pass
at start has not reached them, `Thread/get`, the thread counts of a mailbox and
`collapseThreads` answer from the threads saved so far.

### `/scim/v2` (SCIM 2.0 provisioning)
Mounted under `/scim/v2` when the management API listener is enabled.
Authenticates against the same bearer token plus the labeled keys in
`api_keys.toml`, but requires the dedicated `Scim` scope: a `manage:read`-,
`manage:write`-, `mail:read`- or `mail:write`-only key cannot enumerate or mutate users here, so an IdP
integration can be scoped tighter than the operator's own panel access.

The implementation is the minimum that Entra ID, Okta and Keycloak
actually use: `ServiceProviderConfig`, `Schemas`, `ResourceTypes` for
discovery; full `Users` lifecycle (list with `userName eq "x"` filter,
create, read, replace, patch, delete). `Groups` returns `501` — the
directory has no group membership yet, so provisioning groups would be
a no-op pretending to be a feature.

`GET /Users` reports `totalResults` for all resources matching the filter
within the caller's domain scope, independent of pagination. `startIndex` is
1-based, and `itemsPerPage` is the number of resources returned in that page.
Use `count=0` to return the total without resources.

`active: false` is honoured: the account stays on disk and keeps its
mailboxes, but `authenticate` rejects every password before any
hashing. `PUT` and `PATCH` refuse to change `userName` (renames are
not supported — the account name is the directory primary key).
`PATCH` accepts only `replace` of `active` and `password`. Every
response carries `Content-Type: application/scim+json`; errors follow
RFC 7644 §3.7 (`{ schemas: [Error URN], status, detail }`).

A key confined to domains (`api-key create --domain`) sees and changes only
the accounts inside them (see [Domain-confined API keys](#domain-confined-api-keys-multi-tenancy)),
and `POST /Users` honours a tenant's `max_accounts` cap with `409`, as
`POST /api/v1/accounts` does.

### `[database]`
PostgreSQL backing for the antispam engine (reputation, Bayes). The server
refuses to start against a PostgreSQL major older than 18 (the major the
stack `epistle init` writes runs); `serve` reads `SHOW server_version_num`
after the pool is built and aborts with a `ServerTooOld` error before any
migration runs, so a server below the floor fails as a sentence at startup
rather than as an SQL syntax error in the first query.

| Key | Meaning |
|---|---|
| `url` | Connection URL. Must be `sslmode=require` (or `verify-ca` / `verify-full`); an absent or weaker `sslmode` is rejected. A Unix-domain socket URL (`postgres://%2Fpath/...` or `postgres:///db?host=/path`) is accepted as is because there is no network on the path to intercept. Omit the password when `password_file` is set; sqlx rejects the empty-host form `postgres://user@/db?host=...`. |
| `password_file` | Path to a file holding the PostgreSQL password. Read once at pool construction; one trailing newline is stripped (and a preceding carriage return, the form a Windows editor would leave). The file must exist, be a regular file, and not be group- or world-accessible (`mode & 0o077 == 0`, the rule `Config::load` applies to the config file itself; `0400` and `0600` both pass). Refused when the URL also carries a password (two sources for one secret is ambiguous). Use this when the secret cannot live in the config file: the recommended container deployment mounts the password as a read-only podup secret at a known path. |
| `max_connections` | Pool size. |
| `tls` | Minimum TLS the connection demands. Defaults to `require`, which rejects any `sslmode` weaker than `require` and never lowers `verify-ca` or `verify-full`. `sslmode=require` encrypts but does **not** authenticate the server: neither the certificate chain nor the host name is checked, even when `sslrootcert` is set, so it does not stop an active man in the middle. `sslmode=verify-ca` also checks that the certificate chains to a trusted CA, without checking the host name; `sslmode=verify-full` checks both. The trusted CAs are the Mozilla roots built into the binary plus the file named by the `sslrootcert` URL parameter (needed for a private CA); the system certificate store is not read. Set `tls` to `insecure` to assert that the connection stays on a network you trust (typically an internal container network with no gateway to the outside); the URL's `sslmode` is then used as is and the connection is the operator's responsibility. |
| `directory` | Resolve mail accounts from the SQL directory tables (off by default). |

Example: a Unix-socket deployment with the password held outside the config file.

```toml
[database]
url = "postgres://epistle@%2Frun%2Fpostgresql/epistle"
password_file = "/run/secrets/epistle_db_password"
```

The percent-encoded host (`%2Frun%2Fpostgresql`) is the form sqlx accepts for a
Unix-domain socket URL: every `/` in the socket directory is encoded as `%2F`.
The `host=` query-parameter form (`postgres:///db?host=/run/postgresql`) is also
accepted, with three slashes after the scheme because the authority is empty;
sqlx rejects the empty-host form `postgres://user@/db?host=...` and the URL
must use one of the two spellings above.

An unreachable database does not stop the server: the antispam engine is
disabled, mail keeps flowing unfiltered, a warning is logged and the
`database_unavailable` counter is incremented (alert on it). The exception is
`directory = true`: the accounts themselves come from SQL, so there would be
nobody to deliver to and the start fails.

The same database backs the shared authentication ban store: every
listener (SMTP submission, IMAP, POP3, ManageSieve, the API, OAuth
device and PKCE grants) records failed authentications into the
`auth_failure` table and consults the `auth_ban` table before any
password hashing. Without `[database]`, the per-connection three-strikes
counters each listener already maintains are the only defence.

### Per-account Bayesian training

The Bayesian corpus is keyed by scope. Two scopes are in play:

- The **shared** scope (`""`) is the server's own accept/reject learning.
  SMTP accept/reject decisions feed it: mail the server rejects or
  quarantines is learned as spam, mail it accepts as ham from a sender it
  verified. Mail filed in Junk only because it failed DMARC under
  `p=quarantine` is the exception: it is learned as neither. That mail
  comes from anyone, so the learning is bounded (see below).
- The **account** scope (the local account name) is the per-user learning.
  IMAP STORE and JMAP `Email/set` train it on a `$Junk` / `$NotJunk`
  transition. Adding `$Junk` trains spam; adding `$NotJunk` or removing
  `$Junk` trains ham. A STORE that touches neither keyword does not
  train (the equality skip in `Snapshot::store_flags` keeps the
  no-op out of the trainer).

  Moving mail teaches the same corpus. A message copied or moved into the
  account's Junk mailbox (`Junk`, `Spam` or `Rejects`, the name the server
  lists with the `\Junk` special use) trains spam. A message moved out of
  Junk into any mailbox but Trash trains ham: Junk to Trash is the user
  throwing spam away, and a copy out of Junk leaves the message in Junk, so
  neither says the message is not junk. A folder that only ends in `Junk`
  (`Archive/Junk`) has no role. IMAP COPY and MOVE and the mailbox change of
  JMAP `Email/set` all take this decision, and when an update also sets
  `$Junk` or `$NotJunk` the move is the last word. IMAP APPEND into Junk
  does not train, because a migration tool appends whole folders.

  The server records what each account has learned, one row per message in
  `bayes_learned`, keyed by a keyed hash of the first 256 KiB of the message
  (the same window and the same key file as the token hashes). That makes the
  lessons idempotent however many ways a message reaches the same verdict:
  moved into Junk, then marked `$Junk`, then copied again counts once. When
  the user decides the other way (a message goes back to the inbox), the
  earlier lesson is taken back token by token and the new verdict added, so a
  message that goes back and forth leaves the corpus where the last move put
  it. The row, the token counts and the message totals change in one
  transaction: when the record cannot be written nothing is trained, and a
  transaction PostgreSQL abandons (a deadlock) is run again up to four times.
  The locks are always taken in the same order, so the server and
  `epistle learning reset` can run at the same time. What an account taught
  before the ledger existed (through `$Junk`, or by the server's own
  decisions) is in the corpus but not in the ledger: it counts again if the
  user moves it and cannot be taken back. `epistle learning status` shows
  that number as `unrecorded`.

  Learning is bounded, per command, per account and in the worker:
  - Each IMAP COPY or MOVE, each IMAP STORE and each JMAP `Email/set` call
    queues at most 100 lessons; the rest are dropped and counted in
    `mail_bayes_training_dropped_total`. The queue to the worker holds 256,
    and one account may have 32 of those places at a time, so one account (or
    any seven) cannot take them all. Eight accounts at their share fill it
    (8 x 32 = 256): another account's lesson is then dropped, counted, and one
    that is accepted waits behind up to 256 others, which at a few hundred
    milliseconds each is about a minute. The queue is served in order, not
    account by account, so this is a limit of a deployment with many accounts
    sending at once, for instance several of one tenant.
  - One account may teach 200 lessons a minute and 5000 a day, and may keep
    the single worker busy for 10 seconds in a minute, measured from the work
    of its own lessons (reading the message and writing the corpus, every
    attempt of a lesson that fails or is retried included), not from the time
    they waited behind other jobs. Lessons over a limit are dropped and
    counted.
  - A message is read the way the SMTP path reads it: its headers and its text
    parts, decoded and in the charset they declare, without attachments, cut to
    a window of the first and the last half of 256 KiB of words. A lesson
    touches at most 5000 distinct tokens of it, the same cap and the same keyed
    sample the server's own training takes, written with two statements
    whatever their number. The worker reads the stored file whole, up to
    32 MiB, because the structure is what tells text from an attachment; a
    larger file, or one that cannot be read, teaches nothing, spends none of
    the day's tokens and gives back its place in the minute and day counts
    (`mail_bayes_learning_unreadable_total`); the time spent reading it is
    still charged to the account. The message is reduced on the worker's own
    task, as the SMTP path does, so one lesson of a large message holds one
    runtime thread for about a second.
  - One account holds at most 250000 token rows (about 100 MB with the index)
    and spends at most 1000000 tokens a day. A lesson past either is refused
    or held back, and counted per account as `refused` and `throttled`. A
    lesson that only reuses words the account already has pays for the rows it
    adds. Taking a lesson back writes the same rows and spends the same.
  - The ledger keeps at most 100000 messages; at the limit the oldest tenth is
    forgotten, so those can no longer be taken back and count again if moved.
  - Lessons lost for another reason are counted in the server's metrics:
    `mail_bayes_learning_unreadable_total` (the file was gone when the worker
    came to it, which is normal after emptying Junk),
    `mail_bayes_learning_failed_total` (the database refused the lesson) and
    `mail_bayes_learning_refused_total` (a ceiling or the day's budget). They
    are warnings, not a guarantee that every move taught something.
  - The shared scope is never taught by a user, and an account only ever
    teaches its own scope. The message is named by the file the server wrote
    and the mailbox by the server's own special-use table: a header or a
    flag a client invents decides nothing.
  - A message with several local recipients is scored with the corpus of the
    first of them. That is the existing behaviour of the SMTP path and is not
    changed here.

  Training never sends mail. `epistle learning` shows the counters per
  account and switches learning off or on; see `docs/cli.md`. Without
  `[database]` there is no corpus and nothing is learned.

The LLM-assisted uncertain band uses `BayesStore::score_for_account`,
which falls back to the shared scope for any account whose own scope
has fewer than `MIN_TRUSTED_MESSAGES` (200) on either side. Below
the threshold the per-account classifier is not trustworthy, so the
user gets the server's general training rather than a coin-flip.

What a message is read as. The filter reads what a person reads: the header
block and the `text/*` parts, decoded (base64 and quoted-printable text is
read for what it says), as a stream of words. Attachments, images and any
other part that is not text are skipped and cost nothing, so a message with a
PDF or a photo scores as the message without it. Whitespace, punctuation and
one-letter words are not words and cost nothing either. A message that two
readers could split into parts differently is read as raw bytes as well. A message whose
structure cannot be followed (nested more than 32 levels deep, more than
10 000 parts, or a text part
larger than 2 MiB once decoded, or a message inside it that size) is read as
raw bytes, as the filter always did, and counts as not read in full (see the
floor of 0.5 below), since text that travels encoded is not decoded that way.
Files that no client could show as text do not use up the 2 MiB. A part that
declares two transfer encodings is read under each. Text in UTF-16, or in an
8-bit charset such as Latin-1 or Windows-1251, is also read as its bytes would
be shown; RFC 2047 encoded words in the headers are read decoded; zero width
characters and soft hyphens do not split a word; and letters outside ASCII are
lowercased. A token with a capital outside ASCII ("Привет", "École") that the
corpus learned before 0.12.2 is looked up now under its lower case form and is
learned again; the old rows stay in the table, unused, because the corpus
holds keyed hashes and cannot convert them. UTF-32, UTF-7 and the tags and
entities of HTML are not read.

What a message costs. Learning from, and scoring, one message costs a fixed
amount whatever its size. Of the words, the first and the last 128 KiB are
read; of those, at most 5000 distinct words. A message under both bounds is
scored on all of it, exactly as before. A message over either is not read in
full: its first and last 1000 distinct words are read, the rest of the 5000
are chosen by a keyed hash of the word (the sender does not hold the key, so
it cannot choose which of them are read by where it puts them), and it is
scored on that and never below 0.5, because filler is what a sender hiding
spam would send. A score of 0.5 is not Junk with the default `bayes_junk_at`
(0.95), and only `[antispam_llm]` turns it into a second opinion; so on a
server without it, spam padded with more than 256 KiB of words or 5000
distinct words, with the spam in the middle, can still reach the inbox. That
is the detection lost to the bound; the 0.12.1 read the whole message at a cost
of hundreds of MiB per message. Every figure is a constant, not a setting.

Training is written in one statement, and the transactions of a training and
of an account removal take their locks in the same order (the totals row, then
the token rows in ascending order), so they cannot deadlock. A message of 5000
new words adds 5000 rows, about 1.7 MB of table and 3.5 MB of write-ahead log;
nothing prunes the shared corpus yet, so the limits below are also the growth of
the disk: one address can add 30 such messages an hour.

The SMTP server hands each message to a queue of 64 jobs served by 2
workers, so no more than 2 trainings run at once and the queue holds about
16 MiB. Ham and spam are counted apart. A client address counts under its
own block and under the wider one around it (IPv4 /32 and /24, IPv6 /64 and
/48), and a sender domain counts only when the server verified it, because
the envelope sender is written by the client. A single address or domain
may have 4 jobs waiting or running and add 30 per hour; a wider block, 8
waiting and 120 per hour; a whole network (an IPv4 /16, an IPv6 /32), 16
waiting over ham and spam together and 125 per hour; the whole server, 2000
per hour, of which the last quarter is kept for networks that have used 31 or
fewer. A job with no client address is one network of its own with 4 waiting.
The tables of keys hold 8192 addresses, 8192 domains and 8192 networks and
drop the least recently used entry when full, so a flood of new addresses
forgets old ones and never shuts a new sender out. A job over a limit, or that
finds the queue full, is dropped and counted in
`mail_bayes_training_dropped_total`; the reply to the client never waits for
it, and a job the queue has no room for spends none of the budget. Behind a
container network that hides the client address (rootless Podman with a
bridge), every message comes from one address and the whole server learns at
the rate of one: 30 jobs per hour per kind.

What can be taught. Ham is learned only from a sender the server verified (SPF
or DKIM passed): a bounce, a SubjectPass resend or any mail from a sender with
neither teaches nothing. Spam is learned from what the server rejects or
quarantines, and a sender that fails the checks can make that happen on
purpose, so within its budget it can have text of its choosing learned as
spam: about 30 copies of a message are enough to make that message score as
spam. A message quarantined for DMARC alone is not learned. The limits are
what one anonymous sender can do per hour, not a guarantee that it can do
nothing. A great many distinct networks can still move the corpus, which is
why a corpus below `MIN_TRUSTED_MESSAGES` is only a fallback.

Who scores. An account's scope scores a message only when that account is the
single local recipient, was addressed as itself and has enough of its own
(`MIN_TRUSTED_MESSAGES`). Every other message is scored by the shared scope
when that has enough: one with two or more local recipients, one addressed to
an alias or a list, and one for an account without enough of its own. The
verdict (Junk, or a `550` at DATA) applies to every recipient, and what one
user taught their own corpus must not decide what another user receives. The
envelope order does not matter, and an alias with a single member counts as
an alias. Mail to aliases, lists and accounts that have not trained their own
corpus is therefore subject to `bayes_junk_at` and `bayes_reject_at` through
the shared corpus, where before it was not scored unless its first member had a
trained corpus.

Account deletion (`DELETE /api/v1/accounts/{name}`, `DELETE /Users/{id}`
on SCIM, `epistle account remove`) calls `BayesStore::forget_scope` to
drop every per-scope row. Without this, a recreated account would
inherit the previous user's training.

With the queue policy set to discard, the submissions undo send is
holding for the account are taken back too, so none is delivered after
the account is gone, and they are counted among the discarded. Mail the
account submits while the removal runs is discarded too. If that last walk
fails, the account is removed all the same, the entries it did not reach stay
queued under the name, and the server logs a warning. With
drain they stay and are counted among those left. A submission already
claimed for release is past recall and is counted as left.

### `[acme]`
Automatic TLS certificates for the mail protocols (not the panel's web TLS).

| Key | Meaning |
|---|---|
| `directory_url` | ACME directory (must be `https://`). |
| `contacts` | Account contact URIs. |
| `domains` | Domains to issue for (each must be a configured `domains` entry). |
| `renew_before_days` | Renew this many days before expiry. |
| `challenge` | How the CA validates each domain: `http-01` (default), `tls-alpn-01` or `dns-01`. |

- `http-01`: the CA fetches a token from the `acme` listener on port 80.
- `tls-alpn-01` (RFC 8737): the CA opens TLS to port 443 with the `acme-tls/1` ALPN. Requires a listener that terminates TLS on port 443 (`submissions`, `imaps` or `pop3s` with `port = 443`); the start is refused otherwise. While an order is pending that listener answers `acme-tls/1` with the challenge certificate; ordinary handshakes keep the normal certificate. TLS listeners then negotiate ALPN and offer `acme-tls/1`, `imap`, `pop3`, `managesieve` and `smtp`, so a client that offers only some other ALPN identifier is refused.
- `dns-01`: the server publishes `_acme-challenge.<domain>` TXT through the `[dns]` provider, waits until every authoritative server of the zone returns it (up to 5 minutes, then the attempt fails with a message naming the record), asks the CA to validate, and removes the record afterwards whether the order succeeded or not. Requires a `[dns]` provider other than `manual`; the start is refused otherwise. Each record is written to `<data_dir>/acme/dns01-pending.json` before it is published and leaves that file once the provider removed it. On SIGTERM the server removes the records still published while connections drain, within the same deadline; a record it could not remove (killed, crashed, or past the deadline) is removed at the next start, from the zone the file names. A publish whose entry cannot be written to that file is not attempted.
- The certificate the authority issues is written to `<data_dir>/acme/cert.pem` and its key to `<data_dir>/acme/key.pem`; the running server reloads it in memory and the next start presents it in place of the `[tls]` pair. Nothing else lives at that path. A certificate nobody vouches for (one that is its own issuer, such as the bootstrap an older `init` wrote there) is replaced on the next boot, however far its expiry is: no authority issues such a certificate, so the renewal loop asks for the real one instead of waiting for an expiry that never comes.
- A server whose ACME pair cannot be used first presents the pair the renewal kept before the one in place (`<data_dir>/acme/prev/cert.pem` and `key.pem`), when that pair is a certificate an authority issued and has not expired. Otherwise it still comes up with the bootstrap pair `init` wrote in `<data_dir>/keys/` until the authority answers. A missing or unreadable certificate, a missing or invalid key, or a key that does not match the certificate makes issuance due without waiting for `renew_before_days`; a usable issued pair keeps its expiry-based renewal window.
- A CA that refuses a request is reported with the reason it gave: the type and the detail of its problem document (RFC 8555 §6.7), such as `urn:ietf:params:acme:error:unauthorized` and the TXT record it did not find. An answer that is not a problem document (a proxy in front of the CA) is reported with its status and the first bytes of its body. A registration that created no account fails there, instead of going on with no account.
- The URLs the authority names are checked before the client uses them: they must be `https` (plain `http` is admitted only when `directory_url` is plain `http` too, as in a local test CA), they may not point at the loopback interface, a private network or the cloud metadata address unless `directory_url` already names an address of that kind, and a redirect is never followed.
- The certificate is installed only when it is the one the order asked for: it covers every name the order named, it is valid at the moment it is installed, the chain holds certificates and nothing else, and each certificate is issued by the one after it (the root may be left out). Its key must be the key of the order, which the TLS acceptor checks. A chain that fails a check is not written; the pair in use stays in service, and the reason is logged.
- The answers of the authority are bounded: a body over 1 MiB is refused, and a successful answer without a `Replay-Nonce` is refused; a refusal without one is still reported with the reason it gave. A request the authority refuses with `badNonce` is sent again with the nonce the refusal carries, up to three more times, and then the order fails. An order that stays `processing` ends once its polls are used up.
- At start the server withdraws the `dns-01` records that `dns01-pending.json` still holds, all of them within 10 seconds in total; a record that is not removed in that time is logged with its domain and stays in the file for the next start. A file that cannot be read is moved aside and logged with its path, and the start goes on without it.

### `[arc]`
ARC sealing of inbound mail (RFC 8617), so authentication survives forwarders.
A seal says `cv=fail` only for a chain that is known to be broken. When a DNS
lookup needed to check the chain fails temporarily, the message is delivered
without a seal of this server, so the chain is never closed on a guess.

| Key | Meaning |
|---|---|
| `selector` | ARC selector. |
| `key_file` | Ed25519 sealing key (DKIM format). |

### `[auth]`
Authentication mechanisms. Absent keeps the defaults. As with every other
section, an unknown key fails the config load.

| Key | Meaning |
|---|---|
| `scram` | Offer SCRAM-SHA-256 (and SCRAM-SHA-256-PLUS where channel binding is available) and store a SCRAM verifier for each dynamic account (default `true`). With `false` the mechanisms are not advertised on SMTP, IMAP or ManageSieve, an `AUTH`/`AUTHENTICATE` with them is refused exactly like an unknown mechanism, no verifier is derived when an account is created or its password set (CLI, `/api/v1/accounts`, SCIM), and the next password change of an account that has one drops it. PLAIN and LOGIN stay available. Over SMTP the exchange ends with a `334` challenge carrying the server-final and an empty-line acknowledgement from the client (see [security](security.md#authentication)); a client that only speaks PLAIN or LOGIN keeps working. |
| `unicode_passwords` | Accept non-ASCII passwords and normalise with NFKC on both set and verify (RFC 8265 OpaqueString profile, in spirit RFC 5802 SASLprep / RFC 7677). Default `false` keeps the historical ASCII-only policy. With the flag on the validator accepts any non-control Unicode scalar, the length is counted in scalars (still 12-64 on the normalised form), and the argon2id hash and the SCRAM verifier are derived from the same canonical form — a password set with one keyboard verifies from another. Scrambling on the client: SCRAM-SHA-256 clients already do SASLprep on the supplied credential, so a SCRAM login from a non-ASCII password works without further config. The flag is opt-in because older IMAP/POP clients mangle non-ASCII in AUTH PLAIN/LOGIN on the wire, and the operator who flips the flag is opting the deployment into the expectation that every client normalises consistently. Absent stays the historical default. |
| `min_password_length` | Fewest characters a password may have. Default `12`. Floor the loader enforces: `8`; it must not be above `max_password_length`. The bundled breach list is consulted whatever the minimum. |
| `max_password_length` | Most characters a password may have. Default `64`. Floor and ceiling the loader enforces: `64` to `1024` (NIST SP 800-63B asks every verifier to accept 64; a longer limit is for operators who want passphrases of any length). |
| `forbidden_passwords_file` | Path to the operator's own list of refused passwords, checked next to the bundled breach list: one per line, `#` starts a comment, blank lines and case are ignored (`Example Corp 2026` refuses `example corp 2026`). Default unset. Read when the configuration is loaded: a file that cannot be read, is not a regular file or is larger than 16 MiB stops the server. A password on it is refused with its own message. |
| `argon2_memory_kib` | Memory, in KiB, of a new argon2id password hash. Default `19456` (19 MiB). Floor and ceiling: `19456` to `1048576`. The floor, `argon2_iterations = 2` and `argon2_parallelism = 1` are the minimum of the OWASP Password Storage Cheat Sheet, so the cost can be raised and never lowered below it. Each hash records its own parameters: changing these never invalidates a stored password, only new hashes carry the new cost. Each running hash holds this much memory, so raise it together with the hash concurrency of `[api.limiter]`. |
| `argon2_iterations` | Passes of a new argon2id hash. Default `2`. Floor and ceiling: `2` to `20`. |
| `argon2_parallelism` | Lanes of a new argon2id hash. Default `1`. Floor and ceiling: `1` to `16`. |
| `scram_iterations` | PBKDF2-HMAC-SHA256 iterations of a new SCRAM verifier. Default `600000`. Floor and ceiling: `600000` (the OWASP figure) to `10000000`, so it can only be raised. A verifier keeps the count it was derived with; one below this value is replaced the next time its account signs in with a cleartext password, which is also how a raised count reaches the accounts that already have one. |

#### Changing the argon2id cost

Raise `argon2_memory_kib`, `argon2_iterations` or `argon2_parallelism`, then
restart. Nothing is hashed again at once, because the server does not know any
password. What happens instead:

- A new or changed password is hashed at the new cost.
- A password that is typed correctly at a sign-in (IMAP, POP3, SMTP
  submission, the API, OAuth) is checked against its stored hash, and if that
  hash is weaker than the cost now in force, or is not argon2id at version 19,
  the server writes a new hash of the same password in the same write that
  `epistle account password` uses, under the same lock. Each parameter of the new hash is the
  larger of the stored one and the configured one, so a hash is never made
  weaker in any respect. Only accounts in `accounts.toml` are rewritten: an
  account in `[[accounts]]`, in SQL or in LDAP keeps the hash its own source
  holds.
- A failed write is logged at `warn` (event `password.rehash.failed`, with the
  account's log pseudonym, never the hash) and the sign-in is not affected.
  The next sign-in tries again. Two sign-ins at once write once, and a
  password changed in the meantime is never put back.
- The credential digest that an OAuth refresh token is bound to does not
  change with a rewrite: the password is the same, so the grant keeps working.
  Changing the password or the second factor still ends it.

An account nobody signs in to keeps its old hash until its password is changed
(`epistle account password`). Lowering the
settings, down to the floors, never rewrites anything: a stronger hash stays
as it is.

The rewrite does not apply to the hash of an API key (`token_hash`), which is
SHA-256, or to the SCRAM verifier, which has its own `scram_iterations`.

### `[auth] unicode_passwords` (`[auth] unicode_passwords = true`)

The default policy (`unicode_passwords = false`) requires 12-64 printable-ASCII
characters and rejects control scalars, mirroring what every SMTP/IMAP
client can carry across `AUTH PLAIN` and `LOGIN` reliably. The breaches
list still applies.

With `unicode_passwords = true`, the policy:

- accepts any non-control Unicode scalar (U+0000..=U+001F, U+007F..=U+009F, the
  bidi / line-separator / paragraph-separator ranges from SASLprep are all
  out; see RFC 8265 OpaqueString);
- normalises the candidate with NFKC before hashing, so the canonical form
  is what lands on disk and what SCRAM's PBKDF2 sees;
- counts the password length in Unicode scalar values, and applies the
  12-64 ceiling on the normalised form (a 72-character decomposed form that
  collapses to 60 scalars is rejected; the 64-character ceiling holds on
  the post-normalise form).

A `contraseñaSegura` typed in NFC on an iOS keyboard and the same `n`+`˜`
decomposition typed on an Android keyboard both prepare to the same canonical
form, so the verifier matches. SCRAM-SHA-256 clients do SASLprep
automatically (RFC 5802 / RFC 7677); PLAIN/LOGIN clients do not, and the
caveat is theirs — the operator flips the flag knowing their clients must
normalise consistently.

```toml
[auth]
unicode_passwords = true
```

The setting is hot-disabled by the absence in an existing `[auth]` block:
configs that predate the field stay ASCII-only. There is no on-the-wire
advertisement of which policy the server is running; clients discover
it by trying a non-ASCII credential.

### `[bans]`
The sign-in ban policy. `threshold` failed sign-ins inside `window_secs` ban
the client (or the account and client pair) for `base_secs`; each next ban of
the same subject doubles, up to `max_secs`; the account subject needs
`account_threshold_factor` times the failures, so one client alone cannot ban
an account. Needs the `[database]` store, like the bans themselves. An absent
section keeps every default, which is what the server did before these were
settings. Each value is bounded on the weak side, because more tolerated
failures, a shorter window or a shorter ban make guessing cheaper; a value
outside its bounds is a load error naming the key.

| Key | Meaning |
|---|---|
| `threshold` | Failures inside the window that fire a ban. Default `5`. Floor and ceiling: `2` to `20`. |
| `window_secs` | The rolling window, in seconds. Default `900`. Floor and ceiling: `300` to `86400`. |
| `base_secs` | Length of the first ban, in seconds. Default `900`. Floor and ceiling: `300` to `86400`. |
| `max_secs` | Longest ban, in seconds. Default `86400`. Floor and ceiling: `3600` to `2592000`, and not shorter than `base_secs`. |
| `account_threshold_factor` | How many times `threshold` the account subject needs. Default `4`. Bounds: `2` to `8`. |
| `known_network_max_per_account` | Networks kept per account on the known-network list. Default `32`. Bounds: `1` to `256`. The window of that list is `known_network_window_secs` at the top of the file. |

### `[calendar]`

How free-busy and `calendar-query` read a time that names no zone: a floating
time or an all-day date.

| Key | Default | Meaning |
|---|---|---|
| `default_timezone` | `"UTC"` | An IANA zone name the host's time zone database has, for calendars and accounts without a `calendar-timezone` of their own. Another name stops the configuration from loading. A host with no zone database (`/usr/share/zoneinfo`) loads any well-formed name; a name other than `UTC`, `GMT`, their `Etc/` forms or `Z` is then an unknown zone, and floating times and all-day events count as busy at every offset they could have. |

```toml
[calendar]
default_timezone = "Europe/Madrid"
```

See [known limits](limits.md#known-limits-of-caldav-free-busy) for how a `TZID`
is resolved. A change applies when the server restarts.

### `[oauth]`
OAuth2/OIDC bearer-token verification (OAUTHBEARER/XOAUTH2) for IMAP/SMTP/JMAP.

A token of the built-in authorization server opens IMAP with the scopes `read
write` and SMTP submission with `send`; a client that uses both asks for `read
write send`. A revoked token opens neither. Tokens of an external provider carry
no epistle scope and are judged by their identity.

| Key | Meaning |
|---|---|
| `issuer` | Expected token issuer. |
| `audience` | Expected audience. |
| `algorithm` | Signing algorithm (e.g. `RS256`). |
| `public_key` | The IdP's public key. |
| `discovery_url` | OIDC discovery URL (alternative to `public_key`). |
| `signing_key` | Base64 PKCS#8 ES256 private key; turns the server into its own OAuth 2.0 authorization server. |
| `signing_key_file` | A file holding the same key, read at startup; instead of `signing_key`. `epistle init` keeps one at `secrets/oauth_signing.key` beside data_dir, mounted read-only into `mail`. A file that cannot be read stops the server, and so does one that is not a regular file or that group or others can read (mode `0600`, as for the other key files). |
| `allow_private_jwks` | Permit the discovery document's `jwks_uri` to resolve to an address that is not global: loopback, private (RFC 1918 / RFC 4193), link-local, shared (CGNAT), multicast, broadcast or unspecified, including an IPv6 address that carries one of those in its IPv4 part (mapped, compatible, NAT64 or 6to4). Default `false`, with no exception for an address the discovery host also resolves to. The check exists because the `jwks_uri` is chosen by the IdP, not the operator, and a hostile or compromised IdP could pivot it at a cloud-metadata service (`169.254.169.254`) or an internal host. Set this only when the IdP genuinely lives on a private network and the trust relationship justifies it. |
| `allow_unverified_email` | Accept a token whose `email` claim has no `email_verified` claim at all. Default `false`: the address in a token names the mailbox only when the identity provider says it verified it (`true`, or the string `"true"`), and a token that says `false` is refused either way. The `sub` claim of an external provider is never read as an identity, and the address must be the exact address of an account: a catch-all, a masked address or a sub-address does not match. Set this only for a provider that does not emit `email_verified` but confirms every address it issues tokens for. A refused token is logged with its reason (`bearer token refused: ...`), never with a value from the token. |
| `idp_enforces_second_factor` | Declare that the identity provider enforces a second factor itself before it issues a token. Default `false`: a bearer token cannot carry a TOTP code, so an account that has a TOTP secret cannot sign in with OAUTHBEARER or XOAUTH2 (the same refusal SCRAM gets; the log says so), and its owner uses a password plus code instead. When `true`, a valid token stands for the second factor as well, for every account. It has no effect with `signing_key`: tokens of the built-in authorization server are matched by `sub` and always count as having passed the second factor, because the server asks for the code when it issues them. `epistle config-check`, `epistle status` and the startup log warn when an external provider is configured, accounts have a TOTP secret and this is `false`; `status` and the log also carry a plain line about `email_verified` for an external provider, which is not a warning. |
| `access_token_ttl_secs` | Lifetime of an access token the built-in authorization server issues (needs `signing_key` or `signing_key_file`; the loader refuses it otherwise). Default `3600`. Floor and ceiling the loader enforces: `60` to `86400`. A token is only checked against the revocation list and its account, never renewed, so a long lifetime is how long a revoked grant keeps working elsewhere; lowering the value later also refuses the tokens issued under the old one that outlive the new one. |
| `refresh_token_ttl_secs` | Turns on refresh tokens (RFC 6749 section 6) and sets their lifetime, for example `2592000` for 30 days (needs `signing_key` or `signing_key_file`). Default unset: no refresh token is issued and `grant_type=refresh_token` answers `unsupported_grant_type`, as before. Floor and ceiling: `3600` to `31536000`, and not shorter than `access_token_ttl_secs`. With it set, every grant also returns a `refresh_token`, and each use of one returns a new one and retires the old one (rotation); the new one lives the full lifetime again, so an idle client stays signed in for that long. The scope of a refresh can be narrowed, never widened. A retired token that comes back means two parties hold it: the whole family of tokens that came from that grant is deleted and both are signed out of the refresh side. The access tokens that family gave that have not expired yet are revoked with it, at once. A family also ends when the account is disabled, removed or locked, when its password is changed or reset (any path: API, CLI, SCIM, `epistle rotate`), when its second factor is set, replaced or removed, and when `POST /oauth/revoke` receives one of its tokens; each of these ends its access tokens too. A family holds at most 64 live access tokens: a refresh that would make a 65th is refused with `invalid_grant`, so none is left out of the revocation. The access tokens given before this version are not among those, and stay valid until they expire. Only the cap on families below ends a family and leaves its access tokens valid until they expire. This is told by a digest of the credentials the account holds, kept with each family: the password hash (and for dynamic accounts the second-factor secret) of the accounts file or the SQL directory, and the password hash of accounts in the configuration file. An account that gives no such marker, such as one of the LDAP directory (its password lives outside epistle) or a receive-only one, is issued the access token alone and never a refresh token, and a refresh token is refused for it, because a password change could not be seen. Only a hash of each token is stored, in `oauth_refresh.json` under `data_dir`; an account keeps at most 50 families, the one that expires first making room for a new one. |

### `[webhook]`
Outbound event notifications. The URL must be `https://` (or a loopback `http://`).

| Key | Meaning |
|---|---|
| `url` | Endpoint to POST events to. |
| `secret` | Optional HMAC-SHA256 signing secret. |
| `enabled` | Default `true`. With `false` the section stays in the file but no event is posted, not even for an alert with `webhook = true`. `epistle webhook disable\|enable` edits it. `webhook test` still posts. |
| `allow_private_webhooks` | Permit the endpoint to be a private destination: a loopback address, a private (RFC 1918 / RFC 4193) or link-local address, the cloud metadata service (`169.254.169.254`), or an address of a translation prefix (NAT64, 6to4, Teredo), which carries the destination it reaches inside the address itself. Default `false`. The endpoint is chosen by the operator, but the address it names may be one the host must not reach on its own, and the addresses its name resolves to are judged the same way, so a host that points inside the private networks of the site is refused too. Set this only when the receiver genuinely lives on a private network. A section that names a private address without it still loads, and the log warns at start that no webhook will be delivered; `epistle webhook set` writes the option when the URL needs it. |

A webhook that refuses private destinations connects to the endpoint
directly and ignores the proxy of the environment (`HTTP_PROXY`,
`HTTPS_PROXY`, `ALL_PROXY`): a proxy resolves the name itself and connects
to the address it chooses, so the destination check would never see the
address the event reaches. A webhook that sets `allow_private_webhooks`
uses the proxy of the environment as any other client does.

Each request is a JSON object whose `event` field names the event:
`message_received`, `delivery_failed`, `metric_alert`, `dkim_rotation_failed`
(a rotated DKIM key never showed up in DNS, so the previous key keeps signing),
`outbound_virus` (the antivirus refused a message one of your accounts sent;
it carries `account` and `signature`), `own_ip_blocklisted` (one of the
server's own public addresses is in a DNS blocklist; it carries `address`,
`zone` and, when known, `delist_url`), `dnsbl_zone_paused` and
`dnsbl_zone_resumed` (a DNS blocklist stopped or started being queried, see
[`[dnsbl_health]`](#dnsbl_health)), and `test`. When `secret` is
set, `X-Webhook-Signature: sha256=<hex>` carries the HMAC-SHA256 of the body.

The events for each recipient of outbound mail (`delivered`, `delayed`,
`suppressed`, `canceled`), the warm-up events, how to verify the signature and
what is and is not retried are in the [HTTP API guide](api.md#webhooks).

`delivery_failed` is sent per recipient when outbound delivery fails for good
(refused, or expired in the queue). `reason` is the remote reply as one line, or
the local error when no server answered; `remote` is the server that answered
(or `null`); `class` is one of `invalid_address`, `mailbox_full`,
`policy_rejected`, `too_big`, `other`:

```json
{"event_id":"0194a5f0-7c00-7000-8000-000000000001","event":"delivery_failed","recipient":"carol@example.net","reason":"550 5.1.1 no such user","class":"invalid_address","remote":"mx.example.net"}
```

`test` is sent only by `epistle webhook test`, once, to check reachability and
signature verification. It has a single fixed field, so receivers can acknowledge
it and otherwise ignore it:

```json
{"event_id":"0194a5f0-7c00-7000-8000-000000000002","event":"test","message":"epistle webhook test: connectivity check, no mail activity"}
```

#### A webhook per tenant: `[tenant.webhook]`

The `[webhook]` above is the default for every domain. A `[[tenant]]` can carry
a `[tenant.webhook]` of its own, with the same four keys (`url`, `secret`,
`enabled`, `allow_private_webhooks`), so each tenant's receiver gets the events
of the tenant's domains and signs them with the tenant's secret:

A tenant may declare several, as `[[tenant.webhook]]` entries: each one gets
every event of the tenant, is retried on its own and signs with a secret no
other tenant uses. `max_webhooks` of the [limit scopes](#limits-and-limit_scope)
says how many (5 by default). The server-wide webhook and a tenant's only one
may each have 128 first attempts in flight, of 512 for the whole process;
several webhooks of one tenant share those 128 in equal parts (25 each for
five), and an event that finds no place for one of them is dropped for it and
counted as failed.

```toml
[webhook]                          # the default, and the server's own events
url = "https://ops.example/hook"
secret = "…"

[[tenant]]
name = "acme"
domains = ["acme.example"]

[tenant.webhook]
url = "https://acme.example/epistle-events"
secret = "…"                       # signs only acme's events
```

- An event belongs to a hosted domain that the server decides, never the
  envelope sender (`MAIL FROM`), which the sender writes and could set to
  another tenant's domain. `message_received` belongs to the domain of the
  local recipient. A queued message belongs to the domain of the account that
  authenticated to send it; mail a local address forwards, and the bounces,
  reports and vacation replies a local delivery produces, belong to the
  domain of the local recipient. The owner is recorded in the queue entry
  when it is queued; `delivered`, `delayed`, `delivery_failed`, `suppressed`,
  `canceled` and `outbound_virus` follow it. An account whose addresses sit
  in more than one domain, an entry queued before the owner was recorded, and
  mail relayed for others have no owner and use the `[webhook]`. A domain
  alias is its target's.
- An event of a tenant's domain is posted to that tenant's webhook and to no
  other, signed with that webhook's secret. It is never also posted to the
  default.
- A domain of no tenant, a tenant without a `[tenant.webhook]`, and the events
  that belong to the server (`metric_alert`, `dkim_rotation_failed`, `own_ip_blocklisted`, `dnsbl_zone_paused`, `dnsbl_zone_resumed`, the warm-up
  events, `test`, forwarded mail and bounces, whose sender is the null address or
  the server's) use the `[webhook]`. An alert with `webhook = true` posts to it,
  not to a tenant's.
- A tenant whose webhook has `enabled = false`, or whose URL the client refuses,
  posts nothing: its events do not fall back to the default or to another
  tenant. A failed delivery is logged and dropped for that webhook alone.
- Without `[webhook]`, the tenants that have one still post, and the other
  domains' events go nowhere.
- A tenant's URL passes the same checks as the default's: `https://` (or a
  loopback `http://`), no redirect followed, no proxy of the environment, the
  addresses its name resolves to judged too, and a private destination only
  with that webhook's own `allow_private_webhooks = true` (it does not carry
  over to the other webhooks).
- The file is refused when a tenant that has a webhook lists no `domains`, when
  two webhooks (a tenant's and another's, or the default) share a `secret`, or
  when its URL breaks the rules above.
- A failed delivery is retried as [the API guide](api.md#webhooks) says, at most
  four attempts for an event. The first attempts and the waiting retries of a
  tenant have their own limits, so one tenant's slow or failing receiver does
  not hold up another's.

### `[antispam_llm]`
LLM-assisted screening for the **uncertain band** — the slice of mail where the
local Bayesian classifier is not confident in either direction. Outside the band
the local classifier is trusted and the LLM is not paid for; inside it, the
server POSTs a minimal excerpt of the message to a chat-completions endpoint and
reads the verdict from the content of the first choice of the reply. The
excerpt holds only `From`, `Subject` and `Reply-To`, and the text the message
shows a reader (its text parts, decoded), cut to the body limit. Attachments,
their file names and the messages a message encloses are not sent. Requires
`[database]` so the Bayesian score can be computed.

A transport error or a timeout is logged as a warning and counted in
`mail_llm_failed_total`; the message is then left to what the server does
without the model, so an LLM outage does not block mail. A reply whose envelope
has no choice, or whose first choice does not hold the verdict JSON, is counted
the same way and is never an acceptance. With `[subjectpass]` on, a message in
the uncertain band whose consultation failed is challenged, as it is without the
model. The LLM is never trusted to reject mail outright — its
strongest action is quarantine to the `Rejects` mailbox.

An `http` endpoint that is not loopback, or an address outside the networks
listed under `allow_private_endpoint` without that option, is not sent to: the
key and the text are not sent in
clear, the classifier answers as when the provider does not respond, and
`epistle status` names the setting. This release still loads such a setting
with that warning; the next minor version refuses to start with it.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `endpoint` | string | — (required) | Chat-completions URL (any OpenAI-compatible API). Must be `https`, or `http` to a loopback address. `http` to an address of the operator's own network needs `allow_private_endpoint = true`, and `http` to a name is used only where each address it resolves to is loopback or, with that option, of that network: each address is checked when the connection is made. Any other URL, or another scheme, is refused at start. A redirect is not followed: a `3xx` answer is a failed call. |
| `allow_private_endpoint` | bool | `false` | Allows a plain `http` endpoint to an address of the operator's own network: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` (shared, used by overlay networks), and `fc00::/7`. Loopback is always accepted. Never accepted, with or without this option: link-local (`169.254.0.0/16`, where cloud metadata services answer, and `fe80::/10`), unspecified, `0.0.0.0/8`, broadcast, multicast, documentation ranges, and IPv6 forms that carry another address unless the carried address is itself in the accepted list. A public address is never used over `http`. |
| `api_key_env` | string | — (required) | Name of the env var that carries the API key; the server reads it at start and refuses to start if unset. |
| `model` | string | — (required) | Model identifier sent in every request body. |
| `uncertain_low` | float | `0.35` | Inclusive lower bound of the uncertain band. Scores below this skip the LLM. |
| `uncertain_high` | float | `0.65` | Inclusive upper bound. Scores above this skip the LLM. |
| `timeout_secs` | int | `10` | Per-request HTTP timeout. |
| `max_body_bytes` | int | `16384` | Cap on the user-side bytes of the request body. The outbound prompt is always `≤` this plus the system prompt and JSON envelope. |

Example:

```toml
[antispam_llm]
endpoint = "https://api.openai.com/v1/chat/completions"
api_key_env = "EPISTLE_LLM_API_KEY"
model = "gpt-4o-mini"
```

### `[subjectpass]`
Signed token for the uncertain Bayesian band. When a message's local
Bayesian score lands in the configured uncertain band and no LLM verdict
decides it (no LLM hook configured, or the LLM call failed), the server
refuses it with `550 5.7.1 ... EP-XXXXXXXXXXXX`; the sender pastes the token
into the `Subject:` and resends, and the resend is accepted as ham. The check
runs after DNSBL, SPF, DMARC and the scanner hook, so a valid token never
overrides a hard rejection. The token is per `(sender, recipient, day)`, so a
stolen token gains one pair for one day.

The refusal is permanent on purpose. A sending server that is given a `4xx`
retries the same message, which never carries the token, and its author hears
nothing until that queue gives up days later. A `5xx` makes the sending
server bounce at once, and the bounce quotes the reply text below, token
included. A challenged message is not stored and does not train the Bayesian
corpus. The cost is that automated senders nobody reads the bounces of
(newsletters, notifications) lose any message that lands in the band.

Disabled by default: enabling it changes what remote senders see when their
mail lands in the band, so the operator opts in. Requires `[database]`
(without a Bayesian score there is no band to challenge). The key is held
under `data_dir/subjectpass.key` (`0600` on disk, generated on first use);
a token issued yesterday still verifies today, so a sender who resends past
midnight still passes. Only the first 4 KiB of the `Subject:` is read, and
only the first 8 occurrences of `EP-` in it are checked, so a token has to
sit within that part of the subject.

Without `[antispam_llm]`, SubjectPass challenges only the band between
`uncertain_low` and `uncertain_high`, and only while the corpus that scored
the message is trained (the sender's own corpus when it is trained, the shared
one otherwise). An untrained corpus scores every message alike, so it never
drives a challenge. With `[antispam_llm]` configured, the LLM band decides.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Whether to issue and verify SubjectPass tokens on the uncertain band. |
| `uncertain_low` | float | `0.35` | Inclusive lower bound of the band challenged without an LLM. Must be below `uncertain_high`. |
| `uncertain_high` | float | `0.65` | Inclusive upper bound of the band challenged without an LLM. |

Example:

```toml
subjectpass = { enabled = true }
```

The challenge text the sender sees:

```
550 5.7.1 this message needs a human; resend it with EP-XXXXXXXXXXXX anywhere in the subject
```

### `[updates]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `check` | bool | `true` | Ask once a day, at a random minute, whether a newer release exists, including on a server installed before this section existed. `false` makes no request at all. |
| `url` | string | the project's latest release | The signed release list to read, for a mirror: an `https` URL with a public address and no credentials. Its signature is read from the same path with `.sig` appended, and has to be one of the release key the binary carries, so a mirror copies both files as they are. |

The check is on by default. It contacts the release list of the project on
GitHub (or `url`), once a day, with two `GET` requests that carry no identifier,
configuration, counts or version
([what is sent](security.md#update-check)). `check = false` turns it off.

The answer is kept in `<data_dir>/updates.json`. It shows in the
[`updates` area of `status`](cli.md#health-epistle-status-epistle-check) and in
the server log, where a security release is logged as a warning. A list that
cannot be read or is not accepted changes nothing already known, and with nothing
newer known it shows as unknown, never as up to date. The answer names the day
the list was made, and a list older than 180 days shows as unknown.

### `[metrics]`

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `domain_labels` | bool | `false` | Server scope. Whether `mail_messages_accepted_total`, `mail_relayed_total`, `mail_deferred_total` and `mail_bounced_total` carry a `domain` label. Accepted mail is counted under the first hosted domain among its recipients, outbound mail under the hosted domain that sends it; a domain alias counts as its domain, and a domain that is not hosted is never a label. Each family keeps one sample without the label for everything else, so `sum()` of a family is the same with the label on or off. Leave it off when whoever reads the metrics must not learn the hosted domains. The switch is read at start; the hosted domains follow every reload. |

#### Exported metrics

The `metrics` listener has no authentication; keep it on loopback or a private
network. No metric added for the queue, the host or the connections carries an
account name, an address or an IP. The one label that names accounts is
`account` on `mail_fbl_complaints_by_sender_total`. The queue, disk and
certificate figures are read at most once every 15 seconds, without the lock of
the spool and without writing to the queue, and shared by every scrape; a scrape
waits at most one second for a reading and otherwise serves the one before. A figure that cannot be read has
no series. A queue of more than 100000 messages (or 256 MiB of envelopes, or
one that takes more than 10 seconds to read) is not read whole, and neither is
one holding an envelope that cannot be read:
`mail_queue_messages` and `mail_queue_recipients` are left out.
`mail_queue_oldest_seconds` stays, except when the listing of the queue itself
passes 100000 messages or the 10 seconds: it is left out too. Its absence
therefore means that the queue is too large or too slow to be read; the
`EpistleQueueUnread` rule in `examples/monitoring/alerts.yml` alerts on it. A reading opens, and with encryption at
rest decrypts, every queued envelope up to those limits: with a deep queue,
scraping every 15 seconds is a steady load on the disk and the processor, which
a longer scrape interval lowers.

The counters and the histograms start again at zero when the server restarts.
The `protocol` label is one of `smtp`, `submission`, `imap`, `pop3`,
`managesieve` and `http`; `http` covers every HTTP listener, the scrape itself
included. Examples of a Prometheus scrape configuration, alert rules and a
Grafana dashboard are in [`examples/monitoring/`](../examples/monitoring/).

| Metric | Type | What it is |
|--------|------|------------|
| `mail_connections_total` | counter | Accepted SMTP connections. |
| `mail_messages_accepted_total` | counter | Delivered inbound messages. |
| `mail_messages_quarantined_total` | counter | Messages filed to Rejects. |
| `mail_messages_rejected_total` | counter | Rejected inbound messages by reason. |
| `mail_connections_abuse_dropped_total` | counter | Connections dropped for too many errors. |
| `mail_sieve_rejected_total` | counter | Messages refused by a Sieve reject. |
| `mail_sieve_inspection_truncated_total` | counter | Messages a Sieve test could not look at whole (body past 1 MiB, more headers than a lookup visits). |
| `mail_vacation_sent_total` | counter | Sieve vacation autoresponses sent. |
| `mail_forwarded_total` | counter | Messages forwarded by a Sieve redirect. |
| `mail_relayed_total` | counter | Messages relayed to remote servers. |
| `mail_deferred_total` | counter | Outbound deliveries deferred for retry. |
| `mail_bounced_total` | counter | Outbound messages permanently bounced. |
| `mail_outbound_policy_rejected_total` | counter | Outbound recipients refused on policy grounds (5.7.x): check the sending reputation. |
| `mail_webhook_sent_total` | counter | Webhook events delivered successfully. |
| `mail_webhook_failed_total` | counter | Webhook events that failed to deliver. |
| `mail_scanner_clamd_failed_total` | counter | Clamd scan failures that accepted the message. |
| `mail_scanner_clamd_skipped_total` | counter | Messages skipped because they exceeded the clamd byte limit. |
| `mail_url_scan_incomplete_total` | counter | Messages whose URLs the DNSBL screen read only in part, a limit being reached. |
| `mail_outbound_virus_total` | counter | Submissions by local accounts that the antivirus refused. |
| `mail_database_unavailable_total` | counter | Startups that could not reach the database and ran without the antispam engine. |
| `mail_clock_drift_exceeded_total` | counter | Startups whose clock-drift probe observed a wall-clock jump past the TOTP acceptance window. |
| `mail_auth_login_succeeded_total` | counter | Password-based authentication attempts that resolved an account. |
| `mail_auth_login_failed_total` | counter | Password-based authentication attempts that were rejected. |
| `mail_auth_hash_gate_rejected_total` | counter | Password sign-ins turned away with a temporary failure because too many password checks were already waiting. |
| `mail_dmarc_reports_ingested_total` | counter | DMARC aggregate reports successfully ingested from a receiver. |
| `mail_dmarc_report_rows_failing_total` | counter | DMARC report rows whose disposition was quarantine/reject or whose SPF and DKIM both failed. |
| `mail_tlsrpt_reports_ingested_total` | counter | TLS-RPT reports successfully ingested from a receiver. |
| `mail_tlsrpt_failed_sessions_total` | counter | Outbound TLS sessions the receivers reported as failed across ingested TLS-RPT reports. |
| `mail_reports_dropped_total` | counter | Inbound DMARC or TLS-RPT reports dropped for being too large, malformed, or using an unsupported encoding. |
| `mail_mta_sts_connections_dropped_total` | counter | Public MTA-STS HTTPS connections dropped before the TLS handshake because the listener's concurrency cap was full. |
| `mail_warmup_held_total` | counter | IP warm-up days that went badly for a receiver group; its cap held. |
| `mail_warmup_backoff_total` | counter | IP warm-up days that went very badly for a receiver group, or raises that did not hold; its cap went back. |
| `mail_own_ip_blocklisted_total` | counter | New DNS blocklist listings found for the server's own public addresses. |
| `mail_accept_failed_total` | counter | Failed accepts on any listener (out of descriptors, aborted connections); the listener keeps running. |
| `mail_llm_consulted_total` | counter | Messages sent to the LLM antispam hook (uncertain band only). |
| `mail_llm_quarantined_total` | counter | Messages quarantined after the LLM antispam hook answered spam. |
| `mail_llm_failed_total` | counter | LLM antispam hook calls that failed (the message was accepted). |
| `mail_send_limited_new_recipients_total` | counter | Submissions refused because the account would exceed the daily cap on first-time recipients. |
| `mail_bayes_training_dropped_total` | counter | Bayesian training jobs dropped: a bounded hand-off queue was full, or the source had used its share of the shared corpus. |
| `mail_bayes_learning_unreadable_total` | counter | Lessons from a user's decisions that the worker could not read because the message was gone. |
| `mail_bayes_learning_failed_total` | counter | Lessons from a user's decisions that the database refused; nothing was recorded. |
| `mail_bayes_learning_refused_total` | counter | Lessons from a user's decisions refused by an account's ceiling or day budget. |
| `mail_subjectpass_passed_total` | counter | Unauthenticated messages accepted by a valid SubjectPass token in the subject. |
| `mail_subjectpass_challenged_total` | counter | Unauthenticated messages refused with a SubjectPass challenge. |
| `mail_connections_active` | gauge | Connections open now, by `protocol`. |
| `mail_session_duration_seconds` | histogram | How long connections lasted, by `protocol`. Buckets of 0.1, 0.5, 1, 5, 15, 30, 60, 300, 900, 1800, 3600 and 7200 seconds. |
| `mail_delivery_duration_seconds` | histogram | From a message queued to the delivery of one of its recipients by the outbound queue, taken once the delivery is recorded. Buckets of 1, 5, 15, 60, 300, 900, 3600, 14400, 43200, 86400, 172800 and 432000 seconds. |
| `mail_queue_messages` | gauge | Messages in the outbound queue by `state`: `held` (somebody put it on hold), `deferred` (no pending recipient is due yet) or `ready` (a pending recipient is due). A message with no recipient pending is in no state. |
| `mail_queue_recipients` | gauge | Recipients the outbound queue still has to deliver to. |
| `mail_queue_oldest_seconds` | gauge | Age of the oldest queued message; 0 with an empty queue. |
| `mail_disk_free_bytes` | gauge | Bytes free to the server on the filesystem of `data_dir` (Unix). |
| `mail_disk_size_bytes` | gauge | Size of that filesystem (Unix). |
| `mail_tls_certificate_expiry_seconds` | gauge | When the certificate served for `name` expires, in Unix seconds. |
| `mail_build_info` | gauge | Always 1, with the `version` that runs. |
| `mail_start_time_seconds` | gauge | When the server started, in Unix seconds. |

### `[[alerts]]`
Metric alerts. Each block is one rule; an empty list (the default) disables
the engine entirely. Every `window_secs` the engine reads the chosen counter,
compares the per-window delta against `op threshold`, and on a fire posts a
webhook event (when `webhook = true` and `[webhook]` is configured) and queues
an email through the outbound spool (one copy per address in `email`). The two
channels are independent: a webhook that is not active does not stop the email.
The reverse-path of an alert email is
`epistle-alerts@<hostname>`, so a DSN from a stuck MX comes back to the
server.

A rule that has fired will not fire again until `cooldown_secs` have
elapsed **and** the condition has stopped holding for at least one tick.
Without the second half, a sustained "queue high" alert would page every
window.

| Key | Meaning |
|---|---|
| `name` | Stable rule identifier; appears in the webhook payload, the email subject and the logs. Must be unique. |
| `metric` | Counter name (the short identifiers exposed by `Metrics::snapshot`). The validator rejects unknown names with the full valid list in the error message. |
| `op` | One of `>=`, `>`, `<=`, `<`, `==`. |
| `threshold` | Right-hand side of `op`. Compared against the per-window delta of `metric`. |
| `window_secs` | Sample interval in seconds. Must be `> 0`. |
| `webhook` | When `true`, fire a `metric_alert` webhook event. Requires `[webhook]`. |
| `email` | One email per entry. The alert is queued as an outbound message for each address (delivered through the queue worker like any other mail). |
| `cooldown_secs` | Minimum seconds between consecutive fires. Must be `> 0`. |
| `enabled` | Default `true`. With `false` the rule stays in the file but takes no samples and never fires. `epistle alert disable\|enable` edits it. |

Example: a 50-bounce-storm alarm, paging on webhook and email, with a 15-min
cooldown to keep the noise down once it has fired.

```toml
[[alerts]]
name = "bounce-storm"
metric = "bounced"
op = ">="
threshold = 50
window_secs = 300
webhook = true
email = ["ops@example.org"]
cooldown_secs = 900
```

The counter names accepted by `metric` (the ones `Metrics::snapshot` exposes) are: `abuse_dropped`, `accepted`, `accept_failed`, `auth_hash_gate_rejected`, `auth_login_failed`, `auth_login_succeeded`, `bayes_learning_failed`, `bayes_learning_refused`, `bayes_learning_unreadable`, `bayes_training_dropped`, `bounced`, `clock_drift_exceeded`, `connections`, `database_unavailable`, `deferred`, `dmarc_report_rows_failing`, `dmarc_reports_ingested`, `fbl_complaints`, `forwarded`, `mta_sts_connections_dropped`, `outbound_policy_rejected`, `outbound_virus`, `own_ip_blocklisted`, `dnsbl_zone_paused`, `quarantined`, `rejected_dmarc`, `rejected_dnsbl`, `rejected_header_fields`, `rejected_loop`, `rejected_rate_limit`, `rejected_reputation`, `rejected_scanner`, `rejected_spf`, `relayed`, `reports_dropped`, `scanner_clamd_failed`, `scanner_clamd_skipped`, `send_limited_new_recipients`, `sieve_inspection_truncated`, `sieve_rejected`, `subjectpass_challenged`, `subjectpass_passed`, `tlsrpt_failed_sessions`, `tlsrpt_reports_ingested`, `vacation_sent`, `warmup_backoff`, `warmup_held`, `webhook_failed`, `webhook_sent`.

### `[audit]`

Keeping the audit events on disk. Server scope only.

| Key | Default | Meaning |
|---|---|---|
| `keep_days` | `0` | Days of events to keep under `<data_dir>/audit/`, up to 3650. `0` keeps nothing: the events are only log lines, and files left from an earlier setting are removed. |

```toml
[audit]
keep_days = 365
```

Each event of the `epistle::api::audit` log target is one line of JSON in
`<data_dir>/audit/<YYYY-MM-DD>.jsonl`, the UTC day. The folder is `0700` and
each file `0600`; a line is appended in one write, synced, and is at most 4 KiB
(a longer value is cut and ends in `[cut]`). A line that cannot be written is
warned about at most once a minute and does not fail the change. The hourly
sweep removes whole days past `keep_days`. A backup includes the folder, and
removing an account leaves its events. The running server
stores the changes made through the API, and an `epistle` command that changes
an account or an app password writes its line to the same files. Read the log with
[`GET /api/v1/audit`](api.md#audit-log) or `epistle audit list`. A change of
`keep_days` takes effect at the next restart. Releases without this section
refuse a configuration that has it, so remove it before going back to one.

### `[reports]`
Spam complaints from the providers' feedback loops. Yahoo, Microsoft and
Mail.ru send what their users mark as spam back to the sender as ARF reports
(RFC 5965: `multipart/report; report-type=feedback-report`) to an address you
enrol. The receiver is off until `fbl_mailbox` names that address, and the
server never picks one. The steps of each enrolment are in
[sender panels](operations/providers.md).

| Key | Default | Meaning |
|---|---|---|
| `fbl_mailbox` | absent | The hosted address the reports are sent to, for example `fbl@example.org`. It has to exist (an account or an alias) on a hosted domain. Absent turns the receiver off. |
| `fbl_senders` | `[]` | The providers whose reports are believed: the envelope address a loop sends from (`fbl@arf.example.net`) or a domain, which covers its subdomains. The addresses are the ones the provider's enrolment page gives; they are not guessed here. Empty trusts nobody. |
| `fbl_suppress` | `true` when `fbl_mailbox` is set | Add the complainant to the suppression list of the sending account. `false` only counts. |
| `fbl_max_per_hour` | `100` | The most complaints that can be suppressed for one sending account in an hour. A report over the cap is logged and changes nothing. |

```toml
[reports]
fbl_mailbox = "fbl@example.org"
fbl_senders = ["fbl@arf.example.net"]
```

`fbl_senders` refuses at load the domains of public mailbox providers
(`gmail.com`, `outlook.com`, `yahoo.com` and the like: anyone can hold an
address there) and a domain the server hosts. Enrol the address or domain the
provider's loop sends from, such as a subdomain of its own.

A report counts only when all of this holds, and otherwise changes nothing
(the message is still delivered to the mailbox):

- Its envelope sender is one of `fbl_senders` **and** this server proved it
  exactly, in the `Authentication-Results` it stamps itself: SPF passed for
  the exact domain of the envelope sender, or a DKIM signature passed whose
  `d=` is exactly that domain or exactly the enrolled domain. A sibling
  domain of the same organization, a login, or a `MAIL FROM` that merely
  matches does not count. Without a resolver (so no stamp) nothing is
  trusted.
- It is no larger than 256 KiB, is `multipart/report` with
  `report-type=feedback-report` at the top level, and has exactly one
  `message/feedback-report` part, read with the bounds of the DMARC and
  TLS-RPT parsers. A report that fails any of this is counted in
  `reports_dropped` and nothing of it is read.
- `Feedback-Type` is `abuse` and `Original-Rcpt-To` names the complainant,
  who has to be a `To` or `Cc` addressee of the quoted message. A provider
  that redacts the recipient, or a Bcc complaint, gives the server nothing to
  suppress. One report suppresses at most that one address.
- The quoted headers carry the `Feedback-ID` the server writes
  (`epistle:<class>:<domain>`, see [headers](headers.md#identification-headers))
  for a hosted domain, a `Message-ID` of that domain, a `DKIM-Signature` by
  that domain with one of the server's own selectors, and one `From` address
  that is an account of that domain. A report quotes headers and usually not
  the body, so that signature cannot be verified here: the authenticated
  provider vouches for the quote, and these checks refuse one that is not
  shaped like this server's mail. The server keeps no index of sent
  `Message-ID`s. The `Feedback-ID` holds no account, so the account is the one that
  owns the `From`. A `Feedback-ID` a client wrote itself, one for another
  domain or one that names a sender that is not an account here is ignored:
  the server does not claim a message it cannot show it sent.

The complainant is suppressed **for that account only**, so one customer's
complaint never costs another customer its mail, and the entry shows in the
account's list with the reason `spam complaint via <provider> (<class>)`. The
same report arriving twice is counted once, because the recipient is already
on the list. With `fbl_suppress = false` there is no list to tell a repeat
from a new report, so every trusted report is counted.

Each counted complaint adds to `mail_fbl_complaints_total` and to
`mail_fbl_complaints_by_sender_total{account,class}` in the Prometheus text,
and to the `fbl_complaints` counter of `[[alerts]]`. A rule on it is the
alert for a rising complaint rate: Yahoo and Microsoft watch for 0.3 %, so
choose the count per window that is that share of what the account sends.

```toml
[[alerts]]
name = "complaints"
metric = "fbl_complaints"
op = ">="
threshold = 5
window_secs = 3600
email = ["ops@example.org"]
cooldown_secs = 3600
```

The log carries the account, the class, the sending domain and the provider
of each complaint; the recipient, the subject and the body are not logged.

### `[smtp]`
What a refusal sent to a sender that has not authenticated tells it, and the
reference it carries. It changes the text of a refusal and nothing else: the
reply code, the enhanced status code and whether the refusal is permanent or
temporary are the same at every level.

| Key | Default | Meaning |
|---|---|---|
| `reject_detail` | `"standard"` | `"terse"`, `"standard"` or `"verbose"`; any other value is refused on load. See the table below. |
| `reject_reference` | `true` | Put a reference such as `(ref 7f3a9c0e4b2d4a1e8c5d6b7a90f12345)` at the end of a final refusal and in the log line of the same refusal. `false` leaves the text as it was and logs no such line. |
| `trusted_networks` | `[]` | CIDR blocks of the operator's own relays: a secondary MX, an internal gateway. See [trusted networks](#trusted-networks). |
| `mailbox_full` | `"temporary"` | `"temporary"` answers a full mailbox `452 4.2.2` and the sender retries until room is made, which is what RFC 3463 describes; `"permanent"` answers `552 5.2.2`, a bounce at once. The same answer at `RCPT TO`, at the end of DATA and when the store refuses the copy. When only some recipients of a message are full the others still receive it and the sender gets the failure report, whatever this says. |

The refusals the level applies to are the SPF, DMARC and blocklist refusals,
the per-client and per-sender limits (`inbound_rate_limit_per_ip_per_min`,
`inbound_rate_limit_per_sender_per_min`) and a greylist deferral. The examples
use `example.net` and `192.0.2.7`.

| Level | What the text says | Example for an SPF failure |
|---|---|---|
| `terse` | The least a stranger can learn: the enhanced code and a generic sentence that names no check, list, policy or limit. | `550 5.7.23 message refused` |
| `standard` | What epistle always answered. | `550 5.7.23 SPF validation failed for 192.0.2.7 as sender of example.net (result: fail)` |
| `verbose` | The standard text plus what to fix: how to make SPF or DMARC pass, which list to ask to delist the address, domain or link, the figure of a limit (`max 100/min`) and the time to retry at (`retry after 14:05 UTC`, in UTC, rounded up to the minute, because SMTP has no `Retry-After`). | `550 5.7.23 SPF validation failed for 192.0.2.7 as sender of example.net (result: fail); add 192.0.2.7 to the SPF record of example.net or send through a host it lists` |

A terse refusal keeps its class: a permanent refusal stays `5xx` and a
temporary one stays `4xx`, so a legitimate sender is never told to retry what
can never succeed. A blocklist zone is named by its public name only, at every
level; the key a zone can carry in a leading label is never in a reply.

The reference is a random version 4 UUID, written as 32 lowercase hexadecimal digits
and drawn for each refusal; the log line carries the same 32 digits. It is
not a counter and it is not derived from the server, the client or the
message, so it says nothing about any of them. It goes on a `5xx` answer to
`MAIL`, `RCPT` and `DATA`, and on any `4xx` or `5xx` after the message body
(the end of `DATA`, or `BDAT`). The log line (INFO, `refusing message`) carries
the same `reference`, the reply `code`, the client `ip` and the `reply` text,
so a sender that quotes it is found with one search. A server built without
the setting, as in a test, sends no reference.

```toml
[smtp]
reject_detail = "verbose"
reject_reference = true
trusted_networks = ["192.0.2.0/24", "2001:db8:25::/48"]
mailbox_full = "temporary"
```

#### Trusted networks

A secondary MX or an internal gateway delivers mail for other people's
domains from an address that no sender's SPF record lists, and from an
address the operator knows. Mail from a peer in `trusted_networks` skips the
checks that judge the connecting address: the DNS blocklist check of the
client address, greylisting, the first-time sender delay, and SPF, DKIM and
DMARC. It also keeps the per-IP connection cap off the peer, as before.

A message that fails DMARC is refused when the domain publishes `p=reject`,
and accepted and filed in the Junk folder when it publishes `p=quarantine`.
When the From names several domains, the policy of each is applied and the
strictest one among those that fail counts. A From whose domain cannot be read
gets `dmarc=permerror` and is filed in Junk, never refused. Of a From naming
more than ten domains the first ten are judged: a reject among them applies,
and otherwise it is filed the same way.
Outside the published `pct` sample, the next lower policy applies: reject
becomes quarantine, and quarantine becomes none (RFC 7489 section 6.6.4).
Quarantined mail is filed where the spam filter files its own: in `Junk`, in
the spam folder the account chose, or in the single spam folder when
`single_spam_folder` is on. It carries no `X-Spam-*` headers, because the spam
filter did not judge it, and it is not learned as spam. The server's rules and
the account's Sieve script, forwards and vacation reply do not run on it, so a
rule cannot move it back to the inbox and nothing is sent on its behalf; a
`message_received` webhook event still fires. The account's allow and deny
lists still apply.

What does not change, whatever the network: nothing the relay says is
believed (its `Authentication-Results` and other trust fields are stripped as
for any unauthenticated peer), and the message is never marked as verified,
so no allow list favours it. The sender deny lists, the blocklists of the
sender domain and of the links in the body, the virus scanner, the attachment
policy, the Bayesian thresholds, the size and recipient limits and the
inbound rate limits all apply. Account sessions are not affected: a peer
that authenticates is judged as it always was.

The floors are enforced when the file loads, and the error names the key: an
entry is a network with a prefix length (a bare address is a single host), an
IPv4 prefix is at least `/8`, an IPv6 prefix at least `/32`, no entry is
repeated and the list has at most 256 entries. `0.0.0.0/0` is never accepted.
It is a list of the operator's own relays, so a provider keeps it as short as
it can: a wide network means every host in it can send as anyone.

### `[forwarding]`

Where the mail an account sends on by itself may go, and how much of it. A
copy of this kind is a `forward` address of the account, a Sieve `redirect`
and a vacation reply (the Sieve action and the JMAP `VacationResponse`).

| Key | Default | Meaning |
|---|---|---|
| `policy` | `"any"` | `"any"` forwards to any address, as the server always did. `"hosted-only"` forwards only to an address in a domain this server hosts (a domain alias counts). `"none"` forwards nowhere: no `forward` address, no `redirect`, no vacation reply. |
| `account_per_min` | unset | The most copies one account may forward in a minute. Unset follows the account's submission limit: its domain's entry of `domain_submission_limits`, else `submission_rate_limit_per_min`; with neither there is no limit. At least 1: `0` is refused, because it would read as no limit. |
| `server_per_min` | unset | The most copies the whole server forwards in a minute, over every account. Unset sets none. |

A `[[antispam_scope]]` sets `forward_policy` and `forward_per_min` for a
tenant, a domain or an account (see [`[[antispam_scope]]`](#antispam_scope)).
The most specific scope in reach wins and may relax what a wider one set, so
a provider can forbid forwarding on its default plan and allow it on one
customer's domain; the script of the account cannot change it.

- A copy the policy refuses is not queued. A message whose only way out
  was the copy (a pure forward with `forward_keep_local = false`, or a
  `redirect`, which cancels the implicit keep) stays in the mailbox, so a
  refusal never loses mail. The log says so once an hour per account.
- The limits count a copy as one unit per address, like a submission counts
  a recipient, and take a whole batch or none of it: a script that
  redirects to three addresses with two units left sends none of them, and
  keeps the message. The account window and the server window are fixed
  windows of a minute. A refused batch charges the side that refused it
  nothing.
- A vacation reply goes to the sender of the message, so under
  `hosted-only` only a sender in a hosted domain is answered, and each reply
  is one unit. The reply markers are still written, so the same sender is
  not answered again during the reply period.
- A Sieve `reject` is reported to its sender under the same policy and limits,
  and only when that sender is verified: SPF or DKIM passed for it, or it
  logged in. For any other sender nothing is sent, and the message is kept
  in `Junk` with a line in the log.
- The limits are counted in memory, one count per process, and start over
  with it.
- These stay fixed whatever the settings: a bounce (null sender) is never
  forwarded, a message that names an address already in `Delivered-To` is
  refused as a loop (`554 5.4.6` to the sender), a message that has crossed
  more than 25 `Received` hops is not forwarded by `forward` or by `redirect`,
  and every copy leaves with SRS and an ARC seal when those are configured.

```toml
[forwarding]
policy = "hosted-only"
account_per_min = 30
server_per_min = 600

[[antispam_scope]]
domain = "example.org"          # a customer allowed to forward anywhere
forward_policy = "any"
forward_per_min = 10
```

Not done yet: an admin Sieve script that runs before or after the user's, a
server rule that rejects, tags or forwards, and the CLI and API to manage
either. They need a decision on where the script lives and what the user may
see of it, and are tracked in the issue.

### `[wkd]`

The public keys of end-to-end encryption, and Web Key Directory, by which a
mail client finds the OpenPGP key of an address. The server encrypts and signs
nothing and never holds a private key.

| Key | Default | What it does |
|---|---|---|
| `enabled` | `false` | Publish the OpenPGP keys of the accounts through Web Key Directory. |
| `domains` | every hosted domain | The hosted domains they are published for. |

```toml
[wkd]
enabled = true
domains = ["example.org"]
```

**The keys.** The operator adds them with
[`epistle account keys`](cli.md#public-keys). They are kept whether or not
`[wkd]` is on. A key is an OpenPGP certificate (armored or binary) or an S/MIME
certificate (PEM or DER); it has to name an address of the account, in a user
identifier for OpenPGP, and in a `rfc822Name` or the subject for S/MIME. S/MIME
keys are stored and listed, not published. An account holds at most 8 keys, a
key at most 64 KiB and 16 addresses, and an OpenPGP certificate at most 256
packets. A file with private material is refused.

**Nothing is verified cryptographically.** The server reads enough to tell that
the file is one certificate, which addresses it names and its fingerprint. It
checks no signature, expiry or revocation: the client that fetches a key does.
The certificate is published as it was added, its other user identifiers
included.

**Discovery.** Key discovery is HTTPS only. With `[wkd]` on, the `autoconfigs`
listener (not the plain `autoconfig` one, which serves no key) answers both
forms of Web Key Directory:
`https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/hu/<hash>` and
`https://<domain>/.well-known/openpgpkey/hu/<hash>`, with the matching `policy`
files. An address without a key and an address that does not exist get the same
answer. An added key shows within 30 seconds; a removed one can be served for up
to 60 seconds plus the time of one scan of the accounts. A key is published for
an address only while that address delivers to the account. Clients lower only
the ASCII letters of a local part before they hash it, so a local part with
capital letters outside ASCII is not found by them.

With `[acme]`, list `<domain>` itself in `[acme] domains`, point it at this
server, and do not publish `openpgpkey.<domain>`: clients use the direct form
only when that name does not resolve. With a certificate supplied otherwise
that covers `openpgpkey.<domain>`, publish it as a CNAME to the mail hostname.

### `[own_ip_blocklist]`
A periodic check of the server's own `public_ipv4` and `public_ipv6` against
DNS blocklist zones, so a listing is found before the big providers start
answering `550 5.7.1`. It is on by default, it only warns, and nothing about
how mail is sent changes. A lookup that fails or times out leaves the address
`UNKNOWN`; it is never treated as clean. IPv6 is looked up in the
nibble-reversed form. Nothing runs when neither public address is set.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Turns the check off with `false`. |
| `zones` | `[]` | Zones to query. Empty uses `dnsbl_zones`. No zone is built in: a zone that needs a paid key or limits queries stays out until you add it. At most 16, each a fully qualified DNS name. |
| `period_secs` | `3600` | Seconds between checks, at least `300`; a smaller value is refused on load. Each check sends one query per zone and address, each bounded to 10 seconds. |

The result is kept in `<data_dir>/own-ip-blocklist.json`, so a restart does
not announce a listing again. A new listing is logged as a warning, shown by
`epistle status` in the `dns` area (the zone, and the provider's delisting
page when the zone is Spamhaus or Barracuda; other zones carry no link), and
counted in `own_ip_blocklisted`. An address is announced once per listing:
only after it was seen clean and is listed again is it announced anew. To be
told, add a rule such as:

```toml
[[alerts]]
name = "own-ip-listed"
metric = "own_ip_blocklisted"
op = ">="
threshold = 1
window_secs = 300
webhook = true
email = ["ops@example.org"]
cooldown_secs = 3600
```

The webhook event is `own_ip_blocklisted` (address, zone and, when known,
`delist_url`); the email lists the same.

A zone can carry a secret in its name (Spamhaus DQS is queried as
`<key>.zen.dq.spamhaus.net`), so nothing that can leave the host prints it:
`epistle status` (text and JSON), the webhook's `zone` field, the alert email
and the refusal text of an inbound message name the list by its last two
labels (`spamhaus.net`), or `a DNS blocklist` when the zone has no such
suffix. The full zone stays in the server log.

### `[dnsbl_health]`
A periodic test of every configured DNS blocklist (`dnsbl_zones`,
`dnsbl_domain_zones`, `dnsbl_url_zones` and the zones of `[own_ip_blocklist]`),
so a list that was shut down does not refuse all mail or silently screen
nothing. It is on by default, pausing included, and it runs at start and every
`period_secs`, with the test entries of RFC 5782 section 5: an address list
must list `127.0.0.2` and not `127.0.0.1`; a domain or URL list must list the
name `test` and not `invalid`. Each zone the probe pauses adds one to `mail_dnsbl_zone_paused_total`.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `false` turns the probe off, and no zone is paused. |
| `pause` | `true` | `false` only reports: every zone stays queried. |
| `period_secs` | `3600` | Seconds between probes, at least `300`; a smaller value is refused on load. |
| `skip_zones` | `[]` | Zones left out of the probe, for a list that does not publish the test entries (`epistle antispam dnsbl test` shows it). At most 64. |

| State | Meaning | Pauses |
|---|---|---|
| `ok` | both entries answer as they must | |
| `lists_everything` | the entry no list may publish is listed | at once |
| `not_listing` | the entry every list publishes is not listed | after 3 probes in a row |
| `refused` | the list answers with its error range (`127.255.255.0/24`) | after 3 probes in a row |
| `unreachable` | a timeout or a failed lookup | never |

A paused zone is not queried by the screens, so it refuses nothing and teaches
the classifier nothing, and it comes back after 2 good probes in a row. The
check of the server's own address skips it too and reports the address as
`UNKNOWN`. When every probed zone is `not_listing`, `refused` or `unreachable`
in the same round, the resolver is the likely cause and no zone is paused for
that round, and the count of failed probes in a row starts again. This holds for a single probed zone too, so the only configured list
is paused only when it lists everything.

The state is kept in `<data_dir>/dnsbl-health.json`, so a restart keeps a
paused zone paused. `epistle status` shows a zone that fails in the `antispam`
area (`epistle check antispam --json` and `GET /api/v1/health/antispam` carry
the same), each pause is counted in `dnsbl_zone_paused`, which `[[alerts]]`
can watch, and the webhook gets `dnsbl_zone_paused` (`zone`, `list` which is
`ip` or `name`, `state`) and `dnsbl_zone_resumed` (`zone`, `list`). As with
`[own_ip_blocklist]`, all of these name a list by its public label; the full
zone is only in the server log.

### `[clock_external]`

Read-only external-clock probe `epistle status` and `epistle check clock`
run when the area is reached. Three independent sources, diagnostic
median, warn/fail thresholds. The probe runs once per `status` call and
never writes the host clock; it is a probe for the operator, not a
discipliner. A host with no route to the sources can switch it off with
`enabled = false`: the area then says the probe is switched off, at `ok`,
and makes no network call.

```toml
[clock_external]
enabled = true      # false turns the probe off entirely
warn_seconds = 1.0   # an offset at or above this reading is a Warn
fail_seconds = 5.0   # an offset at or above this reading is a Fail
sources = [
  { host = "nts.netnod.se",    kind = "nts" },
  { host = "nts.time.nl",      kind = "nts" },
  { host = "ptbtime2.ptb.de",  kind = "nts" },
]
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `true` | Run the probe. `false` switches it off: `epistle status` reports the switch at `ok` and queries nothing. The rest of the block is still validated, so a disabled probe cannot hide a broken file. |
| `warn_seconds` | float | `1.0` | Inclusive warn threshold (seconds). Below it all valid offsets are `Ok`; at or above it and below `fail_seconds` the largest absolute offset is `Warn`; at or above `fail_seconds` it is `Fail`. Must be positive, finite, and strictly less than `fail_seconds`. |
| `fail_seconds` | float | `5.0` | Inclusive fail threshold (seconds). See `warn_seconds`. |
| `allow_private_networks` | bool | `false` | Permit private, loopback and link-local destinations for internal deployments, including NTS-KE referrals. It grants nothing over ports. |
| `allowed_ports` | array | `[]` | Ports the probe may dial besides the standard one for the protocol (TCP 4460 for NTS-KE, UDP 123 for NTP), for a peer that answers elsewhere. The NTP port 4123 that `nts.netnod.se` publishes in its key exchange is accepted without being listed when a key exchange names it, and no other port is; a source configured with `port = 4123` still needs it listed here. Each entry is a port number; none may be `0` and none may repeat. |
| `sources` | array | the example above | Three entries, no duplicate hosts, at least one of them `nts`. Each is `{ host, kind, [port] }` where `kind` is `nts` (port 4460 by default) or `ntp` (port 123 by default); `port` overrides the default when set and has to be the standard port for the protocol or one listed in `allowed_ports`. Hostnames must be ASCII, not empty, and shorter than 253 octets. |

Validation rules `Config::validate` enforces: exactly three sources; at
least one NTS source; no duplicate hosts (case-insensitive); no empty
hosts; no non-ASCII hosts; no whitespace or control characters in hosts;
no `0` and no repeated entry in `allowed_ports`. The split between `nts`
and `ntp` is otherwise the operator's. A `[clock_external]` that fails
these checks refuses to load.

The probe bounds: each source gets a `2 s` per-source deadline
(`SOURCE_DEADLINE`) covering the whole probe, dial, TLS handshake,
key exchange and authenticated exchange included rather than each of
those separately; the whole run gets a `2.1 s` cap (`RUN_DEADLINE`).
A hung server is reported, never retried.

DNS uses asynchronous resolution with a separate 500 ms cap inside the
source deadline. Both A and AAAA results are checked before connecting;
if any returned address is forbidden, the whole answer is rejected. The
probe connects to the selected validated address without resolving again.
By default, sources and NTS-KE Server/Port referrals must use
global unicast addresses, excluding shared, documentation, benchmarking,
reserved, loopback, private and link-local networks,
and standard ports (TCP 4460 for NTS-KE, UDP 123 for NTP, plus UDP 4123 when an
NTS-KE answer names it). The NTP port comes from the NTS-KE server's
own answer, so a hostile server could name any port; the probe therefore accepts
only 4123, the one a default operator publishes, and never an arbitrary
unprivileged port such as 5432 or 6379.
`allow_private_networks = true` is for deployments that dial internal
servers, and `allowed_ports` is for a public peer that answers somewhere
other than its standard port: neither one turns the other on. Even with
`allow_private_networks = true`, multicast, unspecified and limited
broadcast addresses are rejected. IPv4-mapped, IPv4-compatible, NAT64
(`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses are classified using their
embedded IPv4 address, and a transition address is refused on its own even
when that payload is global, so the clock refuses exactly what a
`public_ipv6` value is refused for. The NAT64 prefix your operator uses is not
known to the probe, so a NAT64 address under a prefix other than
`64:ff9b::/96` is read as a plain IPv6 address and the IPv4 it carries is not
classified. IPv6 zone identifiers such as `fe80::1%eth0` or `fe80::1%1`
are not supported and are rejected with a configuration error, even with
the opt-in, so the destination has to be one that needs no zone. Directed
broadcast addresses cannot be identified without the destination
network's prefix; blocking those networks is the job of the routing and
egress policy of the network.

The verdict currently uses the largest absolute offset among all valid
readings. The median and `smear_excluded` are diagnostic values only: an
outlier or a reading identified by the smear diagnostic can still cause
`Warn` or `Fail`.
They do not currently protect the verdict from a single incorrect peer.
With one or two valid readings, a healthy offset still gives `Warn`; any
valid offset at or above the fail threshold gives `Fail`. No valid readings
gives `Fail`. The area also retains individual source and smear warnings.

NTP eras are unfolded relative to the local wall clock. This handles the
2036 rollover while the local clock is within 68 years of the remote time;
it cannot establish an era independently of a severely incorrect host clock.

The shipped sources are `nts:nts.netnod.se`, `nts:nts.time.nl` and
`nts:ptbtime2.ptb.de`: Netnod (Sweden), SIDN Labs (Netherlands) and the
Physikalisch-Technische Bundesanstalt (Germany), three independent
operators, every offset authenticated. The diagnostic median is
insensitive to one drifting source, subject to the verdict limitation
above. A whole NTS exchange costs a dial, a TLS handshake, the key exchange and
the authenticated poll, so on a slow link it can come close to the `2 s`
per-source budget, which is a constant in the binary, not a key here. A miss is
reported as a timeout, the run loses its diagnostic median, and the area gives
at least `Warn`; no valid readings or a valid offset at the fail threshold
gives `Fail`. Check the three from the host that will run `epistle status`,
because a network can answer one operator and not another.

`time.cloudflare.com` and `time.google.com` are not in the list.
`time.google.com` publishes no NTS-KE endpoint, so it can only be a plain NTPv4
source (`kind = "ntp"`); `time.cloudflare.com` can be used as `kind = "ntp"`, or
as `kind = "nts"` on a network where its authenticated exchange answers.

Replace any of the shipped sources when the chosen peers change; keep one
provider per autonomous system, and set `kind` per source to what that source
actually answers.

Two notes an operator should have. The area renders one line saying how
many of the sources were authenticated over NTS and names them, so a run
with a plain source among them does not read as equally trusted offsets.
And the leap-second smear check compares one plain reading against two
authenticated readings that agree within 100 ms, so on the shipped list,
which has no plain source, it stays dormant; it can fire when an operator
replaces one `nts` source with a plain `ntp` one.

The defaults are `warn_seconds = 1` and `fail_seconds = 5`; `Config::validate`
enforces that the warn threshold is strictly below the fail threshold.

### `[boot]`
Which drop-ins `epistle` writes for the stack's boot unit. Both default to on
and neither changes what the unit runs: a reboot still only starts the
containers that exist. See [Boot drop-ins](cli.md#boot-drop-ins).

| Key | Default | Meaning |
|---|---|---|
| `restart_on_failure` | `true` | The user drop-in that retries `podup-epistle.service` every 30 seconds when its start fails, without giving up. Needs systemd 244. `false` removes it. |
| `order_after_network` | `true` | The system drop-in that starts the account's user manager after `network-online.target` and `systemd-sysctl.service`. Needs root, so `sudo epistle` writes it. `false` removes it. |

### `[privileges]`
Drop OS privileges after binding ports (run the daemon unprivileged).

| Key | Meaning |
|---|---|
| `user` | Unprivileged user to switch to (must exist). |
| `group` | Optional; defaults to the user's primary group. |

At start the server hands `user` the files and folders of its own that an
earlier run left to root under `data_dir`, so nothing needs doing for those.

It does not hand over mail. If mail under `data_dir` belongs to another user,
for instance after running without `[privileges]` or restoring a copy as root,
the start stops instead of running unable to read it, and changes nothing. Stop
the service, run this with the configured user, group and folder, and start
again:

```sh
chown -R user:group <data_dir>
```

`data_dir` may be a link that you made; the start also stops if the service user
could change that link. Links inside `data_dir` are not followed: each one is
logged and left as it is. A `spool` moved to another disk by a link does not
start: mount that disk on `<data_dir>/spool` instead, and give it to the service
user (`chown -R user:group <data_dir>/spool`). A new mount belongs to root, and
the start stops until you do.

### `[storage]`
Optional at-rest encryption of stored message files and retention of expunged
messages. Defaults to off for encryption (relying on full-disk encryption) and
off for retention (current behaviour: an expunge deletes the on-disk files
immediately). When encryption is on, `.eml` bodies, the outbound spool and
JMAP blobs are encrypted with ChaCha20-Poly1305; reads decrypt transparently.
The key must be sourced off the data disk. With `encrypt_at_rest = true` and
no usable key the server refuses to start (fail closed). See the security
guide's "Data at rest".

| Key | Meaning |
|---|---|
| `encrypt_at_rest` | Encrypt new message writes at rest (default `false`). Also encrypts the TOTP secrets in `accounts.toml`. |
| `encryption_key_env` | Name of an env var holding the base64 32-byte key. |
| `encryption_key_file` | Path to a file holding the base64 32-byte key (ideally outside `data_dir`); takes precedence over `encryption_key_env`. |
| `tenant_keys` | Seal each account's new mail and JMAP blobs with the key of its `[[tenant]]` when every address of the account is in that one tenant and the tenant has an `encryption_key_file` (default `false`). Needs `encrypt_at_rest = true` and filesystem blobs. Rejected with `backend = "s3"` until a backend-aware migration exists. Mail already stored keeps its key until `epistle storage tenant-keys migrate`. See the security guide's "Keys per tenant". |
| `retired_key_files` | Previous server keys, each a `0600` file, kept only to read what they sealed while `epistle storage tenant-keys migrate` moves it under the current key. Nothing is written with them, and one equal to the current key is refused. Before removing one, run `epistle secret seal --all` and keep the key while it warns that a secret is still sealed under it. |
| `deleted_retention_days` | Days to keep expunged messages in `<account>/.archive/` before the hourly sweeper removes them (default `0`). Setting this to a positive value moves expunged messages into the archive instead of deleting them; restore with `epistle archive restore` or `POST /api/v1/accounts/{name}/archive/{id}/restore`. Archived messages count toward the account's quota, so under retention a POP3 `DELE` or a JMAP `Email/set` destroy frees its quota only when the purge removes the archived copy; a POP3 `DELE` keeps the mail for the window, as an IMAP EXPUNGE does. The removals that archive under retention are an IMAP `EXPUNGE`, `UID EXPUNGE` and `CLOSE`, the `[storage.cleanup]` rules, a POP3 `DELE` (committed at `QUIT`), a JMAP `Email/set` destroy, an IMAP `DELETE` of a folder, and a JMAP `Mailbox/set` destroy with `onDestroyRemoveEmails`. A folder's messages are archived in steps of 500, and the folder goes once it is empty. When a message cannot be archived it stays where it is and the client is told the removal failed (IMAP `NO`, JMAP `notDestroyed`, POP3 `-ERR`); after a POP3 `-ERR` at `QUIT` the connection closes, and the messages not removed stay for the next session. A JMAP `Mailbox/set` destroy whose folder cannot be archived answers `serverFail` (a folder that does not exist keeps `notFound`). A second removal finishes the work. An account's removal takes its archive too. A message that a MOVE, a JMAP move or a REPLACE (RFC 8508) takes away is not archived, even when a REPLACE brings other bytes: the copy in the target, or the replacement, holds the mail. A version before this one archived the source of a MOVE and of a REPLACE, and left `<id>.modseq` files in `new/` after an expunge. Those archived copies stay in `.archive/` and count toward the quota until the purge, and `epistle archive restore` returns a second copy of mail still in its target; the stray `.modseq` files are not removed. The purge runs only on a clock the server's time reference believes. |
| `delivery_log_days` | Days to keep one line of per-recipient delivery state under `<data_dir>/deliverylog/YYYY-MM-DD.jsonl` (default `30`; `0` turns the log off). The log is metadata only; the hourly sweep removes files older than this window. Records cover delivered, deferred (one per recipient per message for each distinct reply, at most eight: a retry deferred for the same reason as the one before adds no record), failed, suppressed and canceled outcomes, each with the number of the attempt it came from, never the subject or body, and never a message body. Read with `epistle delivery list` or `GET /api/v1/deliveries`. |
| _DMARC / TLS-RPT report retention_ | The constant `reports::RETENTION_DAYS` (90 days) controls how long ingested reports live under `data_dir/reports/{dmarc,tlsrpt}/YYYYMMDD/` before the hourly sweeper removes them. The retention ceiling is hard-coded: `epistle reports --days N` cannot read past it. The same sweep covers `data_dir/reports/tlsrpt-outbound/`, the TLS sessions of our own deliveries kept for the TLS-RPT reports we send (see `[queue] tlsrpt_reports`); a day there is normally deleted once its reports went out. |

Generate a key with `epistle storage-keygen` (prints a fresh base64 32-byte key
to stdout; place it in the env var or key file). Mirrors `epistle dkim-keygen`.

The outbound spool's envelope (sender, recipients, per-recipient state) is
sealed with the same key under the message id as associated data, so an
envelope cannot be swapped onto another message. Spool files and directories
are pinned to `0600`/`0700`. See [`storage.md`](storage.md) for the on-disk
format and the migration path.

### `[storage.folders]`
The roles of an account's special folders (Junk, Trash, Sent, Drafts,
Archive) and the names they get. Everything here is optional; with the table
absent a new account gets `Rejects`, `Sent`, `Drafts`, `Trash` and `Archive`
as it always did.

An account keeps its own record of which folder holds which role, in
`<account>/.roles`, and that record wins over the name: a folder the account
renamed or created under another name keeps its role in IMAP `LIST`
(`\Junk`, `\Sent`, ...), in what moving mail teaches the spam filter, and in
where the copy of sent mail is stored. A role the account recorded nothing
for is still decided by the well-known English name, so an account with no
record behaves exactly as before. Renaming a folder with a recorded role
moves the record, and deleting it drops the record, so a delivery never
creates the folder again.

| Key | Meaning |
|---|---|
| `single_spam_folder` | Default `false`: the attachment policy, the scanner hook, domain reputation and the LLM deliver to `Rejects`, and the Bayes verdict and `rule.junk` to `Junk`, both advertised as `\Junk`. `true` sends all of them to the one folder with the `\Junk` role (`Junk`, or the folder the operator or the account named) and `Rejects` is not created for new accounts. A folder already holding mail stays as it is. |
| `names.junk`, `names.trash`, `names.sent`, `names.drafts`, `names.archive` | The name a new account gets for that role, for every account of the server. A role left out keeps the English default. |
| `tenants.<tenant>` | A table with the same five keys, for the accounts of one `[[tenant]]`, by its `name`. Narrower than the server. |
| `domains."<domain>"` | A table with the same five keys, for the accounts of one domain. Narrower than the tenant's. |

A name that differs from the English one is created only when the account has
no folder with that role yet, and is recorded for the account, so turning a
language on never adds a second `Sent` next to the one an account already
has. Each name is a folder name in UTF-8, at most 16 levels deep, never `INBOX`
and without control characters; an invalid one stops the start.

```toml
[storage.folders]
single_spam_folder = true

[storage.folders.names]
trash = "Trash"

[storage.folders.domains."example.org"]
junk = "Correo no deseado"
trash = "Papelera"
sent = "Enviados"
drafts = "Borradores"
archive = "Archivo"
```

### `[storage.cleanup]`
Automatic removal of old mail from Trash, Junk, Rejects and any folder by
name. Nothing is removed unless this table is present: without it, and with a
table that has no rule, the behaviour is the one before it existed.

The hourly run visits the accounts in order and removes at most `max_per_run`
messages in all. A run that reaches the cap remembers the account it stopped
in (`<data_dir>/cleanup-cursor`) and the next run starts there, so a large
backlog is worked off over several hours instead of in one burst. A message
leaves the way an IMAP `EXPUNGE` removes it: when `[storage]
deleted_retention_days` is above `0` it goes to the archive and can be
restored, and the QRESYNC log and the JMAP change journal record it.

A message is due when it has been in its folder for the retention. That is the
later of its INTERNALDATE and the change time of its file, so mail that was
moved into Trash today does not go on the next run because it arrived two years
ago: a COPY or MOVE keeps the INTERNALDATE, and the file's change time is the
file system's, which no client can set back. The run acts only on a clock the
server's time reference believes (see [Evidence](evidence.md)); on one it does
not, it removes nothing and logs that once. The log carries counts only.

| Key | Meaning |
|---|---|
| `max_per_run` | Most messages one hourly run removes, all accounts together, at least 1. Default `1000`. |
| `[[storage.cleanup.rule]]` | One retention rule, below. |

| Rule key | Meaning |
|---|---|
| `scope` | `server`, `tenant`, `domain` or `account`. The narrower scope wins: account, then domain, then tenant, then server. |
| `name` | The tenant (its `[[tenant]]` `name`), the domain or the account the rule covers. Absent for `server`, required for the others. A tenant or domain must be declared; an invalid one stops the start. |
| `folder` | `trash`, `junk` or `rejects`, or the name of any other folder. `trash` and `junk` match the folder with that role (the one the account recorded, else the one the English name gives), `rejects` the folder of that name, and a folder name matches that folder; within a scope the folder name beats the role. `junk` covers `Junk` and `Rejects` unless a `rejects` rule says otherwise. |
| `days` | Days a message stays, from `0` to `36500`. `0` keeps it for ever, and beats a longer rule of a wider scope. |

An account can ask for a shorter retention of its own (`<account>/.cleanup`,
`folder<TAB>days`, read by the cleanup). It can shorten what the operator set
and never lengthen it; where the operator set `0` or no rule it sets no cap,
so the account's value applies. Setting that file from the CLI, the API and the
panel is not available yet. `epistle storage cleanup` lists what would be
removed and removes nothing.

```toml
[storage.cleanup]
max_per_run = 500

[[storage.cleanup.rule]]
scope = "server"
folder = "trash"
days = 30

[[storage.cleanup.rule]]
scope = "domain"
name = "example.org"
folder = "rejects"
days = 7

[[storage.cleanup.rule]]
scope = "account"
name = "keeper@example.org"
folder = "trash"
days = 0
```

### `[storage.blobs]`
Where uploaded JMAP blobs (`POST /jmap/upload/{account}`) live. Absent (or
`backend = "fs"`) keeps the historical default of `<data_dir>/blobs/`,
sharded two levels by the **last** four characters of the blob id, with a
partition per account (`blobs/accounts/<account>/ab/cd/<id>`) and a fallback
to the shared and flat layouts for blobs written by older versions. Setting
`backend = "s3"` redirects uploads to an S3-compatible bucket; the
download handler and the `.owner` / `.type` sidecars follow the same path.

S3 supports server-key-only writes. `[storage] tenant_keys = true` with S3 is
rejected during configuration loading and crypto construction: remote tenant
objects have no supported rotation or rollback path yet. The tenant-key
migration command refuses S3 entirely, including `--rollback` and `--dry-run`,
so a local file pass cannot certify remote data. Keep all keys needed by any
existing S3 ciphertext and do not downgrade until a backend-aware migration is
available. See [Keys per tenant](security.md#keys-per-tenant).

| Key | Meaning |
|---|---|
| `backend` | Either `"fs"` (default; same as omitting the section) or `"s3"`. |
| `endpoint` | S3 endpoint URL (`https://s3.us-east-1.amazonaws.com`, or a compatible service like MinIO at `http://minio.local:9000`). Required when `backend = "s3"`. |
| `bucket` | Bucket name. Object keys are the raw blob id (`<uuid>` for the payload and `<uuid>.type` / `<uuid>.owner` for the sidecars). The bucket is named in the request path, and the `Host` is the endpoint's. An object an older release stored under a key that starts with the bucket name is still read and deleted. Because of it, a read that finds nothing under the current key, and each delete, sends one more request for the older key, also on a bucket that holds no such object. |
| `region` | AWS region used for SigV4 signing (e.g. `us-east-1`). Setting it wrong returns `SignatureDoesNotMatch` from the server. |
| `access_key_id` | Public access key id. Not a secret, so it lives in the config file. |
| `secret_access_key_env` | Name of an env var holding the secret access key. The secret never appears in the config file. |
| `secret_access_key_file` | Path to a `0600` file holding the secret access key. Takes precedence over `secret_access_key_env` when both are set. |

Example S3 block:

```toml
[storage.blobs]
backend = "s3"
endpoint = "https://s3.us-east-1.amazonaws.com"
bucket = "mail-blobs"
region = "us-east-1"
access_key_id = "AKIA-EXAMPLE"
secret_access_key_env = "EPISTLE_S3_SECRET"
```

The S3 backend speaks the four verbs S3 exposes — `PutObject`, `GetObject`,
`DeleteObject`, `ListObjectsV2` — over HTTPS with SigV4 signed by hand (no
SDK dependency; the AWS SDK tree would be heavier than the four HTTP
calls). A bucket that returns 401 or 403 surfaces as
`BlobError::Auth`, never as "object not found", so an operator chasing
wrong credentials is not led to chase a phantom missing blob. When
`backend = "s3"` is set, no blob is written to the local filesystem. Blobs left
on disk from before the switch keep counting against the quota.

#### Quota and expiry with S3

The quota of an account, and the storage cap of a tenant, count what the account
holds in the bucket from a ledger kept at
`<data_dir>/blobs/accounts/<account>/remote-usage.json`. Only accounts with such
a limit have one, and with no limit the bucket is never listed: the ledger of an
account whose limit was lifted is removed. A stored blob is added to the ledger. The listing of the account's prefix sets it again: at the
start of the server, once a day after it, at the first upload of an account that
has none, and on `epistle verify`, which lists the accounts that have one.

- While the first listing of an account has not ended, its upload waits up to
  five seconds and is then answered `503` (`serverUnavailable`); the listing goes
  on. A JMAP `Email/set` or `Email/copy` create of an account with a quota waits
  the same way and then answers `serverUnavailable` for each message.
- A listing that fails leaves the ledger as it was. After a failed first listing,
  requests are refused for five minutes without starting another; the hourly
  pass of the server tries it too.
- A write to the bucket goes on when the client disconnects, and is counted. When
  a write fails, the server removes what may have reached the bucket. If that
  removal fails too, the bytes stay counted, for the account and for its tenant,
  until the next listing: up to a day.
- The daily listing also deletes the blobs written more than 24 hours earlier,
  with their sidecars, as the sweep of the local folders does. A blob therefore
  lives between 24 and 48 hours. An account with no limit is not listed, and its
  blobs are left to the lifecycle rules of the bucket.
- The listing covers the partition of the account (and the key an older release
  stored it under). Objects in the shared pool at the root of the bucket are not
  counted and do not expire.
- The credentials need `s3:ListBucket` as well as the object verbs.

### `[otel]`
Ignored. epistle exported traces over OTLP/HTTP through this section up to 0.18.1, and no longer does. A configuration that still has the section loads, and `serve` warns that it does nothing; remove the section to silence the warning.

The keys are still checked when the section is present: `endpoint` is required, `service_name` is optional, and any other key is refused.

### `[dns]`
DNS provider for record automation (DKIM rotation, MTA-STS, TLS-RPT,
TLSA-on-cert-rotate, …). Records published through a provider are
**re-published on every change** — when this section is configured, epistle
stops asking the operator to add records by hand. Absent or unmatched
`provider` → manual mode (records printed for the operator to add).

| `provider` value | Notes |
|---|---|
| `bunny` | Bunny.net account access key; `AccessKey` header; `?search=` resolves the zone id; see limitations below. |
| `cloudflare` | API token; bearer auth; supports TLSA via structured data. |
| `desec` | deSEC API token; rrset-style bulk PUT; supports TLSA. |
| `digitalocean` | Personal access token; bearer auth; v2 REST API; see specifics below. |
| `gcloud` | Google Cloud DNS service-account JSON; RS256 JWT bearer; supports TLSA. |
| `dnsimple` | DNSimple API token + account id; bearer auth; record-id granularity. |
| `godaddy` | GoDaddy API key + secret; `sso-key` header; v1 REST API; production API access gated by account eligibility; see specifics below. |
| `namecheap` | Username + API key in `token`, plus `client_ip`; XML API; **SRV and TLSA not supported**; see limitations below. |
| `ovh` | Application key + secret + consumer key; signed with `$1$`+SHA1; see specifics below. |
| `porkbun` | Porkbun API key + secret; v3 JSON API; credentials in the request body, not a header; see specifics below. |
| `route53` | AWS access key + secret + hosted zone id; signed with SigV4. |
| `rfc2136` | TSIG-authenticated DNS UPDATE to a local nameserver (`host:port`); A/AAAA/TXT/CNAME/TLSA. |
| `spaceship` | API key + secret; `X-API-Key`/`X-API-Secret` headers; see specifics below. |
| `manual` | Always available; no credentials. |

Common keys (every provider):

| Key | Meaning |
|---|---|
| `provider` | One of `bunny`, `cloudflare`, `desec`, `digitalocean`, `dnsimple`, `gcloud`, `godaddy`, `namecheap`, `ovh`, `porkbun`, `route53`, `rfc2136`, `spaceship`, `manual`. |
| `zone` | The DNS zone the token is scoped to (least privilege). |
| `token` | Inline API token — discouraged, prefer `token_file` or `token_env`. |
| `token_env` | Name of an env var holding the API token. |
| `token_file` | Path to a `0600` file holding the API token. |

#### `[dns]`: several zones, one credential each

A server that hosts domains in more than one zone, or in zones at different
providers, writes one `[[dns]]` table per zone instead of a single `[dns]`
table. Each table has its own `provider`, its own `zone` and its own
credential, and the providers may differ:

```toml
[[dns]]
provider   = "cloudflare"
zone       = "example.org"
token_file = "/etc/epistle/secrets/dns_provider_token"

[[dns]]
provider   = "desec"
zone       = "client.example"
token_file = "/etc/epistle/secrets/dns_provider_token_client_example"
```

A record is written with the credential of the zone that holds its name: the
table whose `zone` is the longest one containing the name (`mail.eu.example.org`
goes to a `eu.example.org` table before an `example.org` one). It is never
written with another table's credential, so a token that leaks can change
only the zone it was issued for. DKIM rotation, the TLSA refresh, the ACME
`dns-01` challenge and `epistle dns lockdown` all use this lookup.

- A name that no table contains is handled as manual for that name only: the
  records are printed for you to add, and the other zones keep publishing.
- A table whose credential cannot be read (a missing file, an empty variable)
  still owns its zone and writes nothing there. Its names are not handed to the
  table of a parent zone.
- Two tables for the same zone are refused at start. With `[[dns]]` every
  `zone` must be a plain domain name.
- With `challenge = "dns-01"`, every `[acme]` domain must fall in a zone whose
  table is not `manual`; the start is refused otherwise.
- A single `[dns]` table keeps working exactly as before, including serving
  every name with its one credential. A `[[dns]]` list is always scoped to the
  zones it names, even with one table, and takes the checks above. Adding a
  second table to the file narrows the first to its own zone.
- DKIM rotation publishes a signing domain through the table of its own zone,
  so a domain in a `manual` zone, or in one whose credential cannot be read,
  holds the rotation back like a domain outside every zone (the server logs
  which). With the certificates container on the credential is in that
  container, so a table whose credential cannot be read *here* publishes
  anyway, through the hand-off; only a `manual` table still holds the
  rotation back.
- `epistle init` run again keeps a `[[dns]]` list, mounts and forwards the
  credential of each table in the generated compose file, and warns that it
  ignored its own `dns` answers.
- Keep one token file per zone and give each token only the permission to edit
  that zone. `epistle dns provider check` and `test` report every table.

#### `[dns]` — DigitalOcean specifics

```toml
[dns]
provider = "digitalocean"
zone = "example.org"
token = "your_personal_access_token"     # or token_file / token_env
```

- Generate the token at <https://cloud.digitalocean.com/account/api/tokens>
  with **Write** scope and a single domain. DigitalOcean tokens are not
  zone-scoped at the API level, so the zone restriction is enforced by
  epistle (records outside `zone` are rejected before any call).
- **API URL:** production is `https://api.digitalocean.com`. The provider's
  `with_base` constructor swaps to an alternate base for tests; no config
  knob for it yet.
- **TXT values are unquoted.** DigitalOcean adds the DNS wire-format quotes
  at the zone layer, so epistle sends `data: "v=DMARC1; p=none"` rather than
  `data: "\"v=DMARC1; p=none\""`. Quoting them would produce a double-quoted
  TXT record.
- **`upsert` is read-then-write.** epistle `GET`s records matching the name
  and type, then either `PUT`s the existing record's id (replacing) or
  `POST`s a new one. Two TXT records with the same name and type are not
  possible because of the lookup.
- **Pagination is followed.** `list` walks `links.pages.next` until exhausted,
  so a zone with hundreds of records is not silently truncated.
#### `[dns]` — DNSimple specifics

```toml
[dns]
provider = "dnsimple"
zone = "example.org"
account_id = "1010"             # not a secret; visible in the path /v2/{id}/...
token = "your_api_token"        # or token_file / token_env
```

- `account_id` is **required**: every URL is `/v2/{account_id}/zones/{zone}/records`,
  so a missing `account_id` fails the build rather than guessing. The id is
  not a secret; it sits in the config file in clear alongside the zone.
- `token` is a user token (DNSimple's "Account API token" or an OAuth token
  for the same user); the provider sends it as `Authorization: Bearer …`.
- **Upsert is list-then-write.** DNSimple's `POST` returns 400 if a record
  with the same name and type already exists, so every upsert first lists
  the zone (filtered to that `(name, type)`) and either `PATCH`es the
  existing record or `POST`s a new one. Two TXT records for the same name
  therefore cannot be created by mistake.
- **Delete is idempotent.** Deleting a record that does not exist is a no-op
  (no `DELETE` request is sent) — the list comes back empty.
- **List walks pagination.** The records endpoint is paginated; the
  provider requests `per_page=100` (the API maximum) and follows
  `pagination.total_pages`. Records are returned as FQDNs — the relative
  `name` from the API is joined to the configured zone.
- **Unsupported kinds:** TLSA (no structured-data field). The provider returns
  `provider does not support writes` for it. MX and SRV are published, with
  the priority (and weight and port for SRV) split into the fields the API
  expects.
- **API base:** `https://api.dnsimple.com/v2` — overridable through the
  provider's `with_base` for tests.
#### `[dns]`: GoDaddy specifics

```toml
[dns]
provider = "godaddy"
zone = "example.org"
access_key = "your_api_key"          # the public half; prefer env for production
secret_key_env = "EPISTLE_GODADDY_SECRET"   # or secret_key inline
```

- Generate the API key pair at <https://developer.godaddy.com/keys/>. The
  two halves travel in a single `Authorization: sso-key <key>:<secret>`
  header on every call. The key comes first, the secret second, a
  wrong order is a `401`, the same path the other providers treat as a
  missing token.
- **Production API access is gated.** GoDaddy does not enable the
  production DNS API on every account by default; an `HTTP 403` from
  the API is most often the verdict, not a bad key. The error message
  names the eligibility check so the operator knows the fix is at
  <https://developer.godaddy.com/getstarted>, not in the credentials.
- **API URL:** production is `https://api.godaddy.com/v1`. The
  provider's `with_base` constructor swaps to an alternate base for
  tests; no config knob for it yet.
- **Upsert replaces the whole record set.** `PUT
  /domains/{zone}/records/{type}/{name}` is called with a one-element
  JSON array body carrying `data` and `ttl` (A/AAAA/TXT/CNAME);
  MX adds `priority`, SRV adds `priority`/`weight`/`port`/`service`/
  `host`. The array shape is the contract, a single `DnsRecord` from
  the trait produces a one-element array, matching the way the other
  providers encode one record at a time.
- **TLSA is not supported.** The v1 endpoints' allowed-type set excludes
  TLSA
  (https://developer.godaddy.com/en/docs/references/rest/domains/v1/record-replace-type-name),
  so a TLSA publish would round-trip a 4xx instead of a clean "this
  provider does not support TLSA" verdict. `RecordKind::Tlsa` returns
  `provider does not support writes` and epistle skips publishing it.
  Publish TLSA at a different provider (or split the zone) if you need
  DANE.
- **Concurrent writers to the same name can lose an update.** GoDaddy's
  API is read-modify-write without conditional writes: an upsert
  `GET`s the live set, merges the new value in, and `PUT`s the result.
  Two writers that observe the same starting set and PUT different
  values both succeed, and the loser's update silently disappears.
  The same race applies to `delete` (a concurrent add between the
  `GET` and the `DELETE` is removed by the follow-up `DELETE`).
  This is a limitation of the API, not the implementation: there is
  no `If-Match` header and no ETag on the per-name endpoints. The
  single-process epistle daemon does not hit it today, but two
  epistle processes (a primary and a hot standby) writing to the
  same zone can. Avoid that topology or accept that the second
  writer to commit wins.
- **Minimum TTL 600.** A TTL below 600 is raised to the floor before
  the request goes out, so a low-TTL DKIM or SPF never hits the wire.
- **Apex is the literal `@`.** The relative name GoDaddy expects is
  the label minus the zone suffix, or `@` for the apex (e.g. the
  path for an A record at the zone is `/records/A/@`).
- **MX and SRV are emitted** with the extra fields GoDaddy requires.
  The presentation form (`<prio> <target>` for MX, `<prio> <weight>
  <port> <target>` for SRV) is split out on write and reassembled on
  read.
- **No in-place update and no pagination** on the zone list. `list`
  reads the full set in one `GET /domains/{zone}/records` call and
  walks what the API returns.

#### `[dns]` — OVH specifics

```toml
[dns]
provider = "ovh"
zone = "example.org"
access_key = "your_application_key"          # AK from the OVH API portal
secret_key = "your_application_secret"       # AS; prefer secret_key_env
secret_key_env = "OVH_APP_SECRET"
consumer_key = "your_consumer_key"           # CK; prefer consumer_key_env
consumer_key_env = "OVH_CONSUMER_KEY"
endpoint = "ovh-eu"                          # ovh-eu (default) | ovh-ca | ovh-us
```

- **Three credentials.** OVH's REST API authenticates each call with
  `X-Ovh-Application` (AK), `X-Ovh-Consumer` (CK) and an `X-Ovh-Signature`
  header — a SHA-1 over `AS + "+" + CK + "+" + METHOD + "+" + full URL + "+"
  + body + "+" + timestamp`, prefixed with `$1$`. AK and AS come from
  <https://eu.api.ovh.com/createApp/>; CK is generated once the operator
  validates the rights at the URL the `/auth/credential` call returns.
- **Endpoints.** `ovh-eu` resolves to `https://eu.api.ovh.com/1.0`,
  `ovh-ca` to `https://ca.api.ovh.com/1.0`, `ovh-us` to
  `https://api.us.ovhcloud.com/1.0`. A full URL is also accepted as the
  `endpoint` value (e.g. for a private gateway), but it must be `https://`:
  the application key, the consumer key and the signature travel with every
  call, so a cleartext endpoint builds no provider (the same fail-closed path
  as a missing credential). Each region has separate
  credentials; do not reuse an EU `consumer_key` against the US API.
- **Records are id-addressed.** `upsert` lists records of `(fieldType,
  subDomain)` first, then PUTs the existing id (or POSTs a new one). After
  every write OVH requires `POST /domain/zone/{z}/refresh` to publish;
  epistle calls it for you. Records are not actually live until the refresh
  propagates, but epistle's call returns success as soon as OVH accepts the
  write.
- **TXT values.** OVH silently wraps TXT targets in double quotes on read;
  epistle strips them so `list` returns what you put in `upsert`. On write,
  the value is sent verbatim — do not pre-quote.
- **TLSA is not supported.** OVH's `/record` endpoint does not accept the
  TLSA tuple, so `RecordKind::Tlsa` returns `provider does not support
  writes` and epistle skips publishing it. Publish TLSA at a different
  provider (or split the zone) if you need DANE.

#### `[dns]`: Porkbun specifics

```toml
[dns]
provider = "porkbun"
zone = "example.org"
access_key = "pk1_xxxxxxxxxxxxxxxxxxxxxxxx"   # the public API key
secret_key_env = "EPISTLE_PORKBUN_SECRET"     # the secret API key, prefer env
```

- Generate the key pair at <https://porkbun.com/apiKeys>. The two
  halves are `apikey` and `secretapikey`; Porkbun takes them in the
  request **body** of every call rather than an `Authorization`
  header, so the wire shape has no auth header at all.
- **API URL:** production is `https://api.porkbun.com/api/json/v3`. The
  provider's `with_base` constructor swaps to an alternate base for
  tests; no config knob for it yet.
- **Records are id-addressed.** `POST /dns/retrieve/{zone}` returns
  every record in the zone (Porkbun stores them by numeric id, not by
  name+type). The upsert path matches by `(name, type)`, then either
  `POST /dns/create/{zone}` or `POST /dns/edit/{zone}/{id}` publishes
  the change; any duplicates at the same `(name, type)` are dropped
  so an upsert never widens the record set.
- **`status` is the source of truth.** Porkbun answers `200 OK` with
  `{"status":"ERROR", …}` for application-level failures as readily
  as it answers `400`, so every reply is decoded and the `status`
  field is checked; a non-`SUCCESS` status is an error regardless of
  the HTTP code, and the auth-flavoured `code` values map to
  `provider authentication failed`.
- **Apex is the blank name.** The relative name Porkbun expects is
  the label minus the zone suffix, or the empty string for the apex
  (Porkbun's "blank for root").
- **Minimum TTL 600.** A TTL below 600 is raised to the floor; the
  API also treats `0` as "use the account minimum".
- **MX/SRV/CAA/TLSA** are all emitted with the kind-specific fields
  Porkbun expects (Porkbun packs SRV's priority and weight into a
  single `prio` integer; the rest of the fields travel in `content`).
- **TXT values pass through verbatim**, the provider does not strip
  or add quotes. A zone imported with literal quotes around a TXT
  value keeps them on read.

#### `[dns]` — Namecheap specifics

```toml
[dns]
provider = "namecheap"
zone = "example.org"
token = "your_username:your_api_key"      # or token_file / token_env
client_ip = "203.0.113.25"                # IPv4 on the API whitelist
```

- `client_ip` is required. Namecheap's API takes it as the `ClientIp`
  parameter on every call and accepts IPv4 only; without it epistle stays in
  manual mode. Use the server's egress address, the one on the whitelist.
- The `token` carries **two** values separated by `:` — Namecheap's API
  requires `ApiUser`, `ApiKey`, and `UserName` on every call (the username
  doubles as both `ApiUser` and `UserName`). A missing colon, empty
  username, or empty key disables automation (fail closed).
- **API URL:** production is `https://api.namecheap.com/xml.response`. The
  provider's `with_api_url` constructor swaps to
  `https://api.sandbox.namecheap.com/xml.response` for sandbox credentials;
  no config knob for it yet.
- **IPv4 whitelist is mandatory.** Namecheap rejects API calls from any IP
  not on the account's whitelist at
  <https://www.namecheap.com/support/api/methods/>. The server's egress IP
  must be added there or every call returns an auth-flavoured error.
- **SRV is not supported** either: setHosts has no SRV record type, so an
  SRV write returns `provider does not support writes`, the same as TLSA.
- **TLSA is not supported** by Namecheap's UI or API. DANE records must be
  published at a different DNS host (or the zone must be split between
  providers) — epistle will return `provider does not support writes` for
  TLSA and skip publishing it.
- **`setHosts` is destructive.** It replaces the entire record set at the
  zone. epistle's upsert/delete is a read-modify-write (`getHosts` → mutate
  → `setHosts`), so if an operator also edits the zone by hand between
  those calls their changes are silently dropped. Pair with periodic drift
  checks (`epistle dns provider test`) for zones that are not fully
  epistle-owned.

#### `[dns]` — RFC 2136 specifics
```toml
[dns]
provider = "rfc2136"
zone = "example.org"
endpoint = "127.0.0.1:5359"   # the nameserver that accepts UPDATE messages
key_name = "epistle-key."
token = "base64-of-shared-secret"
# token_file / token_env also accepted, like every provider
algorithm = "hmac-sha256"     # default; "hmac-sha384" and "hmac-sha512" supported
```
- **No HTTP API.** epistle sends DNS UPDATE messages (opcode 5) over TCP,
  framed with a 2-byte length prefix (RFC 1035 §4.2.4). The endpoint is
  `host:port` of a nameserver that has the zone configured and the TSIG
  key loaded — typically BIND, Knot, NSD, or dnsdist in front of any of
  those.
- **Authentication is TSIG** (RFC 8945). `key_name` is the key's name in
  the nameserver's config; `token` is the shared secret as base64 (the
  format `rndc-confgen` and similar tools print). The MAC is computed
  over the full UPDATE wire format, including the message id, so replays
  are non-viable on top of the time tolerance (`fudge`, 5 minutes by
  default — adjust the nameserver if you need more).
- **Supported algorithms:** `hmac-sha256` (default), `hmac-sha384`,
  `hmac-sha512`. `hmac-sha1`, `hmac-sha224`, and `hmac-md5` are rejected
  at build time — hickory's TSIG implementation does not implement the
  MAC primitives for them, so an attempt to sign would fail in
  non-obvious ways.
- **Upsert is `delete RRset (name,type)` + `add RR` in one message.**
  RFC 2136 §2.5 — the canonical replacement. Guarantees we never end up
  with two TXT records at the same owner name.
- **Delete is the same `delete RRset` with no `add` after it** —
  class NONE, TTL 0, empty RDATA. Idempotent by definition; the server
  answers NOERROR whether the RRset existed or not.
- **`list` is not implemented.** RFC 2136 defines UPDATE only; reading
  the zone back would need AXFR or per-name queries that the provider
  has no way to enumerate. Drift detection (`epistle dns provider test`) will
  return `provider does not support writes` against an rfc2136 zone.
- **Supported record kinds:** A, AAAA, TXT, CNAME, MX, SRV, TLSA and CAA (only
  the `issue` CAA tag). The priority of an MX and the priority/weight/port of
  an SRV are split out of the presentation form before they go on the wire.
#### `[dns]` — Google Cloud DNS specifics
```toml
[dns]
provider = "gcloud"
token = "unused"                       # placeholder; auth is signature-based
credentials_file = "/etc/epistle/dns/gcloud.json"
```
- **Auth is signature-based, not bearer-based.** `token` (and friends) is a
  placeholder; Google authenticates the service account with a JWT RS256
  signed with the private key from the credentials file. The bearer
  exchanged at `https://oauth2.googleapis.com/token` is cached in-process
  until one minute before `expires_in`, so the JWT is signed once per cache
  lifetime, not on every DNS API call.
- **`credentials_file`** is a Google service-account JSON (`client_email`,
  `private_key` in PKCS#8 PEM, `project_id`). The service account needs the
  **DNS Administrator** role on the project (scope
  `https://www.googleapis.com/auth/ndev.clouddns.readwrite`) and the
  `private_key` must be reachable by the process; a `0600` file outside
  `data_dir` is the recommended location.
- **Two-phase write.** Every change lists the zone's rrsets and submits one
  `POST .../changes` carrying `additions` (and, when replacing, `deletions`
  of the old rrset). A second upsert with identical value + TTL is a no-op
  (no second change request is submitted), so two TXT records for the same
  name cannot appear.
- **Delete is idempotent.** Deleting an absent rrset is a no-op; the
  provider only submits a change when the rrset exists in the zone.
- **TLSA is supported** via the structured `rrdatas` path, and so are MX, SRV
  and CAA.
#### `[dns]` — Bunny specifics

```toml
[dns]
provider = "bunny"
zone = "example.org"
token = "your-bunny-account-key"      # or token_file / token_env
```

- The token is the Bunny.net account **Access Key** (Account → API → API Key
  in the panel). epistle sends it in the `AccessKey` HTTP header — *not*
  `Authorization: Bearer …`. Keep it in `token_file` (`0600`) or `token_env`
  in production.
- **Zone id, not name.** Bunny references a zone by numeric id; on first
  use epistle issues `GET /dnszone?search=<zone>` and picks the entry whose
  `Domain` matches the token's zone exactly (Bunny's search is a prefix
  match, so `example.org` also returns `evilexample.org` and
  `example.org.evil.test` — those are ignored). The id is cached for the
  life of the provider.
- **Create vs update.** Bunny's record fields are numeric types
  (`A=0`, `AAAA=1`, `CNAME=2`, `TXT=3`, `MX=4`, `SRV=8`, `TLSA=15`). epistle
  upserts by first reading the zone's record list, then choosing between
  `PUT /dnszone/{id}/records` (create) and `POST /dnszone/{id}/records/{rid}`
  (update); without that read-modify-write, Bunny rejects a second `TXT`
  at the same name as `400`. Two TXT records at the same name is the
  classic mistake and is covered by a test.
- **Delete is idempotent.** `DELETE` returns `404` for a record that is
  already gone (e.g. removed between our find and delete by another
  caller); epistle swallows the `404` and returns `Ok`.
- **TLSA is not supported**: it needs the `Flags`, `Tag` and `Certificate`
  fields epistle does not emit, so epistle returns `provider does not support
  writes` for it and skips it. MX and SRV are published (types 4 and 8): an MX
  travels as `<priority> <target>` and an SRV as `weight port target`, because
  Bunny's API pins the SRV priority at 0.

#### `[dns]` — Spaceship specifics

```toml
[dns]
provider = "spaceship"
zone = "example.org"
access_key = "your_api_key"     # or secret_key for inline; secret_key_env is preferred
secret_key_env = "EPISTLE_SPACESHIP_SECRET"
```

- Generate the key pair at
  <https://www.spaceship.com/application/api-manager/> with the
  `dnsrecords:read` and `dnsrecords:write` scopes. The two halves travel as
  `X-API-Key` and `X-API-Secret` headers on every call; they are not
  zone-scoped at the API level, so the zone restriction is enforced by
  epistle (records outside `zone` are rejected before any call).
- **API URL:** production is `https://spaceship.dev/api/v1`. The provider's
  `with_base` constructor swaps to an alternate base for tests; no config
  knob for it yet.
- **No in-place update.** Spaceship's `PUT /dns/records/{zone}` *adds*
  items (with `force: true` to overwrite). epistle implements upsert as
  read-then-delete-then-add: it `DELETE`s the existing `(type, name)`
  first and only then `PUT`s the new value, so two TXT records at the
  same owner name are not possible.
- **TXT delete body includes the value.** Spaceship's `TxtResourceRecordDeleteItem`
  requires `{type, name, value}` (other kinds only need `{type, name}`).
  epistle always includes `value` for TXT deletes so the right record is
  removed when multiple TXT records at the same name exist.
- **Pagination is followed.** `list` walks `?take=500&skip=N` until the
  number of fetched items reaches `total`, so a zone with hundreds of
  records is not silently truncated.
- **TXT values are unquoted.** Spaceship stores TXT content verbatim on
  the wire — epistle sends `value: "v=DMARC1; p=none"` rather than
  `"value: "\"v=DMARC1; p=none\""`.
- **Supported record kinds:** A, AAAAA, TXT, CNAME, MX, SRV, TLSA and CAA. The
  priority of an MX and the priority/weight/port of an SRV travel in the
  fields the API expects.

### `[dns_publish]`

How automatic mode keeps the DNS records true. With a `[dns]` provider other
than `manual`, `epistle serve` compares the zones with the configuration every
`interval_secs` and applies the difference with the same run as
`epistle dns publish --yes`: it creates what is missing, repairs and retires
only what epistle published (the ledger in `<data_dir>/dns-publish/`), and logs
every record somebody else wrote that is in the way. In manual mode nothing
runs. The first run is two minutes after the start.

```toml
[dns_publish]
interval_secs = 21600   # six hours, the default; 0 turns the loop off
skip = ["client-locators"]   # groups of records automatic mode does not publish
dane = true   # publish the DANE TLSA record; the zone has to be signed with DNSSEC
senders = ["news.example.org"]   # names that send mail, besides the hosted domains
null_records = true   # keep the null SPF and null MX true in automatic mode (default false)
extra_txt = [{ name = "example.org", value = "google-site-verification=..." }]   # TXT records you supply
```

| Key | Default | Meaning |
|---|---|---|
| `interval_secs` | `21600` | Seconds between two runs. `0` turns the loop off; otherwise from `600` (ten minutes) to `604800` (one week). |
| `skip` | `[]` | The named groups of records automatic mode must not publish. An unknown name is refused when the file is read, and the error names the groups that exist. |
| `dane` | `false` | Whether the DANE TLSA record may be published. Turn it on for a zone that is signed with DNSSEC; while it is off the record is left out of the wanted set and the certificate refresh publishes none. |
| `senders` | `[]` | Names that send mail besides the hosted domains. `epistle dns lockdown` leaves each of them its own SPF and gives every other name under a hosted domain, at any depth, a null SPF and a null MX (except a name with an SPF or MX of its own, a CNAME or a delegation). Each entry is an ASCII DNS name, once, at or under a hosted domain; only the exact name is a sender, not the names under it. |
| `null_records` | `false` | Keep the null SPF and null MX that `epistle dns lockdown` publishes true in automatic mode. Each run covers a name added to the zone since, at any depth, and withdraws the records epistle published at a name that became a sender, got an SPF or MX of its own or was delegated; a null record at a name that got an SPF or MX of its own is withdrawn by its value, and where the provider cannot remove one value the warning names the value to delete by hand. A record somebody else wrote is never touched. They go into the ledger like the other records. The DMARC policy ramp stays a command you run. |
| `extra_txt` | `[]` | TXT records you supply: a domain verification token (the one Google Postmaster Tools asks for) or any other TXT epistle does not derive from the configuration. Each entry is `{ name = "...", value = "..." }`, a DNS name at or under a hosted domain and a value that is not empty; a name outside the hosted domains, an empty value, or a value that starts with the version tag of a record epistle publishes itself (`v=spf1`, `v=DMARC1`, `v=DKIM1`, `v=STSv1`, `v=TLSRPTv1`) is refused when the file is read. A value longer than 255 bytes is split into TXT strings the way the derived records are. The records are wanted like the ones epistle derives: `epistle dns-records` prints them, `epistle dns publish` writes them, and they stay published while they are in the list. |

`skip` names a group of records, not a DNS type: `autoconfig` is a CNAME and
shares its type with the `mta-sts` name, which a deployment may want to keep.
The groups are:

| Group | Records it holds |
|---|---|
| `client-locators` | The SRV client locators (`_imap._tcp`, `_imaps._tcp`, `_submission._tcp`, `_submissions._tcp`, `_jmap._tcp` and the other locators the listeners enable) and the `autoconfig` and `autodiscover` names. |
| `mta-sts` | The `_mta-sts` TXT record and the `mta-sts` CNAME it needs. |
| `tls-rpt` | The `_smtp._tls` TXT record (TLS-RPT, RFC 8460). |
| `tlsa` | The DANE TLSA record at `_25._tcp.<hostname>`. The certificate refresh publishes none either. It is also skipped while `[dns_publish] dane` is off. |
| `caa` | The CAA record that locks issuance to the CA. |

The core records are in no group and are never skipped: MX, SPF, DKIM, DMARC
and the A/AAAA records of the mail host.

The list is global: the same groups are skipped for every domain the server
hosts. A record of a skipped group is never published. A record epistle
published earlier is in the ledger, and it is retired through the ledger like
a record the configuration no longer needs: the next run removes it and
forgets it (`epistle dns publish --dry-run` shows the removal first). A record
that exists in the zone and was never in the ledger is left alone, as before.
`epistle dns publish`, `epistle dns-records`, `epistle status` and
`epistle dns publish --undo` name the skipped groups, so a record that is not
published reads as skipped and not as missing.

A run that finds the ledger locked by `epistle dns publish` is skipped and the
next one tries again. The provider is built from the configuration again on
every run, so a credential that was rotated, or created after the server
started, is picked up without a restart; when the build fails the provider of
the last run keeps writing and the reason is logged (the credential itself
never is). See [`dns.md`](dns.md#publishing-the-record-set).

### `[deliverability]`

The sender panels the operator has enrolled in. Google and Microsoft carry
most of the traffic of a mail server, and each provider has a portal where
the sender watches what the provider thinks of the sending addresses: the
spam rate, the complaints, the standing of the sending IP. Enrolling in one
is a step in the provider's own page; the list here only records that the
operator did it.

```toml
[deliverability]
enrolled = ["postmaster", "snds"]
```

| Key | Default | Meaning |
|---|---|---|
| `enrolled` | `[]` | The panels that are done. `epistle check deliverability` warns about the ones that are not, one warning each, and never blocks: the exit code does not change and no behaviour of the server depends on the list. A panel is only reported when the delivery log shows mail answered by an exchanger of its provider; a server that has not delivered to that provider hears nothing about its panel. |
| `remind` | `true` | `false` turns the reminder off: the check says so and lists nothing. Nothing else changes. |

The names are `postmaster` (Google Postmaster Tools), `snds` (Microsoft
SNDS), `jmrp` (Microsoft JMRP), `yahoo-cfl` (Yahoo Complaint Feedback Loop)
and `apple` (the Apple iCloud Mail postmaster contact). A name that is not
one of them is refused when the file is read, and the error names the
panels that exist. The enrolment of each panel, what it shows and the
limits it asks the sender to stay inside are in
[sender panels](operations/providers.md).

### `[ldap]`
LDAP or Active Directory backend. A login that no local or SQL account claims is checked with a bind against the directory, and its users are loaded for recipient resolution. Absent disables it. A malformed section aborts startup. The login is escaped (RFC 4515) before it goes into `user_filter`, and an unknown user and a wrong password get the same refusal.

| Key | Meaning |
|---|---|
| `url` | `ldap://host:port` or `ldaps://host:port` (implicit TLS). Required. |
| `bind_dn` | DN of the service account that searches the directory. Required. |
| `bind_password` | Password of that account. Required; keep it out of the file with `${VAR}`. |
| `base_dn` | Base DN the user search starts from. Required. |
| `user_filter` | Search filter with `%s` where the login goes, for example `(uid=%s)` or `(sAMAccountName=%s)`. Required; it must contain `%s`. |
| `account_attribute` | Attribute the account name is read from. Default `uid`. |
| `mail_attribute` | Attribute the delivered addresses are read from. Default `mail`. |
| `refresh_secs` | Seconds between reloads of the user set. Default `3600`; not `0`. |
| `tls` | Ask for StartTLS on an `ldap://` URL. Default `false`; ignored for `ldaps://`. Over plain `ldap://` without it the bind password crosses the network in the clear, so use `ldaps://` or `tls = true`. |

```toml
[ldap]
url = "ldaps://ldap.example.org"
bind_dn = "cn=epistle,ou=services,dc=example,dc=org"
bind_password = "${LDAP_BIND_PASSWORD}"
base_dn = "ou=people,dc=example,dc=org"
user_filter = "(uid=%s)"
```

### `[[accounts]]`
A mail account. An account with no `password_hash` is receive-only.

Addresses and domains here are used in lowercase (`config-check` names any written with capitals); an address claimed by two owners is kept by the first and reported in the log and `epistle status`. An address needs a domain with at least one dot, like `domains` does, so `torre@localhost` is refused and the refusal names the rule.

| Key | Meaning |
|---|---|
| `name` | Lowercase letters, digits and hyphens, no hyphen first, 64 characters at most; becomes the mailbox directory name. A new account cannot be named like a UUID; one that already is keeps working. Loading static configuration and SQL/LDAP directory rows does not distinguish existing accounts from newly added rows; those sources continue to accept UUID-shaped names. The status warning inspects static and dynamic accounts. |
| `addresses` | One or more addresses (each in a configured domain). |
| `password_hash` | argon2id PHC string. Omit for receive-only. |
| `catch_all` | Domains for which this account receives mail to unknown local users. |
| `quota_bytes` | Per-account mailbox quota (bytes). Overrides the domain/server default. `0` means no limit. |
| `forward` | External addresses this account's mail is also forwarded to (SRS-rewritten; bounces and looping mail are never forwarded). Empty disables forwarding. Each target needs a domain with at least one dot. |
| `forward_keep_local` | Keep the local copy when forwarding (default `true`). Set `false` for pure forwarding. |
| `allowed_protocols` | Protocols this account may sign in through, from `smtp`, `submission`, `submissions`, `api`, `imap`, `imaps`, `pop3s`, `manage-sieve`, `web-dav`. Absent means every protocol; with a list, any other password-based sign-in is refused like an unknown login. Here `submission` opens the three submission ports (25, 587 and 465), while `smtp` and `submissions` open only their own. |
| `send` | Whether the account may send mail. Default `true`. Independent of `allowed_protocols`, which only limits where it signs in. |
| `receive` | Whether mail addressed to the account is accepted. Default `true`. |
| `display_name` | The person's name used as sender name, kept as written (at most 128 characters, no line breaks). A name with bidirectional formatting or line separator characters is refused when set through the CLI, the API or SCIM, and one already stored or written in the configuration is not used in outgoing mail |
| `save_sent` | Dynamic accounts only (`epistle account save-sent`); a `[[accounts]]` block in the file does not take it and the file is refused with it. Whether the server saves a copy of every message the account submits into its `Sent` folder. Absent or unset means "on" (the default); `true` enables the save explicitly, `false` opts the account out. Per-request overrides (`POST /api/v1/send`'s `save_sent` field, JMAP `EmailSubmission/saveSent`) and per-credential overrides (an app password's `save_sent`) win over this setting. |

### `[[alias]]`
A multi-target alias: one address that delivers to several local accounts. These tables are the seed of `<data_dir>/address-aliases.toml`: the file is made from them at the first write by `epistle alias` or `POST /api/v1/aliases`, or at the first start of `serve`, and replaces them from then on. A later edit here is reported when the configuration is loaded and is not applied.

| Key | Meaning |
|---|---|
| `address` | The alias address (e.g. `team@example.org`). |
| `members` | Member addresses it delivers to (each a local account address, with a domain that has at least one dot). |
| `senders` | Addresses allowed to send *as* the alias (From / MAIL FROM). Empty means any member may; a non-member is always refused. |
| `hidden` | Keep the membership private — not disclosed through directory queries (default `true`). |
| `list_id` | Treat the alias as a **mailing list**: delivered copies gain `List-Id` (this value), `List-Post`, and `List-Unsubscribe` headers (RFC 2369/2919). Absent means a plain alias. The value is written between angle brackets as it stands, so it has to be an identifier those brackets can carry: a dot-atom of non-empty `atext` atoms joined by single dots, as in `team.example.org`. Anything else is refused at load, brackets and whitespace included; RFC 2919 puts a description outside the brackets (`Team List <team.example.org>`) and this server does not compose one |

### Masked email addresses
Per-account disposable aliases, surfaced under `/api/v1/accounts/{name}/masked`. The server picks the random suffix (8 lowercase base32 chars from the CSPRNG); the client only supplies a human-readable label. The local part of every mask is `<label-slug>.<random>`, at most 64 octets: a label is at most 64 bytes, and a slug too long for the local part is cut. Its domain is the account's first address domain, falling back to the first configured domain only when the account has no address. Disabled masks reject exactly like unknown users (no leak that one existed). Creating a mask for a disabled domain returns `409 conflict`. The per-account cap is `masked_addresses_max` (default 100); going over returns `409 conflict`.

### `[[tenant]]`
A tenant is a named group of domains with optional aggregate caps. Tenancy is what makes a resellable deployment work: each tenant gets its own per-account cap (already covered by `quota_bytes` / `domain_quotas`) plus aggregate caps the operator can promise to the tenant without having to revisit per-account limits. With no `[[tenant]]` block the server behaves exactly as it always has; the empty list is the identity.

```toml
[[tenant]]
name = "acme"
domains = ["acme.example", "acme-mail.example"]
quota_bytes = 1073741824        # 1 GiB aggregate across every account in the tenant
max_accounts = 50                # hard cap on accounts in the tenant's domains
max_domains = 5                  # operator guard; never smaller than domains.len()
submission_rate_limit_per_min = 200   # recipients per minute for the whole tenant, on top of the per-account limit
```

| Key | Meaning |
|---|---|
| `name` | The tenant's name, shown in error messages. Operators see it; the network never does. The first time the server starts with a name, it gives the tenant an internal identifier and keeps everything it stores per tenant under that identifier, not under the name or the position of the block; see [renaming or removing a tenant](#renaming-or-removing-a-tenant). Optional, but a tenant without a name has no stable identifier. |
| `domains` | Domains that belong to the tenant. Every entry must also appear under the top-level `domains` list. |
| `quota_bytes` | Aggregate storage cap (bytes) across every account in every domain of the tenant. Absent means no aggregate cap; the per-account and per-domain quotas still apply. |
| `max_accounts` | Maximum number of accounts (static + dynamic) this tenant may hold. Absent means no cap. |
| `max_domains` | Maximum number of domains this tenant may declare. Absent means no cap. The cap cannot be lower than `domains.len()` because that would make the tenant unloadable. |
| `submission_rate_limit_per_min` | Aggregate submission rate ceiling for the tenant: recipients per minute, summed across every authenticated sender in every domain of the tenant. Applies on top of the per-account `submission_rate_limit_per_min`, not in place of it. |
| `encryption_key_file` | Path to a `0600` file holding this tenant's own base64 32-byte at-rest key (`epistle storage-keygen`), ideally off the data disk. Needs `name` and a `[storage]` key. Read at start: a missing, unreadable or group-readable file stops the server, and two tenants (or a tenant and the server) with the same key are refused. Used for writes once `[storage] tenant_keys = true`. See the security guide's "Keys per tenant". |
| `webhook` | A `[tenant.webhook]` table, or several `[[tenant.webhook]]` up to `max_webhooks`: where the events of the tenant's domains go, instead of the `[webhook]` default. See [a webhook per tenant](#a-webhook-per-tenant-tenantwebhook). |

Rules:

- A domain can only belong to one tenant. A config that lists the same domain under two `[[tenant]]` blocks fails to load, with both tenant names in the message.
- Two tenant names that differ only in case, or only in the spaces around them, are refused, so a name cannot be taken for another when it is typed on the command line. The message names both as they are written in the file.
- `quota_bytes` smaller than the sum of `domain_quotas` entries that fall inside the tenant is rejected at load time: a cap that cannot be reached would be a lie on the reseller agreement.
- `max_accounts` is enforced on `POST /api/v1/accounts` as `409 Conflict` (not `429`): waiting will not lift it, the cap lifts when an account is deleted or the operator raises it. Adding an address that would make an account count against the tenant is refused the same way, by `epistle account address add` and by `POST /api/v1/accounts/{name}/addresses`.
- `quota_bytes` is enforced on `POST /jmap/upload` alongside the per-account quota, with the JMAP limit problem type (`urn:ietf:params:jmap:error:limit`, `limit: "tenant_storage"`, HTTP `507`).
- `submission_rate_limit_per_min` is enforced on SMTP submission, `POST /api/v1/send` and JMAP `EmailSubmission/set` with one counter per tenant shared by the three, counted and charged like the per-account limit (one unit per recipient, once, when the message is accepted, together with the per-account limit or not at all). An account with addresses in two tenants is charged by both. On SMTP submission a tenant is also charged for a message sent under one of its addresses that the account may send as, such as a list it belongs to in another domain: the envelope sender, asked at `MAIL FROM`, and the addresses in `From` and `Sender`, asked at the end of the data. Only addresses the account may send as are counted. The refusal is the one the per-account limit gives and does not name the tenant.

#### Renaming or removing a tenant

The server tells tenants apart by an identifier (a UUID version 7), not by `name` and not by the order of the `[[tenant]]` blocks. It gives one to each name the first time `serve` starts with it and records it in `tenant-ids.toml` under the data directory (see [Storage](storage.md#tenant-identifier)); nothing in `mail.toml` holds it.

- **Reordering the blocks** changes nothing: each tenant keeps its identifier, so its aggregate storage cap, its submission limiter and its suppression list stay with it.
- **Renaming a tenant** takes the explicit command. Change `name` in `mail.toml`, run `epistle storage tenant-ids rename OLD NEW` (it checks that `mail.toml` has `NEW` and no longer has `OLD`, and takes `--dry-run`), then restart. The tenant keeps its identifier and its suppression list. If you only edit the name and restart, the new name is a new tenant with an empty list, the old tenant is retired, and its suppression list is moved to `suppression/tenants/orphans/`, not deleted. If the server has already started with the new name, the command refuses, because the old identifier is retired and the new name holds another one.
- **Removing a tenant** retires its identifier. Its suppression list is moved to `suppression/tenants/orphans/`. A tenant that comes back with the same name is a new tenant with a new identifier and an empty list; the old list stays in the folder of orphans, and the server does not put it back.
- **A tenant without a `name`** works, but it has no name to be recognised by. For the limits that live in memory it gets an identifier made from its position in the file for that run, which is never stored, and which names another tenant if the blocks are reordered. It has no suppression list of its own. Give the tenant a `name` to make it stable.

Mail encryption is not affected: a tenant's key is told apart by the key itself, and renaming a tenant never makes stored mail unreadable.

### Rules of an account or an alias

Who may write to an account or an alias, and to whom an account may write, is
kept as four lists per account (`accounts.toml`, in the data directory) and two
per multi-target alias (`address-aliases.toml`). They are set with `epistle
account allow-from`, `allow-to`, `deny-from` and `deny-to`, and with `epistle
alias rules`; see [the CLI reference](cli.md#accounts). Only a dynamic account
has them: the file `accounts.toml` is the one the commands write.

```toml
# <data_dir>/accounts.toml, written by the commands; do not copy it into mail.toml
[[accounts]]
name = "invoices"
addresses = ["invoices@example.org"]
password_hash = "..."

[accounts.rules]
allow_from = ["billing.example.net", "ap@supplier.example.com"]
deny_to = ["*.blocked.example.net"]
```

| List | Meaning |
|---|---|
| `allow_from` | Envelope senders accepted for mail addressed to the account or alias. Empty means everybody. A sender on it must also have passed SPF or DKIM, or be a local account that signed in. |
| `deny_from` | Envelope senders refused for mail addressed to the account or alias. Wins over `allow_from`. |
| `allow_to` | Recipients the account may send to over SMTP submission. Empty means every recipient. Accounts only. |
| `deny_to` | Recipients the account may not send to. Wins over `allow_to`. Accounts only. |

Entries have the shapes of the [`[[antispam_scope]]`](#antispam_scope) lists
below: `user@example.com` (that address), `example.com` (that domain and not its
subdomains) and `*.example.com` (every subdomain). They are stored lower case,
with a Unicode domain as its A-label. A list holds up to 4096 entries. An empty
list is not written, so an account that never had rules keeps a file with no new
key. A release that does not know the lists reads `accounts.toml` without them,
and the next time it rewrites the file for any change it drops the lists
without a notice, so write them down before going back to an older release and
set them again after. A key that is not one of the four lists (a misspelt
`allow_form`, which would leave the list empty and allow everybody) is refused
when the file is read, with the name of the key, and the server does not start
until it is fixed. An entry that is not an address or a domain is not refused:
its list keeps restricting, so the account refuses everybody it names, and the
log (`epistle config-check` for an alias) says so until `epistle account rules
clear`, or `epistle alias rules clear`, or the file, is fixed. The same happens
in `deny_from` and `deny_to`: a list whose entries do not parse refuses
everybody, and the log says so. The comparison is
without regard to case, also for the local part, so an entry for
`bob@example.org` also accepts `BOB@example.org`, although RFC 5321 makes the
local part case-sensitive.

The lists apply to every sender, a local one included, and an alias with rules
applies them in addition to the rules of each member account: mail to the alias
is refused when the alias or any member refuses the sender. The null sender
`<>` is on no list, so it is refused by a non-empty `allow_from`. An entry names
the address as written in the envelope: `ana@example.org` does not match
`ana+tag@example.org`.

A refusal is a permanent `550 5.7.1` before any data: `sender not accepted for
this recipient` at `RCPT TO`, `sending to ADDRESS is not allowed for this
account` for a recipient the account may not write to, and `sender not verified
for this recipient` at the end of the message when the sender is on an
`allow_from` list and neither SPF nor DKIM passed for it. That is only known
after the message arrived, when SMTP can no longer refuse one recipient: the
recipients that list their senders are left out of the message, without a
notice, because a bounce would go to a sender nobody verified, and the other
recipients of the same message get it. The refusal is sent when no recipient is
left. Nothing is stored for a refused message and no bounce is sent. Mail from a relay in `[smtp]
trusted_networks` is never verified, so a recipient with an `allow_from` list
refuses it. Each refusal writes a log line with the pseudonym of the account
(see "Logs and account names" in the security guide) and no address.

The lists about senders are checked by the SMTP server, on port 25 and on
submission. The lists about recipients (`allow_to`, `deny_to`) are checked on
SMTP submission, by `POST /api/v1/send` (`403 recipient_not_allowed`) and by JMAP
`EmailSubmission/set` (`forbiddenToSend`, with the same code in the
description). The two API routes also hold the account to the `deny_recipients`
lists of its scopes, as SMTP submission does, and judge mail an account sends to
another account of this server by that account's `allow_from` and `deny_from`
lists, or by those of an alias and its members, with the same `403
recipient_not_allowed` or `forbiddenToSend`. A recipient written as an alias, a
sub-address or an address of a domain alias is judged by the addresses it
reaches, so naming the alias does not get around a list that names a member.

`senders.deny` and `senders.deny_recipients` of an `[[antispam_scope]]` entry
with `account` take the same entries as `deny_from` and `deny_to`, and are
retired in their favour for a dynamic account. Both keys stay valid in this
release and keep their effect: the configuration file is the operator's, so the
server does not edit it. `epistle config-check` names, for each entry that uses
one, the command that sets the list in the account, and the server writes the
number of such entries to the log when it starts. The two pairs differ in one
respect: `senders.deny` refuses only mail that comes from outside, so an
account of this server that signed in is not refused by it, while `deny_from`
applies to every sender. `deny_recipients` and `deny_to` act alike. Entries of a
domain, tenant or server scope are not affected, a static account keeps the keys
because it has no lists of its own, and `senders.allow` is a different list (it
favours a verified sender and refuses nobody).

### `[[antispam_scope]]`

Antispam settings for one tenant, one domain or one account, on top of the
server-wide sections. An entry names exactly one target:

```toml
[antispam.senders]                        # the whole server
deny = ["*.spam.example.net"]
deny_recipients = ["*.blocked.example.net"]

[[antispam_scope]]
domain = "example.org"                    # or tenant = "acme", or account = "alice"
[antispam_scope.senders]
allow = ["partner.example.com", "ceo@example.net"]
deny = ["bad@example.com"]
[antispam_scope.attachments]
mode = "reject"                           # only stronger than [attachments] mode
block_extensions = ["docm"]
block_mime_types = ["audio/*"]
max_attachment_bytes = 5000000
```

| Key | Meaning |
|---|---|
| `tenant` / `domain` / `account` | The target, exactly one. A tenant is the `name` of a `[[tenant]]`; a domain must be in `domains`; an account is a name from any source (the file, the API, a directory), and a name that does not exist has no effect. |
| `senders.allow` | Envelope senders favoured when this server verified them. See "Allow lists never override authentication". |
| `senders.deny` | Envelope senders refused at `RCPT TO` with `550 5.7.1 sender not accepted for this recipient`, before any data, so nothing is stored and no bounce goes to a forged address. In an entry with `account` for a dynamic account, the key is retired in favour of `epistle account deny-from` (see [Rules of an account or an alias](#rules-of-an-account-or-an-alias)); it still applies, and `epistle config-check` names the command. For a static account the key stays, as the account has no lists of its own. |
| `senders.deny_recipients` | Recipients an authenticated account may not write to, refused at `RCPT TO` with `550 5.7.1 sending to this recipient is not allowed`, with no queue entry. `POST /api/v1/send` and JMAP `EmailSubmission/set` refuse them too (`403 recipient_not_allowed`, `forbiddenToSend`). Unlike `[[transport]] kind = "fail"` it covers subdomains and answers at once. In an entry with `account` for a dynamic account, the key is retired in favour of `epistle account deny-to`; it still applies, and `epistle config-check` names the command. For a static account the key stays. |
| `bayes_junk_at`, `bayes_reject_at` | The junk and reject thresholds of the `[antispam]` section for the mail of this scope. Absent keeps the next wider scope's value. A reject threshold below the junk one in the same entry is refused at load; after resolution it is raised to the junk one, so the rejected band stays inside the junked one. |
| `greylist_delay_secs` | Greylisting for this scope, in seconds (at most 86400). `0` turns it off here even when the server greylists; a number turns it on here even when the server does not (the greylist store is then built at start). |
| `first_time_sender_delay_secs` | The wait of a sender never seen before (at most 300, the connection waits it out). Needs `[database]` like the server-wide key. |
| `forward_policy`, `forward_per_min` | Where this scope's mail may be forwarded (`"any"`, `"hosted-only"`, `"none"`) and how many copies one account may forward in a minute (at least 1); see [`[forwarding]`](#forwarding). Absent keeps the next wider scope's value. |
| `attachments` | `mode`, `macros`, `encrypted_archives`, `block_extensions`, `block_mime_types` and `max_attachment_bytes`, as in `[attachments]`, and only stronger. |
| `checks` | `dkim`, `dkim_require_signature`, `arc` and `reverse_dns`: whether the DKIM, ARC and reverse-DNS checks of inbound mail only annotate or refuse. See "Strict checks per scope" below. |

**Entries** are `user@example.com` (that address), `example.com` (that domain
and not its subdomains) and `*.example.com` (every subdomain at any depth, and
not `example.com`). Case does not matter; `badexample.com` and
`example.com.example.net` are not subdomains of `example.com`. The null
sender `<>` matches nothing, so a list cannot refuse or favour bounces. A list
holds up to 4096 entries and an entry cannot be both in `allow` and in `deny`
of the same scope.

**Resolution.** The scopes in reach of a recipient are the server, the tenant
that owns the recipient's domain, the domain and the account (a domain alias
counts as the domain it delivers to; a multi-target alias has no account
scope). A scope in reach adds its entries and never removes another's:

- A `deny` of any scope in reach refuses, and no `allow` of any scope lifts it.
  A domain cannot allow what the server denies.
- Attachment settings only tighten. The load refuses a scope whose `mode`,
  `macros`, `encrypted_archives` or `max_attachment_bytes` is weaker than the
  server's, and a scope with attachment settings when `[attachments] mode` is
  `off`. There is no way to allow an extension the server blocks; the
  always-dangerous list stays dangerous at every scope.
- A message with several recipients is judged by all of them: a sender denied
  for one recipient is refused for that recipient only, an allow only counts
  when every recipient's scopes favour the sender, and the attachment settings
  are the strictest of any recipient's.

**Numbers.** For `bayes_junk_at`, `bayes_reject_at`, `greylist_delay_secs`,
`first_time_sender_delay_secs`, `forward_policy` and `forward_per_min` the
most specific scope in reach wins:
account, then domain, then tenant, then the server. There is no floor: a scope
may set any valid value, looser or stricter than the server. A message with several
recipients is judged by the strictest values of its recipients: the lowest
thresholds, a reject threshold if any recipient has one, and the longest
delays. Scopes carry no quarantine digests, release rules, notice texts, per-tenant
audit log or operator notices.

**Strict checks per scope.** `[antispam_scope.checks]` turns the DKIM, ARC and
reverse-DNS results of unauthenticated inbound mail from a note in the headers
into a refusal, for the recipients of that scope only:

```toml
[[antispam_scope]]
domain = "example.org"
[antispam_scope.checks]
dkim = "reject"                 # off | annotate | reject
dkim_require_signature = false  # true: also refuse mail with no passing signature
arc = "annotate"
reverse_dns = "reject"
```

| Key | Default | `annotate` | `reject` |
|---|---|---|---|
| `dkim` | `annotate` | The result is in `Authentication-Results` (today's behaviour). `off` is the same: DMARC needs the result, so DKIM is always evaluated. | Every signature failed: `550 5.7.21`. A DNS error on a key: `451 4.7.20`. |
| `dkim_require_signature` | `false` | Not used. | With `dkim = "reject"`, mail with no passing signature is refused with `550 5.7.20`, including mail from a domain that publishes no DKIM key. |
| `arc` | `off` | `arc=pass`, `fail` or `none` is added to `Authentication-Results`. `off` is today's behaviour: the chain is only read to seal. | A broken chain: `550 5.7.29`. A DNS error: `451 4.7.29`. No chain is never refused. |
| `reverse_dns` | `off` | `iprev=pass`, `fail`, `none` or `temperror` is added to `Authentication-Results`. `off` is today's behaviour: no PTR lookup. | A missing PTR, or none whose name resolves back to the address: `550 5.7.25`. A DNS error: `451 4.7.25`. |

Rules, the same for the three checks:

- A scope that sets nothing changes nothing, and so does a server with no
  `[[antispam_scope]]`. The default is the server's own behaviour today, so
  the ARC and reverse-DNS checks are `off` until a scope turns them on
  (there is no server-wide `[antispam]` key for them).
- `reject` never refuses on a lookup that failed: a temporary DNS error is a
  `4xx`, the sender retries, and only a result that says the check failed is
  a `5xx`.
- A sender whose domain publishes no DKIM key, or that does not sign, is not
  refused by `dkim = "reject"` unless `dkim_require_signature = true` says so
  for the domain.
- The most specific scope in reach wins for a recipient (account, then
  domain, then tenant); a message for several recipients gets the strictest
  value any of them has, `reject` over `annotate` over `off`, and is refused
  as a whole, as with `bayes_reject_at`: one transaction that names recipients
  of two scopes with different settings is refused for both, because SMTP
  answers once for the whole message. Splitting such a transaction with a
  `452` at `RCPT TO` is not done.
- The refusal text follows `[smtp] reject_detail` like the SPF and DMARC
  ones. The checks run with the SPF check: they need `[dns]` and an
  unauthenticated peer, and a message from a logged-in account is not
  touched.
- Not part of this setting: `5.7.22` (a signature that passes but not for the
  author's domain), a per-listener value and a counter in the metrics.

**Allow lists never override authentication.** An `allow` entry names the
envelope sender, which anybody can write, so matching it is never enough. The
server favours a message only when all of these hold, checked in this order in
the delivery code (`src/smtp/server/run_scopes.rs`):

1. the message already passed SPF and DMARC: a failure was refused before
   the lists are consulted, so a forged allowed sender gets the same `550`
   it gets without the list;
2. this server verified the sender itself (SPF passed for its domain, or a
   DKIM signature of the same organization did), never a header the sender
   wrote;
3. the `From` header names the same organization as the envelope sender, so
   a listed envelope that only lends its address to another `From` is not
   favoured;
4. every recipient's scopes allow the sender and none denies it.

A favoured message skips only the score-based screens: the Bayesian junk and
reject thresholds, the uncertain band (the LLM hook and SubjectPass) and the
reputation screen. It never skips SPF, DMARC, DNS blocklists, greylisting,
the virus scanner or the attachment policy. Without a DNS resolver
(`[dns]`) nothing is ever verified, so an `allow` list has no effect.

Defaults for the two kinds of operator: with no `[antispam.senders]` and no
`[[antispam_scope]]` nothing changes, which is right for a company that runs
mail only for its own people. A provider that sells mail puts the lists a
customer controls in that customer's `domain` or `account` scope, and keeps
`deny` entries of the server for what no customer may undo. The lists can be
emptied (that turns them off); the attachment floor of the server can only be
raised.

Not available: editing these lists from the command line, the API and the panel
with an audit entry for each change, `allow` for outbound recipients,
attachment `strip`, an allowed-extensions list per scope, and the same lists
on `POST /api/v1/send` and JMAP `EmailSubmission` (they apply to SMTP).

### `[limits]` and `[[limit_scope]]`
<a id="limit_scope"></a>

Caps on what an account, a domain or a message may hold. `[limits]` is the
server scope; a `[[limit_scope]]` entry names exactly one `tenant`, `domain` or
`account` (the same rules as `[[antispam_scope]]`) and sets the same keys. A
key is left out (the wider scope's value stands), a whole number, or
`"unlimited"`.

```toml
max_message_size = 26214400               # the server's cap, as always

[limits]
max_addresses_per_account = 20
max_sessions_per_account = 50
sessions_when_full = "end_oldest"         # or "refuse"

[[limit_scope]]
tenant = "acme"                           # or domain = "example.org", or account = "alice"
max_addresses_per_account = 5
max_app_passwords_per_account = 10
max_message_size = 10485760               # below the server's, at least 65536
```

| Key | Counts | Default |
|---|---|---|
| `max_message_size` | Bytes in one message an account of the scope sends or receives. Never above the server's top-level `max_message_size`, never below 65536 (RFC 5321 section 4.5.3.1.7). Not allowed in `[limits]`: the server's cap is the top-level key. | the server's |
| `max_addresses_per_account` | Addresses one account holds, counted when an account is created, an address is added, or a replacement (SCIM `PUT`) claims a new one. Accounts of the configuration file are not counted. | unlimited |
| `max_aliases_per_domain` | Aliases, lists included, whose address is in one domain (a domain alias counts as the domain it delivers to). Checked by `epistle alias add`. | unlimited |
| `max_lists_per_domain` | Aliases with a `list_id` in one domain. Checked by `epistle alias add`. | unlimited |
| `max_members_per_list` | Members of one alias or list. Checked by `epistle alias add` and `epistle alias member add`. | unlimited |
| `max_api_keys_per_account` | API keys bound to one account (`--account`). Keys that name no account are administrative and are not counted. Checked by `epistle api-key create`. | unlimited |
| `max_webhooks` | Webhooks one tenant declares (`[[tenant.webhook]]`). `[limits]` or a tenant entry, which can lower the cap and never raise it; a domain or account entry that sets it is refused. | 5 |
| `max_app_passwords_per_account` | App passwords of one account. Checked by `epistle app-password create`. | unlimited |
| `max_sessions_per_account` | OAuth refresh-token families of one account, the sessions that survive a restart. | 50 |
| `sessions_when_full` | `end_oldest` (the family that expires first is ended to make room) or `refuse` (the grant is answered `access_denied` with the reason). The most specific scope that sets it wins. | `end_oldest` |
| `calendar_email_alarms` | Whether an event's `ACTION:EMAIL` or `DISPLAY` alarm is sent by email to the owner of the calendar, up to 200 a day for one account. `false` in any scope in reach wins; a narrower `true` under a wider `false` is refused. See [known limits](limits.md#known-limits-of-calendar-alarms). | `false` |

**Resolution.** The scopes in reach are the server, the tenant that owns the
domain, the domain and the account, widest first, and the strictest number of
any of them applies: a narrower scope tightens what a wider one allows and
never loosens it. `"unlimited"` sets no cap of its own and does not lift the
cap of a wider scope. The load refuses an entry that tries: a number above the
scope it sits under, or `"unlimited"` under a number. A domain is compared with
its tenant's entry and the server's, a tenant and an account with the server's.
The account-to-domain step cannot be known at load (the addresses of an API
account are not in the file), so the resolution takes the strictest. An account
with addresses in several domains gets the strictest of them. `0` is a number:
it allows none. With nothing configured nothing is capped except the 50 sessions
that always were.

**Where they apply.** A cap is checked inside the lock that guards the store it
guards, with the count and the insert as one step, so N writers racing for the
last place admit exactly the cap: the `accounts.toml` lock for addresses, the
`app_passwords.toml` and `api_keys.toml` locks for credentials, the refresh
store's lock for sessions, and for aliases the compare-and-replace of the
configuration file (a command that finds the file changed writes nothing). A
cap lowered under what already exists keeps what exists and refuses the next
one.

**Message size.** A sender that authenticated is held to its own cap at
`MAIL FROM` (declared `SIZE`) and at the end of the data, on SMTP submission
and BDAT, in `POST /jmap/upload/{accountId}` (`413`, JMAP `maxSizeUpload`
problem), JMAP `EmailSubmission/set` (`tooLarge`) and `POST /api/v1/send`
(`413 message_too_large`). A recipient is held to the cap of the account it
delivers to: a declared `SIZE` over it refuses that recipient at `RCPT TO`
(`552 5.3.4 message exceeds the size limit of a recipient of this server`), and
a message that turns out larger than the cap of any recipient is refused whole
at the end of the data with the same answer. A multi-target alias counts as all
its members. The cap of a recipient is not told to the sender; the sender's own
is, with the scope that set it. EHLO `SIZE` and the JMAP session keep the
server's value.

**Refusals** name the limit, its value, the scope that set it and how to make
room, for example `account bob is at the limit of 5 addresses per account (set
by tenant acme); to make room remove an address, or ask the operator to raise
max_addresses_per_account`. The API answers `409 limit_reached`, SCIM `409`
with that detail, the CLI exits `3` (policy) with the same text, and the token
endpoint `400 access_denied` with `error_description`.

Not done yet: caps per domain or per tenant as a total (accounts, addresses,
aliases summed over a scope), a frozen state, sign-in and token requests per
minute per account and per IP, webmail sessions and device-grant counts,
`epistle status` and `epistle check` showing each account's use against its
caps, plans that name the values, IMAP `APPEND` and the JMAP `Email/set` builder
against the per-account message cap, and editing the caps from the CLI, the API
and the panel.

### `[[srs_domain]]`
<a id="srs_domain"></a>
A hosted domain's own Sender Rewriting Scheme secret. One `srs_secret` for the whole server means an address made for one domain is valid for all of them, and replacing it breaks the return of every bounce in flight at once. A domain with an entry signs the sender of the mail it forwards with that secret and verifies the bounce with the same secret and no other.

```toml
srs_secret = "…"          # optional once every domain has its own; see the rules below

[[srs_domain]]
name = "a.example"
secret = "…"
# previous_secret = "…"   # only while a rotation is in flight

[[srs_domain]]
name = "b.example"
secret = "…"
```

| Key | Meaning |
|---|---|
| `name` | A domain in `domains`, once. |
| `secret` | At least 16 characters. `epistle` writes 43 (32 random bytes, URL-safe base64). |
| `previous_secret` | The secret `secret` replaced. It only verifies, so a bounce for mail forwarded just before a rotation still returns. Remove it after 14 days, the lifetime of a return address. |

Rules:

- An installation with only `srs_secret` behaves exactly as before: the same sender, signed the same way (`SRS0=<hash>=<ts>=<domain>=<local>@<hostname>`).
- A domain with an entry puts its own name in the address, `SRS0.<hosted>=<hash>=<ts>=<domain>=<local>@<hostname>`, and the name is part of what is signed. The bounce selects the domain's secret by that name, then its `previous_secret`, and nothing else: another domain's secret and `srs_secret` never verify it. A domain's address retagged as another's does not verify, even under identical secrets.
- An address in the first shape, made before a domain got its secret, verifies with `srs_secret` alone. Keep `srs_secret` for 14 days after `epistle srs split` so the bounces of mail forwarded before the split still return, then remove it. Removing it earlier drops those bounces; the sender is not told.
- Two domains that share a secret fail to load, and so does a domain whose secret is `srs_secret` or another domain's `previous_secret`. The message names both.
- A secret shorter than 16 characters fails the load, `srs_secret` included; an empty `srs_secret` is refused the same way.
- While two or more hosted domains still sign with `srs_secret`, `epistle status` and `epistle config-check` warn about it.
- An account that forwards needs `srs_secret` or an entry for each of its domains; without either the file fails to load.
- `epistle domain add` keeps the new domain's secret in the [domain state file](#the-domain-state-file) (an entry here wins over it), an entry for a domain that is no longer hosted is ignored, and a new `epistle init` writes one per domain. An existing installation moves with `epistle srs split` (every hosted domain without an entry) and `epistle srs rotate DOMAIN`.
- Naming the hosted domain makes the return address longer. RFC 5321 limits a local part to 64 octets, and a receiver that enforces it refuses a longer sender, as it would refuse a long SRS address without the name.

### `[[transport]]`
Outbound routing rules. Each rule matches by sender `account` (the envelope sender's local part) **or** recipient `domain`, never both (the configuration is refused otherwise); a rule with neither is the catch-all. The most specific match wins (account > domain > catch-all). With no rule, mail is delivered directly via MX. Empty `[[transport]]` keeps that default.

| Key | Meaning |
|---|---|
| `account` | Match mail from this local sender account. |
| `domain` | Match mail to this recipient domain. |
| `kind` | `direct` (MX, the default), `relay` (smarthost), or `fail` (refuse). |
| `host`, `port` | Smarthost address (required for `relay`). Only a `relay` rule takes them: a `direct` or `fail` rule that sets them still loads, the fields are ignored, and the log and `epistle config-check` name each one. A relay on port 465 with `tls = "starttls"`, or on port 587 with `tls = "implicit"`, loads and is named by a warning, since those are not the usual pairings. |
| `tls` | How the connection to a relay is encrypted. `"starttls"`: the session starts in clear and must upgrade with STARTTLS. `"implicit"`: TLS from the first byte (RFC 8314, usually port 465); the handshake comes first, through `socks_proxy` when set, within 60 s, the greeting is read inside it, and the certificate is always verified against the public trust anchors and `host`, whatever `queue.outbound_tls` says. A failed verification defers the message; it is never sent in clear. `"opportunistic"`: STARTTLS when the relay offers it, in clear otherwise. Absent, it follows `starttls`. Only a `relay` rule takes it. `epistle config-check` warns about `"starttls"` on port 465 and `"implicit"` on port 587. DANE does not apply to a configured relay. |
| `starttls` | The older spelling of `tls`: `true` means `"starttls"`, `false` or absent `"opportunistic"`. A rule that writes both `tls` and `starttls` is refused at load. |
| `username`, `password` | SMTP AUTH for the relay (submission). Sent only over TLS — never in plaintext (fail closed). Only a `relay` rule takes them. |
| `socks_proxy` | `host:port` of a SOCKS5 proxy to reach the smarthost through. Only a `relay` rule takes it. |
| `enabled` | Default `true`. With `false` the rule stays in the file but is never selected: its mail goes by the next rule that matches, or direct to the recipient's MX when none does. Only a `relay` rule may be switched off; a `fail` rule is a refusal and is removed, not paused. `epistle relay disable\|enable` edits it. |

### `[queue]`
Outbound queue settings. Absent keeps the secure defaults.

| Key | Meaning |
|---|---|
| `outbound_tls` | STARTTLS certificate authentication for a hop that is **not** otherwise mandated or DANE-protected. `strict` (the default) verifies the certificate against the public trust anchors and the MX hostname, exactly like a browser — a self-signed/expired certificate with no DANE/MTA-STS defers the message. `opportunistic` completes the handshake with any certificate (encryption without authentication): it stops passive eavesdropping but not an active man-in-the-middle, and is the historical SMTP norm. |
| `address_family` | Which addresses outbound delivery connects to: `any` (the default) follows the order of the resolver, `prefer-ipv4` and `prefer-ipv6` try that family first, `ipv4-only` and `ipv6-only` switch the other one off, for exchangers and for `[[transport]]` relays. Through a `socks_proxy` the proxy chooses the address of the relay. See the two address rule below. `epistle dns-records` warns when the SPF record authorizes, through `mx`, the `public_ipv6` or `public_ipv4` of a family that is switched off; it does not look up the addresses of the host name in DNS. |
| `tlsrpt_reports` | Send TLS-RPT reports (RFC 8460) about our outbound TLS, default `true`. Each direct delivery to a recipient MX records its TLS outcome (success, or the failure type: `starttls-not-supported`, `certificate-expired`, `certificate-host-mismatch`, `certificate-not-trusted`, `tlsa-invalid`, `sts-policy-invalid`, `validation-failure`) under `data_dir/reports/tlsrpt-outbound/`. Once a UTC day is over, every domain with sessions that publishes a `_smtp._tls` TXT record gets one report per `rua=`, for at most five distinct URIs of its record, taken in the order of the record (a repeated URI counts once: its scheme and host are compared in any case, its userinfo, path and query, and the local part of a `mailto:` address, as written): `mailto:` as a message from `postmaster@<hostname>` with the gzip report attached, queued and DKIM-signed like other mail; `https:` as a POST with `Content-Type: application/tlsrpt+gzip` (30 s timeout, no redirects, at most 1 MiB). Domains without the record get nothing, and the day's sessions are deleted once reported. The `report-id` of each report is a fresh UUID version 7 (one per report, the same for every `rua=` of it), and the `Message-ID` of the message is `<report-id@hostname>`. Mail through a `[[transport]]` relay is not recorded. `false` records and sends nothing. |
| `dmarc_reports` | Send DMARC aggregate reports (RFC 7489) about the mail we receive, default `true`. Every inbound message with one From domain leaves one delivery record under `data_dir/dmarc-reports/{YYYYMMDD}/{from domain}.jsonl`. A subdomain that publishes no record of its own is reported under the record of its organisational domain, which is the policy domain the report names. A day's file is kept for a later run, up to seven days, while a destination cannot be checked or handed off yet; the destinations already served are listed beside the file, so they are not sent the same records again, and the file is removed once every destination is served or given up. Once a UTC day is over, the records of each domain that asks for reports (`rua=`) become one gzip XML report per `rua=`, queued like any other outbound mail; the report quotes the `p=`, `sp=` and `pct=` of the record that was evaluated, so the receiver sees what its own record says. The disposition of each record is what was applied: none, quarantine or reject. `<policy_evaluated>` says whether SPF and DKIM each aligned with the From domain, so an unaligned pass reads as `fail`, and `<auth_results>` lists every DKIM signature whose `d=` domain could be read, up to ten per message, for every message the row counts. The `report_id` of each report is a fresh UUID version 7 (one per report, the same for every `rua=` of it), and the `Message-ID` of the message is `<report_id@hostname>`. A `rua=` on another domain only receives the report when the policy domain authorizes it (RFC 7489 section 7.1). `false` records nothing and sends nothing; a journal written before the switch was turned off stays on disk until reports are turned back on. |
| `dmarc_report_from` | Address the DMARC aggregate reports come from, and the contact the report XML names. Absent uses `postmaster@<hostname>`. It must be one plain mailbox (`local@domain`, printable ASCII, no display name, quotes, spaces, commas or angle brackets) with a valid domain name: the value goes into the `From:` header, so anything else is refused when the configuration loads. The envelope sender of the queued message stays `postmaster@<hostname>`, so a report sent from another domain still leaves from the server's own domain. |
| `concurrency` | Outbound SMTP conversations running at once, all destinations together, default `8`, between 1 and 1024. A slow or silent destination holds its own conversations and no others. Read and change it with `epistle limits show` and `epistle limits set queue-concurrency N`. |
| `per_domain_concurrency` | Outbound conversations running at once with any one recipient domain, default `2`, between 1 and `concurrency`. The cap covers every exchanger of the domain together. `epistle limits set queue-per-domain-concurrency N`. |
| `per_group_concurrency` | Outbound conversations running at once with any one receiver group, in a table of its own: `per_group_concurrency = { gmail = 2, outlook = 2 }`, or one entry per line under `[queue.per_group_concurrency]`. The group is the provider behind the exchanger that answers, read from its MX name the same way the [IP warm-up](operations/warmup.md) reads it: `gmail`, `outlook`, `yahoo`, `icloud`, `gmx`, `mailru`. A provider judges a sender by the traffic it sees, so the domains it hosts share one queue: fifty recipient domains hosted by one provider open one set of conversations towards it, not fifty. The value is the number of conversations the group may have at once, between 1 and `concurrency`, or a table with `concurrency` and `min_wait_secs` (the minimum wait between two connections to the group, between 0 and 3600 seconds). A group with no entry is not limited, and `other` (every receiver that is not one of those providers) cannot be limited, because its domains share nothing. The table is absent on a server that existed before this setting, and `epistle init` writes it for a new installation. |
| `backoff_steps` | How long a destination that asks to slow down is held off, in seconds, one step per deferral in a row with the last repeating: default `[60, 300, 900, 3600]` (1, 5, 15 and 60 minutes), 1 to 16 steps of 1 to 86400 seconds each. `epistle limits set queue-backoff 1m,5m,15m,1h`. |
| `provider_pause_secs` | Minimum pause in seconds after `4.7.28` or a temporary Yahoo `TSS04` reply, default `600` (10 minutes), from 1 to 86400. The queue waits for the greater of this value and the current `backoff_steps` step. Known receiver groups share the pause across their MX hosts and resume with at most one connection while rate-limit replies remain pending. See [provider rejection causes](operations/queue.md). |
| `suppression_scopes` | Where a permanent bounce that proves an address bad suppresses it: any of `"account"` (the sending account), `"tenant"` (kept under the sender's `[[tenant]]` by its identifier, which the server publishes at start with the domains of each named tenant; a sender whose domain is in no named tenant has none, a domain that moves to another tenant does not hand the old tenant's entries to it, and the entries of a tenant removed from the configuration, or renamed, are moved at the next start to `suppression/tenants/orphans/<identifier of the tenant>` under the data directory, never deleted, unless the rename was done with `epistle storage tenant-ids rename`, which keeps the list; a name already taken there gets a numeric suffix, and the folder can be removed by hand; a tenant that comes back with the same name starts with an empty list, because its old list is in the folder of orphans and the server does not put it back) and `"server"` (every sender). Default `["account", "tenant"]`: one customer's typo, or a misconfiguration at the remote side, no longer blocks every other customer, which the earlier behaviour (the server list and the account list) did. A message is stopped when the address is in any of the three lists, so entries made by hand, and the server entries an earlier release wrote, still hold. A sender with no address, such as a bounce, has no account to record against. |
| `suppression_days` | Days an automatic suppression lasts, after which the address is tried again, and the window in which bounces are counted. Default `90`; `0` keeps them for ever. An entry a bounce wrote while there was no lifetime gets one counted from its own date at the first sweep, and is removed then if that has passed; one that already has an end keeps it. The hourly sweep removes the expired entries on a clock the time reference believes, and an expired entry stops blocking at once whether or not it has been removed. Entries added by hand never expire and a bounce never replaces one. |
| `suppression_threshold` | Permanent bounces of mail from one sender to one address before it is suppressed, 1 to 100. Default `1`: the first one does. The counts are kept apart from the entries (`<data_dir>/suppression/pending/`) and only bounces inside `suppression_days` count, unless it is `0`. |

How the queue delivers:

- **Parallel and bounded.** Up to `concurrency` conversations run at once, at most `per_domain_concurrency` of them with one recipient domain, and a recipient is never in two conversations at once (two passes cannot deliver it twice). Waiting messages cost nothing until a slot frees.
- **One queue per provider.** A provider judges a sender by the traffic it sees, not by the domain the mail is for, so the conversations of every recipient domain it hosts share the queue of its receiver group: at most `per_group_concurrency` of them at once, and never two closer than the group's `min_wait_secs`. The group is read from the exchanger that answers, so a domain is counted with the provider that actually receives it. A conversation that finds its group full is not attempted: its recipients wait for the next slot with no attempt counted and no backoff of their own, exactly as a recipient waiting for the warm-up cap does. The wait is in memory, in the worker: a restart forgets it.
- **Fair across senders.** One sender (the account the server recorded as submitting the message; mail the server sends on its own, such as bounces, auto-replies and forwards, shares one system bucket, whatever its reverse path) runs at most three quarters of `concurrency` at once (6 of the default 8, at least 1), and senders take turns for free slots, so an account queueing thousands of messages to slow or silent destinations never holds every slot, and another sender's message queued behind them goes out at once.
- **Timeouts** (RFC 5321 section 4.5.3.2, fixed): connect 30 s per exchanger or relay, shared by its addresses (see below), greeting 5 min, EHLO, MAIL and other commands 5 min, each RCPT 5 min, DATA 2 min, each 64 KiB block of the message 3 min, the reply to the final dot 10 min, the STARTTLS handshake 60 s, QUIT 30 s. One whole delivery attempt to a domain, every exchanger and step together, ends after 1 hour. A timeout defers the recipients to their retry schedule.
- **Next exchanger.** A failure before the mail transaction begins (a refused or silent connection, a `4xx` or silent greeting, a failed TLS handshake) moves on to the next MX in the same attempt, at most five per attempt, still only those MTA-STS permits and with DANE checked per host. Once `MAIL` is sent, the replies are about the message and stand.
- **A relay that refuses the server.** On a `relay` rule, a failure of the connection, the TLS handshake of `tls = "implicit"`, the greeting, `EHLO`, STARTTLS or `AUTH` says nothing about the message, so it is retried whatever the code of the reply: the recipients follow the retry schedule, get the delay warning and are returned when the give-up window ends. The reason names the step and keeps the relay's reply, as in `relay greeting failed: 554 5.3.2 no service` (a handshake that fails keeps the sentence of its local failure). For a refused `AUTH` it holds the codes alone, as in `relay authentication failed: 535 5.7.8`, never the relay's text, which may repeat the credentials; `epistle relay test` shows that text. Replies to `MAIL`, `RCPT` and `DATA` mean what they mean from any server. A relay that answers `AUTH` with a refusal is also held for the next step of `backoff_steps`, under the name `host:port`, followed by `account=` or `domain=` for a rule that matches part of the mail: queued mail for it waits with no attempt counted, and once the hold runs out one session at a time tries again (the sessions already running when the first refusal arrives may each have tried), the rest of its mail waiting for the first step of `backoff_steps`, and a session the relay ends before `AUTH` is answered leaves the hold as it was, while a message that cannot go for a reason of its own (a `REQUIRETLS` the relay does not offer) settles alone and holds up no other; as soon as the relay accepts its `AUTH`, all the mail waiting for the relay is due at once. `epistle queue destinations` lists the hold, `epistle queue release-destination` clears it, and `epistle status` and `epistle check queue` warn while the refusal stands. A corrected password is read when the server starts; the mail leaves at the end of the current hold, or at once after a release. Direct delivery is not affected.
- **Slowing down.** A `421`, any `4.7.x` reply, or a `451`/`452` about a rate or a limit makes the recipients of that conversation wait for the next step of `backoff_steps` (an attempt counted), and holds their domain and the exchanger host that answered while they wait: no conversation starts with a held domain, every other message to it waits too (no attempt counted), and no other domain served by a held exchanger connects to that host either, so many domains hosted by one provider share its hold. The spool is the only record: each such recipient keeps its next attempt at the end of the wait and counts its slow-down deferrals in a row, which pick the next step and only go back to zero with any other answer, so the backoff grows across holds that ran out and starts over only after a delivery. There is no separate hold table to fill, evict or lose: a restart reads the holds back from the spool. `epistle queue destinations` lists them and `epistle queue release-destination` makes the waiting recipients due at once. A `452 4.5.3` (too many recipients) only sends the recipients left over in another transaction at once.
- **Addresses.** The addresses of one exchanger, or of a relay reached without a proxy, are tried one after another until one answers. The first is the one the resolver put first, or the first of the family `address_family` prefers; the second is of the other family when there is one, so a host whose IPv6 does not work still reaches it over IPv4. The rest keep the order of the resolver. The 30 s of the connect are shared: each address gets the time that is left, halved while another one waits (15 s for the first of two that never answers), an address that refuses at once uses up almost none, and no more than 16 are tried. Addresses of an exchanger that are not global are left out before this. An exchanger with no address in an allowed family is retried, and the reason names `address_family`. The delivery log line of each recipient holds the `addresses` tried, each with its `error` when it failed; `epistle delivery list` and the API do not show them. At most eight are kept for one attempt, the first seven and the last, so the one that answered is never left out.
- **Local failures.** A failure on this side of the conversation, with no reply of a server to quote, carries an enhanced status code and one fixed sentence that names the cause, in the delivery log, in `reason` of the webhook events and as `Diagnostic-Code: X-epistle; <sentence>` in the report to the sender. TLS required (MTA-STS enforce, DANE, `REQUIRETLS`) and not offered is `X.7.10`; a failed handshake, a certificate that matches no TLSA record, a TLSA lookup that fails, an MTA-STS policy that allows none of the mail servers and a DNSSEC failure are `X.7.5`; a `REQUIRETLS` that the mail server cannot be verified for, or that the server does not offer after STARTTLS, is `X.7.30`; an unreachable mail server is `X.4.1`; a failed MX lookup is `X.4.3`; an exchanger with no address that `address_family` allows is `X.4.4`. They are always retried (an MTA-STS or DANE failure never falls back to plain delivery), so the delay notice says `4.x.y` and the failure notice sent at expiry says `5.x.y`. Fixed behaviour, no setting. The list is also in [headers.md](headers.md).

These keys are read when the server starts: after `epistle limits set` the command restarts the mail service of a stack it manages, or says the server must be restarted.

`outbound_tls` never weakens an authenticated hop: MTA-STS enforce, a sender's REQUIRETLS, and DANE (TLSA records) always authenticate the certificate regardless of `outbound_tls`, and a remote that does not offer STARTTLS where TLS is mandated still defers (never cleartext). The one exception is a message one of your accounts submitted with `TLS-Required: No` (RFC 8689) and without REQUIRETLS: for that message MTA-STS and DANE are set aside, any certificate is accepted, and STARTTLS is still used when offered. Inbound mail loses the field.

### `[queue.undo_send]`
Hold the mail an account submits for a few seconds before anything is delivered, so the sender can take it back. Off by default: with no section, or `delay_secs = 0`, a submission is handled the instant it is accepted, as it always was.

```toml
[queue.undo_send]
delay_secs = 30   # held for 30 seconds; 0 (the default) holds nothing
max_secs = 120    # no scope may hold longer than this (default 120, at most 600)

[[queue.undo_send.scope]]
account = "ann"   # exactly one of tenant, domain or account
delay_secs = 0    # ann's mail is not held
```

| Key | Meaning |
|---|---|
| `delay_secs` | Seconds a submission is held, for every account no scope says otherwise about. Default `0`, which holds nothing. At most `max_secs`. |
| `max_secs` | The longest any scope may hold a submission, default `120`, from 0 to 600. `0` makes the feature unavailable. The load refuses a `delay_secs` above it, and a value above it is never applied. |
| `scope` | `[[queue.undo_send.scope]]` entries, each naming exactly one of `tenant` (the `name` of a `[[tenant]]`), `domain` (a hosted domain) or `account`, and its `delay_secs` (0 to `max_secs`; `0` turns the hold off for that scope). The most specific scope that names the account wins: account, then domain, then tenant, then the server. A domain is the one all of the account's addresses sit in; an account with addresses in several domains is decided by its own scope or the server's. A scope for an account is not checked against any list. |

How it works:

- **What is held.** Only mail an authenticated account submits: SMTP submission after `AUTH`, `POST /api/v1/send` and JMAP `EmailSubmission/set`. Mail that arrives from elsewhere, the reports and bounces the server writes, and mail of class `transactional` (whose acceptance is recorded as evidence when it is queued) are never held.
- **What waits.** Everything: local recipients are not delivered either, and nothing is queued, until the time. The held message is a sealed file under `data_dir/undo/pending`, written with the same guarantees as the spool (owner-only, synced, encrypted when `[storage]` encrypts), with its due time in the file name: the release time, or the time of its next attempt after a failure. Nothing sleeps: a restart keeps every hold and its time, and what is due goes out at once. Beside `pending`, `data_dir/undo` holds `inflight` (claimed for release), `handed` (handed on, its queue entry not yet queued) and `released` (the record of what went out).
- **Taking it back.** The account that sent it, or an unconfined key or the operator, cancels it until its release time: `DELETE /api/v1/send/{id}`, a JMAP `EmailSubmission/set` update with `undoStatus: "canceled"`, or `epistle queue undo cancel ID`. A cancelled message is never delivered. At or after the release time nothing can take it back: the answer is `409 already_sent` (JMAP `cannotUnsend`). The record that a message was handed on is kept for a day, so a late cancel by its sender says "already sent" and by anyone else says "not found".
- **At release.** The message goes through the same routing as an ordinary submission, under the id the sender was given, so the queue entry carries that id. If it cannot be handed on, a transient fault is retried for up to a day, each retry after a longer wait than the one before (2 seconds, doubling, up to an hour). A recipient that was already handed on, a local copy for instance, is not handed on again: a retry only hands on the rest. A refusal that would come again (a mailbox that is full, a virus found) is reported to the sender as a failure notice. The entry for the remote recipients is first staged under `data_dir/spool/tmp`, the local copies are stored, the submission moves to `handed`, and only then is the entry queued. A server that stops in the middle takes it up at the next start, before it accepts connections and before the queue worker runs, and each recipient, local or remote, gets one copy. What the local delivery itself sends on (a forward, a Sieve redirect, a vacation reply, a failure notice) can be sent twice after such a stop.
- **Counted once.** Rate limits, the new-recipient cap and the `Sent` copy are applied when the message is accepted, not at release. A cancelled message keeps its `Sent` copy and does not give its rate-limit units back.
- **Turning it off.** Setting every delay to `0` and restarting stops new holds; what is still held goes out at its time.

## JMAP submission

The JMAP `EmailSubmission/set` and `Email/set` (create) handlers stamp a
fresh `Message-ID` and `Date` header on every message that lacks them. The
stamped `Message-ID` is `<uuidv7@envelope-domain>`, where the
envelope-domain is the `envelope.mailFrom` domain (or the `From` header's
domain for `Email/set` create), and the stamped `Date` is the RFC 5322
form of the server's current UTC time. Client-supplied `Message-ID` and
`Date` are left unchanged: a client that wants to set its own id sends
one. The stamp only fires on authenticated submission; inbound relay
mail from other servers is not modified.

## JMAP VacationResponse

The JMAP session advertises `urn:ietf:params:jmap:vacationresponse` (RFC
8621 section 8) for every account. `VacationResponse/get` returns the
singleton (`ids` and `properties` work as for any `/get`) and
`VacationResponse/set` updates it; `create` and `destroy` are refused with
`forbidden`, the only id is `singleton`, and the properties are
`isEnabled`, `fromDate`, `toDate`, `subject`, `textBody` and `htmlBody`.
The account check is the one every JMAP method uses: an `accountId` the
credential cannot reach is `accountNotFound`.

`state` is a UUID stored with the setting, replaced by every `/set` that
changes it (one that leaves every property as it is keeps the state); it does
not depend on the file's modification time. An account that
has stored nothing reports the nil UUID. A setting saved by an earlier
version is given its state the first time it is read, and keeps it. `/set`
compares `ifInState` and writes under one lock per account, so of several
calls carrying the same state exactly one that changes the setting is
accepted and the others get `stateMismatch`. A setting file that cannot be
read is `serverFail` and is left as it is; it is never shown as the disabled
default. A dynamic account that is gone or being removed is `accountNotFound`. A `state` from an earlier version, a number, is a
`stateMismatch` once.

`/set` refuses with `invalidProperties` a date that is not a UTCDate, a
`fromDate` after `toDate`, a `textBody` or `htmlBody` over 64 KiB, and a
`subject` with a line break or other control character or longer than 998
octets. The setting lives in the account's own directory, at
`<data_dir>/accounts/<account>/.vacation.json`. `htmlBody` is stored as
given and only ever sent as a `text/html` part, never rendered.

When `isEnabled` is true and the current time is inside `fromDate ..
toDate` (either bound optional), mail delivered to the account gets an
auto-reply following RFC 3834 and RFC 5230:

- It goes to the envelope sender (`MAIL FROM`), never to a header
  address, with a null reverse-path, `Auto-Submitted: auto-replied`,
  `In-Reply-To` and `References`. It is queued and DKIM-signed like any
  other outbound message.
- No reply to a null sender, to the account's own addresses, to
  `MAILER-DAEMON`, `LISTSERV`, `majordomo`, `owner-*` or `*-request`, to
  mail with `Auto-Submitted` other than `no`, to mail with any RFC 2369
  `List-*` header, or to `Precedence: bulk`, `list` or `junk`.
- Only when one of the account's addresses, or the address the copy was
  delivered to, is in the message's `To` or `Cc` (RFC 5230 section 4.5).
  Mail that reached the account through `Bcc`, a mailing list or an alias
  gets no reply.
- Only when the server itself verified the sender: the SMTP session
  logged in (local submission, `POST /api/v1/send`, JMAP
  `EmailSubmission/set`), or on the inbound hop SPF passed for the
  envelope sender's domain, or a DKIM signature passed for a domain with
  the same organizational domain as the envelope sender's. A signature by
  the From domain counts only when the From domain shares that
  organizational domain: the reply goes to the envelope sender, and a
  sender can sign mail From a domain of its own while naming someone else
  in `MAIL FROM`. The server takes these from its own checks of each
  message when it accepts it and never from `Authentication-Results`,
  `Received-SPF` or ARC headers in the message.
- One reply per sender per 7 days. Each reply leaves a marker under
  `<account>/.vacation/`, which survives restarts. The account keeps at
  most 4096 markers: when the store is full, markers older than the
  period are removed, and if none is, the new sender gets no reply. A
  marker that cannot be written means no reply.

The Sieve `vacation` action uses the same rules and markers (its `:days`
is held between 1 and 365, and a `:from` the account does not own is
ignored). Only one of the two answers a message: while the JMAP
VacationResponse is enabled it is the account's vacation, and the Sieve
action is ignored, including outside the JMAP date window, when no reply
is sent at all. With the JMAP setting disabled, the Sieve action answers
as before.

## JMAP Sieve scripts

The JMAP session advertises `urn:ietf:params:jmap:sieve` (RFC 9661). Its
session value names the implementation and version. Each account's value
carries the limits below and the extension list, and the Sieve account is a
primary account. The methods are `SieveScript/get`, `SieveScript/query`,
`SieveScript/set` and `SieveScript/validate`. `/get`, `/query` and
`/validate` need the `mail:read` scope and `/set` the `mail:write` scope, and `/set`
also the `send` scope for a script that sends mail (below). The account check
is the one every JMAP method uses. There is no `SieveScript/changes` (the RFC
defines none): a client re-reads with `/get`, which an account can always
answer in full because it holds at most 50 scripts.

**One store, two protocols.** JMAP and ManageSieve (RFC 5804) read and write
the same scripts under `<data_dir>/accounts/<account>/sieve/`, with the same
checks, so a script written by either is listed, valid and active in the
other. Each script has an id of 32 hex digits that survives a rewrite and a
rename through either protocol. `state` (and `queryState`) is a UUID that
changes on every change by either protocol and at no other time; an account
that has never had a script reports the nil UUID. It is stored in the
account's script index, so an index that is lost and rebuilt never goes back
to a state a client already holds. A state from an earlier version, a
decimal number, is a `stateMismatch` once. Every
operation runs under a lock per account, and a whole `/set` is one step under
it: `ifInState` is compared where the changes are made, so of several calls
carrying one state exactly one runs. Waiting for the lock does not hold a
runtime worker.

| Limit | Value | Advertised as |
|---|---|---|
| Script size | 1 MiB (1048576 octets), also the ManageSieve literal limit | `maxSizeScript` |
| Scripts per account | 50 | `maxNumberScripts` |
| Script name | 128 characters and 512 octets; no control character (U+0000 to U+001F, U+007F to U+009F), no U+2028 or U+2029, no `/` or `\`, no bidirectional formatting character; no leading or trailing white space; Unicode normal form C | `maxSizeScriptName` (512) |
| `redirect` actions per run of a script | 4, each address once | `maxNumberRedirects` |
| `sieveExtensions` | `fileinto envelope vacation imap4flags relational variables reject ereject copy body date mailbox subaddress comparator-i;octet comparator-i;ascii-casemap comparator-i;ascii-numeric`, the list ManageSieve puts in `SIEVE` | `sieveExtensions` |

`notificationMethods` and `externalLists` are `null`: `enotify` and
`extlists` are not run. A script is refused on upload when it names a test or
action the interpreter does not run, uses a tag the interpreter does not read
(a test tag such as `:content` or `:index`, or an action tag that is not one of
its extension's, such as `:bogus` on `fileinto`), gives `set` two modifiers of
the same precedence, gives a `hasflag` a variable list, gives a `:comparator`
that is not one of the three in the `sieveExtensions` list, or gives a test
arguments it does not read: `string`, `header`, `address` or `envelope` with
fewer than a names group and a key list; `date` or `currentdate` with a date
part RFC 5260 does not list, or with a list where the header name or the part
goes; `size` without one number and one of `:over` and `:under`; `:zone` with
anything other than `+hhmm` or `-hhmm`. The refusal names the line, and the
tag, name or comparator. A part or zone written with a variable is judged when
the script runs.

A script stored before that is still loaded, and its run is unsure: a
`discard` or a `reject` never happens in it, so the message is kept and no
bounce is sent. Its other actions run as they did in 0.19.0: a `redirect` goes
out and the local copy is kept as well, a `vacation` is sent, and a `fileinto`
files the message and cancels the implicit keep, so the copy in the folder is
the only one. An action tag the interpreter does not read is ignored, and the
server logs it once for each message the script runs on.

A test expands `${...}` only in a script that requires `variables` or sets a
variable. In such a script, a key that names a variable never set is empty, and
the run is unsure for that reason too; a `${...}` that is not a variable name
(RFC 5229 section 3) stays as it is written.

`vacation :mime` (RFC 5230 section 4.2) is run: the reason is a MIME entity,
and its Content-Type, Content-Transfer-Encoding, Content-Disposition,
Content-Language and MIME-Version fields, each on one line of at most 998
octets with no control character, are written before its body. A reason that
does not parse as an entity is sent as plain text. The modifiers of `set`
(`:lower`, `:upper`, `:lowerfirst`, `:upperfirst`, `:quotewildcard`, `:length`)
and `:flags` on `keep` and `fileinto` (RFC 5232) are run. **Known deviations from RFC 9661:** an empty script is
accepted, as ManageSieve accepts it (the RFC asks for at least one
character), so that the one check is the same for both protocols. The 512
octets the RFC asks for are all available: a name longer than 200 octets is
stored under a hashed file name, with the name itself in a `.name` sidecar
beside it.

**Content is a blob.** A client uploads the script (`POST
/jmap/upload/{accountId}`) and names the blob in `blobId` on `create` or
`update`. A script's own `blobId` is `sieve-<id>-<revision>` and the
download URL serves that version as `application/sieve`. A script rewritten
since is a new blob id and the old one is a 404. `Blob/upload` and
`Blob/get` (RFC 9404) are not implemented.

**Checks, the same for `/set`, `/validate`, PUTSCRIPT and CHECKSCRIPT.**
UTF-8, at most 1 MiB, valid Sieve (at most 64 levels of blocks, test lists
and `not` chains; a literal `:matches` key of at most 256 characters and 32
wildcards), and `require` only of the extensions listed above. A refusal is
`invalidSieve` with a description that names the line and the kind of mistake
(`line 3: expected '{'`, `extension "enotify" is not supported`) and never
repeats the script. `/validate` answers `error: null` or that SetError,
`tooLarge` or a `blobNotFound` method error, and stores nothing. The check
runs when a script is stored; a script stored before this check and still
active keeps running as it is, but cannot be saved again while it requires an
extension that is not listed.

**`/set`.** `create` takes `name` (or none, and the server picks
`script-<8 hex>`) and `blobId`; `id` and `isActive` are the server's and
are `invalidProperties` if sent. `update` takes `name`, `blobId` or both and
changes nothing if either is refused. SetErrors: `alreadyExists` with the
`existingId` (a name is never overwritten), `tooLarge`, `overQuota` (the
script count), `invalidSieve`, `blobNotFound`, `invalidProperties` with the
property names, `invalidPatch`, `notFound`, `forbidden` (the `send` scope,
below) and `sieveIsActive` for the active script. `ifInState` mismatch is
`stateMismatch`. `#cid` names a creation of the same call in `destroy` and
in `onSuccessActivateScript`; as a key of `update` the dispatcher reads it as
a result reference (RFC 8620 section 3.7), so an update names the id the
server returned.

Exactly one script is active. `onSuccessActivateScript` and
`onSuccessDeactivateScript` run last and only if every create, update and
destroy succeeded, and they are one change: the script that ends up active
is the one named, or none when asked to deactivate, and it is reported as
`isActive` in `created` or `updated`, with the one that was active reported
inactive. An id that names no script is ignored. Activating copies the script
to `<data_dir>/accounts/<account>/filter.sieve`, which delivery reads, and
replaces the previous copy, so delivery always finds a filter; deactivating
removes it. The active script cannot be destroyed: deactivate it in a call of
its own first.

**Scopes.** A script that redirects, replies (`vacation`) or rejects (`reject`,
`ereject`) makes the server send mail when mail arrives, and `mail:write` does not
originate mail. Creating such a script, replacing the content of one, or
activating one that exists takes the `send` scope as well; without it the
answer is `forbidden`, and an activation is refused before the call changes
anything. Renaming and deactivating need only `mail:write`. The action names are
read without regard to case, as Sieve does. The same rule holds for the JMAP
`VacationResponse`, which also answers mail: `VacationResponse/set` that
switches the reply on, or changes one that is on, needs `send` as well
(`notUpdated` `forbidden` without it); switching it off, or editing one that
stays off, needs only `mail:write`. Upgrading: a key with `read` and `write` only
that used to switch the reply on now gets `forbidden`. ManageSieve is reached
with the account's password and has no scopes.

**Vacation.** The JMAP `VacationResponse` is not a Sieve script (it lives
in `.vacation.json`), so a script cannot be confused with it. Both can
exist: while the `VacationResponse` is enabled it is the account's vacation
and the `vacation` action of the active script is ignored, including outside
its date window; with it disabled the script's `vacation` answers, under the
same rules as in the section above.

**What one run of a script may spend.** A script is text its owner wrote,
run against mail anyone can send, so a run is bounded by the server and not
by the script:

- 20000 commands and tests, and 256 MiB of work (octets read and compared).
  The ceiling is fixed: it does not grow with the size of the message, which
  is the sender's choice. A run that passes either stops where it is, as a
  `stop` would, and the log says what happened (once an hour per account).
  What it had decided about where the message goes (`discard`, `fileinto`,
  `keep`, flags) stands, so a big message cannot undo a `discard`. What it had
  asked to send outward (`redirect`, `reject`, `ereject`, `vacation`) is
  dropped, because a run that did not finish never originates mail; and if
  anything outward was dropped, no `discard` stands and the message is kept,
  since a run cannot both lose the forward and suppress the delivery. A
  message nothing local was decided about is kept in INBOX. A string that
  could not be built within the budget does not give its action: the action
  does not happen.
- **What a filter sees of a big message.** A test reads a window, not the
  whole message: the first 1 MiB of the body (the `body` test), and, for a
  `header`, `address` or `date` lookup, the first 1000 values and 64 KiB of
  the headers called each name it lists (a longer value is cut), for at most
  16 names. Every name has its own quota, so a thousand `Received` headers or
  a huge `X-` header cannot hide the `From` or `Subject` listed with them.
  Only the first 10 000 headers of a message are read at all. Mail with more
  than 9 900 header fields is refused before any filter reads it, whatever the
  way in, with one check: `554 5.6.0` at `DATA` and `BDAT`, `422
  too_many_header_fields` on `POST /api/v1/send`, `forbiddenToSend` on JMAP
  `EmailSubmission/set`; every refusal is counted in `rejected_header_fields`
  and logged once an hour. For a local recipient the fields the server adds
  (about a dozen) count too, so the limit there is that many fewer. So no
  sender can hide a `From` or a `Subject` behind padding. (A message stored by
  IMAP `APPEND` or JMAP `Email/import` is not read by a filter until it is
  sent.) The header block ends at the first `CRLF CRLF`, the longest block any reader
  of a message takes (IMAP and POP3 also end it at a bare `LF LF`), so that the
  count never sees fewer fields than a reader does; a message with bare `LF`
  line ends is counted whole, and one with more than 9 900 lines is refused as
  having too many fields.
  A header's value is read as follows: the blanks at its ends are dropped
  (space, tab, VT, FF, CR, NEL, NBSP and the other Unicode white space), every
  run of blanks inside it, folding included, is one space (so `:contains
  "a  b"`, two spaces, and `:contains "a<TAB>b"` no longer match `a  b` or
  `a<TAB>b`, and `:is "a b"` now matches `a  b`), an octet that is not UTF-8 is
  a `?`, and only its first 64 KiB are kept. A header name is at most 998
  octets: a line with a longer one is not a header, and the inspection is
  marked truncated. If a message with more fields got to a filter anyway it
  would be cut, every test that looks at headers (`exists` included) would say
  so as a truncated inspection, and `:count` would count the headers read.
  Text a sender
  puts past a window is not seen by the test, so a rule that must catch
  something should not depend on where in a huge message it is. The run goes
  on with what it saw, and a window that cut something is never silent: the
  log says so once an hour per account, and the counter
  `mail_sieve_inspection_truncated_total` (alert metric
  `sieve_inspection_truncated`) counts the messages for which a test did not
  see everything. Each value is paid for once per lookup, and a key that
  makes a pass over it (`:contains`, `:matches`) costs a quarter of its length
  more. A `:contains` test with 8 or more keys (up to 64 KiB of keys) finds
  them all in one pass, so a block-list of a thousand words costs what reading
  the text twice does, not a thousand passes; a `:matches` list, or a
  `:contains` list over 64 KiB, still costs a pass per key, and a list long
  enough to pass the ceiling on a mebibyte makes the run stop and skips the
  rules after it. 200 ordinary rules never reach the ceiling on a 25 MiB
  message.
- A variable is cut to 4096 octets, a run holds 64 KiB in at most 128 of them,
  and a string built with `${...}` is at most as long as the larger of what
  the script wrote and 4096 octets.
- `:matches` never looks at the length of the text it is given (a sender can
  make a Subject as long as the message allows, and the filter still sees
  it); its cost is counted in the run's budget. A key over 256 characters or
  32 wildcards is never run: saving a script that holds one is refused, and a
  script stored earlier that does treats that test as false and goes on, but
  from that test on the run does not `discard` or `reject`: it keeps the
  message instead, because `not` or `else` can turn that false into the branch
  that loses mail (what the run decided before the test stands; the log says
  so once an hour per account; shorten the key). Upgrading: a
  `:matches` key longer than that, which used to match, now never does.
- `fileinto` files into a folder once however often the script names it, and
  into at most 8 different folders. A folder the filter would make is made
  only while the account stays within 200 folders (INBOX included, every level
  of a deep name counted, at most 4 levels, a name of at most 128 characters
  and without bidirectional controls); past that the message is kept in INBOX
  and the log says so. The count and the creation are under one lock.
- A `redirect` is forwarded at most 4 times per message and to an address
  once, and only if the strict address parser accepts the target (it is
  written into an `RCPT TO` line, so a line break in it would have been an
  SMTP command). A redirect that names something that is not an address is a
  run-time error: the message is kept. Redirects past the limit are not
  forwarded and the log says so. The copies a script makes are counted by the
  forwarding limits (`[forwarding]`: the account's own, else its submission
  limit, and the server's), and `[forwarding] policy` says where they may go;
  a copy that is refused or over the limit is not sent and the message is
  kept. A message that has crossed more than 25 `Received` hops is not
  redirected. A message forwarded to another local account is filtered again
  there; the loop check stops a message that comes back to an address it went
  through, and the hop limit stops a chain across different accounts that each
  redirect.
- A filter file over 1 MiB (the store never writes one) is not run, and nor is
  one the parser refuses today (a script stored before a stricter check): mail
  goes to INBOX and the log says so. Every warning a filter causes (a run that
  stopped, a window that cut something, a key over the caps, redirects or
  folders past the limit, a filter that is not run) is logged once an hour per
  account, not once per message.
- `fileinto` past 8 different folders is counted and logged like `redirect`
  past 4. The `.flags` of a message hold at most 32 different flags.

## Example

```toml
hostname = "mail.example.org"
# Keep mail below the service home; never mount the home itself.
data_dir = "/var/lib/glyndor/epistle/data"
domains  = ["example.org"]

queue_give_up_secs = 432000   # 5 days (the default)
greylist_delay_secs = 60

[tls]
cert_file = "/etc/epistle/tls/fullchain.pem"
key_file  = "/etc/epistle/tls/privkey.pem"

[dkim]
selector = "ed1"
key_file = "/etc/epistle/dkim/ed1.pem"

[privileges]
user  = "glyndor-epistle"
group = "glyndor-epistle"

[[listeners]]
kind = "smtp"
addr = "0.0.0.0"

[[listeners]]
kind = "submission"
addr = "0.0.0.0"

[[listeners]]
kind = "imaps"
addr = "0.0.0.0"

[[listeners]]
kind = "manage-sieve"
addr = "0.0.0.0"

[[accounts]]
name = "alice"
addresses = ["alice@example.org"]
password_hash = "$argon2id$v=19$m=19456,t=2,p=1$..."
```
