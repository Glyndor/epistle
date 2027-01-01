# Limits and standards

This page is the operator-facing mirror of the catalog `epistle limits show`
enumerates. The two surfaces are kept in lockstep by a test
(`tests/contracts/limits_docs.rs`) that reads every row of the in-process catalog and
asserts a corresponding row here; a row the catalog gains without a row
added to this page trips the test, and a row removed trips it too.

Every limit the server enforces has one row below. The `kind` column says
whether the operator can change the value, and what the standard says
about that change:

- `adjustable`: the operator may set the value through
  `epistle limits set`. The value must pass the floors
  `Config::validate()` enforces.
- `recommended` (a SHOULD): the standard recommends a floor
  (`RFC 5321 §4.5.4.1` suggests 4-5 days for the queue give-up window, 30
  minutes for the first retry). The server accepts a value below the floor
  with a one-line warning naming the RFC clause, never refuses. The
  deviation is visible in the audit trail alongside the saved value.
- `must` (a MUST): the standard makes the floor mandatory. The operator may
  raise the value, but `limits set` refuses anything below the floor and
  leaves the file as it was (`0` is accepted and means the default). A
  configuration file that already holds a value below it still loads: the
  value is raised to the floor, with a warning that names the value in the
  file and the one in use, in the log, in `epistle config-check` and in
  `epistle status`.
- `fixed`: the value is hard-coded in the server. `limits show` lists it so
  the operator sees what the server enforces, but `limits set` has no path
  to change it.

The `bounds` column records the floor the standard imposes, when there is
one. The `reference` column names the RFC and section the
rule comes from.

## Adjustable limits

| key | default | unit | kind | bounds | reference |
| --- | --- | --- | --- | --- | --- |
| `quota` | 5368709120 | bytes | adjustable | | no standard mandate |
| `submission-rate` | | count | adjustable | | no standard mandate |
| `new-recipients-per-day` | | count | adjustable | | no standard mandate |
| `queue-give-up` | 432000 | seconds | recommended | at-least 345600 | RFC 5321 §4.5.4.1 (4-5 days recommended) |
| `queue-retry-base` | 60 | seconds | recommended | at-least 1800 | RFC 5321 §4.5.4.1 (30 minutes recommended) |
| `queue-retry-cap` | 3600 | seconds | adjustable | | no standard mandate |
| `queue-delay-warning` | 14400 | seconds | adjustable | | no standard mandate |
| `inbound-rate-per-ip` | | count | adjustable | | no standard mandate |
| `inbound-rate-per-sender` | | count | adjustable | | no standard mandate |
| `max-connections-per-listener` | protocol defaults | count | adjustable | | no standard mandate |
| `max-connections-per-ip` | 20 | count | adjustable | | no standard mandate |
| `max-connections-per-account-per-ip` | 10 | count | adjustable | | no standard mandate |
| `max-connections-per-account-total` | 50 | count | adjustable | | no standard mandate |
| `masked-addresses-max` | 100 | count | adjustable | | no standard mandate |
| `first-time-sender-delay` | 0 | seconds | adjustable | | no standard mandate |
| `greylist-delay` | 0 | seconds | adjustable | | no standard mandate |
| `queue-concurrency` | 8 | count | adjustable | | no standard mandate |
| `queue-per-domain-concurrency` | 2 | count | adjustable | | no standard mandate |
| `queue-backoff` | 60,300,900,3600 | seconds | adjustable | | no standard mandate |
| `max-message-size` | 26214400 | bytes | must | at-least 65536 | RFC 5321 §4.5.3.1.7 (at least 64K octets) |
| `max-recipients` | 100 | count | must | at-least 100 | RFC 5321 §4.5.3.1.8 (at least 100) |
| `message-memory-budget` | derived | bytes | adjustable | | no standard mandate |
| `min-data-rate` | 10240 | bytes-per-second | adjustable | | no standard mandate |
| `data-rate-grace` | 120 | seconds | adjustable | | no standard mandate |
| `junk-command-limit` | 100 | count | adjustable | | no standard mandate |
| `max-session-time` | 1800 | seconds | adjustable | | no standard mandate |
| `preauth-timeout` | 60 | seconds | adjustable | | no standard mandate |
| `known-network-window` | 2592000 | seconds | adjustable | | no standard mandate |
| `max-mailbox-connections-per-ip` | 200 | count | adjustable | | no standard mandate |
| `max-http-connections` | 1024 | count | adjustable | | no standard mandate |
| `max-http-connections-per-ip` | 256 | count | adjustable | | no standard mandate |

## Fixed limits

The limits the server hard-codes and a client can run into. A number is read
from the constant the server enforces, and a test fails when a constant that
reads as a limit in the SMTP, POP3, IMAP, ManageSieve, Sieve, JMAP and SPF
modules (and the address, mailbox name and header rules in `util`) is
neither a row here nor excused in the test with a reason. Two rows are rules
and not constants: `smtp-never-bounce-a-bounce` is fixed text, and
`tls-minimum-version` is the oldest of the versions every listener is built
with. `epistle limits set` has no path to change any of them.

The 64-octet local-part limit (`smtp-local-part-length`) applies to identities,
authenticated submission, the submission listener and recipients. An envelope sender
that an unauthenticated connection to the receiving listener presents may have a
local part up to the whole-address limit of 254 octets, and the queue reuses that
address as sender or as bounce recipient with the same bound. RFC 5321 section
4.5.3.1 sets what a receiver must accept, not a ceiling, so this is a choice the
server makes. A forward whose SRS sender would exceed 254 octets is not sent and is
reported back to the sender. A bounce sent to an SRS address with a local part over
64 octets is refused at RCPT TO.

The `class` column says how strongly a standard ties the limit:

- `must`: the standard makes it mandatory; the server is broken below it.
- `should`: the standard recommends it and clients may rely on it (the JMAP
  request limits are the least RFC 8620 §2 recommends a server to offer).
- `own`: no standard fixes the number; it is a bound epistle picked.

The idle timers of POP3 (10 minutes) and IMAP (30 minutes) are the
inactivity timers of a signed-in session. Before sign-in the session is
bounded by `preauth-timeout` (60 seconds by default), which is a limit of its
own and not one of the MUSTs above.

A script name longer than 200 octets, which RFC 5804 §1.6 requires a server
to accept up to 512, is kept under a file named after its SHA-256 digest,
with a `.name` file beside it that holds the name. A name that starts with
`~sha256-` is refused, and a script file put in the directory by hand is
listed only when its file name is its own name (200 octets or fewer) or it
has the `.name` file; any other is left out of the list, with a warning in
the log.

| key | value | unit | class | reference |
| --- | --- | --- | --- | --- |
| `smtp-line-length` | 998 | octets | must | RFC 5321 §4.5.3.1.6 (998 octets excl. CRLF; 1000 incl. CRLF) |
| `smtp-command-line` | 512 | octets | must | RFC 5321 §4.5.3.1.4 (at least 512 octets incl. CRLF; 512 are accepted excl. CRLF) |
| `smtp-command-minimum-timeout` | 300 | seconds | should | RFC 5321 §4.5.3.2.7 (a timeout of at least 5 minutes) |
| `smtp-never-bounce-a-bounce` | true | boolean | must | RFC 5321 §3.6.3 (no notification about a notification) |
| `smtp-address-length` | 254 | octets | must | RFC 5321 §4.5.3.1.3 (path of 256 octets with the angle brackets) |
| `smtp-local-part-length` | 64 | octets | must | RFC 5321 §4.5.3.1.1 (local part of 64 octets) |
| `smtp-domain-length` | 253 | octets | must | RFC 5321 §4.5.3.1.2 and RFC 1035 §2.3.4 (255 octets on the wire, 253 as written) |
| `smtp-domain-label-length` | 63 | octets | must | RFC 1035 §2.3.4 (labels of 63 octets) |
| `smtp-received-hop-limit` | 100 | count | should | RFC 5321 §6.3 (a Received count near 100 is a loop) |
| `smtp-header-fields` | 9900 | count | own | no standard mandate |
| `smtp-error-streak` | 20 | count | own | no standard mandate (consecutive error replies before the connection is dropped) |
| `pop3-command-line` | 512 | octets | must | RFC 2449 §4 (commands of at least 255 octets) |
| `pop3-idle-timeout` | 600 | seconds | must | RFC 1939 §3 (an inactivity timer of at least 10 minutes; before sign-in preauth-timeout bounds the session) |
| `pop3-error-streak` | 20 | count | own | no standard mandate (consecutive -ERR replies the client earns by its own errors before the connection is dropped; a [SYS/...] reply is not counted, and the acceptance of a USER does not clear the streak because the password that follows can still be refused) |
| `pop3-unavailable-streak` | 200 | count | own | no standard mandate (consecutive replies for a message that cannot be read before the connection is dropped) |
| `pop3-messages-per-session` | 100000 | count | own | no standard mandate (messages a session lists; the newest when the inbox holds more) |
| `pop3-message-octets` | 67108864 | octets | own | no standard mandate (largest message a session lists and retrieves) |
| `imap-command-line` | 32768 | octets | own | no standard mandate |
| `imap-command-literal` | 8192 | octets | own | no standard mandate (largest literal a command other than APPEND or REPLACE may carry) |
| `imap-command-literals` | 64 | count | own | no standard mandate (literals one command other than APPEND or REPLACE may carry) |
| `imap-fetch-items` | 256 | count | own | no standard mandate (distinct data items one FETCH may name) |
| `imap-search-keys` | 256 | count | own | no standard mandate (distinct top-level criteria one SEARCH, SORT, THREAD or ESEARCH may carry) |
| `imap-preauth-literal-octets` | 4096 | octets | own | no standard mandate (literal octets a connection may send before it signs in) |
| `imap-idle-timeout` | 1800 | seconds | must | RFC 3501 §5.4 (an autologout timer of at least 30 minutes; before sign-in preauth-timeout bounds the session) |
| `imap-error-streak` | 20 | count | own | no standard mandate (consecutive BAD replies before the connection is dropped) |
| `imap-keywords-per-message` | 32 | count | own | no standard mandate |
| `imap-keyword-length` | 64 | octets | own | no standard mandate |
| `imap-mailbox-depth` | 16 | count | own | no standard mandate |
| `imap-mailbox-name-length` | 255 | octets | own | no standard mandate (NAME_MAX of the common filesystems) |
| `imap-fetch-response-octets` | 33554432 | octets | own | no standard mandate (FETCH data a session builds before it answers NO [LIMIT]; the first message of an answer is sent whole, so a larger message can still be fetched alone) |
| `imap-search-depth` | 64 | count | own | no standard mandate |
| `imap-vanished-log-octets` | 4194304 | octets | own | no standard mandate (the expunge log of one mailbox, which answers VANISHED (EARLIER); past it the oldest entries are dropped, so a client whose last known mod-sequence is older than the oldest entry kept is told the expunges from that entry on) |
| `imap-metadata-value-octets` | 16384 | octets | own | no standard mandate |
| `imap-metadata-entries-per-store` | 100 | count | own | no standard mandate |
| `imap-metadata-store-octets` | 65536 | octets | own | no standard mandate |
| `imap-metadata-account-octets` | 1048576 | octets | own | no standard mandate |
| `managesieve-script-size` | 1048576 | octets | own | no standard mandate |
| `managesieve-scripts-per-account` | 50 | count | own | RFC 9661 (maxNumberScripts capability) |
| `managesieve-script-name-length` | 128 | characters | must | RFC 5804 §1.6 (names of up to 128 characters) |
| `managesieve-script-name-bytes` | 512 | octets | must | RFC 5804 §1.6 (128 characters take up to 512 octets) |
| `managesieve-auth-failures` | 3 | count | own | no standard mandate (failed AUTHENTICATE attempts before the connection is dropped) |
| `managesieve-idle-timeout` | 1800 | seconds | own | no standard mandate |
| `sieve-redirects` | 4 | count | own | RFC 9661 (maxNumberRedirects capability) |
| `sieve-fileinto` | 8 | count | own | no standard mandate |
| `sieve-flags` | 32 | count | own | no standard mandate |
| `sieve-flag-length` | 64 | octets | own | no standard mandate (the IMAP keyword limit) |
| `sieve-nesting-depth` | 64 | count | own | no standard mandate |
| `sieve-variable-length` | 4096 | octets | own | RFC 5229 §4.1 (a server may keep as little as 4000 octets) |
| `sieve-variables-total-bytes` | 65536 | octets | own | no standard mandate |
| `sieve-variables` | 128 | count | own | no standard mandate |
| `caldav-query-work` | 100000 | count | own | no standard mandate |
| `caldav-query-request-work` | 2000000 | count | own | no standard mandate |
| `caldav-query-read-bytes` | 268435456 | octets | own | no standard mandate |
| `caldav-filter-components` | 32 | count | own | no standard mandate |
| `caldav-filter-properties` | 64 | count | own | no standard mandate |
| `caldav-freebusy-window` | 34560000 | seconds | own | no standard mandate |
| `caldav-freebusy-items` | 50000 | count | own | no standard mandate |
| `caldav-freebusy-file-size` | 8388608 | octets | own | no standard mandate |
| `caldav-freebusy-periods` | 10000 | count | own | no standard mandate |
| `webdav-entry-bytes` | 4096 | octets | own | no standard mandate |
| `webdav-collection-members` | 50000 | count | own | no standard mandate |
| `webdav-depth` | 16 | count | own | no standard mandate |
| `sieve-variable-name-length` | 64 | octets | own | no standard mandate |
| `sieve-steps` | 20000 | count | own | no standard mandate |
| `sieve-work` | 268435456 | octets | own | no standard mandate |
| `sieve-headers` | 10000 | count | own | no standard mandate |
| `sieve-header-name-length` | 998 | octets | own | RFC 5322 §2.1.1 (lines of 998 octets) |
| `sieve-vacation-mime-line-length` | 998 | octets | own | RFC 5322 §2.1.1 (lines of 998 octets) |
| `sieve-body-window` | 1048576 | octets | own | no standard mandate |
| `sieve-header-name-values` | 1000 | count | own | no standard mandate |
| `sieve-header-name-window` | 65536 | octets | own | no standard mandate |
| `sieve-header-names-per-lookup` | 16 | count | own | no standard mandate |
| `sieve-pattern-length` | 256 | characters | own | no standard mandate |
| `sieve-wildcards` | 32 | count | own | no standard mandate |
| `jmap-max-size-request` | 10000000 | octets | should | RFC 8620 §2 (maxSizeRequest, at least 10000000 recommended) |
| `jmap-max-calls-in-request` | 16 | count | should | RFC 8620 §2 (maxCallsInRequest, at least 16 recommended) |
| `jmap-max-concurrent-requests` | 4 | count | should | RFC 8620 §2 (maxConcurrentRequests, at least 4 recommended) |
| `jmap-max-concurrent-upload` | 4 | count | should | RFC 8620 §2 (maxConcurrentUpload, at least 4 recommended) |
| `jmap-max-objects-in-get` | 500 | count | should | RFC 8620 §2 (maxObjectsInGet, at least 500 recommended) |
| `jmap-max-objects-in-set` | 500 | count | should | RFC 8620 §2 (maxObjectsInSet, at least 500 recommended) |
| `jmap-event-source-min-ping` | 1 | seconds | own | RFC 8620 §7.3 (ping interval) |
| `jmap-event-source-max-ping` | 300 | seconds | own | RFC 8620 §7.3 (ping interval) |
| `jmap-event-streams-per-caller` | 4 | count | own | no standard mandate |
| `jmap-websockets-per-caller` | 4 | count | own | no standard mandate |
| `jmap-websocket-idle-timeout` | 300 | seconds | own | no standard mandate |
| `jmap-push-subscriptions-per-caller` | 16 | count | own | no standard mandate |
| `jmap-max-filter-text` | 1024 | octets | own | no standard mandate |
| `spf-max-dns-lookups` | 10 | count | must | RFC 7208 §4.6.4 (max 10 DNS-querying terms) |
| `spf-max-void-lookups` | 2 | count | should | RFC 7208 §4.6.4 (void lookups limited to 2) |
| `spf-max-mx-names` | 10 | count | must | RFC 7208 §4.6.4 (max 10 MX records per mx mechanism) |
| `ban-strike-line` | 256 | count | own | no standard mandate |
| `tls-minimum-version` | 1.2 | version | must | RFC 8996 (TLS 1.0/1.1 prohibited) |

An `AUTH` command and the lines of its exchange may be 998 octets, because a
credential does not fit in 512; every other command line keeps the 512 of
`smtp-command-line`.

## Saved threads bounds

These bounds of the [saved threads](configuration.md#threads) are fixed in the
server and are not in the catalog above:

- The records and index entries of the threads kept in memory number at most
  350,000 for all the accounts together, which holds that cache under about
  64 MB. The accounts used the longest ago leave it first, and one that alone
  passes the bound is read again from its files each time it is used.
- One call gives a thread to at most 500 stored messages that lack one; the
  rest get theirs from later calls or from the pass made when the server
  starts.
- A call waits at most 5 seconds for the lock of the threads of an account,
  and a delivery or an IMAP append at most 250 milliseconds. A copy waits at
  most 250 milliseconds to note its source.

## WebDAV, CalDAV and CardDAV bounds

These bounds are fixed in the server and are not in the catalog above,
because `limits set` cannot change them. They keep one request from costing
more than a fixed amount of work or memory:

- A request body for `PROPFIND`, `REPORT`, `MKCOL` or the scheduling outbox
  is read up to 1 MiB; more is `413`. A file `PUT` is read up to 50 MiB,
  except a `.ics` or `.vcf`, which is held to 4 MiB (`413`). A `GET` serves
  a file of at most 50 MiB; a longer one is `413`.
- A `PROPFIND` with `Depth: 1` answers within the same reply budget as a report
  (below); a listing that does not fit is `507` with
  `DAV:number-of-matches-within-limits`, and the client asks for a smaller
  collection or for the resources it needs by name.
- A `calendar-multiget` or `addressbook-multiget` may name 1000 distinct
  resources. Two spellings of one resource count once. More is `413`.
- A `calendar-query` object may cost 100000 steps, which every component of the
  object shares. A step is a component visited, a property that a prop-filter
  reads, an occurrence produced, or a step of recurrence work. A recurrence
  period costs what it visits: a daily period one step and one for each entry of
  its `BYDAY`, `BYMONTHDAY` and `BYMONTH` lists; a weekly period one step and one
  for each `BYDAY` weekday, counted against each `BYMONTH` entry; a monthly
  period 32 steps for the month and for each `BYDAY` and `BYMONTHDAY` entry, and
  a yearly period that for each month it selects, so a yearly rule with `BYDAY`
  and no `BYMONTH` pays for all twelve months. A repeated entry of a list counts
  once. A list longer than the standard allows (12 `BYMONTH`, 62 `BYMONTHDAY` or
  749 `BYDAY` entries, repeats included) makes the rule unsupported, and a
  calendar query still expands it. An object that exhausts that
  budget is answered with its own `507` inside the `207` reply, and the request
  goes on with the other objects. The objects of one request share a further
  budget of 2000000, so a large collection cannot multiply the bound; a request
  that exhausts it ends with a `507` on the collection carrying
  `DAV:number-of-matches-within-limits` and keeps the results found so far.
  Property comparisons are part of that budget too: each costs one step plus
  one per 256 bytes of the value and the needle, so a long value is paid for in
  full. An object of more than 100000 property lines is not searched at all and
  gets the same `507`, because part of it would be unseen. A filter names at
  most 32 comp-filters and 64 prop-filters; more is `403` with
  `CALDAV:supported-filter`.
- An `addressbook-query` has the same step bounds as a `calendar-query` and a
  lower property bound: a card may cost 100000 steps, a prop-filter reads every
  property of the card, the cards of one request share 2000000, a card of more
  than 20000 property lines gets its own `507`, and a request that runs out ends
  with a `507` on the collection. A filter names at most 64 prop-filters and 64
  text-matches; more is `403` with `CARDDAV:supported-filter`.
- `DELETE`, `MOVE` and `COPY` honour `If-Match` and `If-None-Match` on their
  source, judged under the account's lock once the resource is found: a stale
  tag answers `412` and nothing is removed or copied. A missing resource still
  answers `404`.
- An `ETag` is quoted and made of the size, the inode number and the
  modification time in nanoseconds of the file. A write stores a new file and
  renames it onto the name while the file it replaces still exists, so the new
  file has an inode of its own: a `PUT` with `If-Match` answers `412` when the
  file was written after the tag was read, even by a write of the same size
  within one clock tick. This holds while the inode number of the file read is
  not given to another file. Once a file is removed or replaced, the filesystem
  can give its inode number to a later file; a write of the same size in the
  same clock tick can then carry the tag of an earlier version, and an
  `If-Match` with that tag is accepted. On a platform without inode numbers the
  inode is reported as `0`, so the tag is the size and the modification time
  alone, and two writes of the same size in one tick share it. The form of the
  tag changes at the upgrade: a tag read before it matches nothing afterwards,
  so a conditional request that sends one gets `412` once for each resource and
  the client fetches the resource again.
- A file being written is held under a name ending in `.dav-staging`. It is not
  counted against the quota or against the entries of its collection. A write
  that is dropped removes its own file, and the server removes the ones older
  than an hour when it starts.
- A `calendar-query`, `addressbook-query` or `free-busy-query` body is read up
  to 64 KiB; more is `413`.
- The body of a report reply is at most 24 MiB and 64 KiB, counted after escaping.
  A resource that does not fit is answered with its own `507` inside the `207`,
  and the client asks for it on its own. A query that runs out ends with a
  `507` on the collection carrying `DAV:number-of-matches-within-limits`, and
  keeps the results that fitted; such a query cannot be continued, so a client
  with a large collection asks for the etags alone (a request naming only
  `getetag` gets no content) and fetches the objects with multigets. A file too long for any reply is answered
  `507` by name too, never left out.
- A first `sync-collection` lists at most 50000 members, fewer when their names
  are long, because the reply budget above holds; a collection with more
  answers `507` with `DAV:number-of-matches-within-limits` and no token, since a
  first sync has no position to resume from. That client lists the collection
  with `PROPFIND` instead. An incremental sync that runs out stops with `507` on
  the collection and the token of the last change it delivered. Its data, when
  asked for, follows the reply budget above.
- A character XML 1.0 cannot carry (most control characters) in a stored object
  is sent as U+FFFD, so one dirty object never spoils the reply for the rest.
- A `MOVE` or `COPY` onto a `.ics` or `.vcf` name is held to the 4 MiB limit too.
- A resource name with a control character is refused (`400`). A file made
  earlier under such a name can still be removed or moved away.

The `413` and `507` answers of a report carry
`DAV:number-of-matches-within-limits` in a `DAV:error` body.

## Answers on the plain-HTTP listeners

The API and JMAP, WebDAV, autoconfig, ACME and metrics listeners end a
connection whose client does not take the answer. These bounds are fixed:

- A write that the client does not accept a single octet of for 30 seconds
  is cut, so a client that stopped reading loses its connection and its
  place in the listener's cap.
- Once an answer has sent 1 MiB, the client has to keep up with 10 KiB a
  second over each 30 seconds in which a write waits; a client below that is
  cut. Only the time in which a write waits counts, so time in which the
  server sends nothing does not. Each answer that a route or a fallback
  produces on a keep-alive connection is counted from zero. A `404` for a
  path that no route serves, and the answers the HTTP server writes itself
  (such as `400` and `431`), are counted with the answer before them. A
  WebSocket connection is one answer for this count.

A file `GET` is sent in 64 KiB frames as the client takes them, not read
whole before the first octet goes out. A read error, or a file that gets
shorter after its head was read, ends the connection before the body is
complete, so the client gets fewer octets than its `Content-Length` says;
a read error used to answer `404`. The JMAP download and the attachments
are still built whole in memory: a stored message is decrypted as one piece,
so a download needs memory for its size while the connection is served. The
REPORT replies are built whole too, within the reply budget above, and so is
the MTA-STS policy file, which is parsed before it is answered.

## JMAP bounds

These bounds are fixed in the server and are not in the catalog above, because
`limits set` cannot change them:

- One `Email/get` call returns at most 8 MiB of decoded body text (before JSON
  escaping, so the reply can be up to six times larger when the text holds
  control characters), counted over all the messages and parts it names. The
  budget is spent in mailbox order, not in the order of the ids: a message in a
  mailbox listed earlier is answered whole first, and a later one is cut where
  the budget ends. A value that does not fit carries `isTruncated: true`; a
  `maxBodyValueBytes` below the room left applies as well. The budget bounds the
  reply, not the work: a call names at most 500 ids, reads each of their
  messages whole and parses it, and every selected value is decoded before the
  budget cut.
- A stored PushSubscription holds at most 4 KiB, counted on the object as the
  server keeps it, with its `id` and `verificationCode`. A `create` or `update`
  that would make it larger is refused with `tooLarge`, and the answer names the
  limit. `keys`, when given, is an object of strings.

## Failing a MUST or a SHOULD

`epistle limits set` runs the candidate value through three checks in
order: the value's own type (size, duration, count), the catalog's
standard floor (the `at-least` in the table above), and finally
`Config::validate()` on the resulting configuration. The `at-least 100`
floor on `max-recipients` (100) and the 64K floor on `max-message-size` are
the MUSTs among the adjustable keys (the operator may set a value above
them): a value below the first is refused with

```
refused: RFC 5321 §4.5.3.1.8 requires accepting at least 100 recipients
refused: RFC 5321 §4.5.3.1.7 requires accepting messages of at least 64K octets
```

The SHOULD floors on `queue-give-up` and `queue-retry-base`
are accepted with a warning naming the recommendation:

```
warning: queue-give-up is below the 4 days RFC 5321 §4.5.4.1 recommends; recipients will bounce sooner than the standard expects
warning: queue-retry-base is below the 30 minutes the RFC recommends; the first retry is sooner than receivers expect
```

The warnings are printed at start-up so a configuration that was
edited months ago still tells the operator what was crossed. The
audit trail keeps both the saved value and the warning line so the
deviation is visible later.

## Known limits of CalDAV free-busy

The free-busy answer (`free-busy-query` and the scheduling Outbox `POST`) and
the time ranges of `calendar-query` read times the same way. A `TZID` is looked
up in the time zone database of the host or container image
(`/usr/share/zoneinfo`), else in the `VTIMEZONE` of the same object, else in a
table of the names Outlook writes. Floating times and all-day events are read
in the zone of the calendar (the `calendar-timezone` object kept as
`.calendar-timezone` in the collection), else of the account (the same file at
the root of its tree), else of
[`[calendar] default_timezone`](configuration.md#calendar). These limits remain:

- An event whose `TZID` none of these resolves counts as busy at every offset it
  could have, from 14 hours before its wall-clock time to 12 hours after its
  end. The log names each such identifier once.
- Zone data comes with the host's or image's `tzdata` package, so an update of
  that package changes it. A host without one, such as Windows, resolves a
  `TZID` from the `VTIMEZONE` alone.
- A `DURATION` in days on a timed event is read as that many times 24 hours,
  also across a daylight-saving change.

Rules the server does not evaluate (`BYSETPOS`, `BYWEEKNO`, `BYYEARDAY`, time
parts, frequencies finer than a day, `YEARLY` with `BYDAY` and no `BYMONTH`),
in an event or in the `VTIMEZONE` it needs, are refused with `403` when the
event can reach the range asked for, never answered as free. Zone expansion,
exceptions and overrides count against `caldav-freebusy-items`.

## Known limits of calendar alarms

An alarm more than an hour late, counted from the time the alarm is due, is not
sent: after the server was down, the
reminders that came due while it was down are never mailed. Repetitions given
with `RDATE` are not followed, and a change made with `RANGE=THISANDFUTURE` on a
recurrence is not applied to the occurrences after it; only the `RRULE`,
`EXDATE` and `RECURRENCE-ID` overrides of an event are.

A reminder is sent at least once. It can go out twice when the account is given
to a new holder while its delivery is under way, or after a crash between the
delivery and the record of it. Two alarms of one event whose triggers mean the
same, such as `-PT900S` and `-PT15M`, are one, and a trigger rewritten in
another form is not sent again.

An event whose `UID` is longer than 1024 octets has no alarms, and an alarm
whose `TRIGGER` line is longer than 256 octets is not sent. The log says so
once.

A recurring event is looked ahead as far as its earliest trigger reaches, up to
53 weeks: a trigger longer than that does not come due for a later occurrence.
Rules of `DAILY` or longer periods are followed. Of an event that repeats
`SECONDLY`, `MINUTELY` or `HOURLY` only the first occurrence has its alarms. A
rule with `COUNT` that selects days (`BYDAY`, `BYMONTHDAY`, `BYMONTH`) is walked
from its first occurrence, within 100,000 steps per scan: a series too old for
that is not followed to today. Both are logged once a day for each event. All the
recurrences of one account have 2,000,000 steps per scan: once they are spent,
the recurring events left are not judged in that scan; events that do not repeat
still are. A scan keeps at most 100,000 overridden occurrences of an account,
and a series may then alarm for one that was moved. Going over either is logged
once a day for the account. A
delivery the server refuses is tried again at the next scan, for as long as the
alarm is less than an hour late, and does not count against the daily limit.
The day of the 200 is the UTC day, and a clock moved back does not start the
count again. The count of the day is kept with the record of what was sent, so it holds
across a restart. If that record does not parse, a new one is started: the
alarms already due are not sent, and the count starts again. Only the first 20
alarms of an event are read. While the record cannot be written (full disk,
folder not writable) at most one more email goes out and nothing after it until
a write works.
The `Subject` of the email keeps the first 200 characters of the event's title,
with `…` when it was cut. The body keeps at most the first 4 KB of the title,
also ending in `…` when it was cut.
