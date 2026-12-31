# Security

epistle is built secure-by-default and fail-closed: a misconfiguration or a
failed safety check aborts rather than degrading silently. This page summarizes
the controls in place and how to report a vulnerability.

For the requirement-by-requirement mapping to OWASP ASVS Level 3 — each control
tied to the file and mechanism that implements it — see the
[ASVS L3 sweep](asvs.md). For the assessor's view, one row per threat with the
control, its test and the residual risks, see the [threat model](threat-model.md).

## Transport

- **Authentication never crosses cleartext.** SMTP `AUTH` and IMAP `LOGIN`/
  `AUTHENTICATE` are refused until the session is inside TLS; POP3 is
  implicit-TLS only (no plaintext port 110), and ManageSieve requires a
  STARTTLS upgrade before authentication.
- **TLS for the mail protocols** is the server's own job (built-in ACME, or
  manual PEM). Outbound delivery uses STARTTLS and verifies the MX certificate
  against the public trust anchors by default (`[queue] outbound_tls = "strict"`):
  a remote with a self-signed or expired certificate and no DANE or MTA-STS
  policy is deferred. `opportunistic`, which accepts any certificate, is an
  opt-in; MTA-STS enforce, DANE, or a sender's REQUIRETLS authenticate the
  certificate under either setting. A message that asked for REQUIRETLS is
  delivered directly to a recipient's mail server only when that server is
  DNSSEC-validated or covered by an MTA-STS enforce policy, and only over a
  session that offers REQUIRETLS, which is then requested on `MAIL FROM`. A
  configured relay rule does not lower the request: the relay must offer
  STARTTLS and REQUIRETLS, but the DNSSEC and MTA-STS condition applies to
  direct delivery only. The connection to an unverified mail server is opened
  before it is turned away, so each such exchanger is connected to and sent no
  command. Copies made by forwards and redirects keep the request, and
  so does a bounce that comes back through SRS, and the failure report and
  the delay warning of the message. A failure
  report is sent with a null return path, so one that cannot be delivered this
  way is dropped at expiry without a notice. Otherwise the message waits, and
  when it expires it is returned with `5.7.30`.
- **`TLS-Required: No`** (RFC 8689) lets one of your own senders deliver a
  message where MTA-STS or DANE would refuse an unverified connection, for
  instance to tell a domain its certificate expired. The queue still uses
  STARTTLS when the MX offers it, accepts any certificate for that message,
  and logs each policy it set aside. The field is honoured only on mail your
  accounts submit: inbound mail loses it before it is stored or forwarded,
  so nobody else can downgrade your policy. REQUIRETLS on the same message
  wins and the field is ignored (RFC 8689 section 4.1).

## Authentication

- **Passwords** are stored as **argon2id** PHC hashes — never plaintext, never
  reversible. The cost is explicit: 19456 KiB of memory, 2 iterations and 1
  lane by default (the OWASP minimum), raised with `[auth] argon2_*` (the
  server takes it when it starts) and the configured cost is shown by
  `epistle status` (area `argon2`). A hash below the cost in force, account
  password or app password, is rewritten at the next correct sign-in; a
  stronger one is never lowered. Only accounts in `accounts.toml` are
  rewritten; an account in `[[accounts]]`, SQL or LDAP keeps the hash its own
  source holds.
- **Breached / common passwords are refused locally**, with no network call.
  The bundled set merges the curated starter list under `src/password/`
  with the NCSC top-100k most-used passwords from `danielmiessler/SecLists`
  (`Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt`,
  committed under `src/password/breached_top100k.txt` so the build needs no
  network, and filtered to the 1,203 entries of 12 to 64 printable-ASCII
  characters, the only ones the lookup can reach). SecLists is MIT-licensed;
  the underlying list was published by the UK National Cyber Security Centre
  under the Open Government Licence v3.0. The file header and
  `debian/copyright` carry both credits. The
  lookup is case-insensitive (the in-memory set is keyed by the
  case-folded form) and only runs on inputs that have already cleared the
  12-to-64-character printable-ASCII gate, so a strong random credential
  is unaffected.
- **Password character set**: length 12-64 printable ASCII by default; `[auth] min_password_length` and `max_password_length` move the length within the floors of the configuration reference (8, and 64 as the lowest maximum), and `forbidden_passwords_file` adds the operator's own refused passwords.
  Operators that need non-ASCII passwords can opt in with
  `[auth] unicode_passwords = true`. With the flag on the policy accepts
  any non-control Unicode scalar, normalises with NFKC on both set and
  verify (RFC 8265 OpaqueString profile, RFC 5802 SASLprep / RFC 7677
  in spirit), counts length in scalars, and keeps the 64-character
  ceiling on the normalised form. A password set with one keyboard
  verifies from another. The flag is off by default because older IMAP
  and POP clients mangle non-ASCII credentials in AUTH PLAIN/LOGIN on
  the wire — the operator opts in knowing their clients need to normalise
  consistently, which SCRAM-SHA-256's standard preparation already does.
  See [the configuration reference](configuration.md#auth-unicode_passwords-auth-unicode_passwords--true).
- **SCRAM-SHA-256** authenticates without the password crossing the wire, and
  **SCRAM-SHA-256-PLUS** adds TLS channel binding (`tls-server-end-point`) with
  downgrade rejection (RFC 5802 §6). `-PLUS` is offered when a static `[tls]`
  certificate is configured; under ACME (where the certificate is renewed at
  runtime) it is omitted and clients use SCRAM-SHA-256.
- **The SCRAM exchange over SMTP ends with an acknowledgement.** The server
  sends the server-final (the `v=...` signature the client checks) as a `334`
  challenge, and the client acknowledges it with the empty line; only then does
  the server answer `235 2.7.0 authentication successful`. The server-final
  cannot ride on the `235`, because SMTP has no room for the SASL "additional
  data with a successful outcome" (RFC 4954 §4), so it travels as a challenge
  instead. A client that answers that challenge with anything other than the
  empty line (or `*`, which cancels the exchange) gets a `501` and stays
  unauthenticated: a correct proof alone does not open the session. IMAP has no
  such last round — there the server-final travels in the response code of the
  `OK` that closes the `AUTHENTICATE` — so an IMAP client sees one message
  fewer than an SMTP one.
- **SCRAM verifiers** stored next to the argon2id hash are derived with
  600000 PBKDF2-HMAC-SHA256 iterations by default (the OWASP 2023 figure, and
  the floor of `[auth] scram_iterations`, which can only raise it), so the
  verifier is not a cheaper target than the hash for someone who reads
  `accounts.toml`. A verifier from an older version keeps the iteration
  count it was derived with, which the server announces in the exchange,
  and is rewritten at 600000 under a fresh salt the next time the account
  logs in successfully with PLAIN or LOGIN. Accounts in `mail.toml` carry
  no verifier and are never rewritten. `[auth] scram = false` turns SCRAM
  off entirely: the mechanisms are no longer offered and no verifier is
  stored for new passwords, so `accounts.toml` holds only argon2id hashes
  once every account has changed its password.
- **OAuth2/OIDC** (OAUTHBEARER/XOAUTH2) bearer tokens are verified against the
  configured issuer/audience/key. The tokens of the built-in authorization
  server carry the internal identifier of their account, which JMAP, IMAP and
  SMTP check against the account that holds the name now, and removing an
  account deletes its refresh tokens, so a token does not outlive the account
  to sign in whoever takes its name (see "Account identifier" in
  `docs/storage.md`).
- **TOTP** two-factor (RFC 6238) is checked in the IMAP/SMTP auth paths. The
  secret is encrypted at rest only when at-rest encryption is on (see "Data at
  rest").
- **A code serves once.** The server keeps the time step of the last code it
  accepted for a factor, on disk and shared between processes, and refuses a
  code of that step or an earlier one on every path that checks TOTP. Of two
  sign-ins with one code at once, one is admitted. A mail client that saved the
  password followed by a code is refused when it reconnects: give it an app
  password. WebDAV clients send the credential with every request, so each
  request needs a new code.
- **Recovery codes.** Ten single-use codes of 80 bits
  (`abcd-efgh-ijkl-mnop`), shown once when a factor is confirmed or the set is
  replaced (`epistle account 2fa enroll` and `... recovery regenerate`, or the
  [API routes](api.md)) and kept as argon2id hashes, are typed where the TOTP
  code goes. They sign in over the mail protocols' PLAIN
  and LOGIN, which require TLS, over the API and on the authorization page, not
  over WebDAV. A wrong or used code is refused as a wrong password is and counts
  for the same bans; checking a candidate that has the shape of a code costs one
  password hash more, for every login alike. Each use is logged
  (`auth.recovery_code_used`), `epistle status` warns at two or fewer left, or
  when the records cannot be read, and removing or replacing the secret removes
  the codes. The exception is a sealed secret that cannot be opened (the storage
  key is unavailable): the factor is removed, its records stay, matching no
  other secret, and `epistle account 2fa disable` says so. A sign-in over a
  protocol closed to the account does not use a code up. Both records are in
  `second_factor.toml` in the data directory. A secret that waits for its first
  code over the API is kept there too, one for each account, and is dropped from
  the file at the next read of the waiting secrets or write of the records after
  its ten minutes.
- **One set of account rules for every way in.** PLAIN, LOGIN, SCRAM, OAUTHBEARER,
  XOAUTH2, SASL EXTERNAL, app passwords, POP3, ManageSieve, WebDAV and the API
  credential check all end in the same decision (`Directory::admit_login`): a
  disabled account never signs in, the account's `allowed_protocols` list must
  include the protocol, and a login by an address in a switched-off domain
  fails because the address no longer resolves. The account name still works in
  a switched-off domain, as `domain disable` documents. SCRAM is refused for an
  account with a TOTP secret, because the SCRAM proof is derived from the
  password alone and cannot carry the code; such an account uses PLAIN or LOGIN
  with the code appended. A bearer token from an external identity provider is
  refused for such an account in the same way, unless `[oauth]
  idp_enforces_second_factor = true` declares that the provider enforces a
  second factor itself; a token of the built-in authorization server counts as
  having passed it, since the server asks for the code when it issues one. A
  bearer token names a mailbox only through an `email` claim with
  `email_verified` true, matched against the exact address of an account.
  The same exact match applies to a SASL EXTERNAL client certificate: one that
  carries a catch-all, masked or sub-address (`user+tag@`) no longer signs in.
  A token of the built-in authorization server lives one hour. The checks of
  an app password (its network range, expiry and revocation) apply when the
  token is issued, not while it lives, and a token issued before TOTP was
  turned on for the account is good until it expires. With `signing_key` the
  configuration is refused unless the key is the private half of
  `public_key`. A refused exchange runs on decoy credentials and ends
  at the final step as a wrong password, so nothing tells a refusal from a bad
  proof. Client certificates are not asked for a TOTP code (the certificate is the
  factor), and bearer tokens are asked for it unless the issuer is declared to
  be the factor; both are asked for everything else. Before 0.12.2 SCRAM skipped the TOTP code and the disabled flag, and a
  bearer token or client certificate skipped the disabled flag.
- **No user-enumeration oracle**: an unknown user fails exactly like a wrong
  password, and repeated failures close the connection. For a password
  mechanism that includes the time: a login with no password of its own
  (unknown, disabled, receive-only, or a TOTP code that is missing) checks the
  candidate against an argon2id hash made for the purpose, so the refusal costs
  what a wrong password on a real account costs. For SCRAM, a login nobody
  holds, an account without a verifier and an account the rules refuse get the
  same server-first message as a real account: the salt is a keyed hash of the
  login under the key in `<data_dir>/scram-decoy.key` (created `0600` on the
  first start), so it is the same for that login across attempts and restarts
  and cannot be computed by a client. The iteration count is the one a new
  verifier gets. An account whose verifier was derived with an older count
  therefore still shows that count, and a login nobody holds shows the current
  one; the difference stays visible until the account's password changes, or
  until a successful PLAIN or LOGIN sign-in rewrites its verifier. The exchange
  ends at the proof like a wrong password. A data directory that refuses the
  file does not stop the server: it keeps a key of its own for the process, logs
  a warning, and the salts then change at each start. Before 0.12.2 an unknown
  login was refused at the first message, instantly, while a real one was
  challenged, and a failed IMAP or SMTP password
  check for an unknown login returned in microseconds.
  A right password, or a right app password, for an account whose
  `allowed_protocols` leaves this protocol out is refused after the same hashes
  as a wrong one.
- **A credential change ends the sessions it replaces.** A password change or reset, a
  second-factor change, the revocation or rotation of an app password, the suspension of an
  account and its removal from its directory end the sessions opened with the former
  credential, on IMAP, POP3, ManageSieve, SMTP, JMAP push and the API, within 60 seconds
  also when the connection is idle. Access tokens are checked against the credential they
  were issued with. An API key is a credential of its own: a password change does not revoke
  it, and a key bound to an account stops working when that account is suspended or removed.
  Narrowing `allowed_protocols` ends the sessions of the protocol removed. Authorization
  codes and device approvals not yet redeemed end with the credential they were given
  under: redeeming one after a password or second-factor change, a sign-out, or the
  suspension of the account yields `invalid_grant`. The rewrite of a
  password hash after a sign-in ends nothing.
- **A password changed in LDAP is not seen.** The server keeps no credential for an account
  that comes only from LDAP, so sessions and access tokens obtained with the former password
  stay valid after it is changed in the directory. They end when the account leaves the
  result of the directory search (removed, or excluded by `user_filter`), at the next
  refresh (`[ldap] refresh_secs`, one hour by default) plus the 60 seconds above, or when
  the server restarts. No command ends the sessions of one such account at once.
- **Password checks are bounded.** The sessions run the argon2id check on the
  async worker that drives them, so a burst of sign-in attempts could hold every
  worker and keep a hash in memory per connection. Every password check now
  goes through one gate shared by the process: it hands the worker over for the
  duration of the check and lets only half the cores run at once (two at least,
  eight at most), with a line of sixteen per place behind them. An attempt that
  finds the line full is not tried at all: it gets the temporary failure of its
  protocol (IMAP `NO [UNAVAILABLE]`, SMTP `454 4.7.0`, POP3 `-ERR [SYS/TEMP]`),
  moves no strike in the ban store and does not count as a failed login. It is
  counted in `mail_auth_hash_gate_rejected_total` and the log says so at most
  every 30 seconds (`auth.hash_gate_full`). The answer depends on the load and
  on the strike locks of the login presented, and never on whether the login
  exists or what state it is in, so it tells nothing about an account. A SCRAM
  proof, a refused one included, queues behind the sign-ins that share its client
  and account in the same way (a line of its own, in the strike locks), and a
  full line gives it the same temporary failure. Each SCRAM exchange holds those
  locks across its ban-store questions and its strike, which are several round
  trips with the PostgreSQL ban store, and the waiting line is shared by the
  whole process. A SCRAM exchange of a banned login also holds the locks of the account the
login resolves to, so it waits with that account's sign-ins, and the two take
their locks in one order. The REST API keeps its own gate for bearer tokens. What is
  left:
  - While a burst lasts, a legitimate sign-in waits behind it, and with the
    line full it is told to try again. A distributed flood of about
    `17 x places` simultaneous attempts keeps the line full; a client that
    retries gets in between them, and clients that stop after one temporary
    failure do not.
  - The wait cannot be cut short by the session's own deadlines or by the
    client hanging up, and it grows with the largest number of app passwords
    any account holds, because every refusal does that much work.
  - The memory held live is bounded by the places (about 19 MiB each). The
    published builds use musl. A build from source against glibc may keep the
    memory of freed hashes (glibc raises its mmap threshold after the first
    one), so its resident size stays higher.
- **POP3 and ManageSieve say whether a failure can pass.** The text after the
  code stays, so a client that ignores codes keeps working. POP3 answers a
  refused login `-ERR [AUTH] authentication failed` (RFC 3206), the same line
  whether the user, the password or a ban was the cause, and a connection over
  a cap `-ERR [SYS/TEMP] too many connections ...`. The sign-in that finds the
  password gate full gets `-ERR [SYS/TEMP] try again later`. `[LOGIN-DELAY]` is
  never sent: the server enforces no minimum interval between logins, and a
  code on a ban would tell a banned account from a wrong password.
  ManageSieve answers a storage error that can pass (`NO (TRYLATER) "Storage
  error."`, RFC 5804 section 1.3) and `AUTHENTICATE` before TLS `NO
  (ENCRYPT-NEEDED)`. `(AUTH-TOO-WEAK)` and `(WARNINGS)` are never sent: only
  PLAIN over TLS is offered, with no policy that calls it too weak, and the
  script check accepts or refuses a script, with no warning in between.

## Authorization

The static API token is optional. With `[api]` and a listener but no
`token_hash`, bearer authentication accepts only labelled keys from
`api_keys.toml`; an absent hash cannot match an empty bearer, `sha256:`, or
any other value. An explicitly empty or malformed hash is rejected by config
validation. Init and service enable never generate a static token.
Every currently protected route has a per-key scope, including SCIM (`scim`);
OAuth grants authenticate account credentials or codes separately. No route
becomes unreachable solely by omitting the hash. Any static-only route without
a per-key scope must refuse keys with `403`, even keys holding every scope.

The unconfigured static path returns a miss without hashing or entering the
argon2 queue. It is faster than a configured SHA-256 miss, and much faster than
an uncached legacy argon2id miss. This can disclose whether static authentication
is enabled, which is configuration state; it cannot disclose a missing secret.
Configured SHA-256 comparisons and legacy argon2id verification are unchanged.

- An authenticated sender may only use a `MAIL FROM` it owns — no spoofing, no
  null reverse-path from an authenticated session.
- The message itself must carry exactly one `From` field naming one address the
  account owns, on SMTP submission and on JMAP `EmailSubmission/set`. That is
  the field the DKIM signature covers and the one DMARC judges at the receiver.
- A `Sender` field is optional. When a submission carries one, every address in
  it, and in any further `Sender` field, must be one the account owns, on SMTP
  submission and on JMAP `EmailSubmission/set`; `POST /api/v1/send` holds its
  `sender` to the same ownership rule. A field that names no address is refused.
  SMTP answers `550 5.7.1 Sender header not owned by the authenticated
  account`, JMAP `forbiddenFrom` (`invalidEmail` for an address that does not
  parse). A program that submits with a `Sender` of its own, such as a list
  manager that puts a bounce address there, needs that address to be one of the
  account's, or an alias the account may send as. Mail from a peer that did not
  log in is not a submission and is not asked.
- "Owns" is one rule for SMTP submission, `POST /api/v1/send` and JMAP
  (`Directory::owns_address`), in any letter case. An account owns the
  addresses stored for it (a dot in the local part, such as
  `name.surname@example.org`, is an ordinary address), and an enabled alias
  or list it may send as: any member when the alias names no senders, only
  the named senders when it does. An alias in another served domain works the
  same way. It does **not** own what only delivers to it: a `+tag` sub-address
  of its own address, the unknown local parts a catch-all receives, or an
  address on a domain alias (`alias.example.org`). Those are refused with
  `553` at `MAIL FROM`, `550 5.7.1` at the `From` or `Sender` header,
  `forbiddenFrom` in JMAP and `forbidden_from` in the API, as is any address of
  another account or of another domain. Loosening any of them is a decision
  about spoofing, not a fix. The table of cases lives in `src/smtp/directory/fixtures/send_as_fixture.rs`.
- Every recipient is resolved against the directory before any network work; an
  empty directory rejects everything (fail-closed).
- JMAP and `POST /api/v1/send` act for the **principal** the bearer carries,
  never for an `accountId` the request names:
  - **Admin**: the configured token, or an API key with neither `domains` nor
    `account`. Reaches every account.
  - **Domains**: an API key with `domains`. Reaches only accounts whose
    addresses all sit in those domains.
  - **Account**: an API key with `account = "<name>"` in `api_keys.toml`.
    Reaches that one account, and only through JMAP and `/api/v1/send`:
    every other route (`/api/v1/accounts`, `domains`, `queue`, SCIM, ...)
    refuses it with `403 forbidden`.
  Every route with per-tenant data applies the key's domains, not only the
  accounts routes (see "Domain-confined API keys" in the configuration
  reference for the list). A route is added together with its rule in
  `src/api/tests/keys/rules.rs`, or that test fails.
  A credential that matches no key reaches nothing. Every JMAP method, upload,
  download and the WebSocket check the account against the principal; a
  refused account gets the same `accountNotFound` (HTTP 404 on upload and
  download) as one that does not exist, and the Session lists only the
  accounts the principal reaches.
- An account whose `send` switch is off sends by no door: SMTP submission
  refuses it at `MAIL FROM`, `/api/v1/send` answers `403 sending_off`,
  `EmailSubmission/set` answers `forbiddenToSend`, and its forwards, Sieve
  redirects and rejects and vacation replies are dropped at delivery (the
  message stays in its mailbox). `VacationResponse/set` and `SieveScript/set`
  refuse to set up what would send. Reading and signing in follow `disabled`
  and `protocols`, not this switch.
- `/api/v1/send` acts for the bound account, or for the account that owns
  `from` if the principal reaches it. `from` must be owned by that account,
  the same check `EmailSubmission/set` applies to `mailFrom`; otherwise
  `403 forbidden_from`, before any rate limit is spent.
- Uploaded blobs live in a partition per account
  (`<data_dir>/blobs/accounts/<account>/`). A blob is never found under
  another account's name, whoever asks. Blobs from older versions in the
  shared pool are served only to the owner their `.owner` sidecar records.

An app password can be limited to the protocols its client needs, so that the
secret stored in a device that only sends mail cannot read the mailbox. The
limit and the account's `allowed_protocols` only narrow each other, and a right
secret on a protocol outside them does the same password work and gets the same
answer as a wrong one. Each app password keeps its last sign-in (time, address,
protocol) for its owner and the administrator; see
[app password protocols](cli.md#app-password-protocols-and-last-use).

## Process and host

- **Privilege separation**: with `[privileges]`, the daemon drops to an
  unprivileged user/group once the privileged ports are bound, and verifies the
  drop cannot be reversed (see the [configuration reference](configuration.md)).
- The configuration file must be owner-only (`0600`); the server refuses to load
  a group/world-readable file. Secrets stay in the environment via `${VAR}`.
- **The container stack** runs every service with no capabilities except four
  clamd uses to step down to its own user, on a read-only root filesystem, with
  memory and process limits; `mail` connects to PostgreSQL as a role without
  superuser that owns only its database. The measurements and the upgrade path
  are in [the container stack](operations/container.md#what-each-container-may-do).

### A private subordinate id range

Rootless Podman runs each container of the `glyndor-epistle` stack in a user
namespace whose ids map onto the block of host ids listed for the account in
`/etc/subuid` and `/etc/subgid`. Those host ids are what owns the files the
containers write, in volumes and in image storage. If another account's block
covers the same host ids, a process in its containers runs as the owner of the
mail stack's files (the database volume included), and the reverse also
holds: the namespaces are separate, the file ownership is not.

`useradd` on Debian and Ubuntu gives the first regular user `100000-165535`
(`SUB_UID_MIN 100000`, `SUB_UID_COUNT 65536` in `/etc/login.defs`), so a
fixed block for the service account would collide on most hosts. The postinst
therefore picks the lowest block of 65536 ids within `SUB_UID_MIN`/`SUB_UID_MAX`
and `SUB_GID_MIN`/`SUB_GID_MAX` that overlaps no existing entry. Packages up
to 0.10.1 assigned the fixed `100000-165535`, and `epistle check subid` fails
while that block, or any other, is shared. On upgrade the postinst moves a
shared block to a free one of the same size and shifts the owner of the
stack's files with it; the [CLI reference](cli.md#moving-an-overlapping-subordinate-id-range)
says what it does and how to run it again.

### Port 25 without root

The production shape is a rootless Podman stack under the isolated
`glyndor-epistle` account, and a rootless container cannot ask the kernel for
`CAP_NET_BIND_SERVICE`. The package therefore ships
`/usr/lib/sysctl.d/30-glyndor-epistle.conf`, which sets
`net.ipv4.ip_unprivileged_port_start = 25` so that the account can bind the
SMTP port without ever being root.

Read that as a machine-wide change, because it is one: the setting is a single
global floor, not a per-user grant, so after it is applied **any** local
unprivileged user can bind any port from 25 up, including 25, 80, 110, 143,
443, 465, 587, 993 and 995. On a dedicated mail host, where the only accounts
are the operator's and this one, that is the intended trade and it buys a
server that never holds root. On a host shared with other services or other
people, weigh it before installing: a low-privilege account there could squat a
port a real service expects to claim later. `/etc/sysctl.d` stays yours, so a
file with a higher `ip_unprivileged_port_start` there overrides the vendor one
and survives upgrades of this package; the cost is that the rootless stack then
needs a proxy or a port mapping in front of it.

## Email authentication and anti-spoofing

Inbound mail is checked with **SPF**, **DKIM**, **DMARC** (with aggregate
reports), and **ARC**; outbound is **DKIM-signed**, with **MTA-STS**, **DANE**
and **TLS-RPT** for transport authentication. See the [DNS guide](dns.md).

SPF expands its macros with an upper case macro letter URL-escaping its
expansion, as RFC 7208 section 7.3 describes, and domain names are compared
without case. `%{p}` is always `unknown`, because epistle makes no reverse-name
validation; RFC 7208 section 7.3 would give a validated name when the client has
one, so this differs from the RFC for such hosts.

DMARC judges the From field as a reader sees it. A From that names one domain
is judged against that domain's policy. A From that names several domains,
in one field or in several, is judged against the policy of each, and the
strictest policy among those that fail applies. Of a From naming more than ten
distinct domains the first ten are judged: a reject among them applies, and
otherwise the From counts as unreadable. A From whose domain cannot be read
gets `dmarc=permerror` and is filed in Junk, as a quarantine policy would file
it; it is not refused. A trailing dot on a domain is not part of it, and domains
are compared in their A-label (punycode) form.

An inbound ARC chain is verified with the algorithm each of its headers
declares: `a=ed25519-sha256` with Ed25519 over the SHA-256 digest of the
signed data, `a=rsa-sha256` with RSA over a key whose modulus is at least
1024 bits. The key type the DNS record declares has to be the one the
algorithm needs, and a record that publishes another kind of key is refused
instead of being read as whichever primitive the verifier happened to use.

## Anti-abuse

- Layered inbound filtering: **greylisting**, a **Bayesian** filter, sender
  **reputation**, and optional **DNSBL** lookups across three lists (client
  IP, envelope sender domain, URL hosts in the body), plus an external
  scanner hook. All three DNSBL lists fail open on resolver errors so a
  misconfigured upstream never blocks delivery.
- **Per-IP and per-sender message rate limits** on unauthenticated
  `MAIL FROM` (`inbound_rate_limit_per_ip_per_min`,
  `inbound_rate_limit_per_sender_per_min`). A peer or envelope that
  exceeds the cap is deferred with `450 4.7.1` so a real burst retries
  rather than bounces; the counters live under the same
  `mail_messages_rejected_total{reason="rate_limit"}` line as the other
  inbound rejections. Bounces use the null reverse-path and are skipped
  from the per-sender charge. The per-IP count is kept per client block
  (an IPv4 address, or the /64 of an IPv6 address), and the per-sender count
  per client block and sender, so a sender written by another client does
  not defer this one's mail.
- **Shared authentication ban table** (requires `[database]`). Every
  listener (SMTP submission, IMAP, POP3, ManageSieve, the API, OAuth
  device and PKCE grants) records every password-authentication outcome
  into the `auth_failure` table and consults the `auth_ban` table
  before doing any password hashing. The defaults, each one a setting in
  `[bans]` with a floor the loader enforces:
  5 failed authentications within 15 minutes fire a ban; the first ban
  lasts 15 minutes, the next on the same subject doubles (30 minutes,
  then an hour, ...), capped at 24 hours. Failures are counted on three
  subjects. The client (`ip:<addr>`) is the peer address, or its /64 for
  IPv6, because one host there owns a whole /64 and rotating inside it is
  free. The pair (`pair:<login>|<client>`) is one account seen from one
  client. The account (`account:<login>`) counts every failure too, but it
  fires at four times the threshold (20 in 15 minutes): a guess spread over
  many clients, each too few to be banned, still ends in a ban, while a
  single client cannot lock an account out for its owner, because its own
  counters stop it after five. A successful authentication clears the ban
  and the failure history of the account and of that pair, and never of the
  client, so an attacker with an account of its own cannot reset its count by
  logging in between guesses at others. A shared address (a NAT, a proxy)
  therefore accumulates the typos of everyone behind it: allow-list it
  (`epistle ban allow add`) if that is a problem. An allow-listed client is
  never banned on its address or /64 (and for IPv6 the /64 it shares with
  others is not asked about for it, so a neighbour's ban does not reach it),
  but its failures still count on the account (not on the pair, so typos
  behind a shared proxy cannot lock one account's owner out of it), or a
  trusted network could guess without limit. A route that has no client address
  (WebDAV passes one) counts every attempt on an account as one client,
  `unknown`, so the pair still stops guessing at five. Residual risk: counting is per /64, so a client with a whole IPv6
  allocation can spread guesses over its /64s (300 /64s of one /48 with four
  failures each never reach a ban); there is no ban on the /48, because a /48
  counter would ban every user of a shared /48 (hosting, ISP, office, campus)
  because of one attacker. The account ceiling above is what stops it for one
  account, and spraying across many accounts is not banned. The user of an
  account that many clients are guessing at is locked out for the length of the
  account ban as well. A credential stuffing wave from one client trips
  that client's counters. The wire response to a banned subject is identical to a wrong password (no
  oracle); the audit log records the rule that fired under the
  `auth.banned` event. The store is fail-open on database errors: a
  flapping pool returns `None` to the ban check and bumps the
  `database_unavailable` counter, the same discipline the reputation
  screen follows.
- **Banned account, known network** (requires `[database]`). When an
  account is banned, the right credentials let it in only from a
  network the account has signed in from successfully within the
  configured window (`known-network-window`, 30 days by default;
  the per-account cap of 32 networks keeps the list bounded, the
  oldest non-current row is dropped on each insert past the cap).
  The decision lives in one place (`Directory::check_ban` /
  `authenticate_verdict`), so every listener that goes through the
  shared gate inherits the policy: SMTP submission, IMAP, POP3,
  ManageSieve, the API (with the trusted-proxy-resolved client IP)
  and WebDAV. A ban an operator placed by hand (`epistle ban add`) is
  never bypassed, and neither is an IP ban: the exception is for the
  ban that failed sign-ins cause on the account, not for a decision
  somebody took. From the unknown network the response to a banned
  account is identical to today's: same message, same hash work,
  same outcome for a wrong password as for a right one, so the
  ban cannot be used as an oracle for guessing passwords from
  elsewhere. A successful sign-in writes the network onto the
  bypass list; a wrong sign-in from a known network still records
  the strike. An attempt cannot insert itself onto the list: the
  write only happens through the success path of
  `record_ban_outcome`, so a guessed password does not register
  itself. The write is throttled inside SQL to at most one row
  per (account, network) per hour, and the cap eviction runs in
  the same transaction, so the latency-sensitive sign-in path
  never grows the table without bound. A `/64` is the unit for
  IPv6 clients, the same keying the ban store already uses for the
  client counter, so a roaming client does not have to re-auth
  every time its host half changes. The `is_known_network` lookup
  fails closed on a database error (a missing row must not let a
  banned account in), and the audit log emits the same `auth.banned`
  event it would for any other ban check. The bypass only lifts bans
  placed on the account. A ban placed on the client address (by the
  threshold counter or by the operator) is not lifted from a known
  network: that address stays refused for the whole ban, so lifting it
  for the account would also lift it for everyone else behind the same
  address. A ban placed on the `(account, client)` pair is also not
  lifted from a known network: that pair is what caps repeated failures
  from one client, and a known network (a NAT, a corporate VPN) still
  needs it, otherwise an attacker on the same network could guess
  without limit while the owner is admitted. The `check_ban` loop
  only evaluates the bypass when the ban subject is the account, so a
  pair ban in force refuses the request even from the owner's known
  network; the pair counter keeps rising for wrong-password attempts
  from the known network, so the pair ban can fire from that network
  itself. A successful sign-in via the bypass does not call
  `clear_success`: the ban row stays in force for any other client,
  and only the bypass list `(account, network)` is refreshed.
- **Trusted reverse proxies.** `[api] trusted_proxies` defaults to `[]`, so
  forwarded headers have no authority by default. Only a peer in a configured
  IPv4 or IPv6 CIDR may supply `X-Forwarded-For`. The entire header must be a
  valid IP chain; Epistle selects the first untrusted address from right to
  left. Missing, malformed and wholly trusted chains use the TCP peer. Trust
  only controlled proxies that append the real connecting address or replace
  the header. API failure limits, credential IP restrictions, audit events,
  OAuth password bans and device grant counters use this effective IP, with
  the existing IPv6 /64 grouping. Invalid CIDRs prevent startup. Changes need
  a restart. See [configuration](configuration.md#api).
  API authentication-window `429` responses carry `Retry-After` with the
  remaining seconds rounded up. OAuth `429 slow_down` responses report the
  remaining grant expiry or polling wait; password bans keep their ordinary
  authentication failure response.
- **REST bearer token guesses.** Wrong tokens are counted per client (an IPv4
  address or an IPv6 /64) and a client over 20 failures a minute is refused
  before its token is looked at; a valid call does not give the failures back.
  An IPv6 /48 (eight times a client's budget) and the whole server (2000
  failures) only turn the `401` of a request that already failed into `429`;
  they are never asked of a valid token, because a budget anyone can fill would
  let an attacker refuse the operator. API keys are matched first by SHA-256.
  With a legacy argon2id `token_hash` the verification runs off the async
  workers, two at a time (the turn is held until the argon2 ends, even if the
  client hangs up), behind a queue of 64; the next request is told `429`, and
  every request reserves its failure under the same lock as the limit check
  and gives it back if the token is valid, so requests arriving together
  cannot all pass a client's limit. After the real token has been seen once a
  wrong one is rejected by digest with no argon2. One client holds at most two
  places in the queue and an IPv6 /48 four, so a single origin cannot fill it.
  A sustained flood from some 300 distinct clients (about 105 requests a
  second, the rate two cores verify at) can still keep the queue full: until
  the real token has been seen once since start-up, its first use is then told
  `429` and a retry gets the same answer for as long as the flood lasts. That
  only concerns a legacy argon2id `token_hash` and never API keys; store the
  token as `sha256:` (what `epistle token-hash` writes) and the exposure
  disappears. Two consequences of the places per origin, both only before the
  first successful use of an argon2 `token_hash` since start-up: an operator
  who shares an IPv6 /48 with an attacker is told `429` for as long as the
  flood lasts, and a
  panel that opens three or more requests in parallel on its first use gets
  `429` on the surplus ones, because one client holds two places, until the
  first of them verifies the token.

  Known limits: a ban on a real
  account answers in under a millisecond where an unknown login pays for its
  hashing, which tells that the name exists to someone who first spends twenty
  failures from five clients on it; the device
  grant pool scans its entries under one lock, about 0.45 ms a request when
  full; each attempt on an unknown login writes three rows to the ban tables,
  and they expire with the 24-hour sweep; every
  refusal costs one hash plus as many as the account with the most app
  passwords has, and nothing caps the app passwords an account can hold; the
  HTTP clients of the antispam hook and the LLM scanner still follow redirects
  (the ACME and S3 clients do not). Residual risk: guesses spread over
  many clients are not capped as a whole, so the defence is the entropy of the
  token (use a long random one, or a `sha256:` hash of one).
- **Device authorization grants are bounded** (`POST /oauth/device_authorization`
  needs no credentials). A client (an IPv4 address or an IPv6 /64) may hold 10
  grants, an IPv6 /48 100, the server 10000; expired ones are dropped at the
  caps, and a client or /48 over its cap gets `429 slow_down`. With the pool
  full, the oldest *pending* grant of the group holding the most pending grants
  (an IPv6 /32, or an IPv4 address) is evicted, but only if that group holds
  strictly more than the requester's own; a requester who is itself the
  heaviest group, or a pool with nothing pending, is refused. An approved grant
  is never evicted. So a newcomer gets in while anyone is above it and a heavy
  group can only displace itself. Residual risk: an attacker with many
  distinct /32s (or IPv4 addresses) can fill the pool with groups no heavier
  than a newcomer, for the ten minutes the grants live. Two refinements were
  considered and left out because each trades one weakness for another:
  grouping IPv4 by /24 (a botnet inside one /24 would then count as one group,
  but a shared office or carrier NAT would be evicted as one) and a hierarchy
  /32 to /48 for eviction (it catches an attacker who stays under one /48's
  cap in many /48s of different /32s, at the price of a rule that is harder to
  state and test).
- **Authorization codes are bounded** (`POST /oauth/authorize` needs the
  account's credentials, but the code it hands out lives until it is
  redeemed). One account may hold 100 live codes, one client address (an IPv4
  address or an IPv6 /64) 50, and the server 10000; the codes that expired
  are swept every time a new one is issued, so they hold neither memory nor
  room. A cap that is reached is refused with `429 temporarily_unavailable`
  and `Retry-After` until the codes counting against it expire, and nothing
  is stored. No code is evicted to make room, unlike the device flow: a code
  is bound to one account, one challenge and one `redirect_uri`, so dropping
  one would hand its redemption to the wrong client. The `code_challenge` of
  the request is the digest of the verifier, so it has to be exactly 43
  characters of the base64url alphabet (RFC 7636 §4.2); a megabyte of it is
  refused before it is stored and before the password is even checked.
  Residual risk: a caller that authenticates many accounts from many
  addresses can still fill the server's pool, for the ten minutes the codes
  live; and a legitimate client that issues codes and never redeems them
  waits for the expiry instead of getting room at once.
- **Antivirus on outbound mail** (with `[antispam] clamd_socket`, on by
  default through `scan_authenticated`). A compromised account must not
  relay malware, so what local accounts submit over SMTP, the REST API and
  JMAP is scanned by clamd before it is routed, for local and remote
  recipients alike. A detection is refused (`554 5.7.1` on SMTP), logged
  with the account's pseudonym and the signature, counted in
  `outbound_virus` and announced with the `outbound_virus` webhook event, so
  the operator learns that the account may be compromised. A submission that
  cannot get a turn at the scanner is answered `451 4.7.1` and retried, never
  sent unscanned: the scan queue is full, the account holds its share of the
  scanner, or the scanner did not take the job within its deadline, which is
  the clamd timeout plus a few seconds. The scan's own deadline starts when the
  scanner takes the job, so a job taken late can wait one more such deadline
  for its answer: a queued submission waits up to about twice the clamd timeout
  plus a few seconds before it is answered. The scan fails open when clamd cannot
  be reached, like the inbound one, and `epistle status` warns while scans keep
  failing, so an antivirus that is silently not scanning does not go unnoticed.
- **A webhook per tenant.** Event payloads carry addresses, subjects and
  remote replies, so a tenant's receiver must not see another tenant's. The
  hosted domain an event belongs to picks its one webhook, and the server
  decides that domain (the authenticated account's, the forwarding local
  recipient's), records it in the queue entry, and never reads it from the
  envelope sender, which a user can set to another tenant's domain; an entry
  with no recorded owner uses the default: the tenant's
  `[tenant.webhook]` when the domain is the tenant's, the default `[webhook]`
  otherwise, never both and never a fallback when a tenant's is off or fails.
  Each webhook signs with its own secret (the loader refuses two that share
  one) and is reached through its own client, built exactly as the default's:
  a tenant's URL is held to the same destination policy against SSRF (no
  private, loopback, link-local or translated address unless that webhook says
  `allow_private_webhooks`, the resolved addresses judged too, no redirect, no
  proxy of the environment). One webhook allowing private destinations does not
  allow them for another.
- **Forwarding loops.** Every copy stored in a mailbox starts with
  `Return-Path` (any one the message arrived with is removed) and the
  `Delivered-To` of the address it was delivered to, and a forwarded copy
  carries the `Delivered-To` of the address that forwarded it. A message
  that comes back to an address about to forward it again (an account
  forward or a Sieve `redirect`) is refused with a `554 5.4.6` bounce
  instead of going round, on top of the `Received` hop limit.
- **Outbound suppression**: a reply proving the address bad (5.1.x, 551,
  553) suppresses that recipient so the server stops sending to dead
  addresses, protecting the sending IP's reputation. Only the remote's answer
  to that recipient's own `RCPT TO`, or to the final dot when it was the only
  recipient accepted, counts. A refusal at the greeting, EHLO, STARTTLS or
  `MAIL FROM` concerns the sender and never suppresses an address. A null MX
  (RFC 7505) bounces the message at once and does not suppress either, since
  no recipient was asked. Policy refusals, full or disabled mailboxes and
  oversized messages never suppress.
- The outbound queue gives up by **message age** (5 days), not a low attempt
  count, so transient outages don't lose mail; a delay-warning DSN is sent once.
- **ARF** abuse reports can be generated for offending messages
  (`epistle report-abuse`).
- **Slow exfiltration via a compromised account**: a per-account submission
  rate limit (`submission_rate_limit_per_min`) only sees volume, so a
  hijacked account that stays under the per-minute ceiling can still
  write to thousands of addresses it never legitimately contacted. The
  daily new-recipient cap (`new_recipients_per_day`) closes that
  loophole by tracking which recipients an account has written to and
  refusing any submission whose set of fresh addresses would push the
  rolling 24h total over the configured ceiling. Refusals are `450
  4.7.1` on SMTP, `429 rate_limited` on the REST submission endpoint,
  and the JMAP `tooManyRecipients` error type on `EmailSubmission/set`;
  the audit channel carries `send.new_recipients_limited` with the
  account, count and limit, and the `send_limited_new_recipients`
  Prometheus counter bumps so an operator can alert on it. While a
  configured cap cannot be checked, a submission is deferred (`451` on SMTP,
  `503` on REST, `serverUnavailable` on JMAP) rather than accepted.
- **Reply fast path for known correspondents**: the same per-account
  correspondent store powers an inbound optimisation. If the envelope
  sender of an unauthenticated message is known to **any** local
  recipient account of the same message, the greylist deferral and the
  reputation `first_time_delay` are skipped. Nothing else changes:
  DNSBL, SPF, DKIM, DMARC, the scanner and the LLM band still run,
  because a known correspondent's account can itself be compromised.
- **Signed token for the uncertain band (SubjectPass).** A message whose
  local Bayesian score lands in the configured uncertain band and has no LLM
  verdict to lean on faces a binary choice: accept or reject. Both have a
  cost: a quiet accept teaches the classifier that "uncertain" is the same
  as "ham" if it is not, and a silent reject loses legitimate mail.
  SubjectPass splits the difference: the server refuses the message with
  `550 5.7.1` and a token the sender can paste in the `Subject:`, and accepts
  the resend that carries it. The refusal is permanent, not a `4xx`, because
  a sending server retries a `4xx` with the same message, which never carries
  the token, and its author hears nothing until that queue gives up days
  later; a `5xx` is bounced to the author at once with the reply text in it.
  A spam cannon does not read its bounces. A challenged message is not stored
  and does not train the corpus. The token is per `(sender, recipient, day)`
  and signed with an HMAC key held on disk under `data_dir/subjectpass.key`
  (`0600`, generated on first use), so a stolen token gains one pair for one
  day. The check runs after DNSBL, SPF, DMARC and the scanner hook, so a
  valid token never overrides a hard rejection. The Subject is decoded (RFC 2047)
  before the token is searched: the first 1 MiB of it is decoded, and the first
  4 KiB of the result is searched. Opt-in
  (`subjectpass.enabled = true`) because it changes what remote senders see,
  and requires `[database]` because the band needs the Bayesian score to test
  against. **Cost:** one bounce and one resend for unknown legitimate senders
  whose mail lands in the band, and a lost message for automated senders
  whose bounces nobody reads. The reply text (`550 5.7.1 this message needs a
  human; resend it with EP-XXXXXXXXXXXX anywhere in the subject`) is what a
  person will read; keep it short and human, because the alternative is a
  real person hitting a wall. Without an LLM the challenge is limited to the
  configured band (`0.35` to `0.65` by default) and to a trained corpus, so a
  message scored as clearly ham, or scored on an untrained corpus, is delivered.

### Allow and deny lists of an account or an alias

An account can limit who writes to it and to whom it writes
(`epistle account allow-from`, `allow-to`, `deny-from`, `deny-to`), and an alias
can limit who writes to it (`epistle alias rules`). The lists are checked when
the SMTP server accepts the message, before anything is stored, and a refusal is
a permanent `550 5.7.1` with no bounce, so a forged sender gets no backscatter
and a stolen credential cannot mail the world from the domain's reputation.

- **The sender is a claim.** An envelope sender on `allow_from` is accepted only
  when this server verified it: a local account signed in, or SPF passed for its
  domain, or a DKIM signature of the same organization did. That is known after
  the message arrived, so it is decided at the end of the message, with the
  reply `550 5.7.1 sender not verified for this recipient` when no recipient
  is left. SMTP cannot refuse one recipient after the data, so the recipients
  that list their senders are left out of the message without a notice (a bounce
  would go to a sender nobody verified) and the others get it. Without a DNS resolver (`[dns]`), and for a relay in
  `[smtp] trusted_networks`, nothing is verified, so such a recipient accepts
  mail only from local accounts.
- **The lists apply to everybody**, local accounts included, and an empty allow
  list allows everybody. A deny entry wins over an allow entry. The null sender
  is on no list. The local part is compared without regard to case, as the
  antispam lists do: `Bob@example.net` and `bob@example.net` are one entry, even
  though RFC 5321 makes the local part case-sensitive.
- **An alias adds to its members.** Mail to an alias is refused when the alias
  or any member account refuses the sender.
- **The server's own sending is not covered**: forwards, Sieve redirects,
  vacation replies and delivery notices are not messages submitted by the
  account. SMTP submission, `POST /api/v1/send` and JMAP `EmailSubmission/set`
  check `allow_to`, `deny_to` and the `deny_recipients` lists of the account's
  scopes, and refuse a local recipient whose `allow_from` or `deny_from` do not
  accept the sender, as `RCPT TO` does.
- **A misspelt list name is refused**, not ignored: a key other than the four
  lists makes the file unreadable, because ignoring it would leave the list
  empty, and an empty list allows everybody.
- **Nothing leaves the log but a pseudonym.** A refusal logs the account's
  `acct-` pseudonym and, for a refused recipient, its domain; never an address.

The lists are held in `accounts.toml` and `address-aliases.toml` and are edited
by commands, so a change needs no restart. An `[[antispam_scope]]` entry for an
account with `senders.deny` or `senders.deny_recipients` is the same kind of
list in the configuration file and keeps working (`senders.deny` does not
refuse accounts of this server that sign in, which `deny_from` does); see
[the configuration reference](configuration.md#rules-of-an-account-or-an-alias).

## Update check

The check is on by default;
[`[updates] check = false`](configuration.md#updates) turns it off. Once a day
the server makes two `GET` requests over HTTPS to the latest release of the
project on GitHub (or to the mirror in `[updates] url`): one for its signed
release list and one for the signature.
They carry no identifier, no configuration, no counts and no version, and their
`User-Agent` is `epistle`. The host that answers sees what any connection shows:
the server's address.

The list is accepted only when its Ed25519 signature verifies under the release
key the binary carries, it is no larger than 256 KiB, every version in it parses
and it is not older than one already accepted. Anything else is logged and the
previous answer stays. A redirect is followed only to `https` on a public
address, no proxy is used, and a check gives up after 10 seconds. Nothing is
downloaded or installed.

## Data at rest

epistle does not encrypt the data volume itself, and its own message
encryption (below) is off by default. Message and config files are written
`0600` under the isolated user. Full-disk encryption of the data volume (LUKS,
for example) is a choice of the operator: it protects against stolen-disk and
offline access while keeping search and Bayes working.

### Optional at-rest message encryption (`[storage]`)

For defence in depth against **offline disk/backup theft**, the stored message
files (`.eml` bodies, the outbound spool, JMAP blobs) can be transparently
encrypted with ChaCha20-Poly1305. Enable it with `encrypt_at_rest = true` in
`[storage]` and supply a 32-byte key. This **complements, not replaces**, full-disk encryption:
the server holds the key in memory and decrypts on every read, so it cannot
defend against a live-server compromise — its value is that a stolen disk or
backup, on its own, yields only ciphertext.

The grouping of an account's messages into conversations is metadata that stays in the clear next to the mail, like the number, the size and the dates of the messages.

The outbound spool envelope (sender, recipients, per-recipient state, last
error string) is sealed with the same key and bound to the message id as
associated data, so a stolen spool file on its own discloses nothing more
than the spool id and a Poly1305 tag. Spool files and directories are
pinned to `0600`/`0700`, regardless of the umask under which the server
started. A legacy plaintext envelope is sealed on its next read. See
[`storage.md`](storage.md) for the on-disk layout, the AEAD envelope, the
magic-tag migration path and the `epistle status` `spool` area that
observes the current state.

- **The key must live off the encrypted disk** (otherwise encrypting files on
  the same disk is pointless against theft). Source it from `encryption_key_env`
  (the name of an environment variable holding the base64 key) or
  `encryption_key_file` (a path the operator manages, outside `data_dir`).
  `epistle init` generates one in `secrets/` beside data_dir and names it in
  `encryption_key_file`; `epistle storage-keygen` prints another. Nothing puts
  a key inside `data_dir`, and backups do not carry it.
- **Fail closed:** with `encrypt_at_rest = true` and no usable key the server
  refuses to start; a decryption failure on read is an error, never a fall-back
  to serving ciphertext.
- **Transparent migration:** encrypted files carry a magic prefix, so encrypted
  and pre-existing plaintext files coexist — turning encryption on encrypts only
  new writes, and old plaintext mail still reads correctly.
- **Backups stay encrypted:** `epistle backup` archives the on-disk bytes
  verbatim, so a backup of an encrypted store remains ciphertext — restore it on
  a host with the same keys: the server key, every tenant key and every
  retired key the configuration names, which `epistle backup` lists. Use
  `epistle export` for a decrypted copy.
- **TOTP secrets** in `accounts.toml` are encrypted with the same key
  (stored as `enc:v1:<base64>`) when `encrypt_at_rest = true`, and are
  protected only then: without at-rest encryption they are stored in
  cleartext, guarded by the `0600` file mode and the disk encryption alone.
  A secret written before encryption was turned on keeps working and is
  encrypted the next time the server writes `accounts.toml`. If a stored
  secret cannot be decrypted (key missing or wrong), that account's
  password login fails instead of skipping the second factor.

### Keys per tenant

On a server that hosts several clients, one `[storage]` key means one leaked
key opens all of them. A `[[tenant]]` can carry its own key
(`encryption_key_file`, a `0600` file from `epistle storage-keygen`, kept off
the data disk like the server key), and with `[storage] tenant_keys = true`
the mail and JMAP blobs of its accounts are sealed with it.

- **What uses which key.** An account whose every address is in one tenant
  with a key writes under that key. An account in no tenant, in a tenant
  without a key, with addresses in two tenants, or with one address outside
  its tenant stays on the server key: the tenant does not own all of its mail.
  The outbound spool, the evidence store and the TOTP secrets in
  `accounts.toml` stay on the server key too. `epistle account show` and the
  `storage_keys` area of `epistle status` say which key protects what.
- **Independent keys, not derived ones.** A tenant key is its own random key,
  not one derived from the server key. Deriving it would make the server key
  open every tenant again, and removing a tenant's key would erase nothing.
  The server refuses to start when two tenants, or a tenant and the server,
  are given the same key.
- **Every file says which key sealed it.** Files sealed with a tenant key use
  a second envelope version that carries a key id: 16 bytes expanded with
  HKDF-SHA256 from the key, which names it without revealing anything about
  it (see [`storage.md`](storage.md#envelope-versions)). Files from before
  keep the first version, which means the server key, and keep reading
  without any change. Nothing re-encrypts by itself.
- **Moving what is already stored** is explicit:
  `epistle storage tenant-keys migrate` re-encrypts it tenant by tenant,
  verifies every new copy on disk before it replaces the old one, and resumes
  after a cut by re-scanning every account against the current keys and files.
  It includes blob-only owners and both legacy shared blob layouts; encrypted
  shared blobs need valid `.owner` sidecars. The offline command loads static
  accounts and `accounts.toml` and refuses owners it cannot resolve, including
  SQL/LDAP-only accounts, until an authoritative account snapshot is supplied.
  An exclusive store-wide lock excludes server startup and offline mail writers
  for the entire migration. `--rollback` brings everything back under the server key in the
  first envelope version, which is what to run before going back to a release
  without tenant keys: such a release reads a version 2 file as if it were
  plaintext and serves ciphertext.
- **Filesystem blobs only.** Configuration refuses `tenant_keys = true`
  with S3 until a backend-aware migration exists. Migration, rollback and dry
  runs also refuse S3 before touching local data. Server-key-only S3 writes
  remain supported. For S3 objects written by an earlier configuration, keep
  every required key and a release that reads their envelopes; do not discard
  retired keys or downgrade based on a local-file migration. Disabling tenant
  writes does not convert existing remote objects.
- **Erasure by key.** Deleting a tenant's key file and removing its
  `encryption_key_file` line makes every file sealed with it unreadable on
  purpose, including the copies in backups, without having to find them. The
  same holds by accident: a lost tenant key is a lost mailbox for that tenant,
  exactly as with the server key. A configured key file that is missing stops
  the server instead.
- **What it does not protect.** The server holds every key in memory, so a
  live compromise of the server reaches every tenant. A process that can write
  to the data directory could move a tenant's file into another tenant's
  mailbox and have the server open it there; this is about stolen disks,
  backups and keys, not about a writer on the disk.

**Rotating the server key with filesystem blobs.** List the old key file in `[storage]
retired_key_files`, put the new one in `encryption_key_file`, restart, and run
`epistle storage tenant-keys migrate` with the stack stopped. A retired key is
only read, never written with. The run moves every message and blob it sealed,
and the TOTP secrets, under the new key. Once the queue has drained and the
evidence the retired key sealed has aged out, run `epistle secret seal --all`,
check that it gives no warning about a retired key, and only then remove the key
from `retired_key_files`; until then `epistle status` keeps a warning on it.

## Logs and account names

Server logs never carry an account name. A log line identifies an account by a
stable pseudonym, `acct-<32 hex>`: the first 16 bytes of an HMAC-SHA256 of the
account's internal identifier (the `id` that `epistle account show` prints)
under a per-server key that lives in `<data_dir>/log-pseudonym.key` (created
`0600` on first use, like the other data-directory keys). The pseudonym follows
the account, not its name: the same account always maps to the same pseudonym
on one server, so its lines can still be followed, but an account that is
removed and created again under the same name gets a different one, and the log
alone does not reveal who it is about. Two cases write the older form, `acct-<12 hex>`: the first 6 bytes of an
HMAC-SHA256 of the name under the same key. A log site that has only a name and
no identifier to look up writes it (an account that has none yet), and so does
a site that has an address rather than a name: a login that arrives as
`user@example.org` (SMTP and IMAP clients often present one) is pseudonymised
as a whole. An account can therefore carry two pseudonyms in one log, and only
the identifier form follows the account. The form also changes twice in an
account's life: the first start after an upgrade gives the accounts that
predate the identifier one, so their lines before and after cannot be joined by
the pseudonym, and a removal retires the identifier, so later lines carry the
name-derived form. Releases before this one wrote only that form, so old logs
carry it. Paths under an account directory are
logged with that directory replaced by the pseudonym. The operator, who holds
the key, maps in either direction with `epistle account show` and
`epistle account find-log-id` (see [the CLI reference](cli.md#accounts)); the
second command takes both forms and says when the account it finds has been
removed.
Test diagnostics follow the same rule: an assertion message names the field,
never the credential or account data it checked.

Two lines an SMTP session writes at the default level (`info`) carry those
pseudonyms and nothing else:

- **`message accepted`** — one per accepted inbound message. `log_id` is the
  recipient account's pseudonym (`unknown` when the recipient is not served
  here), `size` the octets delivered, `protocol` the protocol that carried
  it (`smtp`), `recipients` how many recipients the envelope named, and
  `result` the outcome. No address, no sender, no subject and no body reach
  the line. An accepted message used to leave no line at all, so the log
  could not say whether mail had arrived.
- **`authentication attempt`** — one per attempt on the mechanisms that do not
  go through the password check: SCRAM, OAuth and SASL EXTERNAL. `log_id` is
  the account's pseudonym, or `unknown` when the attempt was refused: a
  refused attempt never says which account it tried to be, the same way the
  wire answer does not. `protocol`, `mechanism`, `result` and `failures` say
  the rest. A refused attempt on those mechanisms used to leave a warning
  without the protocol, and a successful one left nothing at all. The
  password mechanisms (SASL PLAIN, AUTH LOGIN) write the audit channel
  `epistle::auth` instead, which carries the same facts.

## Reporting a vulnerability

Please report security issues privately via GitHub Security Advisories on this
repository rather than opening a public issue. Include reproduction steps and
the affected version; the maintainers will acknowledge and coordinate a fix and disclosure.

## Stored secrets and upgrade compatibility

A release changing any stored credential form **must keep accepting the previous
release's form** and re-store it in the new form on first successful use. When
that use cannot supply the material needed to rewrite it (for example a SCRAM
proof), provide an explicit migration command. Never silently invalidate an
installed credential. An unavoidable invalidation must be announced in release
notes and by `epistle status` before the upgrade. Preserve format prefixes and
parameters so readers can distinguish versions; do not guess from new defaults.
The frozen [v0.12.5 contract fixtures](../tests/contracts/testdata/credentials-v0.12.5/README.md)
exercise this promise with current authentication code.

Paths below are relative to `data_dir` unless configured otherwise. Files use
restricted permissions; encoding a secret as base64 does not encrypt it. Update
clients when replacing a credential, and retain decryption keys for old backups.

| Secret and location | Stored form | Replacement |
| --- | --- | --- |
| API keys: `api_keys.toml` | `sha256:<hex>` digest; plaintext shown once | `epistle api-key rotate LABEL`; distribute the new key |
| Panel API key: the `panel` row of `api_keys.toml`, and its secret in `secrets/panel_api_token` beside data_dir (`0600`) | The row holds the digest; the file holds the plaintext the panel container reads | `epistle stack update` replaces it when fewer than 30 days remain, or when the file is lost; the panel reads the file when it starts |
| Panel session secret: `secrets/panel_session_secret` beside data_dir (`0600`) | 48 random bytes as hex, plaintext | Delete the file and run `epistle stack update`; every panel user is signed out |
| Panel admin id: `secrets/panel_admin_id` beside data_dir (`0600`) | A lower-case UUID v4, plaintext; not a cryptographic secret, the session and the admin role are the barrier, but kept out of reports, logs, `--json` output and `epistle status` | Delete the file and run `epistle stack update`; the admin area moves to the new address. `epistle panel admin-id` shows it |
| Static API token: `[api] token_hash` in `mail.toml` | `sha256:<hex>`; legacy argon2id PHC also accepted | Generate a new token, run `epistle token-hash`, replace the hash and restart; update clients |
| Dynamic account password: `accounts.toml` | Salted argon2id PHC with parameters | `epistle account password N` |
| Static account password: `[[accounts]] password_hash` in `mail.toml`; SQL directory `password_hash` | Argon2id PHC | Replace the configured argon2id PHC hash and restart; update SQL at its source (the account CLI manages dynamic accounts only) |
| SCRAM: `accounts.toml`, alongside password hash | Base64 salt, iteration count, StoredKey and ServerKey; PBKDF2-HMAC-SHA256 | `epistle account password N` derives a fresh verifier; older work factors upgrade on successful PLAIN/LOGIN |
| App passwords: `app_passwords.toml` | Salted argon2id PHC, with label and restrictions (expiry, network, protocols). A release older than 0.20.0 ignores the protocols, see [app password protocols](cli.md#app-password-protocols-and-last-use) | `epistle app-password rotate N LABEL`; distribute the new secret |
| TOTP: `accounts.toml` | Base32 shared secret; `enc:v1:<base64>` ChaCha20-Poly1305 envelope when storage encryption is enabled | DELETE then POST `/api/v1/accounts/{name}/totp`; scan the new secret in the authenticator |
| Storage key: `[storage] encryption_key_file` or `encryption_key_env`; init writes beside the data directory in `secrets/` | Base64 32-byte encryption key | `epistle storage-keygen`; move the old file to `[storage] retired_key_files`, point `encryption_key_file` at the new one, restart and run `epistle storage tenant-keys migrate` with the stack stopped (see "Keys per tenant"); changing only the key loses access. With S3 blobs, migration is refused: retain all required keys until a backend-aware migration exists |
| Tenant keys: `[[tenant]] encryption_key_file` | Base64 32-byte encryption key, one per tenant | `epistle storage-keygen`; the same retire and migrate steps as the storage key, per tenant, are not available yet: re-encrypt the tenant back to the server key with `--rollback`, change its key, and migrate forward again. This requires filesystem blobs; S3 tenant writes and migration are refused |
| DKIM: configured `key_file`, RSA key file, per-domain overrides and rotated `dkim-*.key` files | Ed25519/RSA PKCS#8 PEM | `epistle dkim rotate`; for overrides use `epistle dkim-keygen`, publish the new selector and update configuration |
| TLS: configured private-key PEM; ACME `acme/account.key` and `acme/key.pem` | Base64 PKCS#8 account key; PEM certificate private key | Replace manual PEM and restart; `epistle tls renew` renews managed certificates; retain the ACME account key or explicitly register a replacement |
| OAuth issuer: `[oauth] signing_key` or `signing_key_file` | Base64 PKCS#8 ES256 private key | `epistle oauth-keygen`; replace private key and matching public key, restart; issued tokens need renewal |
| Relay: `[[transport]] password` in `mail.toml` | Plaintext SMTP AUTH password | Rotate at the relay, update configuration and restart |
| PostgreSQL: `[database] url` or `password_file` | Plaintext connection password in URL or separate file | Rotate in PostgreSQL, update the configured source and restart |
| LDAP: `[ldap] bind_password`; user passwords at LDAP source | Plaintext service bind password; user passwords verified by LDAP bind | Rotate in LDAP, update bind configuration and restart; replace user passwords in LDAP |
| DNS: `[dns]` token/access secrets/consumer key, provider files or named environment variables (including service-account credentials and TSIG) | Plaintext provider credentials, provider-specific JSON or base64 key | Rotate at the provider, update the configured source and restart |
| S3 blobs: `[storage.blobs] secret_access_key_file` or `secret_access_key_env` | Plaintext access secret | Rotate at the S3 provider, update file/environment and restart |
| Webhook: `[webhook] secret`, and `[tenant.webhook] secret` of each tenant that has one | Plaintext HMAC signing secrets, one per webhook; no two may be equal | Replace at both sender configuration and receiver, restart; a tenant's secret signs only that tenant's events |
| LLM scanner: `[antispam_llm] api_key_env` | Plaintext provider key in process environment | Rotate at provider, update service environment and restart |
| SubjectPass: `subjectpass.key`; log pseudonyms: `log-pseudonym.key` | Raw per-server HMAC keys | Stop the server, securely retire the relevant file and restart to generate a new one; outstanding retry tokens or historical log mappings cease to work |
| SCRAM decoy salts: `scram-decoy.key` | Raw per-server HMAC key | Stop the server, retire the file and restart to generate a new one; the salts shown for logins nobody holds change once, and no account or verifier is affected |
| SRS: `[[srs_domain]] secret` per hosted domain, and `srs_secret` in `mail.toml` for the domains without one | Plaintext HMAC secrets | `epistle srs rotate DOMAIN` moves the old secret to `previous_secret`, which keeps verifying the return addresses already out; remove it after 14 days. Replacing `srs_secret` alone stops the older addresses from verifying; `epistle srs split` first, and keep it until they expire |
| Bayesian corpus: `bayes-corpus.key` | Raw HMAC key for token pseudonyms | Preserve with the corpus; to replace, reset/retrain the corpus under a new key while stopped, then restart |
| Evidence: `<evidence>/key.pk8`, staged `key.next.pk8` | Ed25519 PKCS#8 private keys | `epistle evidence key rotate`; retain public keys and signed hand-over records so historical evidence verifies |
| Timestamp authority: `token_file` referenced by `<evidence>/timestamp.json` | Plaintext bearer token in an owner-only file | Rotate at the authority and replace the file; it is read on each request |
| Operator inputs: init answers (`--answers`), service environment/secret mounts, migration `--password-file` | Plaintext supplied credentials or references; init persists runtime credentials in the stores above | Replace at the credential's source, update mounts/environment; securely delete transient input files after use |

Backups copy stored credentials and ciphertext verbatim: apply the same access
controls and retire obsolete backups after planned credential replacement.
External OAuth bearer tokens and pending authorization grants are held in memory;
they are not durable credential stores and must be renewed after expiry/restart.

## Sealed credentials

With a `[storage]` key, a secret written in `mail.toml`, or the content of a
secret file it names, may be `enc:v1:<base64>`: the secret sealed under the
server storage key. This covers relay, LDAP, webhook, SRS, OAuth signing, DNS
provider, S3 and database credentials. Plain values keep working, and
`epistle status` and `config-check` name each one that is readable.
`epistle secret seal` seals them and `epistle secret unseal` writes them in the
clear again ([CLI](cli.md#sealed-credentials-epistle-secret)). With
`encrypt_at_rest` on, `relay add`, `webhook set`,
`dns provider set --store-token`, `srs split`, `srs rotate` and `init` write what
they create sealed.

Sealing protects copies: a copy of the configuration, of a secret file or of a
backup gives nothing away without the storage key, which is kept outside
`data_dir`. It does not protect against root on the host, who can read both the
sealed values and the key. A restore needs the archive and the key.

A sealed value that cannot be opened stops the start and names the setting; it
is never used as the secret. Two seals of one secret differ.

The certificates container holds the DNS provider credential and no storage key,
since that key also opens the mail: its credential stays unsealed, in a file
only the owner can read. The password file the stack's database reads stays
unsealed too. Environment variables are not sealed, and neither are DKIM, TLS
and ARC private keys or the storage keys themselves.

After moving a key to `retired_key_files` by hand, `epistle secret seal --all`
seals them again under the new key, except the database password file, which is
left as it is. A release that does not know the sealed
form needs `epistle secret unseal` first; `epistle stack rollback` runs it.

## What protects what

Each secret or channel below, the algorithm that protects it, its parameters, where the code or
configuration fixes them, and how to change them. Unless a cell says otherwise, the parameters are
the ones the build ships with. Replacement steps for stored credentials are in
"Stored secrets and upgrade compatibility" above.

| Protects | Algorithm | Parameters | Where they are set | How to change them |
| --- | --- | --- | --- | --- |
| Account and app passwords | Argon2id, version 0x13, PHC string | 19456 KiB memory, 2 passes, 1 lane. Each `[auth]` value may only be raised, up to 1 GiB, 20 passes and 16 lanes | Defaults in `src/smtp/auth/cost.rs`; hashing in `src/smtp/auth/mod.rs`; keys in `src/config/auth/mod.rs` | Set `argon2_memory_kib`, `argon2_iterations` or `argon2_parallelism` under `[auth]`. A hash in `accounts.toml` weaker than the new values is rewritten on the next successful login (`src/directory_store/password_rehash/mod.rs`); an account in `[[accounts]]`, SQL or LDAP keeps the hash its own source holds. Other hashes keep their own parameters until then |
| SCRAM-SHA-256 and SCRAM-SHA-256-PLUS verifiers | PBKDF2-HMAC-SHA256 for the verifier; SCRAM with `tls-server-end-point` channel binding for PLUS | 600000 iterations | `SCRAM_ITERATIONS` in `src/smtp/scram/mod.rs`; `[auth] scram_iterations` in `src/config/auth/mod.rs` | Raise `[auth] scram_iterations`. It cannot go below 600000 (`src/smtp/scram/iterations.rs`). A verifier with fewer iterations is raised on the next successful PLAIN or LOGIN login (`src/smtp/directory/scram_upgrade.rs`). PLUS is offered only inside TLS |
| API keys and the `sha256:` form of the static API token | SHA-256 digest, stored as `sha256:<hex>` | No parameters; unsalted digest | `src/api/api_keys/mod.rs` | Not a setting. Rotate with `epistle api-key rotate LABEL`, or generate a new static token and run `epistle token-hash` |
| Second factor (TOTP) | HMAC-SHA1 inside the RFC 6238 TOTP construction | 30-second step, 6 digits, one step of clock skew accepted on each side | `src/totp/mod.rs` | Not a setting. HMAC-SHA1 stays because authenticator apps implement RFC 6238 with it by default, and a different hash would fail for them. Reset a secret with DELETE then POST `/api/v1/accounts/{name}/totp` |
| Message storage at rest (`[storage] encrypt_at_rest`) | ChaCha20-Poly1305 (`ring`) | 256-bit key; off by default | `src/storage/crypto/mod.rs`; switch in `src/config/storage/mod.rs` | Set `encrypt_at_rest = true` and a key source (`encryption_key_file` or `encryption_key_env`). Key rotation is in "Stored secrets and upgrade compatibility" |
| TLS for the listeners | rustls, TLS 1.3 and TLS 1.2 only. Ciphers, signatures and keys from `ring`; the hybrid key exchange from aws-lc-rs | Minimum TLS 1.2. Key exchange, offered by default: X25519MLKEM768 (TLS 1.3 only), X25519, P-256 and P-384 | `src/tls/mod.rs`; `src/tls/hybrid.rs`; `tls_hybrid_key_exchange` in `src/config/schema.rs` | The protocol list is compiled in. Set the top-level `tls_hybrid_key_exchange = false` and restart to drop the hybrid. `epistle limits show` reports the minimum, and `epistle status` the configured key exchange. `epistle tls show` prints the certificate, not the protocol |
| Outgoing TLS connections | SMTP delivery, HTTPS clients (ACME, OIDC, S3 and webhooks among them), LDAP and NTS: rustls with the same process-wide provider as the listeners. PostgreSQL: rustls with the `ring` provider the database library builds for itself, so no hybrid. DNS lookups are not sent over TLS | TLS 1.3 and TLS 1.2. Key exchange as for the listeners; the database has X25519, P-256 and P-384 only | `src/tls/hybrid.rs`; `src/queue/client/mod.rs`; database TLS in `src/db/mod.rs` | `tls_hybrid_key_exchange`, as for the listeners. It does not reach the database connection |
| DKIM signatures | Ed25519-SHA256 (RFC 8463); optional rsa-sha256 as a second signature | Ed25519 keys; RSA keys of 2048 bits when a dual-signing key is created, and the generator accepts 2048 or 4096 | `src/dkim/sign/mod.rs`; `src/dkim/domain_keys/mod.rs`; `src/dkim/rsa_keygen.rs`; `[dkim]` `rsa_selector` and `rsa_key_file` in `src/config/dkim/mod.rs` | `epistle dkim rotate`; for overrides, `epistle dkim-keygen`. Publish the new selector in DNS before the key is used |
| OAuth access tokens | Verification: ES256 or RS256. Issuing (when epistle is the issuer): ES256 only | Signing key is a PKCS#8 ES256 private key | `algorithm` and `signing_key` in `src/config/oauth/mod.rs` | Set `algorithm` to match the issuer's key. To issue, run `epistle oauth-keygen`, restart, and renew issued tokens |
| Evidence log | SHA-256 digests of each record (`src/evidence/record/mod.rs`); Ed25519 signatures on checkpoints and acknowledgements (`src/evidence/ack/mod.rs`, `src/evidence/key`) | 32-byte digests; Ed25519 keys | Signing key under `<evidence>/key.pk8` | `epistle evidence key rotate`. Old public keys and signed hand-over records are kept so that historical evidence still verifies |
| Webhook signatures | HMAC-SHA256 over the request body, sent as `X-Webhook-Signature: sha256=<hex>` | 32-byte tag; one secret per webhook | `src/webhook/mod.rs`; header in `src/webhook/endpoint.rs` | Set `[webhook] secret` or `[tenant.webhook] secret`, then replace it at the sender and the receiver together |

The hybrid key exchange X25519MLKEM768 derives the session keys from X25519 and ML-KEM-768
together, so traffic recorded today stays closed to whoever can later break X25519 alone. It covers
the key exchange only: certificate signatures stay classical. TLS 1.2 cannot negotiate it, and a
peer without it gets a classical group. A listener follows the client's order, so a client gets the
hybrid from epistle only if it lists it ahead of the classical groups it also offers.

Offering the hybrid makes the first message of the handshake about 1.2 KB larger, and an old server
or middlebox may fail on it. Delivery does not fall back to a smaller handshake or to cleartext, so
every delivery that reaches such a server is deferred, whether or not it requires TLS, until the
queue gives up on the message and bounces it. Set `tls_hybrid_key_exchange = false` and restart if
one does.

Not covered: the database connection, and `epistle mta-sts-serve`, which loads no configuration and
uses `ring` with classical groups. With `tls_hybrid_key_exchange = false` epistle installs no hybrid
provider, so listeners and delivery use classical groups. An HTTPS client built before `ring` is
installed in the process takes the aws-lc-rs default of its library instead, which lists the hybrid
too.

