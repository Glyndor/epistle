# Threat model

What epistle protects, against whom, with which control, and how each control
is known to work. [security.md](security.md) lists the controls for an
operator; this page is the assessor's view: one row per threat, the control
that answers it, and the evidence behind it. Residual risks and the things the
product does not yet do come last, on purpose, so they are not mistaken for
controls.

Every `path:line` below was read from the tree at the commit this page was
written against (`develop`, 2026-09-02). Line numbers drift; the file and the
symbol are what to search for when they do. A bare workflow name (`release.yml`,
`ci.yml`) is under `.github/workflows/`, a bare fuzz target under
`fuzz/fuzz_targets/`, and a bare `.toml` beside the mail store is under
`data_dir`. Evidence is of three kinds: a
**test** is a case that fails when the control is removed; a **gate** is a CI
job or a step a release cannot pass; **none** means the control exists as code
and nothing exercises it.

## What epistle is, and is not

epistle is a self-hosted mail server written in Rust: SMTP (relay and
submission), IMAP4rev2, POP3, JMAP, ManageSieve, a management HTTP API and a
CLI, all in one binary. Whoever installs it operates it. Glyndor runs no
instance, receives no telemetry, and holds none of the data, so the **operator
is the data controller** for every mailbox on the machine.

It is not a web application. It has no user interface, no reverse proxy, and
no web TLS: the panel that fronts the API is a separate product, and TLS for
anything that is not a mail protocol is the operator's proxy. TLS for the mail
protocols is the server's own job (built-in ACME under `src/acme/`, or manual
PEM in `[tls]`).

## Assets

| Asset | Where | Why it matters |
|---|---|---|
| Message bodies | `.eml` files under `data_dir`, plus the JMAP blob pool and the outbound spool | the content of every mailbox; written `0600` under the service user |
| Account directory and antispam corpus | `<data_dir>/accounts.toml`, `api_keys.toml`, `app_passwords.toml`, and PostgreSQL (`migrations/`) | who exists, what they may do, what the Bayes filter has learned |
| Credentials | argon2id PHC hashes and SCRAM verifiers in the directory; TOTP secrets beside them | a stolen hash is a slow offline attack; a stolen TOTP secret is a second factor gone |
| DKIM private keys | the `key_file` paths in `[dkim]` (`src/config/dkim/mod.rs`) and the rotated keys the server writes | whoever holds one signs mail as the domain |
| The at-rest master key | `encryption_key_env` or `encryption_key_file` in `[storage]` | turns a stolen disk or backup from plaintext into ciphertext, and back |
| The optional API bearer token and labeled API keys | `[api] token_hash` and `<data_dir>/api_keys.toml` (`src/api/api_keys/mod.rs`) | full administration of accounts, domains, queue and mail |
| ACME account key and issued certificates | `<data_dir>/acme/account.key` (`src/acme/renew/mod.rs`) and the certificate beside it | the mail protocols' TLS identity |
| DNS provider tokens | `[dns]` `token_file` or `token_env` (`src/config/dns/mod.rs`) | a leaked token edits the zone: MX, SPF, DKIM, TLSA; with one `[[dns]]` entry per zone it edits only its own zone |
| Backups | whatever `epistle backup` writes to (`src/cli/backup/create.rs::run`) | a complete copy of everything above, wherever the operator keeps it |

## Actors and trust boundaries

- **Anonymous internet SMTP client** on port 25: any host on the internet, presumed hostile.
- **Authenticated submission client** on 587 or 465: a user with a password, an app password, or an OAuth token. Trusted for its own addresses only.
- **IMAP, POP3 and JMAP clients**: authenticated users reading their own mailbox.
- **The management API consumer**: the panel or the CLI, holding the bearer token or a labeled key. The listener binds to loopback unless configured otherwise, and the only exposure the stack itself arranges is the panel, which runs in the mail container's network namespace and reaches the API on the container's loopback.
- **The CLI**: runs as whoever invokes it, reads the config and the data directory, so it is as privileged as the operator.
- **The operator**: root on the host. Trusted; a compromised operator is out of scope.
- **The DNS provider**: reached with a zone-scoped token; trusted to serve the zone, not to keep the token.
- **Remote MTAs**: peers for outbound delivery; authenticated only as far as MTA-STS, DANE and DKIM allow.
- **PostgreSQL**: a sibling process or container reached with a URL from the config; trusted for what it stores, never given mail bodies.
- **The filesystem**: the trust anchor for mail bodies and keys, protected by file mode and by the service user; full-disk encryption is the recommended baseline against offline theft.

## Threats and controls

### Port 25: unauthenticated SMTP from the internet

| Threat | Control | Evidence |
|---|---|---|
| SMTP smuggling through bare CR or LF | the line decoder rejects a bare CR, a bare LF and a NUL anywhere in the stream and caps a line at 998 bytes (`src/smtp/line/mod.rs`) | test: `rejects_bare_lf`, `rejects_bare_cr` and the NUL and length cases in `src/smtp/line/tests/base.rs`; fuzz target `fuzz/fuzz_targets/smtp/smtp_line.rs` |
| Oversized or malformed addresses | 254-byte address and 64-byte local-part caps, domain label rules (`src/smtp/address/mod.rs`) | test: the `TooLong` and `InvalidLocalPart` cases; fuzz targets `smtp_address.rs`, `smtp_command.rs` |
| Open relay | a recipient outside the configured domains answers `550 5.7.1` unless the session is authenticated; unknown local users are refused; an empty directory refuses everything (`src/smtp/session/envelope.rs`) | test: `unknown_user_in_local_domain_is_denied` (`src/smtp/session/tests/mods/tests_basic_recipients.rs`), `empty_directory_resolves_nothing` (`src/smtp/directory/tests/base.rs`) |
| Resource exhaustion by size or count | 25 MiB message cap advertised as ESMTP `SIZE` and enforced (`src/smtp/session/limits.rs`, `src/smtp/session/envelope.rs`); a per-listener connection semaphore, 1000 for SMTP by default (`src/smtp/server/mod.rs`, `max_connections_per_listener` in `src/config/schema.rs`), with 4 places beyond it kept for loopback peers so the container's health check is not starved (`src/net/conn_limit/mod.rs`); a full data filesystem defers new transactions instead of accepting mail it cannot write (`src/smtp/diskspace/mod.rs`) | test: `src/smtp/session/tests/mods/limits/tests_diskspace.rs`; the size cap: none named |
| Header injection through inbound content that the server re-emits | ARF reports, vacation replies and JMAP-built headers pass through `sanitize_header_value`, which strips CR and LF (`src/util/header/mod.rs`; used at `src/antispam/arf/mod.rs`, `src/api/jmap/objects/mod.rs`, `src/sieve/vacation/mod.rs`); the display name a vacation reply adds is published to the directory only when `display_name::validate` accepts it and it has no bidirectional or line separator character (`src/directory_store/build.rs`); a bounce DSN flattens the remote reply on its own (`src/queue/bounce/mod.rs::sanitize_reason`) | test: `strips_cr_lf_to_prevent_header_injection` (`src/util/header/tests/base.rs`), `subject_with_crlf_does_not_inject_headers` (`src/sieve/vacation/tests/base.rs`), `jmap_email_set_sanitises_header_injection_in_subject` (`src/api/tests/jmap_email/numbered/jmap_b.rs`), the ARF cases (`src/antispam/arf/tests/base.rs`) |
| Forwarding loops | forwarding stops at 25 `Received:` hops (`src/storage/delivery/mod.rs`) | test: `src/storage/delivery/tests/forward.rs` |
| Spoofed sender domains | SPF, DKIM, DMARC and ARC verification on inbound; DNSBL and greylisting when configured (`src/spf/`, `src/dkim/verify/mod.rs`, `src/dmarc/`, `src/arc/`, `src/antispam/hook/mod.rs`) | test: `src/dkim/verify/tests/base.rs` and the per-module suites; greylist state is in memory (`src/antispam/greylist/mod.rs`) and resets on restart |

### Submission, IMAP, POP3 and JMAP: authenticated users

| Threat | Control | Evidence |
|---|---|---|
| Credentials crossing plaintext | SMTP `AUTH` answers `538` until the session is inside TLS (`src/smtp/session/auth/auth_dispatch.rs`); IMAP answers `PRIVACYREQUIRED` and advertises `LOGINDISABLED` (`src/imap/session/auth/mechanisms.rs`); POP3 exists only behind implicit TLS (`src/pop3/server/mod.rs`); `imaps`, `imap`, `pop3s` and `manage-sieve` listeners refuse to load without `[tls]` (`src/config/validate/listeners.rs`) | test: `auth_rejected_outside_tls` (`src/smtp/session/tests/mods/auth/tests_auth_tls.rs`), `plaintext_session_disables_login_until_starttls` (`src/imap/session/tests/base/session/misc.rs`); gate: `tests/system/e2e.rs` drives the release binary over real TLS in `e2e.yml` |
| Password guessing and user enumeration | argon2id with a fresh 16-byte CSPRNG salt per hash (`src/smtp/auth/mod.rs`); an unknown user fails exactly like a wrong password; the third failure closes the connection (`src/smtp/session/auth/auth_dispatch.rs`, `src/imap/session/auth/mechanisms.rs`); the bundled breached-password list and the 12 to 64 printable-ASCII policy in `src/password/` | test: `unknown_user_gets_same_reply_as_wrong_password` (`src/smtp/session/tests/mods/auth/tests_auth.rs`), `third_failure_closes_connection` (`src/smtp/session/tests/mods/auth/tests_auth.rs`), `scram_repeated_failures_close_the_connection` (`src/smtp/session/tests/mods/scram/tests_scram.rs`) |
| A signed-in account making one command hold many copies of a message in memory | `FETCH` caps the answer between messages and the items of one message (`src/imap/session/fetch/mod.rs`), names at most 256 distinct items (`src/imap/command/fetch.rs`), and a `SEARCH` at most 256 top-level criteria (`src/imap/command/search/mod.rs`); a message is read once per command for all its criteria (`src/imap/session/helpers/mod.rs`) | test: `src/imap/session/tests/base/fetch/fetch_limit.rs`, `src/imap/command/tests/item_limits.rs` |
| A signed-in account growing annotations past what its message quota counts | bounds per value, per mailbox and per account (`src/imap/metadata/limits.rs`) | test: `src/imap/metadata/tests/base.rs` |
| Sending as someone else | an authenticated `MAIL FROM` must be an address the account owns, and the null reverse-path is refused from an authenticated session (`src/smtp/session/envelope.rs`); the message must carry one `From` field naming one address the account owns (`src/smtp/session/auth/author.rs`) | test: `authenticated_sender_must_own_the_address` (`src/smtp/session/tests/mods/auth/tests_auth_relay.rs`), `src/smtp/session/tests/mods/auth/tests_author.rs` |
| A compromised account flooding outbound mail | per-account submission rate with a per-domain override (`src/smtp/ratelimit/mod.rs`), plus an aggregate per-tenant ceiling (`src/api/tenant_limits/mod.rs`) | test: `src/smtp/session/tests/mods/limits/tests_ratelimit.rs`, `aggregate_rate_blocks_a_second_send_within_the_window` (`src/api/tests/tenancy/limits_aggregate.rs`) |
| Second-factor bypass | TOTP verified in constant time with a skew of one step either side (`src/totp/mod.rs`); app passwords are argon2id-hashed, expire, and can be pinned to a CIDR (`src/directory_store/app_passwords/mod.rs`) | test: `verify_accepts_current_and_skewed_codes` (`src/totp/tests/base.rs`), `src/directory_store/app_passwords/tests/base.rs` |
| Reading another user's JMAP blob by guessing its id | a blob id is parsed into a `Uuid` at the boundary, so no path fragment reaches the backend (`src/api/jmap/blobs.rs`, `src/api/jmap/blob_path/mod.rs`, trait at `src/storage/blob_backend/mod.rs`); an `.owner` sidecar must name the requesting account or the blob is not served (`src/api/jmap/blobs.rs`) | test: `blob_without_owner_sidecar_is_not_served` (`src/api/tests/jmap_email/numbered/jmap_d.rs`), `upload_writes_owner_sidecar`, `empty_owner_sidecar_is_treated_as_missing` (`src/api/tests/jmap_email/numbered/jmap_e2.rs`), `src/api/jmap/blob_path/tests/base.rs` |
| Unbounded uploads | JMAP uploads are capped at `max_message_size` (25 MiB by default, the same number the Session resource advertises as `maxSizeUpload`), then checked against the account quota and the tenant's aggregate quota (`src/api/jmap/mod.rs`, `src/api/jmap/upload_api.rs`) | test: `aggregate_quota_blocks_an_over_cap_upload` (`src/api/tests/tenancy/limits_aggregate.rs`) |
| Hostile Sieve scripts or messages | the parser and interpreter are sans-IO and fuzzed: lex and parse (`fuzz/fuzz_targets/sieve/sieve_script.rs`), the message reader (`sieve_message.rs`), a script run against a message (`sieve_run.rs`) and the save-time check (`sieve_validate.rs`), plus a seeded random run in the test suite (`src/sieve/tests/random_run.rs`); and `imap_command.rs`, `pop3_command.rs`, `managesieve_command.rs`) | gate: `fuzz.yml`, nightly on `main` |
| A Sieve script that fans one message out, or smuggles SMTP commands, through `redirect` | a run forwards to at most 4 addresses, each once, and delivery keeps only targets the strict address parser accepts, in canonical form (`src/sieve/interp.rs`, `src/storage/delivery/trace.rs`) | test: `a_script_cannot_ask_for_more_forwards_than_the_limit`, `a_redirect_that_is_not_an_address_is_never_queued` (`src/sieve/tests/interp_redirects.rs`, `src/storage/delivery/tests/redirects.rs`) |
| An account that uses `forward`, a Sieve `redirect` or a vacation reply to send more mail than it may, or to anywhere the operator forbids, so the server relays or amplifies spam | `[forwarding]` and the scopes: a policy of where copies may go (`any`, `hosted-only`, `none`) and per-account and per-server limits that default to the account's submission limit; a batch over a limit is refused whole and the message kept; a bounce is never forwarded, a message that names the forwarding address in `Delivered-To` is refused as a loop and a message over 25 hops is not redirected (`src/forwarding/mod.rs`, `src/storage/delivery/policy.rs`) | test: `policy_none_stops_a_forward_a_redirect_and_a_reply`, `a_batch_over_the_account_limit_is_refused_whole_and_kept`, `the_server_limit_counts_every_account`, `a_sieve_redirect_stops_after_too_many_hops` (`src/storage/delivery/tests/forward_policy.rs`) |
| A Sieve script that exhausts the parser (long `not` chains, deep blocks, a huge string) | 64 levels of nesting counting blocks, test lists and `not`; 1 MiB per script; a reason never repeats the script (`src/sieve/parser.rs`, `src/managesieve/store_check/mod.rs`) | test: `a_long_chain_of_nots_is_refused_as_too_deep`, `a_reason_never_repeats_the_scripts_own_text`, `hostile_shapes_are_answered_not_run_into` |
| A Sieve script, or the mail it runs on, that exhausts a delivery (`:matches` with many wildcards over a long Subject, `set` doubling a variable, thousands of `fileinto`, a filter that makes a folder per message, a message made to cost more by being bigger) | one fixed budget per run (20000 steps, 256 MiB of work, whatever the size of the message), variables cut to 4096 octets and 64 KiB, tests that read a fixed window (1 MiB of body, 1000 header values and 64 KiB per name, 16 names) of the first 10 000 headers (mail with more than 9 900 header fields is refused by one check, `refuse_padded_headers` (`src/smtp/trace/limits.rs`), at DATA and where local delivery starts, which every submission goes through, counted by `src/util/header_block/mod.rs`, so padding cannot hide a header; blanks in a value are collapsed before its 64 KiB window), and a `:contains` list of eight keys or more read in one pass (`src/sieve/key_set/mod.rs`); a run that overspends keeps what it decided about where the message goes, drops what it would have sent and keeps the message if anything outward was dropped; `fileinto` files once per folder and into 8 folders, folders made by a filter stop at 200 counting every level and under one lock (`src/sieve/env/mod.rs`, `src/sieve/compare/mod.rs`, `src/sieve/message/mod.rs`, `src/storage/delivery/io.rs`); a long text never turns into "no match" without a trace (`mail_sieve_inspection_truncated_total`, one log line per account and hour) | test: `src/sieve/tests/memory.rs` (counting allocator), `src/sieve/compare/tests/bounds.rs`, `src/sieve/tests/interp_limits.rs`, `src/sieve/tests/interp_sender.rs`, `src/sieve/tests/interp_window.rs`, `src/storage/delivery/tests/sieve/sieve_limits.rs` |
| A JMAP request that makes the server check one script blob over and over (500 objects in a call, 16 calls, one blob of 1 MiB), or read many blobs it will refuse | a blob is checked once per request whatever the number of objects that name it, an id that names no script is refused before its blob is looked at, and after four blobs read and put aside for the byte budget no more are read (`src/api/jmap/sieve/sieve_content.rs`, `src/api/jmap/uploads.rs`) | test: `src/api/tests/sieve/jmap_sieve_cost.rs` |
| A credential with `mail:write` only that makes the server forward or answer mail | storing or activating a script that redirects, replies or rejects takes the `send` scope (`src/api/jmap/sieve/sieve_script_edit.rs`, `src/sieve/analysis.rs`) | test: `src/api/tests/sieve/jmap_sieve_scope.rs` |
| Reading or changing another account's Sieve scripts over JMAP, by id, blob or name | the account is admitted like every JMAP call, ids and blobs are looked up in that account's store and partition, and names are validated before they reach a path (`src/api/jmap/sieve/sieve_script*.rs`, `src/managesieve/store/mod.rs`) | test: `src/api/tests/sieve/jmap_sieve_authz.rs` |

### The management API and the CLI

| Threat | Control | Evidence |
|---|---|---|
| Reaching the API without a credential | every route except `/healthz` and the self-authenticating `/oauth/*` grants sits behind `require_bearer_token` (`src/api/mod.rs`, `src/api/state/bearer.rs`); the listener binds to loopback by default (`src/config/load.rs::default_bind_addr`); CORS allows nothing (`src/api/mod.rs`) | test: `default_bind_is_loopback` (`src/config/tests/load.rs`), `verify_requires_the_bearer_token` (`src/api/tests/authentication/auth.rs`) |
| Token comparison leaking timing | the token is stored as `sha256:<hex>` and compared in constant time (`src/api/state/auth.rs`) | test: `configured_token_still_authorizes`, `wrong_api_key_rejected` (`src/api/state/tests/base.rs`) |
| Brute-forcing the token | 20 failures in 60 seconds put the whole API into `429` until the window passes (`src/api/state/limiter.rs`) | none named for the limiter itself |
| A leaked key doing more than it was issued for | labeled keys carry `manage:read`, `manage:write`, `mail:read`, `mail:write`, `send`, `scim` and `alias` scopes (management and mail are separate), an expiry and a CIDR, all of which must hold (`src/api/api_keys/mod.rs`); the scope a route needs is inferred from method and path and tightened per JMAP method (`src/api/state/bearer.rs`, `src/api/jmap/mod.rs`, `src/api/jmap/scope.rs`) | test: `expired_key_rejected`, `ip_mismatch_rejected_match_accepted`, `write_scope_rejected_for_read_only_key`, `write_scope_does_not_imply_read_or_send` (`src/api/api_keys/tests/base.rs`); `ip_restricted_api_key_enforced` (`src/api/state/tests/base.rs`) |
| One tenant's key reaching another tenant's accounts | a key that declares `domains` is confined to them, and an account with an address outside them is out of scope even when one address matches (`src/api/authorization/mod.rs::Principal::of_key`, `::admits_domains`) | test: `domains_admit_only_addresses_in_scope`, `domains_reject_account_with_no_addresses` (`src/api/authorization/tests/base.rs`); `a_scoped_key_cannot_delete_another_tenants_account`, `a_scoped_key_cannot_reset_another_tenants_password`, `a_scoped_key_cannot_mint_an_address_outside_its_domains` (`src/api/tests/tenancy/isolation.rs`) |
| A tenant exceeding what it was sold | per-tenant caps on accounts, storage and submission rate (`src/api/tenant_limits/mod.rs`) | test: `max_accounts_rejects_with_409_when_cap_reached` (`src/api/tests/tenancy/limits.rs`) |
| SQL injection | every query binds its values as parameters, and the macro form is checked at compile time against the committed `.sqlx` cache (`src/antispam/reputation/mod.rs`, `src/antispam/corpus/score.rs`, `src/directory_store/sql/mod.rs`; `SQLX_OFFLINE` at `debian/rules`); LDAP filters are escaped (`src/directory_store/ldap/mod.rs`) | gate: `db.yml` runs the database suite against a real PostgreSQL; test: `escaping_neutralizes_a_filter_injection_attempt` (`src/directory_store/ldap/tests/base.rs`) |
| Error responses revealing internals | API errors map to a fixed set of codes; internal failures return a generic `internal` (`src/api/error/mod.rs`) | none named |
| Silent privilege changes | auth attempts and privilege changes are logged with the client IP (`src/api/audit/mod.rs`) | test: `src/api/audit/tests/base.rs` |
| A local user reading secrets from the config | the config file must be `0600` or the server refuses to load it (`src/config/permissions.rs::check_permissions`); `${VAR}` references that are unset abort the load (`src/config/env.rs::expand_env`) | test: `rejects_group_or_world_accessible_config` (`src/config/tests/permissions.rs`) |
| The panel reaching the API, and the API reaching nothing else | the API listener binds `127.0.0.1` inside the mail container and is not published, and the panel runs in that container's network namespace (`network_mode: "service:mail"`), so the panel reaches the API on the container's loopback while no container in a network of its own reaches the host's loopback; the panel's port is published on the host's loopback, where the operator's TLS proxy reaches it | none. The measurements the shape rests on are in `src/cli/init/compose/services/panel.rs` |

### Keys, storage and the host

| Threat | Control | Evidence |
|---|---|---|
| DKIM key theft | keys are read from operator-owned paths (`src/config/dkim/mod.rs`); rotated keys, ed25519 and the RSA dual-signing key alike, are written `0600` (`write_key` in `src/dkim/rotate/steps.rs`); rotation every 90 days with a 14-day overlap (`ROTATE_INTERVAL_DAYS`, `ROTATE_OVERLAP_DAYS` in `src/dkim/rotate/mod.rs`) | test: `src/dkim/rotate/tests/base.rs` |
| ACME account key exposure | written `0600` into a fresh temp file, fsynced and renamed into place (`src/acme/renew/mod.rs`) | none named for the mode |
| The at-rest key left in memory or in a log | the key bytes are read into `Zeroizing` buffers and wiped once the AEAD key is built (`src/storage/crypto/mod.rs`); `Debug` never prints key material; `zeroize` is pinned exactly (`Cargo.toml`); a message that fails to decrypt is an error, never served as ciphertext; enabling encryption without a key refuses to start | test: `decode_fails_closed_when_tampered`, `decode_fails_closed_when_encrypted_but_no_key`, `from_config_enabled_without_key_fails_closed` (`src/storage/crypto/tests/base.rs`) |
| A restored backup exposing mail | `epistle backup` archives the on-disk bytes, so an encrypted store stays ciphertext without the key (`src/cli/backup/collect.rs::collect_files`); the key is expected off the data disk (`security.md`) | test: `src/cli/backup/tests/base.rs` |
| Clock drift | TOTP tolerates one 30-second step either side and no more (`src/totp/mod.rs`); API key expiry and DKIM rotation read the system clock; the host's time source is the operator's | test: `verify_accepts_current_and_skewed_codes` (`src/totp/tests/base.rs`) |
| A compromised process acting as root | with `[privileges]` the daemon drops uid and gid after binding and refuses to run if root can be regained (`src/privdrop/mod.rs`); the sample unit runs as the persistent `glyndor-epistle` account the package creates, with a read-only system, no new privileges and a `@system-service` syscall filter (`docs/epistle.service`) | test: `src/privdrop/tests/base.rs` |
| A link put in the data directory between a check and its use | the reads, listings and writes of `fs_walk::rooted` and `fs_walk::rooted_write`, and the private directories of `create_private_dir`, open each name from the descriptor of its parent with `O_NOFOLLOW`, and act on the final name through that open directory (`openat`, `mkdirat`, `renameat`, `linkat`, `unlinkat`, and `fchmod` on the descriptor of a new directory), so a component swapped for a link after its parent was opened is refused or not followed (`src/util/dir_fd/mod.rs`, `src/util/fs_walk/rooted.rs`, `src/util/fs_walk/rooted_write.rs`, `src/storage/private_dir.rs`). For a private directory, a link that leads out of the root is refused and one that stays inside the root is followed | test: `a_component_swapped_after_its_parent_was_opened_is_refused_by_a_write`, `create_dir_all_refuses_a_link_planted_at_a_name_the_walk_has_not_reached` (`src/util/fs_walk/tests/rooted_write_swap.rs`); `a_child_swapped_for_a_link_out_of_the_root_after_its_parent_is_open_is_refused` (`src/storage/tests/private_dir.rs`) |
| The server calling out to an attacker-chosen host | webhook URLs must be `https` or loopback (`src/config/validate/mod.rs`); the ACME directory must be `https`, and every URL the authority names afterwards is checked before the client uses it — `https` (or plain `http` when the directory is plain `http` too), no loopback, private or metadata address unless the directory already names one of that kind, and no redirect followed (`src/acme/policy/mod.rs`); DNS tokens are zone-scoped and read from a file or the environment (`src/config/dns/mod.rs`) | test: `src/config/validate/tests/*.rs`; test: `src/acme/policy/tests/base.rs` |

### Dependencies and artifacts

| Threat | Control | Evidence |
|---|---|---|
| A vulnerable or yanked crate | `cargo audit --deny warnings` on the main lockfile and on `fuzz/Cargo.lock`; `cargo deny` allows crates.io only and an explicit license list (`deny.toml`); Dependabot covers `/`, `/fuzz` and the signing script's pip requirements (`.github/dependabot.yml`) | gate: the `audit` job of `ci.yml` runs on every pull request and in the merge queue and is part of `CI gate`; `rust-audit.yml` also runs it every day and opens an issue when it fails; no advisory is ignored |
| Unsigned or unattested artifacts | every artifact, each `.deb`, rpm and pacman package and `SHA256SUMS` get a detached Ed25519 signature; build provenance is attested for the `.deb`, the rpm and pacman packages and their signatures, the binary and the container image (verification is in [the container stack](operations/container.md)) | gate: the release fails closed when the signing key is absent |

## Not implemented

Things this tree does not do. Listed so a reader does not infer a control
that is not there.

- **A per-token request rate on the API.** Only failed authentications are budgeted; a valid token is not throttled.
- **TOTP replay protection and recovery codes.** A code is accepted again within its time window, and an account that loses its device has no single-use recovery codes (`src/totp/mod.rs`; `docs/asvs.md`). The secret itself is sealed at rest (`enc:v1:`) when `encrypt_at_rest` is on with an encryption key, and stored as base32 otherwise (`src/directory_store/set_totp/mod.rs`).
- **Verification that the isolated account is set up as intended.** The package creates it: `debian/epistle.postinst` adds `glyndor-epistle` with `adduser --system`, gives it `/var/lib/glyndor/epistle` at `0700`, adds a 65536-id subuid/subgid block that overlaps no other account (`epistle check subid` reports an overlap), enables linger, runs `podman system migrate` and applies the port floor from `debian/epistle.sysctl`; the sample unit runs under that account (`docs/epistle.service`). The postinst only attempts each step and warns on stderr, so nothing refuses to run on a host where the ranges, the linger flag or the floor did not take.
- **Offsite, client-side-encrypted backups with rotation.** `epistle backup` writes one tar to stdout (`src/cli/backup/create.rs::run`); the S3 backend under `src/storage/blob_backend/` stores JMAP blobs, not backups.
- **Encrypted storage of DNS provider tokens.** They are read from a `0600` file or the environment (`src/config/dns/mod.rs`), not encrypted.
- **A distinct admin role with mandatory 2FA.** The API authenticates keys, not people (`src/api/authorization/mod.rs`, module doc).

## Residual risks and accepted decisions

- **DMARC and TLS-RPT reports are unauthenticated input.** Any host on the internet can drop a forged report into `postmaster@` or `tlsrpt@`; the ingester accepts it on the sender's word (`src/storage/delivery/reports/mod.rs`). A forged report cannot move mail, change policy, or read anything, but it can plant a JSONL line under `data_dir/reports/{dmarc,tlsrpt}/{YYYYMMDD}/{org}.jsonl` and influence what the operator reads with `epistle reports` (`src/cli/reports/mod.rs`). The line is bounded by the per-recipient rate limits on port 25, the [`MAX_COMPRESSED`] / [`MAX_DECOMPRESSED`] gates in `src/reports/decompress/mod.rs`, the field-length and list caps in `src/reports/bounds/mod.rs`, and the 90-day prune in `src/reports/store/mod.rs`. Inside those bounds the ingester does not verify the sender; the operator reads the JSONL, decides what to do with the information, and the server drives no automatic decision from it. A report whose `org_name` is a path traversal lands inside the day directory as a single segment (`src/reports/bounds/mod.rs`), so a forged report cannot escape `data_dir/reports/`.
- **Plaintext-capable listeners warn instead of refusing.** `submission`, `webdav`, `api`, `autoconfig` and `metrics` bound to a non-loopback address without `[tls]` log a warning and start (`src/config/validate/listeners.rs`). It is accepted on the argument that these are fronted by the operator's TLS proxy. The metrics endpoint carries no authentication.
- **The panel shares the mail container's network namespace.** The panel reaches the management API on the container's loopback, which is the only way a container reaches it: the API binds `127.0.0.1` inside the mail container, is not published, and pasta refuses to remap the host's loopback into a container of its own (`src/cli/init/compose/services/panel.rs`). The namespace is the mail container's, so the panel reaches what the mail container reaches: the mail listeners of the same server, which the host publishes anyway, and, through the mail container's pasta alias, the services of the host that are bound on every address. It also reaches the internet, as the mail container does. A panel container that is compromised therefore holds an administrator-grade API key (that is its own product's barrier, and it is out of scope below) and the host's wildcard services.
- **`scanner_hook_url` is not validated** the way the webhook and ACME URLs are: any URL the operator writes is called with inbound message bytes. Operational risk, since it needs write access to the config, but it is the one outbound URL that skips the `https`-or-loopback rule.
- **Message content leaves the host when the operator opts in.** The LLM antispam band posts message text to an OpenAI-compatible endpoint (`src/config/antispam/mod.rs`), and the scanner hook posts it to the hook. Both are off unless configured.
- **The greylist and the API failure budget live in memory** and reset on restart (`src/antispam/greylist/mod.rs`, `src/api/state/mod.rs`).
- **Some writers under the data directory still use path strings.** The helpers named in the table above walk from descriptors; the callers below do not, so a link planted at a name under the data directory between a check and the call can redirect the call: `src/managesieve/store/mod.rs` (`remove_file`, `rename`, `create_dir_all`), `src/imap/subscriptions.rs` (`create_dir_all`, `write`), `src/reports/store/mod.rs` (`set_permissions`, `remove_dir_all`), `src/dmarc/aggregate/mod.rs` (it creates the folder and opens the record by path), `src/directory_store/account_id/folder.rs` (it creates the folder and renames by path) and `src/directory_store/trace/mod.rs` (`remove_file`). `check_directories` (`src/util/fs_walk/rooted.rs`) and `path_containment::contained` return a path, and a caller that then uses that path with ordinary path calls does not catch a component swapped for a link between the check and the call. Exploiting either needs write access inside the data directory, which only the service account has.
- **Full-disk encryption is recommended, not enforced.** The at-rest envelope covers message files and, when `encrypt_at_rest` is on, TOTP secrets; the rest of the directory and PostgreSQL rely on the volume.
- **No independent audit.** Every measurement on this page was made by the project.

## Out of scope

- The panel (`epistle-panel`): its sessions, its admin role, its CAPTCHA and its web TLS.
- The apt archive, the bootstrap installer, and the runner image's own trust in Debian's archive; see the archive's threat model.
- A compromised operator, a compromised host kernel, or an adversary holding the release signing key.
- PostgreSQL's own hardening and the network between the two containers.
- Deliverability: PTR, IP reputation and what remote providers do with mail.

## How to verify this document

```sh
git log -1 --format='%H %ci'                       # the commit the citations were read from
grep -n 'MAX_LINE_LENGTH' src/smtp/line/mod.rs         # each cited symbol still lives where cited
grep -n 'fn require_bearer_token' src/api/state/mod.rs
grep -n 'plaintext_listener_warn' src/config/validate/mod.rs
grep -rn 'sqlx::query' src --include='*.rs' | grep -v tests   # every site binds its values
cargo test --locked                                # every test named above runs here
cargo audit --deny warnings && cargo deny check    # the dependency gates, locally
find fuzz/fuzz_targets -name '*.rs'                 # the fuzz targets, one folder per area
```

A line that no longer matches means the citation moved or the control changed;
either way this page is stale for that row and should be edited in the same
pull request as the code.

## Reporting

Report vulnerabilities privately through the repository's **Security tab**.
The organisation's [security policy](https://github.com/Glyndor/.github/blob/main/SECURITY.md)
carries the response targets.

### Optional static API token

Omitting `[api] token_hash` removes the static credential. Only labelled keys
from `api_keys.toml` authenticate bearer-protected routes; empty bearers and the
literal `sha256:` cannot match an absent hash. An all-scope key remains a key.
No current routes become unreachable: SCIM has the `scim` scope and OAuth's
four grant endpoints use account credentials or codes outside bearer middleware.
A static-only route without a per-key scope must return `403` to keys.
The unconfigured check performs no digest or argon2 work, so timing can reveal
that static authentication is disabled, but cannot reveal any secret. Configured
SHA-256 and legacy argon2id behavior is preserved. See [API setup](api.md#turn-it-on).
