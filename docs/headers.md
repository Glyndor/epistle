# Message headers

What epistle writes into a message, what it takes out, and what it leaves
alone, for each way a message enters or leaves the server. It describes the
code as it is.

The tests read this page. `tests/contracts/headers_documented.rs` fails when the source
writes or removes a header this page does not name, and
`tests/contracts/headers_system_mail.rs` builds each message of [System mail](#system-mail)
and fails when its header names differ from the table.
`dkim::sign::tests_headers::signed_header_table_matches_the_signer` ties the
DKIM table below to the signed names and their repetition counts in CI.

## Summary by path

| Path | Added by epistle | Removed or rewritten | Passed through unchanged |
|---|---|---|---|
| **SMTP submission** (587, 465, after AUTH) | `Received`; `Message-ID` and `Date` only when the client left them out; `DKIM-Signature` on the copy that leaves the server; `Precedence: bulk` for marketing mail; the [identification headers](#identification-headers) | `Bcc` and `Resent-Bcc`; `Epistle-Class`; any `Received` the client wrote (the server writes its own); `Authentication-Results`; `Return-Path`; `Delivered-To`; `Received-SPF`; every `X-Spam-*`; every `X-Epistle-*`; any `Precedence` the client wrote, for marketing mail | Everything else |
| **REST API** (`POST /api/v1/send`) | `From`, `Subject`, `Date`, `Message-ID`, `MIME-Version`, `Content-Type` always; `To`, `Sender`, `Cc`, `Reply-To`, `In-Reply-To`, `References`, `Importance` with `X-Priority`, `List-Unsubscribe` with `List-Unsubscribe-Post`, `Auto-Submitted`, `X-Auto-Response-Suppress`, `Feedback-ID` and your `X-` headers when the request has the field; `Content-Transfer-Encoding`, `Content-Disposition`, `Content-ID` for bodies and attachments; `DKIM-Signature` on the copy that leaves the server; `Precedence: bulk` for marketing mail; the [identification headers](#identification-headers) | `X-Priority` and `X-Auto-Response-Suppress`, reserved for the named request fields. Every other `X-` name is accepted: `X-Epistle` and every name under it with a hyphen reach the message and are removed by the submission exactly as on SMTP, while `X-Epistlefoo` is the sender's and survives. No `Received` or `Authentication-Results` can be sent at all: a custom header has to be named `X-`. Submission also removes `Return-Path`, `Delivered-To`, `Received-SPF` and every `X-Spam-*` header | Nothing: the request names every header, and only the fields listed in the [API guide](api.md) turn into one |
| **JMAP** (`Email/set` then `EmailSubmission/set`) | The headers of the Email object (`From`, `Sender`, `To`, `Cc`, `Bcc`, `Reply-To`, `Subject`, `In-Reply-To`, `References`, `MIME-Version`, `Content-*`); `Message-ID` and `Date` when missing; `DKIM-Signature` on the copy that leaves the server; `Precedence: bulk` for marketing mail; the [identification headers](#identification-headers) | `Bcc` and `Resent-Bcc` at submission; `Epistle-Class`; any `Received` the draft carries; `Authentication-Results`; `Return-Path`; `Delivered-To`; `Received-SPF`; every `X-Spam-*`; every `X-Epistle-*`; any `Precedence` the draft had, for marketing mail | Nothing the draft carries besides the above. Custom `header:` properties on `Email/set` create are ignored |
| **SMTP inbound** (25, then local delivery) | `Received`; `Received-SPF`, `Authentication-Results` and the ARC set when the sender is checked; `X-Spam-Status` and `X-Spam-Score` for a junk score; `X-Epistle-Attachment-Warning` when the attachment policy flags the message; `Return-Path`, `Delivered-To` and, for each alias the mail reached the account by, `X-Epistle-Alias` on the stored copy; `List-Id`, `List-Post`, `List-Unsubscribe` for a list address | `Authentication-Results` with the server's own authserv-id or an unparseable authserv-id; `Received-SPF`; `X-Spam-*`; `X-Epistle-*`; `Delivered-To`; `Return-Path`; `X-Epistle-Alias`; `Epistle-Class`, before adding local fields; `TLS-Required` at delivery | Other `Authentication-Results` with a parseable foreign authserv-id, as untrusted information; `DKIM-Signature`; `ARC-*`; earlier `Received`; `Bcc`; other fields not listed as removed |
| **Forwarding** (account forward, Sieve `redirect`) | `Delivered-To` naming the forwarding address; the ARC set when an ARC key is configured | Nothing in the message; the envelope sender is rewritten with SRS when it is enabled | The original message, headers and body. No `Resent-*` and no `X-Forwarded-*` is added |
| **Lists** (an alias with a list id) | `List-Id`, `List-Post`, `List-Unsubscribe` on each delivered copy | The `List-Id`, the `List-Post` and the `List-Unsubscribe` the copy already carried: the list claims what it is, and adds its `mailto` unsubscribe only where the copy has none | The rest of the message |
| **Relay to the next MTA** (the queue worker) | Nothing | Nothing | The queued bytes, as signed at submission |
| **System mail** (bounces, replies, reports) | See [System mail](#system-mail) | Nothing | Not applicable |

**Never added, on any path:** `X-Mailer`, `X-Originating-IP`, `X-Original-To`,
`Resent-From`, `Resent-To`, `Resent-Date`, `Resent-Message-ID`, `X-Forwarded-To`,
`Disposition-Notification-To`, `Return-Receipt-To`. **Never leaves the server:**
`Bcc` and `Resent-Bcc`, from any submission path. **Not exposed:** the server
version appears in no header of a message epistle sends or stores. The one
place it shows is the `User-Agent` field of the abuse report that
`epistle report-abuse` prints.

## Every header

Each header epistle writes or removes, with when and what. Names are matched
without regard to case.

| Header | Where it comes from | Notes |
|---|---|---|
| `ARC-Authentication-Results`, `ARC-Message-Signature`, `ARC-Seal` | Inbound mail checked by SPF, and forwarded copies, when an ARC key is configured | One set per hop, written as `ARC-Seal`, `ARC-Message-Signature` and `ARC-Authentication-Results` right after `Authentication-Results`. `cv` is `none` for a message without a chain and carries the status of an inbound chain otherwise. A forward does not seal a message whose newest instance is already ours |
| `Action`, `Diagnostic-Code`, `Final-Recipient`, `Remote-MTA`, `Reporting-MTA`, `Status` | Inside the `message/delivery-status` part of a failure or delay notice | RFC 3464 fields, not top-level headers. One block per recipient. `Diagnostic-Code: smtp; <reply>` quotes a remote's reply. A failure on this side of the conversation has no reply to quote, so it is `Diagnostic-Code: X-epistle; <sentence>` with a `Status` of its own: `X.7.10` when TLS is required (MTA-STS enforce, DANE, `REQUIRETLS`) and the server offers no STARTTLS, `X.7.5` for a failed TLS handshake, a certificate that matches no TLSA record, a TLSA lookup that fails, an MTA-STS policy that allows none of the mail servers, or a DNSSEC failure on the mail server records, `X.7.30` when a `REQUIRETLS` cannot be honoured (the mail server is neither DNSSEC-validated nor under an MTA-STS enforce policy, or the server does not offer `REQUIRETLS` after STARTTLS), `X.4.1` when the mail server cannot be reached, `X.4.3` when the mail servers cannot be looked up and `X.4.4` when `[queue] address_family` allows none of the addresses of the mail server. All of them are retried, so a delay notice says `4.x.y` and the failure notice sent when the message is given up says `5.x.y`. The sentence is fixed and names the host or the domain; the delivery log keeps the same text as its reason |
| `Arrival-Date`, `Feedback-Type`, `Original-Mail-From`, `Reported-Domain`, `Source-IP`, `User-Agent`, `Version` | Inside the `message/feedback-report` part of an abuse report | RFC 5965 fields, not top-level headers. `User-Agent` is the mail hostname in the report epistle sends on its own, and `epistle/<version>` in the report `epistle report-abuse` prints |
| `Authentication-Results` | Inbound mail from a peer that did not log in, when a resolver is configured and the peer address is known. Never on a submission: no check of ours happens on one, so a field naming one would be a claim about a hop that did not take place, and the client's is dropped on all three paths | Authserv-id is the mail hostname. Lists `spf`, one `dkim` entry per signature (`dkim=none` without one) and `dmarc`. The SPF property is `smtp.mailfrom` for a sender. For a null sender it is `smtp.helo`, and is left out when the HELO name is not a host name or literal. A signature whose `d=` or `s=` is not a host name is a permerror and names no `header.d`. On unauthenticated SMTP, fields naming our hostname (case-insensitively) or with an unparseable authserv-id are removed before ours is added. Parseable foreign ids are kept below ours as untrusted information. The preamble reader accepts MIME tokens and quoted values, comments, folding and an optional numeric version |
| `Auto-Submitted` | REST `auto_submitted` field; every system message (`auto-generated`) except the vacation reply (`auto-replied (vacation)`) and the report `epistle report-abuse` prints, which carries none | The REST field accepts `no`, `auto-generated`, `auto-replied`, `auto-notified` (RFC 3834). The server writes `auto-generated` on the mail it generates itself, bounces included, whatever the original sender asked for; `system_auto_submitted` (`true`) turns that off on every builder that reads it: the failure notice, the delay warning, alert emails, and the DMARC and TLS-RPT reports. With it off none of those leaves with the field, so nothing stops a bounce loop by that field alone and the null return path is what prevents it. The abuse report builder does not read the switch and always writes `auto-generated`, and the report `epistle report-abuse` prints carries no `Auto-Submitted` at all. A vacation reply stays `auto-replied (vacation)`: it is an answer, not a generated message |
| `Bcc`, `Resent-Bcc` | Removed at SMTP submission and at JMAP `EmailSubmission/set`; never written by the REST API | The recipients stay on the envelope. A JMAP draft keeps `Bcc`. Inbound mail keeps whatever the sender wrote |
| `Cc`, `Sender`, `Reply-To` | REST fields `cc`, `sender`, `reply_to`; JMAP Email properties | Written only when given. A submission over SMTP, REST or JMAP may only name in `Sender` an address the account may send as (see [Security](security.md)) |
| `Content-Disposition`, `Content-ID`, `Content-Transfer-Encoding`, `Content-Type`, `MIME-Version` | The MIME builder behind REST, JMAP, replies and reports | `Content-Transfer-Encoding` is `7bit`, `quoted-printable` or `base64` as the content needs. `Content-ID` only on inline parts |
| `DKIM-Signature` | The copy of a message that goes to a remote recipient, from any submission path, and vacation replies | See [DKIM](#dkim). Not on the copy stored for a local recipient, not on the Sent copy |
| `Date` | REST always; SMTP submission and JMAP when missing; every system message | RFC 5322 format in UTC with `+0000` |
| `Delivered-To` | Every stored copy, once per mailbox delivery, and forwarded copies | Names the address the copy was finally delivered to. Sender-supplied fields are removed at unauthenticated SMTP ingress. Internal delivery and forwarding retain earlier fields for forwarding-loop detection; mail returning through SMTP is still subject to the `Received` hop limit |
| `X-Epistle-Alias` | Every stored copy of a message that reached the account through an alias: one field for each alias, in the order of the envelope | Names the alias (lowercase) the envelope reached the account by, so a program that reads a shared mailbox can tell which alias a message came through even when `To` does not carry it (a forward, a `Bcc`). The server writes it from the envelope recipient; the copy the delivery path writes carries no field of this name that the message came with, so a sender cannot claim an alias. A message a client appends over IMAP or that an operator imports keeps whatever headers it carried, exactly like `Delivered-To`. It is not added to forwarded copies. `Delivered-To` still names the member's address |
| `Epistle-Class` | Removed from every submission and from unauthenticated SMTP inbound mail | The class of a message is decided by the server (see the [API guide](api.md#class-and-evidence)), never by this header |
| `Feedback-ID` | REST `feedback_id` field; every submission without one (see [Identification headers](#identification-headers)) | The server's own value is `epistle:<class>:<domain>` and names no account; the client's is kept as written. `default_feedback_id` (`true`) turns the default off |
| `From` | REST (with the `from_name` or the account's display name as phrase); JMAP; vacation replies (with the account's display name as phrase when they leave from an address listed on the account, not from a masked or catch-all one); system messages | On SMTP submission the client's `From` is kept as is. The send-as rule decides which addresses an account may use |
| `Importance`, `X-Priority` | REST `importance` field | `high` writes `Importance: high` and `X-Priority: 1 (Highest)`, `normal` writes `3 (Normal)`, `low` writes `5 (Lowest)` |
| `In-Reply-To`, `References` | REST fields; JMAP properties; vacation replies when the original had a `Message-ID` | |
| `List-Id`, `List-Post` | Local delivery to a list address (an alias with a list id); a submission whose envelope sender is that list address | Delivery writes them onto each stored copy above `Received`, replacing whatever that copy carried for them, together with a `List-Unsubscribe` when the copy has none. Submission writes the same block onto the queued copy with the same rule: the two fields that say what the list is replace whatever the client wrote, and the unsubscribe the client chose is kept. `default_list_id` (`true`) turns that off on the submission path only; local delivery writes them on every copy the list receives, whatever the switch says |
| `List-Unsubscribe`, `List-Unsubscribe-Post` | REST `list_unsubscribe` and `list_unsubscribe_post`; local delivery to a list address and a submission from one (`List-Unsubscribe` only); bulk `transactional` submissions (`List-Unsubscribe` only) | REST: at most four URLs, `mailto:` or `https://`, and `List-Unsubscribe-Post: List-Unsubscribe=One-Click` needs an `https://` URL. Marketing mail is refused without both. A list address gets a `mailto:` URL with `?subject=unsubscribe`, which is also what a bulk `transactional` submission gets when it has none; a client's `List-Unsubscribe-Post` is removed with it, since it would name an `https` URL the message no longer carries. Both writers keep one copy of each field: a message that reached a list with two of them, as inbound mail can, leaves the member with the first, which is the pair RFC 8058 posts to when the sender published it first |
| `Message-ID` | REST always; SMTP submission and JMAP when missing; failure notices, delay warnings, alert emails, DMARC and TLS-RPT reports | Submission uses `<uuid-v7@domain>` when it has to add one. REST uses the first configured domain, and SMTP submission and JMAP use the domain of the envelope sender (the hostname when there is none). Failure notices and delay warnings use `<32-lowercase-hex-characters@mail-hostname>`, derived from the report kind, sender, original headers and recipients. Vacation replies and abuse reports get none from epistle |
| `Organization` | A submission whose sending domain has an entry in `domain_organization` | The configured value of the domain, and it replaces what the client wrote. With no entry for the domain the client's own value stays. See [Identification headers](#identification-headers) |
| `Precedence` | `bulk` on marketing mail | Any `Precedence` the client wrote is removed first. Other classes are left alone |
| `Received` | SMTP, both inbound and submission | `Received: from <EHLO name> ([<peer ip>])` then `by <hostname> with <protocol>;` and the date. The EHLO name is written only when it is a host name or an address literal; otherwise it reads `unknown`. A message whose first line starts with a space or a tab is refused with `554 5.6.0` on DATA and BDAT, signed in or not. The protocol is `SMTP`, `ESMTP`, `ESMTPS`, `ESMTPA` or `ESMTPSA`, and `UTF8SMTP`, `UTF8SMTPS`, `UTF8SMTPA` or `UTF8SMTPSA` when the session declared `SMTPUTF8` (RFC 6531). The client address appears even on submission, and there is no setting to leave it out. Not added by REST, JMAP, forwarding or the queue worker. On submission the client's own `Received` is dropped before this one is written, and a JMAP draft's is dropped at submission; on inbound earlier ones stay |
| `Received-SPF` | Inbound mail from a peer that did not log in | `Received-SPF: <result> (domain of <domain>) client-ip=<ip>`. Sender-supplied instances are removed before the local result is added. A failed SPF is refused at SMTP and never reaches this point |
| `Return-Path` | Every stored copy | The envelope sender, `<>` for a bounce. Any `Return-Path` the message arrived with is removed first. Not added to the copy that leaves for a remote recipient, and not to the Sent copy; submission removes a client-written `Return-Path` before sending |
| `Subject` | REST always (empty when not given); JMAP; system messages | Non-ASCII text is written as RFC 2047 encoded words |
| `TLS-Report-Domain`, `TLS-Report-Submitter` | TLS-RPT report emails | RFC 8460 |
| `TLS-Required` | Read on submitted mail, removed from inbound mail | `TLS-Required: No` from a local sender makes the MTA-STS and DANE policies advisory for that message. Left in place when the message goes out |
| `To` | REST (empty `to` is allowed when `cc` or `bcc` has someone); JMAP; system messages | |
| `X-` custom headers | REST `headers` object | Up to 32, name `X-` plus letters, digits and hyphens, at most 76 characters, neither `X-Priority` nor `X-Auto-Response-Suppress`. Written after the other optional headers, before `MIME-Version`. The name keeps the case you gave it |
| `X-Auto-Response-Suppress` | Server-built failure/delay notices, alerts, DMARC and TLS-RPT reports; REST opt-in | `DR, NDR, RN, NRN, OOF, AutoReply`. The sibling `system_auto_response_suppress` setting defaults to `true` and controls server mail independently of `system_auto_submitted`. Abuse reports and vacation replies do not carry it. REST writes it only with `auto_response_suppress: true` |
| `X-Epistle` | Every submission, unless `x_epistle_header` is turned off | The fixed value `1`. No version rides in it and no version field sits beside it, and a client cannot write or change it |
| `X-Epistle-*` | Reserved for local verdicts | `X-Epistle` and every name under it with a hyphen are removed on every submission, and `X-Epistle-*` on unauthenticated SMTP ingress, before the server writes any of its own. The namespace is the name and the names under it, not a text prefix, so `X-Epistlefoo` is the sender's and survives |
| `X-Epistle-Attachment-Warning` | Inbound mail the `[attachments]` policy flags or quarantines | Comma-separated reason codes only, never text from the message. Removed first from inbound and from every submission, so only the server's own verdict is ever in it |
| `X-Mailbox` | Written by `epistle export` and read by `epistle import` in an mbox file | A marker of the mbox format, not a header of any message in transit |
| `X-Spam-Score`, `X-Spam-Status` | Inbound mail from a peer that did not log in whose Bayesian score reaches `bayes_junk_at` | `X-Spam-Status: Yes` and the probability with six decimals, above `Received`. All sender-supplied `X-Spam-*` fields are removed on unauthenticated SMTP ingress before local verdicts are added |

## Identification headers

Every submission path writes these, from the same code
(`evidence::submission::prepare`), so the same message carries the same fields
whether it went out over SMTP after AUTH, through `POST /api/v1/send` or through
JMAP `EmailSubmission/set`. They are written before the message is DKIM-signed,
so every one of them is covered by the signature. Each has a switch in the
[configuration](configuration.md#top-level-keys).

| Field | When the server writes it | Switch (default) |
|---|---|---|
| `Feedback-ID` | A submission with no `Feedback-ID` of its own. `epistle:<class>:<domain>`, where the class is the one the server granted and the domain is the one the message is sent for. No account name and no other personal data goes in it | `default_feedback_id` (`true`) |
| `List-Unsubscribe` | A `transactional` submission with more recipients than `bulk_recipients`. One `mailto:` URI naming the sender with `?subject=unsubscribe`, percent-encoded per RFC 6068 so a `?`, an `&` or a `%` in the address cannot read as a query. A submission that already has a `List-Unsubscribe` is left alone, whatever wrote it. When the server writes one and the client left none, the client's `List-Unsubscribe-Post` goes with it: RFC 8058 posts to an `https` URL, and a `mailto:` is not one | `default_list_unsubscribe` (`true`) and `bulk_recipients` (`20`) |
| `List-Id`, `List-Post`, `List-Unsubscribe` | A submission whose envelope sender is a `[[alias]]` with a `list_id`. The same block local delivery prepends, minus the `List-Unsubscribe` when the client already sent one. The two fields that say what the list is replace whatever the client wrote for them and name the alias in its canonical form; the unsubscribe the client chose is kept, one-click included, because RFC 8058 posts to it | `default_list_id` (`true`) |
| `X-Epistle` | The fixed value `1`, with no version in it and no version field beside it. It says the message left an epistle server and nothing more | `x_epistle_header` (`true`) |
| `Organization` | A submission whose sending domain has an entry in `domain_organization`. That value replaces whatever the client wrote for the field; with no entry configured the client's own claim is left alone, because the server has no opinion to overrule it with | `organization_header` (`true`) |

What counts as bulk for the `mailto` unsubscribe: a `transactional` class with
more than `bulk_recipients` recipients, twenty-one with the default setting.
Marketing mail is left alone, because it already has to carry a one-click
unsubscribe the sender controls (see the `List-Unsubscribe` row above); personal
mail is correspondence between people, where an unsubscribe address would be a
stranger's mailbox offered to everyone. A submission that already carries a
`List-Unsubscribe`, from the client or from the list block, keeps it, and only
one ever goes out: the server never replaces an address the sender chose, never
adds a second one, and a sender who wrote two of its own keeps the first.

Nothing on the server answers that `mailto:` URI. It names the sender's own
mailbox and the subject the sender's own tooling has to recognise, so the
unsubscribe is the sender's to honour and not the server's: set
`default_list_unsubscribe = false` when no such tooling reads the subject, and
raise `bulk_recipients` for a submission list that is large but not a campaign.
An empty envelope sender gets no `mailto:` and no `Feedback-ID`, and a domain
outside ASCII leaves the `Feedback-ID` out with a line in the log, since
RFC 2919 has no room for one.

### What a client can and cannot say

A client over SMTP authenticates and then writes the message, so it can send
any header it likes. What reaches a receiver is what the server does with it:

- Rewritten by the server: `X-Epistle` and every name under it with a hyphen
  are removed before the server writes its own, `Authentication-Results` is
  removed because a submission had no check of ours to report, and
  `Organization` is replaced by the domain's configured value when one is
  configured.
- Left as the client wrote it: `Feedback-ID`, `List-Unsubscribe` with its
  `List-Unsubscribe-Post`, and `Organization` when no value is configured for
  the domain.
- One copy of each: a sender that writes one of these fields twice keeps the
  first and loses the second. RFC 2369 and RFC 8058 let a single
  `List-Unsubscribe` carry several URLs in one field, which is one claim about
  how to leave, while a second field of the same name is a second claim about
  the same header and nothing says which one a receiver acts on, so the copy it
  does not pick is a copy the sender wanted followed.
- Refused before any change: RFC 5322 sections 2.2 and 3.6.8 allow only a
  field whose name is one or more printable US-ASCII characters other than a
  colon, or a folded continuation after a field, so a malformed name, a line
  without a colon, an orphan continuation, mixed line endings or a bare
  carriage return is refused before the server changes any header. Whitespace
  immediately before the colon stays accepted under the obsolete syntax
  readers still allow.
- Written once by the server: `List-Id`, `List-Post`, `List-Unsubscribe` and
  `X-Epistle`, each at most one.

What the signature limits is a change made after the fact. Every field above
lands before the message is DKIM-signed, so it is inside the signature. The
server refuses an ambiguous header block before signing rather than rewriting
it, so every field name the signature covers is one the server validated as a
field name. `Auto-Submitted` is oversigned so a second copy added later breaks
both signatures. It says nothing about who chose a value: a `Feedback-ID` the
client wrote, or an `Organization` the sending domain has no configured value
for, goes out as written and is signed with it. The server vouches only for what it
generates or claims, which is `X-Epistle` when the switch is on, the `Feedback-ID`
of a submission that had none, the `List-Id` and `List-Post` of the list address,
and the `mailto` unsubscribe of a message that carried none. The REST API and JMAP
cannot submit the reserved names as custom headers: a REST custom header has to be
named `X-`, so a request may send `X-Epistle` and have it removed like on SMTP, and
a JMAP draft's `X-Epistle-*` and `Authentication-Results` are stripped, though a
draft may still carry a `Feedback-ID` or an `Organization` of its own.

## System mail

The messages the server writes by itself. The table lists the top-level header
names the builder of each message writes; `tests/contracts/headers_system_mail.rs` builds
each one and compares.

| Message | Top-level headers |
|---|---|
| Failure notice | `From`, `To`, `Subject`, `Date`, `Message-ID`, `Auto-Submitted`, `X-Auto-Response-Suppress`, `MIME-Version`, `Content-Type` |
| Delay warning | `From`, `To`, `Subject`, `Date`, `Message-ID`, `Auto-Submitted`, `X-Auto-Response-Suppress`, `MIME-Version`, `Content-Type` |
| Vacation reply | `From`, `To`, `Subject`, `Date`, `Auto-Submitted`, `In-Reply-To`, `References`, `MIME-Version`, `Content-Type`, `Content-Transfer-Encoding` |
| Abuse report | `From`, `To`, `Subject`, `Date`, `Auto-Submitted`, `MIME-Version`, `Content-Type` |
| DMARC aggregate report | `Date`, `Message-ID`, `From`, `To`, `Subject`, `Auto-Submitted`, `X-Auto-Response-Suppress`, `MIME-Version`, `Content-Type` |
| TLS-RPT report | `Date`, `Message-ID`, `From`, `To`, `Subject`, `Auto-Submitted`, `X-Auto-Response-Suppress`, `MIME-Version`, `Content-Type`, `TLS-Report-Domain`, `TLS-Report-Submitter` |

Notes:

- `X-Auto-Response-Suppress` uses the explicit list `DR, NDR, RN, NRN, OOF, AutoReply`, never `All`. `system_auto_response_suppress = false` omits it from failure/delay notices, alerts and DMARC/TLS-RPT reports independently of `Auto-Submitted`. Abuse reports and vacation replies do not carry it. REST requests omit it unless `auto_response_suppress` is true.
- The envelope sender of a failure notice, a delay warning and a vacation reply
  is empty, so the stored copy carries `Return-Path: <>`.
- The TLS-RPT sender adds `Date` and `Message-ID` in front of the report, and
  the alert emails carry `From`, `To`, `Subject`, `Date`, `Message-ID`,
  `Auto-Submitted`, `X-Auto-Response-Suppress`, `MIME-Version` and `Content-Type`; those two are covered by
  the source scan and not by the builder test.
- A vacation reply is DKIM-signed for the domain of its `From`. A failure or
  delay notice has an empty envelope sender, so it is signed only when the mail
  hostname is itself one of the hosted domains, and is otherwise sent unsigned
  (read from the routing code, not observed end to end).
- With `system_auto_submitted = false` the messages in the table above that take
  the switch go out without `Auto-Submitted`: the failure notice, the delay
  warning, alert emails, and the DMARC and TLS-RPT reports. A vacation reply is
  `auto-replied (vacation)` whatever the switch says, the abuse report does not
  read the switch and always writes `auto-generated`, and the report
  `epistle report-abuse` prints carries no `Auto-Submitted` at all. The table
  and the builder test beside it describe builders with their default settings,
  so for a server so configured the rows that stop matching are the ones those
  builders take the switch from; the abuse report row still matches, because
  that builder writes the field either way. Nothing here reads that field back;
  what keeps a bounce from looping is the null return path.

## DKIM

`DKIM-Signature` is added to the copy of a message that leaves for a remote
recipient, by every submission path and for vacation replies. It is not added
to the copy delivered to a local mailbox, to the Sent copy, to a forwarded copy
or to inbound mail.

- Algorithm `ed25519-sha256`. When an RSA key is configured the message carries
  a second `DKIM-Signature` with `rsa-sha256` and the RSA selector.
- The `ed25519-sha256` signature covers the SHA-256 digest of the signed
  header data, as RFC 8463
  [section 3](https://www.rfc-editor.org/rfc/rfc8463.html#section-3) requires:
  Ed25519 has no hash step of its own, so the digest is computed before
  signing and before verifying. The `rsa-sha256` signature covers the same
  header data, with the hash inside the PKCS#1 padding. The ARC set is signed
  the same way.
- Canonicalization `relaxed/relaxed`.
- Both algorithms use the same `h=` list, covering every present instance of
  the fields below, selected from the bottom of the message upward.
- Important fields are oversigned: their name occurs in `h=` once more than
  the number of present instances. An absent important field, including
  `Reply-To`, is listed once. RFC 6376 sections
  [5.4](https://www.rfc-editor.org/rfc/rfc6376.html#section-5.4) and
  [5.4.2](https://www.rfc-editor.org/rfc/rfc6376.html#section-5.4.2) permit this
  to detect later additions. Adding even an identical copy breaks the signature.
- Both `List-Unsubscribe` and `List-Unsubscribe-Post` are covered when present,
  as required for one-click unsubscribe by
  [RFC 8058 section 4](https://www.rfc-editor.org/rfc/rfc8058.html#section-4).
- `Disposition-Notification-To` and `Return-Receipt-To` are never added by
  epistle. Both are oversigned, so they are listed in `h=` whether or not the
  message carries them (once more than the instances present, and once when
  absent): a later hop can neither add one to request a read receipt or
  redirect it, nor change one that is there.
- `Received`, `Return-Path`, `Authentication-Results`, a client's own `X-*` and
  other fields outside the table are excluded. `X-Epistle` and
  `X-Auto-Response-Suppress` are signed; the latter is also oversigned. Existing `Resent-*` fields are signed,
  without oversigning, so a later resending hop can prepend a new block.
- `d=` is the domain of the single `From` when the server hosts it, and the
  domain of the envelope sender otherwise (then DMARC does not align). With no
  such domain, or with two `From` fields, or none, the message is not signed.
- No `t=`, `x=`, `l=` or `i=` tag.

| Signed header | Oversigned |
|---|---|
| `From` | Yes |
| `To` | Yes |
| `Cc` | Yes |
| `Subject` | Yes |
| `Date` | Yes |
| `Message-ID` | Yes |
| `Reply-To` | Yes |
| `Sender` | No |
| `MIME-Version` | No |
| `Content-Type` | Yes |
| `Content-Transfer-Encoding` | No |
| `References` | No |
| `In-Reply-To` | No |
| `List-Id` | No |
| `List-Unsubscribe` | Yes |
| `List-Unsubscribe-Post` | Yes |
| `List-Help` | No |
| `List-Post` | No |
| `List-Owner` | No |
| `List-Archive` | No |
| `Feedback-ID` | No |
| `Disposition-Notification-To` | Yes |
| `Return-Receipt-To` | Yes |
| `Auto-Submitted` | Yes |
| `X-Auto-Response-Suppress` | Yes |
| `Organization` | No |
| `X-Epistle` | No |
| `Resent-*` | No |

Oversigning and the `Resent-*` wildcard are deliberate, and they have a real
cost at delivery. A header covered by `h=` is locked: Rewriting `Content-Type`
to add a charset, adding an absent oversigned field, or any other change to a
field the signature covers breaks both signatures. Relaxed canonicalisation
tolerates equivalent folding and whitespace, the TCP line
limit, but it does not tolerate changes to field values, including the value
of `Content-Type`. A list, forwarder or relay that rewrites a covered field
or adds one that was absent makes DKIM fail for that copy, and the receiver
is then left with whatever SPF alignment it can compute. If SPF is no longer
aligned, DMARC alignment is lost for that copy as well. Transit fields are
excluded because relays change them, and a list rewriting `Content-Type` or
adding `List-Unsubscribe` of its own is what is meant by the warning.

## What passes through

The server removes only what the tables name. On unauthenticated SMTP
inbound mail, signature verification reads the original message first, then
local trust fields are removed before local headers are added and the message
reaches scanners, Sieve or delivery. `DKIM-Signature`, `ARC-*` and earlier
`Received` fields remain intact. Removing a field covered by a sender's
signature can affect later verification of that signature.

The names listed in the Removed columns are matched case-insensitively, and
whitespace or control bytes inside or around the name are aligned against the
canonical form so a sender cannot smuggle a reserved field past the stripper
by breaking up the name. The configured hostname is normalised before it is
compared with an `Authentication-Results` authserv-id and before it is emitted
in one, so the same identity reads and writes the field.

A preserved `Authentication-Results` with a foreign authserv-id is untrusted
information, even when it reports a pass. Only the result epistle writes for
its own hostname describes this hop's checks. Authenticated submission keeps
its separate header policy in the table above.

A second pass over the header section catches a reserved field the
stripper left behind. mail-parser 1.0.0 is the safety net's parser; DKIM
and ARC run their own parsers on the bytes the stripper produced and
fold trailing Unicode whitespace with `name.trim_end()`, so the union of
their interpretations is what the safety net covers. A reserved field the
second pass flags turns into a permanent `550 5.7.1` and never reaches a
mailbox.

## BIMI

The server writes no BIMI header. What the DNS side needs is in the
[DNS guide](dns.md#bimi-optional).
