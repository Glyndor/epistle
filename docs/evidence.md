# Evidence of sending

Some mail has to be proved later: a notice of withdrawal, a receipt, a
legal warning. epistle can keep evidence that such a message was accepted
and what the receiving server answered, in a form a third party can check
without trusting the server.

## What it is, and what it is not

The evidence is a *mensaje de datos* in the sense of Ley 527 de 1999
(Colombia): articles 9 to 12 accept a data message as evidence when its
integrity can be shown, and its date and origin established. The evidence
log is built for that: every record is hash-chained, every day is signed,
and every day's signature is stamped by an independent timestamp authority
(RFC 3161).

It is **not** "correo electrónico certificado". Only entities accredited by
ONAC may offer that service, and epistle is not one. It does **not** prove
that anyone read a message: it proves what was sent, when, and what the
receiving server replied (`250 OK`, a bounce, or nothing at all).

## Mail classes

Every message has a class, decided by the server, never by the message:

| Class | What follows |
|---|---|
| `transactional` | Evidence always kept; refused (SMTP `451 4.3.0`, API `503`) when its record cannot be written; never copied to Sent |
| `marketing` | Refused without a one-click unsubscribe (RFC 8058); sent with `Precedence: bulk`; never to a suppressed address |
| `personal` | The default; no evidence unless a policy asks for it |

What is bound to the credential (`epistle app-password create --class`,
`epistle api-key create --class`), else to the account (`epistle account set
<name> --default-class`), is a floor. The `class` field of an API request or a
JMAP submission may ask for a stricter class, in the order personal,
marketing, transactional, and never for a looser one: a key made for notices
cannot send mail that skips their evidence. An `Epistle-Class` header in the
message changes nothing, and is removed before the message is queued.

## What is kept

Per message: who sent it, to whom, its `Message-ID`, date, subject and
SHA-256, and per recipient the outcome: delivered (with the remote reply,
the MX, the TLS version and cipher, DANE and MTA-STS status), bounced or
expired. With `full`, the exact message bytes too, encrypted like the
mailbox.

```sh
epistle evidence policy show
epistle evidence policy set --class transactional --mode full --days 365
epistle evidence policy set --class personal --tenant school --mode metadata --days 90
```

Without a rule, `transactional` keeps metadata for 365 days. A rule may
change the days (from 1 to 9150, shorter than the default too) or keep full
messages, but never turn evidence off. Every change is recorded in the evidence.

Kept messages go when their own retention passes. Records go only when
every record of their day has expired, and only while the whole evidence
verifies, the day still matches its seal, and its timestamp token
verifies. A purge leaves a signed statement naming each day, its record
count and Merkle root, and a purge record in the chain, so the chain
still verifies after it. A day with an acknowledged break, or without a
token, is never purged.

## Timestamps

Every day after midnight UTC, the server seals the day (Merkle root, signed
with the evidence key) and asks a timestamp authority to stamp the seal.
Only the SHA-256 of the seal leaves the server: no message, no address.

The default authority is Sectigo's public service, trusted only when its
token chains to the pinned key of "Sectigo Public Time Stamping Root R46".
FreeTSA is not supported (ECDSA P-384 with SHA-512).

```sh
epistle evidence timestamp show
epistle evidence timestamp enable --tsa https://tsa.example.net --anchor <sha256-of-spki>
epistle evidence timestamp disable    # asks; --yes off a terminal; recorded in the evidence
```

Disabling applies from the day the change is recorded in. A closed day that is
not sealed yet, or sealed and waiting for its token, keeps the mode it had:
it is sealed as timestamped, and its token is still requested from the
authorities kept in the settings.

Disabling because the authority does not answer does not avoid the token: the
day sealed before the change still waits for one, and once the three days of
grace pass without it the day is a break and the server holds `transactional`
mail until you acknowledge it.

## When the evidence does not verify

The server verifies the whole log every five minutes. It takes no
`transactional` mail until the first verification after it starts, nor
when the last clean one is more than 15 minutes old, nor while anything is
wrong (a changed record, a day left unsealed, a seal or token that does not
verify, a check that fails or runs past ten minutes). `epistle status` says
why. A token still being requested is pending, not a break, for three days: the
verification names it and goes on past its day, so a break after it still
holds mail. After three days without one it is a break: a token issued later
is refused, since it would date the seal and not the sending, so the day stays
without a timestamp. Acknowledge the break to take transactional mail again;
that day rests on the evidence key alone, and `check` fails it for lack of a
token. The decision lives in the server's memory: no file can open it.

A day file of no bytes, with no seal, holds no record: the verification names
it as an empty day file and holds no mail for it, and sealing passes over it.
A purge removes it with the run when a day whose retention has passed follows
it, since it holds no evidence; an empty day after the last such day is kept
until a later purge reaches it.

```sh
epistle evidence verify
epistle evidence acknowledge --reason "disk restored from the 2026-10-14 backup"
```

An acknowledgement is signed, kept in the chain, and names the exact
break; the break stays visible. Only root or the owner of the data
directory may make one.

A break found inside one day also names the day as it was when you looked: a
digest of its lines before the acknowledgement and of its checkpoint,
signature and token. Change the day afterwards, even leaving the break's
words the same, and the break is back. What the acknowledgement does not name
is still checked: the rest of the day, the day's seal and the link to the next
day. A break in a sealed day therefore usually shows twice, the chain and then
the seal that no longer matches; acknowledge each.

A break in a day that is not sealed yet does not hold the sealing back once it
is acknowledged. The day is sealed as the verification reads it, past the
break: the seal starts from the last record the walk reaches past it, and the
days after it are sealed as usual. A line that is not a record of the chain is
read past the same way, and the seal leaves it out. When that line ends its
day, the first record of the next day does not follow the record before it,
and that break is acknowledged too. A break nobody acknowledged still stops
the sealing at its day, and the verification names that day as never sealed.

## Giving evidence to a third party

```sh
epistle evidence export --message-id '<notice-42@school.example>' --account notices --from 2026-10-01 --to 2026-10-31 --out notice-42
epistle evidence export --recipient student@example.net --from 2026-10-01 --to 2026-10-31 --out student
```

A `--message-id` export takes the account that accepted the message and the
days it was accepted in, and bundles only that account's records: another
account that accepted the same `Message-ID` is neither named nor included. The
days select the acceptances; their outcomes are read up to seven days after the
last of those days.

A kept message whose own retention has passed is left out of the bundle when
its bytes are already removed, which the sweep does on that day. Its records
stay in the bundle, and the `README.md` lists it as left out. While its bytes
are still on disk, the message is exported and checked like any other kept
message.

The bundle holds the records, their inclusion proofs, each day's signed
seal, its timestamp token and the authority's certificates, the public
evidence key, the message when it was kept, and a `README.md` with the
exact `sha256sum` and `openssl` steps. Anyone can check it, offline,
without any server or configuration, once they hold the key the operator
published (see below):

```sh
epistle evidence check --key 3f2a...e91c notice-42
```

Each check is reported by name. A file that no verified day and no
accepted record accounts for fails the check, even when `SHA256SUMS` lists
it, so nothing can be added to a bundle without being noticed. Certificate revocation (CRL, OCSP) of the
timestamp authority is **not** checked; certificates are judged valid at
the stamped time.

## The signing key

A bundle cannot vouch for the key that signed it: whoever holds the data
could re-sign every day with another key and put that key in the bundle. So
the reader brings the keys, and `check` fails without `--key` (a
fingerprint, or a PEM file).

```sh
epistle evidence key show     # the fingerprints to publish, with the day each earlier one handed over
epistle evidence key rotate   # asks; --yes off a terminal
epistle evidence check --key 3f2a...e91c --key 91b0...47aa@2026-10-17 notice-42
```

A rotation is a statement the old key signs. It names the new key and the
day of the hand-over, is kept in the evidence, and travels in every bundle
that needs it. The old key seals nothing from that day on, and the new one
nothing before it. A key that has handed over could otherwise be leaked and
used to seal a day that never existed, so the reader anchors the **current
key bare and every earlier one with the day its period ended**
(`KEY@YYYY-MM-DD`, the "until" that `key show` prints). `check` refuses
several bare keys, refuses a day sealed by an earlier key on or after its
`until`, and refuses a day sealed by a key whose hand-over, found in the
bundle, was earlier. A key signs from the rotation record that introduces it
to the one that hands over from it: the day a rotation is recorded in is
sealed by the new key, and an acknowledgement or a purge statement written
after a rotation must be signed by the key then in force. `verify` says so
when it is not.

A reader need not anchor every key in between: an old publication (an earlier
key with its period) and the current key are enough for the days the current
key sealed. What is asked of the keys between is only what leads back to a key
the reader did anchor: a path from the day's signer that reaches an anchored
key is followed no further, and an older key with a period still cannot hand
over to a key the reader has no path to.

A token stamped long after its day ended shows when the day was sealed, not
when its mail was sent, so `check` fails a day whose token is dated more
than four days after the day ended.

## What a bundle can and cannot show it is complete

Each record in a bundle is proved against the signed root of its day. That
shows the records are the ones written; it cannot show that others were
left out. What `check` does show is that the ones present contradict
nothing: each message has its acceptance, and either an abandonment or an
outcome (delivered, bounced, expired, suppressed) for every recipient the
bundle covers, which `manifest.json` names (the whole message, or one
recipient). Take out the abandonment, or a bounce, and the message is no
longer accounted for and the check fails. A message still in the queue has no
outcome yet, so a bundle made too early does not verify: export it again
later. A bundle says nothing about messages it does not contain.

A client that retries a submission can leave the acceptance of the attempt
that never reached the queue, with no outcome, and every bundle of the same
message (or of the same recipient on that day) then fails on it. Close it with
`epistle evidence abandon <spool-id> --reason "..."`: the record names the
operator and the reason. Only recipients that have no ending, of an acceptance that is not in the queue
and is more than ten minutes old, can be closed: when some recipients of the
message were settled and others were left without an outcome, the record names
the ones it closes, and `check` counts those as abandoned and the rest as what
became of them. A message with an outcome for every recipient is not closed.
It reads the chain past breaks an operator already acknowledged, and refuses
on any other.

The manifest is part of the bundle and is not signed, so a bundle for one
recipient could be made to look like the whole story of a message. `check`
prints what the bundle covers, says when the outcomes of other recipients were
**not** checked, and checks the manifest against the records. Say what the
story is about and the check holds the bundle to it:

```sh
epistle evidence check --key 3f2a...e91c --message-id '<notice-42@school.example>' notice-42
epistle evidence check --key 3f2a...e91c --recipient student@example.net --from 2026-10-01 --to 2026-10-31 student
```

A bundle with no acceptance of what was asked about checks nothing, and fails.
The report says what was verified: how many acceptances, on which days, and
that the other recipients' outcomes were not checked when the bundle is for one,
and that messages to that recipient which are not in the bundle were not
checked either, whatever days it names.

A bundle that verifies proves what the records say, which is not always that
the message arrived. `check` counts what became of the recipients it covers
(delivered, bounced, expired, suppressed, or abandoned: nothing was sent), says
so in a `delivery:` note and in the last line, and puts the counts and
`all_delivered` in the JSON. `--require-delivered` makes the exit code 1
unless every recipient covered was delivered. A recipient with two different
endings in the records fails the check. A bundle holds a selection of the
log, so it cannot show that no outcome came after the ones it holds: `check`
says how many records of the days it covers are not in the bundle, and that an
outcome among them cannot be ruled out.

## The clock

A clock that is wrong costs more than a wrong date. A record dated in the
future drags every later one into that day; sealing at a clock that is ahead
seals the day that is still open; purging at one deletes kept messages before
their retention; the queue gives up on mail that only waited. So none of
those read the machine's clock raw. They read one time reference that checks
it:

- against the monotonic clock: once a reading was believed, the reference
  moves only forward with the monotonic clock, never to a wall clock that is
  ahead of it. A clock more than five minutes ahead of it (plus one second per
  thousand that passed, up to ten minutes, the drift of a real clock) or more
  than an hour behind has jumped, and a clock that gains a little on every reading does not get
  believed by small steps: it drifts away until it is not;
- at start, against the newest record in the log (the head, else the newest
  record on disk): a clock more than an hour before it, or more than ten
  minutes after it (the margin of a restart, not of a stop), is not believed. Every command is a
  start of its own, so this holds for them too; a command run while the server
  is up (it holds `server.lock`) is believed if the clock agrees, within a
  quarter of an hour, with the time the server's last check believed
  (`status.json`); a status file with no server running says nothing, and the
  server's word never makes a log that could not be read readable. A log that cannot be
  read at start is not an empty log: nothing is believed;
- against a clean shutdown: a server that stops on SIGTERM writes the time it
  believed to `clean-stop.json` in the evidence root, and the next server
  start reads it and removes it once it runs. The file also holds the boot
  identifier of the host (`/proc/sys/kernel/random/boot_id`), a second source the
  wall clock does not control: the stop explains a gap only when the identifier
  now differs from the recorded one. The same identifier (the clock moved inside
  one boot) or one that cannot be read (a container without `/proc`) explains
  nothing, and the error line says which. A clock that agrees with that time (not
  more than an hour before it, not more than seven days after it, and the stop
  not older than the newest record) is believed even though it is far past the
  newest record, and the log says `the server was stopped for 6h 58m since its
  last clean shutdown`. A crash, a kill or a first start leaves no such file
  and is judged as above. The file cannot tell a long stop from a clock that
  was set while the host was down, which is why the seven days are a ceiling;
- against a timestamp authority, when timestamping is on: a token is a time
  somebody else vouches for, and the server asks for one by itself when it
  does not believe the clock;
- against you: `epistle evidence clock accept` says the date this machine
  reads is the real one (for a server stopped for days, with no authority to
  ask). Only a running server reads the request, at its next check, and only
  if it is less than five minutes old; it drops the request at every check
  whether it needed it or not. With the server stopped it changes nothing for
  the command you run next: start the server first.

When the clock is not believed the server logs one `error` line with the wall
clock, the estimate (the newest record plus the monotonic clock since) and the
difference between them, and one `info` line when a reading is believed again,
with how long the pause lasted. `epistle status` shows `sealing and deletion`
as paused for as long as it lasts.

While the clock is not believed, nothing is sealed, purged or expired on it,
the kept bytes and the records stay where they are, transactional mail is held,
and `epistle status` and the server log say why. Records are still written,
so a wrong clock never loses an acceptance and never refuses an outcome or the
repair at start, but they are dated by an estimate (the last believed time
plus the monotonic clock, never earlier than the newest record), never by a
clock nobody agrees with: a command run with the clock a month ahead does not
date the server's records in the future. That has a price: a command run
while the server is stopped for more than ten minutes, or at a clock the
server did not believe, writes a record dated by the estimate, which may fall
in a day already sealed and be refused; start the server (it asks the timestamp
authority) or run `epistle evidence clock accept` first. A key rotation refuses
to run at a clock that is not believed, and in the first half hour of a day. A day is sealed half an hour after
midnight, more than a believed clock can be ahead of the true time within one
process, and a
token the authority gives for a day that had not ended by its own clock is not
kept: it is asked for again. Mail in the queue ages by the earlier of the clock
and the estimate (a log that could not be read leaves the queue nothing to
compare to, so it ages by the clock). When the clock agrees again the tasks go
on by themselves; starting the server again is also enough, because the new
process judges the clock by the log, not by what the old one had seen. A clock
that is behind a record dated in the future (a record cannot be removed) is
believed again when the date arrives.

A restart starts from the newest record, which was dated by a clock believed
at the time and may have been some minutes ahead of the true time, and
believes a clock up to ten minutes after it. A machine whose clock moves and
whose server is restarted over and over could therefore walk the believed time
ahead, ten minutes at a time, past the margin a day is sealed with. What stops
that is a source of time the machine does not set: with a timestamp authority
the server asks it at its first check after a start and every hour, even when
it believes the clock, and a clock it finds ahead is not believed, which holds
sealing and purging. Without an authority nothing outside the machine checks;
`epistle evidence clock accept` and a look at `epistle status` after a series
of restarts are what is left.

## Limits

- The server verifies the whole kept log every five minutes, from the oldest
  day. That reads every record again, by design: a changed day is found on the
  next tick. A release build verified about 350 000 records a second in flat
  memory, so the ten minutes the server gives a verification fit about 210
  million records; keep the records a day times the days kept below roughly
  100 million, which leaves room for a slower disk. If a verification takes
  more than ten minutes the server holds transactional mail until it does not.
  `epistle status` shows how long the last one took and warns from five
  minutes, half of what it is given. There is no incremental verification:
  caching a verified day would trust the files not to have changed, which is
  what the verification is for.
- The daily limits are per account, not per tenant: a tenant with ten
  accounts may use ten times an account's share, and its administrator, who
  creates the accounts, can fill the day's 5 000 000 records for everybody
  else. "No account uses more than a tenth of what the others need" is true of
  one account and false of a tenant. Where tenants do not trust one another,
  limit the number of accounts they may create.
- One account may add 500 000 records a day (an acceptance and the outcome it
  owes each recipient, counted when it is accepted) and keep 4 GiB in full, and
  the whole log takes 5 000 000 records a day, so no account, whatever its
  fan-out, uses more than a tenth of what the others need. Past a limit the
  acceptance is refused with the retry-later answer, nothing is written, and
  `epistle status` warns at 80 percent. An outcome, an abandonment or a
  cancellation is a fact and is never refused: it is counted once, to the
  account that sent the message, and an account past its share waits at its
  next acceptance. The counts are kept in memory in one book, rebuilt at start
  from the day's records in the log, so there is no file of their own to
  corrupt or link. A log that cannot be read at start admits no new
  acceptances, and says so in the status, until it can be; it never starts the
  book from nothing in the middle of a day. What a command writes from another
  process (a cancellation) is counted from the next start. An outcome that
  comes after a restart or on another day was not paid for when the message was
  accepted, and is counted when it comes. The book remembers which outcomes an
  acceptance paid for, for up to 8 192 messages per account and 65 536 in all
  (eight accounts at their bound at once); an account with that many messages
  waiting for their outcomes has its acceptances refused with the retry-later
  answer. When the whole memory is full, only the accounts above their fair
  share (the average over the accounts that have entries, and never less than
  64) are refused, with a warning in the status; the others go on up to a
  ceiling an eighth above the full mark. Nothing is ever forgotten to make
  room. Mail whose evidence is not mandatory is sent all the same.
  What this means for one account: with 8 192 of its messages waiting for their
  outcomes, every send it makes is answered with the retry-later code (451),
  even to destinations that are healthy, until some of those messages are
  settled. The outcomes owed by messages an operator removes from the queue are
  forgotten only after 14 days.
- The service account holds the evidence key and the data. Until a day is
  stamped, whoever controls that account can rewrite it and sign it again.
  The guarantee to a third party starts at the timestamp token: after it,
  a change to that day cannot be hidden.
- A key that leaks can still seal a day that already closed, and have it
  stamped by the authority, for as long as the token window lasts: a day's token
  may be dated up to four days after the day ended. A rotation therefore
  protects the days sealed by the old key only after that window, and the
  period given for the old key (`KEY@YYYY-MM-DD`) is what makes a reader refuse
  what the leaked key seals later.
- The evidence shows what this server sent and was told. It cannot show
  what the receiving server did next.
- Publish the evidence key's fingerprint (`epistle evidence key show`)
  where a third party can read it, with the period of every earlier one. The check is
  only as good as the key the reader brings.
