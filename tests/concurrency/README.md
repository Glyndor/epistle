# Concurrency invariants

Run `cargo test --locked --test concurrency_suite -- --nocapture`.
Every invariant prints the fixed seed before setup; crash cases also print the
storage mode, selected cut and reached syscall. No external mail server or
new dependency is needed.

- Exactly N final DATA acceptances for 64 parallel submissions by one account.
- Concurrent deliveries stay within one mailbox quota; each final 250 has one
  complete stored copy, with no loss or duplication.
- Alias deliveries check each final member independently, including list and
  trace headers. A full member is skipped and reported, while the member with
  room receives every acknowledged message exactly once.
- Incoming SMTP, authenticated local submission and REST share the final-copy
  quota admission. A bounded rendezvous after their protocol checks makes all
  three reach the sink before storage starts; it does not serialise the writes.
- A login in progress cannot succeed after password replacement or account
  disable returns.
- Removing an account while deliveries to it are finalising leaves nothing
  under its mailbox root. One round finalises every delivery after the removal returned;
  several start the removal and the final dots from one barrier.
- Removing an account while IMAP sessions signed in as it read its mailbox
  (`removals/removal_readers.rs`): a read sent after the removal returned gets the
  withdrawal notice and no mail, a read sent before it either completes or gets
  that notice, an account that takes the name afterwards sees no mail of the old
  one, a session signed in before the removal gets the notice for its next
  command once the name is taken again, and every final dot is answered; a dot
  sent after the removal returned is never accepted with a 250. The readers, the
  dots and the removal start from one barrier in the racing rounds. The change
  flag is set just after the removal returns, so a command sent in that gap is
  not judged.
- Withdrawing a credential (`revocation.rs`): after an API key is revoked, an app
  password is removed or the `protocols` of an account are narrowed, no sign-in
  on IMAP, POP3, submission or the API that starts after the change returned
  succeeds, including on a connection opened before it. A sign-in that started
  before the change either succeeds whole (the success reply and a command that
  is answered) or fails with exactly its protocol's refusal. The first part
  signs in on connections opened before each change, and on fresh connections
  after each sequential change; the second starts sign-ins on all four fronts
  from one barrier together with the changes, and judges each sign-in against
  every change that had returned when it was sent. The change counter is
  advanced just after each change returns, so a sign-in sent in that gap is not
  judged.
- Removing a hosted domain while an account is created on it, or an address is
  added on it: the creation is admitted by `domains.toml` as it is on disk, under
  the lock the removal holds, so the result is never an account on a domain the
  file no longer hosts. One round holds the removal inside that lock while the
  creation starts; another starts both from one barrier, forty times.
- A DKIM rotation held inside the publication of the new selector, with four
  tasks signing throughout: no signature uses a selector before its TXT is
  published, signatures on both sides of the switch verify, and the previous
  selector stays published.
- A certificate replaced while a session is encrypted and while two STARTTLS
  handshakes are pending: the open session still delivers, both pending
  handshakes and a later connection present the new certificate. The clients
  keep no session cache, so a resumed session cannot hide the certificate.
- SIGKILL during outbound spool and mailbox publication, followed by a real
  child restart: every final 250 survives, and every published message is whole.
- Two `epistle import` runs into one account at once (`import.rs`): the first
  holds its standard input open after its first entry, the second imports
  completely meanwhile, and every message of both streams is stored once with
  a unique INBOX UID. The hold stops the first run between two deliveries, so
  the overlap is at step boundaries only: the UID lock taken inside one delivery
  is not reached, and removing that lock is not caught by this case.
- A backup taken while a delivery is held mid-stream, restored into another
  data directory (`backup.rs`): every message stored before the backup started
  is restored once, whole, with its Seen flag. A message delivered during the
  backup may or may not be in the archive, and is then there once and whole.
- Two `restore` runs into one empty data directory at once (`restore.rs`): the
  first holds its archive input open after its check has passed, the second
  runs meanwhile, and exactly one of them is admitted. The other refuses by
  name, and the directory is the archive, whole.
- A restore killed with SIGKILL at each storage call it makes, on Linux x86_64
  (`restore.rs`): the next plain restore either leaves the directory equal to
  an uninterrupted restore or refuses by name, and a restore with `--force`
  then leaves it equal to that restore. The temporary file of a write that
  SIGKILL cut short is not compared: no later run removes it. Only the storage
  calls of the main thread are cut, and the sweep stops with an assertion after
  200 calls.
- The start after an upgrade (`upgrade.rs`): the rotation journal of the first
  format, as the previous release left it, is continued by `epistle rotate --all --yes`
  after a SIGKILL at each storage call of its main thread. Each next run hands
  over the frozen secret once, leaves one API key with the decided hash, and
  removes the journal and the secrets file.
- SIGKILL at each storage call of the release of a held submission (undo
  send): the claim, the staging and publication of the queue entry, the move of
  the claim to `handed/`, and each record's write, file sync, rename and the
  directory sync after it. The mailbox write is not a cut point; the generic
  SIGKILL case above covers it. After a real child restart the spool holds one
  entry for the submission, or none when the cancel sent after the kill won. A
  local recipient has one mailbox copy, or none. A cancel sent after the kill
  wins exactly when the killed pass had not claimed the submission, and is
  refused otherwise. A restart after the entry was published keeps
  the recipient state the queue recorded. Nothing stays pending or claimed for
  the account.

The crash invariant uses the test executable as a child and Linux x86_64 ptrace
syscall stops. It needs `/proc` and permission to trace one's own child. A denied
trace or an unreached cut fails; other platforms do not compile this case.
Writes, file syncs and publication renames are cut in a fixed-seed shuffled
order. Temporary unacknowledged files are staging, not published mail. A spool
body without its commit envelope is uncommitted; all committed envelopes must
load a complete body. SIGKILL does not simulate a disk power failure.

The import, backup and restore cases run the `epistle` binary as a child
process (`cli.rs` holds the fixtures). A standard input that stays open holds a
run between two of its steps, and the other run goes on meanwhile. The wait for
the held run is a poll for a file it has already stored or copied, never a
sleep that hopes the two meet; each such wait gives up after 20 seconds
(`CASE_BUDGET`). The other waits, for the ptrace readiness of a sweep and for
the exit of a child, give up after 60 seconds (`DEADLINE`), so a hung case can
run longer than 20 seconds in total. The sweeps over storage calls (restore and
upgrade) reuse the tracer of `crash_trace.rs`. Removals are not cut points of
that tracer, so a kill between two removals is not exercised.

The credential case has a positive SCRAM control and a fresh-login negative
control after each mutation. The quota case uses real disk accounting and
storage, without an artificial serialising test sink. Its schedule is a
contention test, not an exhaustive proof of all interleavings.

To check that the submission test can fail, remove the cap on the line
`.with_global_submission_rate_limit(Some(LIMIT as u32));` of `submissions.rs`
(use `None`) and run the test: it accepts all 64 submissions instead of 7 and
fails on the assertion. Restore the line afterwards.
