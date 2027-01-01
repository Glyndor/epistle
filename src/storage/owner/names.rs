//! The folders under the data directory that the server creates, and the
//! names it writes in each. Only these change hands at the start: a file of
//! another name is the operator's.

/// Whether a name, not a temporary one, is one the server writes in a folder.
pub(super) type Writes = fn(&str) -> bool;

/// Every folder, relative to the data directory (`""` is the directory
/// itself), with the names of the files directly inside, or `None` when only
/// the folder is the server's. A parent comes before what is in it.
pub(super) const FOLDERS: &[(&str, Option<Writes>)] = &[
	("", Some(at_the_top)),
	("accounts", None),
	("accounts/*", Some(of_an_account)),
	("accounts/by-id/*", Some(of_an_account)),
	("acme", Some(acme)),
	("acme/prev", Some(acme_previous)),
	("blobs", None),
	("correspondents", None),
	("deliverylog", Some(day_lines)),
	("dkim", Some(nothing)),
	("dmarc-reports", None),
	("dns-publish", Some(ledger)),
	("dns-tlsa", Some(tlsa)),
	("dkim/*", Some(domain_state)),
	("evidence", Some(evidence)),
	("evidence/chain", Some(chain)),
	("evidence/checkpoints", Some(checkpoint)),
	("evidence/keys", Some(public_key)),
	("evidence/keys/rotations", Some(rotation)),
	("evidence/messages", None),
	("evidence/purges", Some(purge)),
	("keys", Some(keys)),
	("keys/dkim", None),
	("keys/dkim/*", Some(domain_key)),
	("mta-sts", Some(policy)),
	("reports", None),
	("spool", Some(lock)),
	("spool/new", Some(queued)),
	("spool/tmp", Some(queued)),
	("suppression", Some(digest)),
	("suppression/tenants", Some(tenant_map)),
	("suppression/tenants/*", Some(digest)),
	("suppression/tenants/orphans/*", Some(digest)),
	("undo", Some(lock)),
	("undo/handed", Some(held)),
	("undo/inflight", Some(held)),
	("undo/pending", Some(held)),
	("undo/released", Some(released)),
];

/// Whether `name` is one of `writes`, or the temporary file such a name is
/// staged in: `.<name>.<id>.tmp`, `<name>.<id>.tmp` or `<stem>.<id>.tmp`.
pub(super) fn is(writes: Option<Writes>, name: &str) -> bool {
	let Some(writes) = writes else {
		return false;
	};
	if writes(name) {
		return true;
	}
	let Some(staged) = name.strip_suffix(".tmp") else {
		return false;
	};
	let staged = match staged.rsplit_once('.') {
		Some((before, id)) if unique(id) => before,
		_ => staged,
	};
	let bare = staged.strip_prefix('.').unwrap_or(staged);
	writes(staged) || writes(bare)
}

/// A UUID, with or without hyphens, or a process id.
fn unique(text: &str) -> bool {
	uuid(text) || (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
}

fn uuid(text: &str) -> bool {
	uuid::Uuid::parse_str(text).is_ok()
}

/// A SHA-256 in hex.
fn digest(name: &str) -> bool {
	name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// `YYYY-MM-DD`.
fn day(text: &str) -> bool {
	text.len() == 10
		&& text.bytes().enumerate().all(|(at, byte)| match at {
			4 | 7 => byte == b'-',
			_ => byte.is_ascii_digit(),
		})
}

/// `name` is `<day>.` and one of `ends`.
fn of_a_day(name: &str, ends: &[&str]) -> bool {
	name.split_once('.')
		.is_some_and(|(stem, end)| day(stem) && ends.contains(&end))
}

fn at_the_top(name: &str) -> bool {
	const FILES: &[&str] = &[
		"account-ids-external.toml",
		"account-ids.toml",
		"accounts.toml",
		"address-aliases.toml",
		"aliases.json",
		"api_keys.toml",
		"app_passwords.toml",
		"bayes-corpus.key",
		"clamd-health.json",
		"class-binding-ids.json",
		"class-bindings.json",
		"dkim-rotate.error",
		"dkim-rotation.json",
		"dkim-rotation.json.bak",
		"domains.toml",
		"evidence.key-id",
		"log-pseudonym.key",
		"masked.json",
		"own-ip-blocklist.json",
		"reload.status",
		"scram-decoy.key",
		"tenant-ids.toml",
		"threads-upgraded",
		"warmup-state.json",
		"warmup.json",
	];
	// The locks that are not named after one file.
	const LOCKS: &[&str] = &[
		".class-bindings.lock",
		".dkim-lifecycle.lock",
		".remote-usage.lock",
		".scram-decoy.lock",
		".store.lock",
		".tenant-ids.lock",
		".vacation.lock",
		"dkim-split.lock",
	];
	let locked = || {
		name.strip_prefix('.')
			.and_then(|rest| rest.strip_suffix(".lock"))
			.is_some_and(|file| FILES.contains(&file))
	};
	// The `[dkim]` key a rotation made.
	let rotated = name
		.strip_prefix("dkim-")
		.is_some_and(|rest| rest.ends_with(".key"));
	rotated || FILES.contains(&name) || LOCKS.contains(&name) || locked()
}

/// A folder whose files are all left alone: an operator keeps keys of their
/// own beside the rotation's folders.
fn nothing(_name: &str) -> bool {
	false
}

/// The keys `epistle init` writes, and the pair a local run makes.
fn keys(name: &str) -> bool {
	matches!(
		name,
		"s1.pem"
			| "s2.pem"
			| "storage.key"
			| "oauth_signing.key"
			| "oauth_public.key"
			| "cert.pem"
			| "key.pem"
	)
}

/// The keys of one domain.
fn domain_key(name: &str) -> bool {
	name.ends_with(".pem")
}

/// The rotation of one domain's key: its state and the keys it made.
fn domain_state(name: &str) -> bool {
	domain_key(name)
		|| matches!(
			name,
			"rotation.json" | "rotation.json.bak" | "rotate.error" | "rotate.request"
		)
}

/// What the server writes in an account's folder while it is still root, the
/// releases before this one included: its identifier and the vacation setting.
pub(super) fn of_an_account(name: &str) -> bool {
	matches!(name, "account.id" | ".vacation.json" | ".vacation.lock")
}

fn acme(name: &str) -> bool {
	matches!(
		name,
		"account.key"
			| "cert.pem"
			| "key.pem"
			| "dns01-pending.json"
			| "renew.request"
			| "renew.error"
			| "renew"
	)
}

fn acme_previous(name: &str) -> bool {
	matches!(name, "cert.pem" | "key.pem")
}

fn day_lines(name: &str) -> bool {
	of_a_day(name, &["jsonl"])
}

/// `<zone>.json`, and the lock of the ledgers. A zone is named with a dot and
/// is not made of dots only.
fn ledger(name: &str) -> bool {
	let zone = |stem: &str| {
		stem.contains('.')
			&& stem.bytes().any(|byte| byte != b'.')
			&& stem
				.bytes()
				.all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
	};
	name == ".lock" || name.strip_suffix(".json").is_some_and(zone)
}

fn tlsa(name: &str) -> bool {
	name == "state.json"
}

fn evidence(name: &str) -> bool {
	matches!(
		name,
		"key.pk8"
			| "key.next.pk8"
			| "key"
			| "status.json"
			| "timestamp.json"
			| "timestamp-state.json"
			| "policy.json"
			| "clean-stop.json"
			| "server.lock"
	)
}

fn chain(name: &str) -> bool {
	of_a_day(name, &["jsonl"]) || matches!(name, ".lock" | "anchor.json" | "clock-accepted.json")
}

fn checkpoint(name: &str) -> bool {
	of_a_day(name, &["json", "sig", "tsr"])
}

fn public_key(name: &str) -> bool {
	name.strip_suffix(".pem").is_some_and(digest)
}

fn rotation(name: &str) -> bool {
	name.strip_suffix(".json").is_some_and(digest)
}

fn purge(name: &str) -> bool {
	of_a_day(name, &["json", "sig"])
}

/// The published policy, and the name it is staged under.
fn policy(name: &str) -> bool {
	name == "mta-sts.txt"
		|| name
			.strip_prefix(".mta-sts-")
			.and_then(|rest| rest.strip_suffix(".tmp"))
			.is_some_and(uuid)
}

/// Which tenant owns which domain, written at every start.
fn tenant_map(name: &str) -> bool {
	name == "map"
}

fn lock(name: &str) -> bool {
	name == "lock"
}

/// `<id>.eml`, `<id>.json`, the held `<id>.staged.*`, and `<id>.<id>.json`.
fn queued(name: &str) -> bool {
	let Some((id, rest)) = name.split_once('.') else {
		return false;
	};
	uuid(id)
		&& match rest.rsplit_once('.') {
			None => matches!(rest, "eml" | "json"),
			Some((mark, end)) => (mark == "staged" || uuid(mark)) && matches!(end, "eml" | "json"),
		}
}

/// `<epoch>-<id>.<end>`.
fn of_a_submission(name: &str, ends: &[&str]) -> bool {
	name.split_once('-')
		.and_then(|(epoch, rest)| Some((epoch, rest.split_once('.')?)))
		.is_some_and(|(epoch, (id, end))| {
			epoch.len() == 20
				&& epoch.bytes().all(|byte| byte.is_ascii_digit())
				&& uuid(id)
				&& ends.contains(&end)
		})
}

fn held(name: &str) -> bool {
	of_a_submission(name, &["held"])
}

fn released(name: &str) -> bool {
	of_a_submission(name, &["done", "id"])
}
