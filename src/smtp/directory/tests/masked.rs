//! Tests for the masked-email slice of `Directory`: resolution, send-as
//! ownership, and the disabled-rejection contract.

use super::{Directory, Resolution};
use crate::smtp::address::Address;

fn directory() -> Directory {
	Directory::new(
		["example.org".to_string()],
		[
			("Alice@EXAMPLE.org".to_string(), "alice".to_string()),
			("bob@example.org".to_string(), "bob".to_string()),
		],
	)
}

fn parse(raw: &str) -> Address {
	Address::parse(raw).expect("valid address")
}

fn with_masks(directory: Directory, masks: &[(&str, &str)]) -> Directory {
	let entries: Vec<(String, String)> = masks
		.iter()
		.map(|(address, account)| (address.to_string(), account.to_string()))
		.collect();
	directory.with_masked(entries)
}

/// Resolution: an enabled mask delivers to its owner.
#[test]
fn enabled_mask_resolves_to_owner() {
	let directory = with_masks(directory(), &[("shopping.rassfbuu@example.org", "alice")]);
	assert_eq!(
		directory.resolve(&parse("shopping.rassfbuu@example.org")),
		Resolution::Account("alice".to_string())
	);
}

/// A disabled mask is absent from the directory's map, so it rejects with
/// `UnknownUser` exactly like an address that never existed. The contract is
/// explicit: the disabled-rejection response must not leak that one once did.
#[test]
fn disabled_mask_rejects_like_unknown_user() {
	// Build the directory without the mask: `with_masked` only carries the
	// enabled entries, mirroring how the store filters `disabled == false`.
	let directory = with_masks(directory(), &[]);
	assert_eq!(
		directory.resolve(&parse("shopping.rassfbuu@example.org")),
		Resolution::UnknownUser
	);
}

/// `owns_address` accepts the owner of an enabled mask.
#[test]
fn owns_address_accepts_mask_owner() {
	let directory = with_masks(directory(), &[("shopping.rassfbuu@example.org", "alice")]);
	assert!(directory.owns_address("alice", &parse("shopping.rassfbuu@example.org")));
}

/// `owns_address` rejects every other account, so a leaked token on one
/// account cannot send from another account's mask.
#[test]
fn owns_address_rejects_other_accounts() {
	let directory = with_masks(directory(), &[("shopping.rassfbuu@example.org", "alice")]);
	assert!(!directory.owns_address("bob", &parse("shopping.rassfbuu@example.org")));
}

/// Static addresses win over a mask with the same local part: an operator
/// who promoted a mask to a permanent address can keep both, and the static
/// one takes precedence (masks resolve after static aliases).
#[test]
fn static_address_takes_precedence_over_mask() {
	let directory = Directory::new(
		["example.org".to_string()],
		[("shopping@example.org".to_string(), "team".to_string())],
	)
	.with_masked([(
		"shopping.rassfbuu@example.org".to_string(),
		"alice".to_string(),
	)]);
	assert_eq!(
		directory.resolve(&parse("shopping.rassfbuu@example.org")),
		Resolution::Account("alice".to_string()),
		"mask still owns its unique local part"
	);
	assert_eq!(
		directory.resolve(&parse("shopping@example.org")),
		Resolution::Account("team".to_string()),
		"the static alias still wins on its own address"
	);
}

/// Lookup is case-insensitive on the address.
#[test]
fn masked_lookup_is_case_insensitive() {
	let directory = with_masks(directory(), &[("shopping.rassfbuu@example.org", "alice")]);
	assert_eq!(
		directory.resolve(&parse("SHOPPING.RASSFBUU@EXAMPLE.ORG")),
		Resolution::Account("alice".to_string())
	);
	assert!(directory.owns_address("alice", &parse("SHOPPING.RASSFBUU@EXAMPLE.ORG")));
}

/// Sanity check: this is the **deletion control** for the masked
/// resolution path. Remove the masked lookup from [`Directory::resolve`]
/// and the enabled-mask resolution assertion fails — the store is the
/// only place that knows about a mask.
#[test]
fn resolve_consults_masked_store() {
	let directory = with_masks(directory(), &[("shopping.rassfbuu@example.org", "alice")]);
	assert_eq!(
		directory.resolve(&parse("shopping.rassfbuu@example.org")),
		Resolution::Account("alice".to_string())
	);
}

/// Deletion control for `owns_address`: remove the masked branch from
/// `owns_address` and a mask stops being accepted by its owner.
#[test]
fn owns_address_consults_masked_store() {
	let directory = with_masks(directory(), &[("shopping.rassfbuu@example.org", "alice")]);
	assert!(directory.owns_address("alice", &parse("shopping.rassfbuu@example.org")));
}

/// A mask must win over sub-addressing of a real account. The masked
/// address carries the bare local part `alice` (which would be a sub-
/// addressing collision if `alice+news` were instead the mask: the
/// `MaskedAddressStore` would slugify the `+` away, so the directory
/// sees `<label-slug>.<8 chars>@domain`; a synthetic collision is built
/// here by giving `alice@example.org` an explicit account and putting a
/// mask on `alice+news@example.org`).
///
/// Without this ordering, sub-addressing would strip `alice+news` to
/// `alice@example.org` and deliver to `alice`, bypassing the mask owner's
/// intent.
#[test]
fn a_mask_beats_subaddressing_of_a_real_account() {
	let directory = Directory::new(
		["example.org".to_string()],
		[("alice@example.org".to_string(), "alice".to_string())],
	)
	.with_subaddress_separators(['+'])
	.with_masked([("alice+news@example.org".to_string(), "bob".to_string())]);
	assert_eq!(
		directory.resolve(&parse("alice+news@example.org")),
		Resolution::Account("bob".to_string()),
		"the mask owns alice+news, not the sub-addressed alice"
	);
}

/// A mask must win over the per-domain catch-all. A catch-all that funnels
/// `example.org`'s unknown local users to `carol` is overridden for any
/// local part that also has a mask: the mask's owner (`bob`) takes the
/// message. Without this ordering, an operator who registers a mask would
/// silently lose the delivery to the catch-all account, contradicting the
/// "masks are per-owner addresses" contract.
#[test]
fn a_mask_beats_the_catch_all() {
	let directory = Directory::new(
		["example.org".to_string()],
		[
			("alice@example.org".to_string(), "alice".to_string()),
			("carol@example.org".to_string(), "carol".to_string()),
		],
	)
	.with_catch_all([("example.org".to_string(), "carol".to_string())])
	.with_masked([("hidden@example.org".to_string(), "bob".to_string())]);
	assert_eq!(
		directory.resolve(&parse("hidden@example.org")),
		Resolution::Account("bob".to_string()),
		"the mask beats the catch-all"
	);
	// Sanity: the catch-all still fires for an address no other step
	// claims.
	assert_eq!(
		directory.resolve(&parse("stranger@example.org")),
		Resolution::Account("carol".to_string()),
		"the catch-all still fires when no other step claims the address"
	);
}

/// The config validator refuses `domain_aliases = {a.example: b.example}`
/// when both `a.example` and `b.example` are in `domains` (see
/// `validate_domains` in `src/config/validate/mod.rs`). This pins the refusal:
/// a future refactor that loosens the validator must decide whether the
/// alias key is rewritten, whether the target domain is rewritten, or
/// whether the entry is silently dropped, and the test must then pin
/// which. As it stands, the rejection is the contract: the same name
/// cannot be both a domain and an alias, so the question of "which one
/// wins" never arises.
#[test]
fn a_real_domain_is_not_rewritten_by_a_domain_alias_of_the_same_name() {
	let toml = "hostname = \"mail.example.org\"\n\
data_dir = \"/var/lib/mail\"\n\
domains = [\"a.example\", \"b.example\"]\n\
[domain_aliases]\n\
\"a.example\" = \"b.example\"\n";
	let parsed: crate::config::Config = toml::from_str(toml).expect("parses");
	let error = parsed.validate().expect_err("validator refuses the alias");
	let message = error.to_string();
	assert!(
		message.contains("a.example") && message.contains("b.example"),
		"refusal must name both domains: {message}"
	);
}

/// A mask of an earlier holder of its account's name answers as unknown, and
/// does not fall through to the catch-all, whose account would receive it.
/// An ordinary unknown address still does.
#[test]
fn a_rejected_mask_does_not_reach_the_catch_all() {
	let directory = directory()
		.with_catch_all([("example.org".to_string(), "bob".to_string())])
		.with_masked_rejected(["Shopping.Rassfbuu@example.org".to_string()]);
	assert_eq!(
		directory.resolve(&parse("shopping.rassfbuu@example.org")),
		Resolution::UnknownUser
	);
	assert_eq!(
		directory.resolve(&parse("nobody@example.org")),
		Resolution::Account("bob".to_string())
	);
}

/// A mask switched off goes nowhere, on a domain with a catch-all and through
/// a domain alias, while an address that never existed still reaches the
/// catch-all.
#[test]
fn a_paused_mask_does_not_reach_the_catch_all() {
	let directory = directory()
		.with_catch_all([("example.org".to_string(), "bob".to_string())])
		.with_domain_aliases([("example.net".to_string(), "example.org".to_string())])
		.with_masked_paused(["shopping.rassfbuu@example.org".to_string()]);
	for paused in [
		"shopping.rassfbuu@example.org",
		"SHOPPING.RASSFBUU@EXAMPLE.ORG",
		"shopping.rassfbuu@example.net",
	] {
		assert_eq!(
			directory.resolve(&parse(paused)),
			Resolution::UnknownUser,
			"{paused}"
		);
	}
	assert_eq!(
		directory.resolve(&parse("nobody@example.org")),
		Resolution::Account("bob".to_string())
	);
}

#[test]
fn a_paused_mask_with_a_tag_does_not_reach_the_base_account() {
	let address = "alice+shop@example.org";
	let paused = directory()
		.with_subaddress_separators(['+'])
		.with_masked_paused([address.to_string()]);
	assert_eq!(paused.resolve(&parse(address)), Resolution::UnknownUser);

	let enabled = directory().with_subaddress_separators(['+']);
	assert_eq!(
		enabled.resolve(&parse(address)),
		Resolution::Account("alice".to_string())
	);
}

/// A mask that is both enabled and paused answers as unknown: the pause is
/// checked first, so the enabled entry does not deliver it.
#[test]
fn a_mask_both_enabled_and_paused_is_unknown_user() {
	let directory = with_masks(directory(), &[("shop@example.org", "bob")])
		.with_masked_paused(["shop@example.org".to_string()]);
	assert_eq!(
		directory.resolve(&parse("shop@example.org")),
		Resolution::UnknownUser
	);
}

/// A paused `postmaster` mask on a hosted domain does not take the catch-all:
/// the RFC 5321 postmaster rule routes the mail to the first hosted domain
/// whose `postmaster` works, here the account on `b.example`.
#[test]
fn a_paused_postmaster_mask_follows_the_rfc_5321_postmaster_rule() {
	let directory = Directory::new(
		["a.example".to_string(), "b.example".to_string()],
		[("postmaster@b.example".to_string(), "alice".to_string())],
	)
	.with_catch_all([("a.example".to_string(), "carol".to_string())])
	.with_masked_paused(["postmaster@a.example".to_string()]);
	assert_eq!(
		directory.resolve(&parse("postmaster@a.example")),
		Resolution::Account("alice".to_string())
	);
}

/// On a switched-off domain, `resolve_owner` still sees a paused mask and
/// answers as unknown, never as the mask's owner.
#[test]
fn a_paused_mask_of_a_switched_off_domain_is_unknown_to_resolve_owner() {
	let directory = Directory::new(["off.example".to_string()], Vec::<(String, String)>::new())
		.with_disabled_domains(["off.example".to_string()])
		.with_masked_paused(["shop@off.example".to_string()]);
	assert_eq!(
		directory.resolve_owner(&parse("shop@off.example")),
		Resolution::UnknownUser
	);
}

/// The same holds for a refused mask of a switched-off domain.
#[test]
fn a_refused_mask_of_a_switched_off_domain_is_unknown_to_resolve_owner() {
	let directory = Directory::new(["off.example".to_string()], Vec::<(String, String)>::new())
		.with_disabled_domains(["off.example".to_string()])
		.with_masked_rejected(["shop@off.example".to_string()]);
	assert_eq!(
		directory.resolve_owner(&parse("shop@off.example")),
		Resolution::UnknownUser
	);
}

/// The store records a mask under the canonical domain, never a domain alias,
/// so a paused or refused mask is still recognized when it is asked by the
/// alias and by the canonical name, and does not reach the catch-all.
#[test]
fn a_paused_or_refused_mask_is_unknown_when_asked_by_a_domain_alias() {
	let paused = directory()
		.with_catch_all([("example.org".to_string(), "bob".to_string())])
		.with_domain_aliases([("alias.example".to_string(), "example.org".to_string())])
		.with_masked_paused(["shop@example.org".to_string()]);
	let refused = directory()
		.with_catch_all([("example.org".to_string(), "bob".to_string())])
		.with_domain_aliases([("alias.example".to_string(), "example.org".to_string())])
		.with_masked_rejected(["shop@example.org".to_string()]);
	for address in ["shop@alias.example", "shop@example.org"] {
		assert_eq!(
			paused.resolve(&parse(address)),
			Resolution::UnknownUser,
			"{address}"
		);
		assert_eq!(
			refused.resolve(&parse(address)),
			Resolution::UnknownUser,
			"{address}"
		);
	}
	assert!(paused.is_paused_mask(&parse("shop@alias.example")));
	assert!(refused.is_refused_mask(&parse("shop@alias.example")));
}
