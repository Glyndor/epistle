//! The LDAP fallback never signs in a login a local account claims, and
//! still signs in the ones none does.

use std::io::{Read, Write};
use std::sync::Arc;

use super::Directory;
use super::gate_fixture::*;
use crate::config::Protocol;
use crate::directory_store::LdapAuthenticator;
use crate::test_support::fixtures;

/// One BER element. Every value here is shorter than 128 bytes.
fn ber(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
	let body = parts.concat();
	let length = u8::try_from(body.len()).expect("short element");
	assert!(length < 128);
	[vec![tag, length], body].concat()
}

/// The id and operation tag of one request, `None` once the client is gone.
fn request(stream: &mut std::net::TcpStream) -> Option<(u8, u8)> {
	let mut head = [0u8; 2];
	stream.read_exact(&mut head).ok()?;
	let mut length = usize::from(head[1]);
	if length >= 128 {
		let mut long = vec![0u8; length - 128];
		stream.read_exact(&mut long).ok()?;
		length = long.iter().fold(0, |n, b| n * 256 + usize::from(*b));
	}
	let mut body = vec![0u8; length];
	stream.read_exact(&mut body).ok()?;
	Some((*body.get(2)?, *body.get(3)?))
}

/// A directory that accepts every bind and answers every search with the one
/// entry `uid`.
fn ldap_holding(uid: &'static str) -> Arc<LdapAuthenticator> {
	let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
	let port = listener.local_addr().expect("addr").port();
	std::thread::spawn(move || {
		for mut stream in listener.incoming().flatten() {
			std::thread::spawn(move || {
				let ok = [ber(0x0a, &[&[0]]), ber(0x04, &[]), ber(0x04, &[])].concat();
				while let Some((id, operation)) = request(&mut stream) {
					let id = ber(0x02, &[&[id]]);
					let replies = match operation {
						0x60 => vec![ber(0x61, &[&ok])],
						0x63 => {
							let values = ber(0x31, &[&ber(0x04, &[uid.as_bytes()])]);
							let attribute = ber(0x30, &[&ber(0x04, &[b"uid"]), &values]);
							let dn = ber(0x04, &[b"uid=x,dc=example,dc=org"]);
							vec![
								ber(0x64, &[&dn, &ber(0x30, &[&attribute])]),
								ber(0x65, &[&ok]),
							]
						}
						_ => return,
					};
					for reply in replies {
						if stream.write_all(&ber(0x30, &[&id, &reply])).is_err() {
							return;
						}
					}
				}
			});
		}
	});
	let config = toml::from_str(&format!(
		r#"
url = "ldap://127.0.0.1:{port}"
bind_dn = "cn=svc"
bind_password = "p"
base_dn = "dc=example,dc=org"
user_filter = "(uid=%s)"
"#
	))
	.expect("parse ldap config");
	Arc::new(LdapAuthenticator::new(config))
}

fn sign_in(directory: &Directory, login: &str) -> Option<String> {
	// Not the local password of any fixture account: only LDAP takes it.
	directory.authenticate(login, fixtures::wrong_password(), Protocol::Imaps)
}

#[test]
fn a_local_account_with_totp_is_not_signed_in_by_an_entry_of_the_same_uid() {
	let directory = gate_directory().with_ldap(Some(ldap_holding(TWO_FACTOR)));
	for login in [TWO_FACTOR, "carol@example.org", "carol+tag@example.org"] {
		assert_eq!(sign_in(&directory, login), None, "{login}");
	}
}

#[test]
fn the_right_password_without_the_second_factor_is_not_completed_by_ldap() {
	// The fake directory accepts every bind, so only the local claim on the
	// login stands between these passwords and a sign-in.
	let wrong = format!(
		"{:06}",
		(current_totp_code().parse::<u32>().expect("code") + 500_000) % 1_000_000
	);
	for uid in [TWO_FACTOR, "intruder"] {
		let directory = gate_directory().with_ldap(Some(ldap_holding(uid)));
		for login in [TWO_FACTOR, "carol@example.org", "carol+tag@example.org"] {
			for tail in ["", wrong.as_str()] {
				let typed = format!("{}{tail}", fixtures::password());
				assert_eq!(
					directory.authenticate(login, &typed, Protocol::Imaps),
					None,
					"{uid} {login} {}",
					tail.len()
				);
			}
		}
	}
}

#[test]
fn an_entry_named_like_a_local_account_is_refused_under_another_login() {
	let directory = gate_directory().with_ldap(Some(ldap_holding(TWO_FACTOR)));
	assert_eq!(sign_in(&directory, "someone-else"), None);
}

#[test]
fn an_entry_whose_uid_is_a_local_address_is_refused_under_another_login() {
	let directory = gate_directory().with_ldap(Some(ldap_holding("carol@example.org")));
	assert_eq!(sign_in(&directory, "someone-else"), None);
}

#[test]
fn an_uppercase_local_address_is_refused_when_ldap_returns_another_account() {
	let directory = gate_directory().with_ldap(Some(ldap_holding("grace")));
	assert_eq!(sign_in(&directory, "CAROL@EXAMPLE.ORG"), None);
}

#[test]
fn a_bare_local_login_is_refused_when_ldap_returns_another_account() {
	let directory = gate_directory().with_ldap(Some(ldap_holding("grace")));
	assert_eq!(sign_in(&directory, "CAROL"), None);
}

#[test]
fn an_entry_matching_a_local_account_with_different_case_is_refused() {
	let directory = gate_directory().with_ldap(Some(ldap_holding("Carol")));
	assert_eq!(sign_in(&directory, "someone-else"), None);
}

#[test]
fn a_local_address_on_a_domain_alias_is_refused() {
	let directory = gate_directory()
		.with_domain_aliases([("alias.example".to_string(), "example.org".to_string())])
		.with_ldap(Some(ldap_holding("grace")));
	assert_eq!(sign_in(&directory, "carol@alias.example"), None);
}

#[test]
fn a_masked_local_address_is_refused() {
	let directory = gate_directory()
		.with_masked([("shop@example.org".to_string(), "carol".to_string())])
		.with_ldap(Some(ldap_holding("grace")));
	assert_eq!(sign_in(&directory, "shop@example.org"), None);
}

#[test]
fn a_paused_mask_is_not_signed_in_by_the_directory() {
	let directory = gate_directory()
		.with_masked_paused(["shop@example.org".to_string()])
		.with_ldap(Some(ldap_holding("unknown")));
	for login in ["shop@example.org", "SHOP@EXAMPLE.ORG"] {
		assert_eq!(sign_in(&directory, login), None, "{login}");
	}
}

#[test]
fn a_refused_mask_is_not_signed_in_by_the_directory() {
	let directory = gate_directory()
		.with_masked_rejected(["shop@example.org".to_string()])
		.with_ldap(Some(ldap_holding("unknown")));
	assert_eq!(sign_in(&directory, "shop@example.org"), None);
}

#[test]
fn a_paused_mask_reached_through_a_domain_alias_is_not_signed_in() {
	let directory = gate_directory()
		.with_domain_aliases([("alias.example".to_string(), "example.org".to_string())])
		.with_masked_paused(["shop@example.org".to_string()])
		.with_ldap(Some(ldap_holding("intruder")));
	assert_eq!(sign_in(&directory, "shop@alias.example"), None);
}

#[test]
fn a_refused_mask_reached_through_a_domain_alias_is_not_signed_in() {
	let directory = gate_directory()
		.with_domain_aliases([("alias.example".to_string(), "example.org".to_string())])
		.with_masked_rejected(["shop@example.org".to_string()])
		.with_ldap(Some(ldap_holding("intruder")));
	assert_eq!(sign_in(&directory, "shop@alias.example"), None);
}

#[test]
fn a_switched_off_mask_is_claimed_when_the_catch_all_names_no_local_account() {
	for directory in [
		gate_directory()
			.with_catch_all([("example.org".to_string(), "ldap-only".to_string())])
			.with_masked_paused(["shop@example.org".to_string()])
			.with_ldap(Some(ldap_holding("intruder"))),
		gate_directory()
			.with_catch_all([("example.org".to_string(), "ldap-only".to_string())])
			.with_masked_rejected(["shop@example.org".to_string()])
			.with_ldap(Some(ldap_holding("intruder"))),
	] {
		assert_eq!(sign_in(&directory, "shop@example.org"), None);
		assert_eq!(
			sign_in(&directory, "other@example.org").as_deref(),
			Some("intruder")
		);
	}
}

#[test]
fn a_local_login_is_refused_whatever_name_the_entry_carries() {
	let directory = gate_directory().with_ldap(Some(ldap_holding("intruder")));
	for login in [TWO_FACTOR, "alice@example.org", "frank@off.example"] {
		assert_eq!(sign_in(&directory, login), None, "{login}");
	}
}

#[test]
fn a_local_account_without_a_password_is_claimed_too() {
	let directory = gate_directory()
		.with_local_accounts(["Receiver".to_string()])
		.with_ldap(Some(ldap_holding("receiver")));
	for login in ["receiver", "someone-else"] {
		assert_eq!(sign_in(&directory, login), None, "{login}");
	}
}

#[test]
fn a_disabled_domain_reached_through_an_alias_is_still_claimed() {
	let directory = gate_directory()
		.with_domain_aliases([("alias.example".to_string(), "off.example".to_string())])
		.with_ldap(Some(ldap_holding("intruder")));
	assert_eq!(sign_in(&directory, "frank@alias.example"), None);
}

#[test]
fn a_sub_address_on_a_disabled_domain_is_still_claimed() {
	let directory = gate_directory().with_ldap(Some(ldap_holding("intruder")));
	assert_eq!(sign_in(&directory, "frank+tag@off.example"), None);
}

#[test]
fn a_masked_address_on_a_disabled_domain_is_still_claimed() {
	let directory = gate_directory()
		.with_masked([("shop@off.example".to_string(), "carol".to_string())])
		.with_ldap(Some(ldap_holding("intruder")));
	assert_eq!(sign_in(&directory, "shop@off.example"), None);
}

#[test]
fn a_catch_all_on_a_disabled_domain_is_still_claimed() {
	let directory = gate_directory()
		.with_catch_all([("off.example".to_string(), "carol".to_string())])
		.with_ldap(Some(ldap_holding("intruder")));
	assert_eq!(sign_in(&directory, "unknown@off.example"), None);
}

#[test]
fn a_disabled_domain_does_not_claim_an_unknown_login() {
	let directory = gate_directory().with_ldap(Some(ldap_holding("grace")));
	assert_eq!(
		sign_in(&directory, "nobody@off.example").as_deref(),
		Some("grace")
	);
}

#[test]
fn a_login_no_local_account_claims_still_signs_in_through_ldap() {
	let directory = gate_directory().with_ldap(Some(ldap_holding("grace")));
	for login in ["grace", "grace@example.org"] {
		assert_eq!(
			sign_in(&directory, login).as_deref(),
			Some("grace"),
			"{login}"
		);
	}
}

#[test]
fn a_login_only_ldap_knows_is_refused_in_a_hosted_domain_whose_catch_all_is_local() {
	// The catch-all of example.org names the local account carol, so the domain
	// is claimed by a local account, and the LDAP entry `intruder` must not sign
	// in an unknown address of that domain. Without the catch-all it would
	// (see the test above).
	let directory = gate_directory()
		.with_catch_all([("example.org".to_string(), TWO_FACTOR.to_string())])
		.with_ldap(Some(ldap_holding("intruder")));
	assert_eq!(sign_in(&directory, "unknown@example.org"), None);
}

#[test]
fn a_disabled_local_account_is_not_signed_in_by_an_entry_of_the_same_name() {
	let directory = gate_directory().with_ldap(Some(ldap_holding(DISABLED)));
	assert_eq!(sign_in(&directory, DISABLED), None);
}

#[test]
fn an_account_with_a_password_hash_and_no_address_is_not_signed_in_through_ldap() {
	let hash = crate::smtp::auth::tests::base::hash(fixtures::password());
	let directory = Directory::new(["example.org".to_string()], Vec::<(String, String)>::new())
		.with_password_hashes([("alice".to_string(), hash)])
		.with_ldap(Some(ldap_holding("alice")));
	assert_eq!(sign_in(&directory, "alice"), None);
}

#[test]
fn a_login_on_a_domain_this_server_does_not_host_is_signed_in_through_ldap() {
	let directory = gate_directory().with_ldap(Some(ldap_holding("grace")));
	assert_eq!(
		sign_in(&directory, "grace@elsewhere.example").as_deref(),
		Some("grace")
	);
}
