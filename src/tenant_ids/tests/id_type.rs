use super::{named, tenant};
use crate::tenant_ids::{TenantId, TenantIds};

#[test]
fn an_identifier_round_trips_through_its_text() {
	let id = TenantId::new();
	let text = id.to_string();
	assert_eq!(text.len(), 36);
	assert_eq!(text.parse::<TenantId>(), Ok(id));
}

#[test]
fn text_that_is_not_a_version_7_uuid_is_refused() {
	assert!("acme".parse::<TenantId>().is_err());
	// Version 4, hyphenated.
	assert!(
		"67e55044-10b1-426f-9247-bb680e5fe0c8"
			.parse::<TenantId>()
			.is_err()
	);
	// Version 7 but not in the hyphenated form.
	let simple = TenantId::new().to_string().replace('-', "");
	assert!(simple.parse::<TenantId>().is_err());
}

#[test]
fn derived_identifiers_depend_on_the_name_alone_and_ignore_its_case() {
	let first = TenantIds::derived(&named(&["acme", "solo"]));
	let second = TenantIds::derived(&named(&["solo", "Acme"]));
	assert_eq!(first.at(0), second.at(1));
	assert_ne!(first.at(0), first.at(1));
	assert_eq!(first.at(0).to_string().parse::<TenantId>(), Ok(first.at(0)));
}

#[test]
fn an_unnamed_tenant_takes_its_identifier_from_its_position() {
	let tenants = vec![tenant(None), tenant(Some("acme")), tenant(None)];
	let ids = TenantIds::derived(&tenants);
	assert_ne!(ids.at(0), ids.at(2));
	assert!(ids.at(0).to_string().parse::<TenantId>().is_err());
	// A position the list does not have answers like an unnamed tenant.
	assert_eq!(ids.at(7), TenantIds::derived(&[]).at(7));
}
