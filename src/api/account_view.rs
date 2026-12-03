//! What the API exposes about an account.

/// What the API exposes about an account: never credentials.
#[derive(Clone, serde::Serialize)]
pub struct AccountView {
	/// The account's internal identifier. Left out for an account that has
	/// none yet; an account of an external directory gets one when a load of
	/// the directory first lists it. It is opaque and not a credential;
	/// nothing accepts it in a request.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub id: Option<crate::directory_store::AccountId>,
	pub name: String,
	/// The person's name, as given; `null` when unset.
	pub display_name: Option<String>,
	pub addresses: Vec<String>,
	/// Whether the account is API-managed (deletable) or from the config.
	pub dynamic: bool,
}
