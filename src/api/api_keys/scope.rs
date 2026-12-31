//! The permissions a key may carry, and their canonical names.

use super::grants::UnknownScopeError;

/// Permissions a key may carry. The set is intentionally small, one per
/// damage class, so an operator can read at a glance what a leaked key would
/// let through. Management and mail are separate: a key that manages accounts
/// does not open JMAP and a key that reads mail does not open the management
/// views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
	/// Read-only views of `/api/v1` (status, domains, accounts list, queue
	/// list, auth/verify) and the event stream.
	ManageRead,
	/// State mutation under `/api/v1` that does not originate outbound mail:
	/// account create/delete/password/TOTP, queue deletes.
	ManageWrite,
	/// Reading mail: the JMAP session, the methods that return data,
	/// `/jmap/download`, the JMAP socket and event stream, and the delivery
	/// log and suppression list an account-bound key reaches.
	MailRead,
	/// Changing mail: the JMAP methods that change data and `/jmap/upload`,
	/// and the suppression list an account-bound key reaches.
	MailWrite,
	/// Outbound mail submission: `POST /api/v1/send`, JMAP `EmailSubmission/set`.
	Send,
	/// SCIM 2.0 provisioning endpoints under `/scim/v2`. The SCIM surface
	/// manages mail accounts (create / read / patch / delete) on behalf of an
	/// external identity provider (Entra ID, Okta, Keycloak…), so it is its
	/// own damage class and not folded into `ManageWrite`.
	Scim,
	/// The address-alias routes under `/api/v1/aliases`: list, create and
	/// remove the aliases that fan one address out to several accounts. An
	/// alias redirects mail, so it is its own damage class and neither
	/// `manage:read` nor `manage:write` opens it; a key holding it should also
	/// be confined to the domains it manages (`--domain`).
	Alias,
	/// The ban routes under `/api/v1/bans`: list the bans in force, ban an
	/// address or a network, lift a ban, and keep the allow list. A ban
	/// locks clients out and the allow list exempts them from every ban, so it
	/// is its own damage class and none of the management or mail scopes opens
	/// it. The bans are the server's, not a tenant's, so a key holding it cannot be
	/// confined to domains or bound to an account.
	Ban,
	/// The health routes under `/api/v1/health`: the checks `epistle status`
	/// and `epistle check` make. They name listeners, certificates, disk, keys
	/// and the state of the stack, which belong to the server and not to a
	/// tenant, so neither `read` nor `write` opens them and a key holding it
	/// cannot be confined to domains or bound to an account.
	Health,
	/// The key routes under `/api/v1/keys`: list, make and revoke keys. A
	/// key that can make keys is the way to every other key, so it is its own
	/// damage class, and a key it makes reaches no further than it does.
	Key,
	/// The credentials of an account that is not an administrator: replace its
	/// password and turn off its second factor, and nothing else.
	/// `manage:write` does these too.
	Credentials,
	/// Reading the audit log, `GET /api/v1/audit`. The log says who changed
	/// what, so neither `read`, `manage:read` nor any other scope includes it.
	AuditRead,
}

impl std::str::FromStr for Scope {
	type Err = UnknownScopeError;

	/// Parse the canonical form (`manage:read`, `manage:write`, `mail:read`,
	/// `mail:write`, `send`, `scim`, `alias`, `ban`, `health`, `key`,
	/// `credentials`, `audit:read`). Unknown values are rejected, and so are
	/// the names 0.14.0 used (`read`, `write`): those are expanded by
	/// `grants::expand_legacy` where a file or an option may still carry
	/// them.
	fn from_str(value: &str) -> Result<Self, Self::Err> {
		match value {
			"manage:read" => Ok(Scope::ManageRead),
			"manage:write" => Ok(Scope::ManageWrite),
			"mail:read" => Ok(Scope::MailRead),
			"mail:write" => Ok(Scope::MailWrite),
			"send" => Ok(Scope::Send),
			"scim" => Ok(Scope::Scim),
			"alias" => Ok(Scope::Alias),
			"ban" => Ok(Scope::Ban),
			"health" => Ok(Scope::Health),
			"key" => Ok(Scope::Key),
			"credentials" => Ok(Scope::Credentials),
			"audit:read" => Ok(Scope::AuditRead),
			_ => Err(UnknownScopeError(value.to_string())),
		}
	}
}

impl Scope {
	/// Whether a key that names no scopes holds this one. Changing an
	/// account's credentials under a scope of its own, and reading the audit
	/// log, came after those keys were made, so an upgrade gives neither scope
	/// to any of them.
	pub const fn held_unnamed(self) -> bool {
		!matches!(self, Scope::Credentials | Scope::AuditRead)
	}

	/// Canonical serialised form, used in the `grants` of `api_keys.toml`.
	pub fn as_str(self) -> &'static str {
		match self {
			Scope::ManageRead => "manage:read",
			Scope::ManageWrite => "manage:write",
			Scope::MailRead => "mail:read",
			Scope::MailWrite => "mail:write",
			Scope::Send => "send",
			Scope::Scim => "scim",
			Scope::Alias => "alias",
			Scope::Ban => "ban",
			Scope::Health => "health",
			Scope::Key => "key",
			Scope::Credentials => "credentials",
			Scope::AuditRead => "audit:read",
		}
	}
}
