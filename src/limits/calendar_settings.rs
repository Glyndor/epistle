//! The calendar settings of a target: the tightest value that any scope in
//! reach sets wins, so a narrower scope can only tighten a wider one.

use crate::config::Caps;

use super::{Limits, Target};

impl Limits {
	/// Whether the alarms of the events of `target` are sent by email:
	/// `false` when any scope in reach says `false`, and `false` when none
	/// says anything.
	pub fn calendar_email_alarms(&self, target: &Target) -> bool {
		self.strictest_flag(target, |caps| caps.calendar_email_alarms)
	}

	/// A flag of the scopes in reach: `false` when one of them says `false`,
	/// `true` when one of them says `true` and none says `false`, and
	/// `false` when none of them says anything.
	fn strictest_flag(&self, target: &Target, pick: impl Fn(&Caps) -> Option<bool>) -> bool {
		let account = target.account.as_deref();
		// Every domain of the account is asked, since each may have a tenant of
		// its own.
		let chains = if target.domains.is_empty() {
			vec![self.layers(None, account)]
		} else {
			target
				.domains
				.iter()
				.map(|domain| self.layers(Some(domain), account))
				.collect()
		};
		let said: Vec<bool> = chains
			.iter()
			.flatten()
			.filter_map(|(caps, _)| pick(caps))
			.collect();
		!said.is_empty() && said.iter().all(|flag| *flag)
	}
}

#[cfg(test)]
mod tests {
	use crate::limits::Target;
	use crate::limits::test_support::{limits, limits_from};

	#[test]
	fn the_tenant_of_any_domain_of_the_account_may_refuse_the_alarm_mail() {
		let limits = limits_from(
			"domains = [\"example.com\", \"example.org\"]\n\
			 [[tenant]]\nname = \"acme\"\ndomains = [\"example.com\"]\n\
			 [[tenant]]\nname = \"beta\"\ndomains = [\"example.org\"]\n\
			 [limits]\ncalendar_email_alarms = true\n\
			 [[limit_scope]]\ntenant = \"beta\"\ncalendar_email_alarms = false\n",
		);
		let domains = ["example.com", "example.org"].map(String::from);
		assert!(!limits.calendar_email_alarms(&Target::account("bob", domains.to_vec())));
		assert!(limits.calendar_email_alarms(&Target::account("bob", domains[..1].to_vec())));
	}

	#[test]
	fn a_tenant_that_refuses_the_alarm_mail_keeps_refusing_it_for_its_accounts() {
		let limits = limits(
			"[limits]\ncalendar_email_alarms = true\n\
			 [[limit_scope]]\ntenant = \"acme\"\ncalendar_email_alarms = false\n\
			 [[limit_scope]]\naccount = \"bob\"\ncalendar_email_alarms = true\n",
		);
		assert!(
			!limits.calendar_email_alarms(&Target::account("bob", vec!["example.com".to_string()]))
		);
	}
}
