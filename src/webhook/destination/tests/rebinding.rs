//! A host name is resolved again for every attempt, and the policy judges
//! the addresses of each resolution: a name that moves from a public address
//! to a private one is refused the second time.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use reqwest::dns::{Name, Resolve};

use super::super::{DestinationResolver, NoReachableAddress};

#[tokio::test]
async fn a_name_that_turns_private_between_resolutions_is_refused_the_second_time() {
	let answers: VecDeque<Vec<SocketAddr>> = VecDeque::from([
		vec!["203.0.113.7:443".parse().expect("address")],
		vec!["10.0.0.5:443".parse().expect("address")],
	]);
	let resolver = DestinationResolver {
		allow_private: false,
		scripted: Some(Arc::new(Mutex::new(answers))),
	};
	assert!(
		resolver
			.resolve(Name::from_str("hook.example").expect("name"))
			.await
			.is_ok(),
		"the first resolution gives a public address"
	);
	let refused = resolver
		.resolve(Name::from_str("hook.example").expect("name"))
		.await
		.err()
		.expect("the second resolution gives only a private address");
	assert!(refused.is::<NoReachableAddress>(), "{refused}");
}
