//! The leaf the metrics report is that of the certificate in service.

use super::ReloadableAcceptor;
use crate::tls::test_support::acceptor_and_cert;

#[test]
fn the_leaf_in_service_follows_the_reload() {
	let (acceptor, leaf) = acceptor_and_cert();
	let reloadable = ReloadableAcceptor::new(acceptor);
	assert!(reloadable.in_service().is_none(), "nothing recorded yet");
	reloadable.record_in_service(leaf.to_vec());
	assert_eq!(reloadable.in_service(), Some(leaf.to_vec()));

	let (other, other_leaf) = acceptor_and_cert();
	reloadable.reload(other, Some(other_leaf.to_vec()));
	assert_eq!(reloadable.in_service(), Some(other_leaf.to_vec()));

	// A certificate published without its leaf leaves none behind.
	reloadable.reload(acceptor_and_cert().0, None);
	assert!(reloadable.in_service().is_none());
}
