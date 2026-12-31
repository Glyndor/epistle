//! The `metrics` listener, and what the metrics read of the running server.

use std::sync::Arc;

use rustls_pki_types::CertificateDer;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;

use crate::config::Config;
use crate::editable::LiveConfig;
use crate::metrics::{Host, Metrics};
use crate::storage::{FsSpool, MessageCrypto};
use crate::tls::ReloadableAcceptor;

/// The router of the `metrics` listener: the Prometheus text at `/metrics`.
/// Gives the metrics the queue, the data filesystem and the certificate of
/// this server, and the hosted domains when `[metrics] domain_labels` is on.
pub(super) fn router(
	config: &Config,
	metrics: &Arc<Metrics>,
	live: &Arc<LiveConfig>,
	crypto: &MessageCrypto,
	tls: &Option<ReloadableAcceptor>,
) -> std::io::Result<axum::Router> {
	if config.metrics.domain_labels {
		metrics.label_domains(&live.current());
		let followed = Arc::clone(metrics);
		live.on_change(move |config| followed.label_domains(config));
	}
	let spool = FsSpool::open_with_crypto(&config.data_dir, crypto.clone())?;
	let tls = tls.clone();
	metrics.attach_host(Host::new(spool, config.data_dir.clone(), move || {
		tls.as_ref()
			.and_then(ReloadableAcceptor::in_service)
			.map_or_else(Vec::new, |leaf| names_and_expiry(&leaf))
	}));
	let metrics = Arc::clone(metrics);
	Ok(axum::Router::new().route(
		"/metrics",
		axum::routing::get(move || {
			let metrics = Arc::clone(&metrics);
			async move {
				metrics.refresh_host().await;
				(
					[(
						axum::http::header::CONTENT_TYPE,
						"text/plain; version=0.0.4",
					)],
					metrics.render(),
				)
			}
		}),
	))
}

/// Every DNS name the certificate `leaf` (DER) answers for, lower-cased,
/// with its expiry in Unix seconds. Empty when it does not parse.
pub(super) fn names_and_expiry(leaf: &[u8]) -> Vec<(String, i64)> {
	let leaf = CertificateDer::from(leaf);
	let Ok((_, certificate)) = x509_parser::certificate::X509Certificate::from_der(leaf.as_ref())
	else {
		return Vec::new();
	};
	let expiry = certificate.validity().not_after.timestamp();
	let Ok(Some(alternative)) = certificate.subject_alternative_name() else {
		return Vec::new();
	};
	let names: std::collections::BTreeSet<String> = alternative
		.value
		.general_names
		.iter()
		.filter_map(|name| match name {
			GeneralName::DNSName(dns) => Some(dns.to_ascii_lowercase()),
			_ => None,
		})
		.collect();
	names.into_iter().map(|name| (name, expiry)).collect()
}
