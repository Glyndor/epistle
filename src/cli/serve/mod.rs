use crate::config::{Config, ListenerKind};
use crate::smtp::server::Server;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[path = "data/adopt_folders.rs"]
mod adopt_folders;
mod api_listener;
mod background;
mod connection_limits;
pub(super) mod dkim;
mod evidence;
mod fill_ids;
mod lifecycle;
mod listeners;
mod live_domains;
mod metrics;
mod queue;
mod ratelimit;
mod smtp_state;
mod startup;
mod store;
#[path = "data/store_lease.rs"]
mod store_lease;
pub(super) mod tasks;
mod tasks_delivery;
mod tls;
mod undo;
mod webdav;
use dkim::SplitCompanions;
use ratelimit::RateLimiters;
use smtp_state::SmtpSharedState;
use tls::TlsStack;
mod run;
pub use run::{load, run, run_from};

async fn serve(
	config: Config,
	role: ServeRole,
	config_path: Option<std::path::PathBuf>,
	lease: Option<Arc<store_lease::StoreLease>>,
) -> std::io::Result<()> {
	let lease = store_lease::StoreLease::or_take(lease, &config.data_dir)?;
	startup::open_logs(&config)?;
	crate::mtasts::publish::write_policy(&config)?;
	tasks::log_single_signature_dkim_warning(&config);
	connection_limits::log_retry_schedule_warnings(&config);
	connection_limits::log_adjusted_values(&config);
	if config.listeners.is_empty() {
		super::style::warn("no listeners configured, nothing to serve");
		return Ok(());
	}
	let ldap_auth = tasks::build_ldap_authenticator(&config);
	let crypto =
		crate::storage::MessageCrypto::from_full_config(&config).map_err(std::io::Error::other)?;
	let mut store = store::open_account_store(&config)?;
	for collision in store.address_collisions() {
		tracing::error!("{collision}");
	}
	if let Some(auth) = ldap_auth {
		store = store.with_ldap_authenticator(auth);
	}
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let reputation_pool = tasks::connect_database(&config, &metrics).await?;
	store = store.with_metrics(metrics.clone());
	let policy = ban_policy::ban_policy_for(&config);
	if let Some(pool) = &reputation_pool {
		store = store.with_ban_store(ban_policy::pg_ban_store(
			pool,
			&metrics,
			policy,
			&config.data_dir,
		));
	}
	let ban_admin = ban_policy::pg_ban_admin_for(reputation_pool.as_ref(), &metrics, policy);
	let reputation = ban_policy::reputation_for(reputation_pool.as_ref(), &config);
	let account_store = store
		.with_scram_enabled(config.auth.scram)
		.with_password_policy(crate::password::Policy::from_config(&config.auth))
		.with_crypto(crypto.clone())
		.into_shared();
	let directory = account_store.handle();
	let live = live_domains::start(&config);
	// One gate for the server: every API listener takes its places from it.
	let health_gate = crate::api::HealthGate::new();
	// A write picks its tenant key from the account's addresses.
	crypto.attach_accounts(Arc::new(directory.clone()));
	let SplitCompanions {
		split,
		dkim_signer,
		domain_signers,
		per_domain,
		srs,
		webhook,
		arc_sealer,
		mut evidence,
	} = dkim::build_split_with_companions(&config, &metrics, directory.clone(), crypto.clone())?;
	live_domains::follow(
		&live,
		live_domains::Followers {
			account_store: Arc::clone(&account_store),
			signer: per_domain,
			srs,
		},
	);
	let greylist = tasks::build_greylist(&config, reputation_pool.as_ref()).await;
	let oauth_verifier = crate::cli::oauth::advice::build_and_say(&config).await?;
	let challenge_store = crate::acme::http01::ChallengeStore::new();
	let spf_dns: Arc<dyn crate::spf::DnsLookup> = Arc::new(crate::spf::SystemDns::from_system()?);
	let RateLimiters {
		send_limiter,
		inbound_ip_limit,
		inbound_sender_limit,
	} = ratelimit::build_rate_limiters(&config);
	let tenant_ids = startup::assign_tenant_ids(&config)?;
	let SmtpSharedState {
		tenant_limits,
		correspondents,
		daily_new_recipients,
		disk_guard,
		max_conn,
		max_connections_per_ip,
		max_message_size,
		max_recipients,
		memory_budget,
		data_rate,
		session_limits,
		scanner_hook,
		clamd,
		llm_hook,
		attachment_policy,
	} = smtp_state::build_smtp_shared_state(&config, &metrics, &tenant_ids)?;
	let scopes = Arc::new(crate::antispam::scopes::Scopes::from_config(&config));
	let mailbox_limits = connection_limits::MailboxLimits::from_config(&config);
	let http_limits = connection_limits::http_limits(&config);
	let (held_sink, releaser) = undo::wrap(&config, &crypto, &directory, Arc::new(split))?;
	let sink = crate::antispam::submission_scan::ScanningSink::wrap_resolving(
		config.antispam.scan_authenticated,
		held_sink,
		clamd,
		attachment_policy.clone(),
		(
			Some(metrics.clone()),
			webhook.clone(),
			Some(directory.clone()),
		),
	)?;
	let bayes = tasks::open_bayes(&config, &reputation_pool, &crypto, &metrics)?;
	tasks::load_sql_directory(&config, &reputation_pool, Arc::clone(&account_store)).await?;
	tasks::load_ldap_directory(&config, Arc::clone(&account_store)).await?;
	if let Some(pool) = &reputation_pool {
		crate::db::account_ids::backfill(pool, &config.data_dir)
			.await
			.map_err(std::io::Error::other)?;
	}
	let api_keys_set = startup::api_keys(&config);
	let warmup = queue::open_warmup(&config, &metrics, webhook.as_ref());
	let dnsbl = tasks::DnsblChecks::new(&config, role, &metrics, webhook.as_ref());
	let paused = dnsbl.paused();
	let TlsStack {
		tls_acceptor,
		reloadable_tls,
		channel_binding,
		tasks: tls_tasks,
	} = tls::build_tls_for(&config, challenge_store.clone(), role)?;
	let ipv4_any_ports = startup::ipv4_any_ports(&config);
	// The sockets are bound before the privileges are dropped: that is the
	// whole point of the drop, since the low ports need root to be bound.
	// The serving futures are held here and started only after it, so no
	// connection is ever accepted or served as root.
	let mut tasks: Vec<tasks::ListenerTask> = Vec::new();
	let drain = crate::shutdown::Drain::new();
	// The listeners that serve the API (`api` and the kinds split off it) share
	// one state, so a limit or a counter means the same on all of them.
	let mut api_state: Option<crate::api::ApiState> = None;
	for listener_config in &config.listeners {
		match listener_config.kind {
			ListenerKind::Api | ListenerKind::Jmap | ListenerKind::Scim | ListenerKind::Oauth => {
				let state = api_listener::shared(
					&mut api_state,
					&config,
					api_listener::Inputs {
						account_store: &account_store,
						directory: &directory,
						api_keys_set: &api_keys_set,
						crypto: &crypto,
						correspondents: &correspondents,
						evidence: &evidence,
						sink: &sink,
						scopes: &scopes,
						webhook: &webhook,
						max_message_size,
						max_recipients,
						daily_new_recipients,
						send_limiter: &send_limiter,
						tenant_limits: &tenant_limits,
						bayes: &bayes,
						live: &live,
						ban_admin: &ban_admin,
						reputation: &reputation,
						config_path: &config_path,
						health_gate: &health_gate,
					},
				)?;
				let listener = tasks::bind(listener_config, &ipv4_any_ports).await?;
				let surfaces = crate::api::Surfaces::for_listener(&config, listener_config.kind);
				let router = crate::api::router_for(state, &surfaces);
				tasks.push(tasks::serve_http(listener, router, http_limits));
			}
			ListenerKind::Acme => {
				let listener = tasks::bind(listener_config, &ipv4_any_ports).await?;
				let router = crate::acme::http01::router(challenge_store.clone());
				tasks.push(tasks::serve_http(listener, router, http_limits));
			}
			ListenerKind::Metrics => {
				let listener = tasks::bind(listener_config, &ipv4_any_ports).await?;
				let router = metrics::router(&config, &metrics, &live, &crypto, &reloadable_tls)?;
				tasks.push(tasks::serve_http(listener, router, http_limits));
			}
			ListenerKind::Imaps | ListenerKind::Imap => {
				let Some(acceptor) = &tls_acceptor else {
					return Err(std::io::Error::other(
						"IMAP listener without TLS configured",
					));
				};
				let mode = match listener_config.kind {
					ListenerKind::Imap => crate::imap::server::TlsMode::StartTls,
					_ => crate::imap::server::TlsMode::Implicit,
				};
				let listener = tasks::bind(listener_config, &ipv4_any_ports).await?;
				let mut imap_server = crate::imap::server::Server::new(
					&config.hostname,
					config.data_dir.clone(),
					directory.clone(),
					acceptor.clone(),
					mode,
				)
				.with_crypto(crypto.clone())
				.with_retention_days(tasks::retention_days(&config))
				.with_folders(Arc::new(
					crate::imap::special_use::FolderPolicy::from_config(&config),
				));
				if let Some((_, queue)) = &bayes {
					imap_server = imap_server.with_training(queue.clone());
				}
				if let Some(bytes) = config.quota_bytes {
					imap_server = imap_server.with_quota(bytes);
				}
				if let Some(verifier) = &oauth_verifier {
					imap_server = imap_server.with_oauth(Arc::clone(verifier));
				}
				if let Some(cbind) = &channel_binding {
					imap_server = imap_server.with_channel_binding(cbind.clone());
				}
				imap_server = imap_server.with_scram_enabled(config.auth.scram);
				imap_server = imap_server
					.with_max_connections(max_conn)
					.with_max_connections_per_ip(mailbox_limits.per_ip)
					.with_preauth_timeout(mailbox_limits.preauth_timeout)
					.with_append_limit(max_message_size)
					.with_per_account_counter(Arc::clone(&mailbox_limits.per_account_counter));
				imap_server = imap_server.with_drain(Arc::clone(&drain));
				tasks.push(Box::pin(Arc::new(imap_server).serve(listener)));
			}
			ListenerKind::Pop3s => {
				let listener = tasks::bind(listener_config, &ipv4_any_ports).await?;
				let data_dir = config.data_dir.clone();
				let acceptor = tls_acceptor.as_ref();
				tasks.push(listeners::pop3s(
					listener,
					data_dir,
					directory.clone(),
					acceptor,
					crypto.clone(),
					max_conn,
					&mailbox_limits,
				)?);
			}
			ListenerKind::Autoconfig | ListenerKind::Autoconfigs => {
				let tls = match (listener_config.kind, &reloadable_tls) {
					(ListenerKind::Autoconfig, _) => None,
					(_, Some(reloadable)) => Some(reloadable.https()),
					(_, None) => {
						return Err(std::io::Error::other(
							"autoconfigs listener without TLS configured",
						));
					}
				};
				let listener = tasks::bind(listener_config, &ipv4_any_ports).await?;
				let router = crate::wkd::served_on(&live, tls.is_some(), directory.clone());
				let serve =
					crate::autodiscovery::serve(listener, router, tls, max_conn, http_limits);
				tasks.push(Box::pin(serve));
			}
			ListenerKind::WebDav => {
				let listener = tasks::bind(listener_config, &ipv4_any_ports).await?;
				tasks.push(webdav::future(
					listener,
					&config,
					directory.clone(),
					http_limits,
				));
			}
			ListenerKind::ManageSieve => {
				let listener = tasks::bind(listener_config, &ipv4_any_ports).await?;
				let data_dir = config.data_dir.clone();
				let acceptor = tls_acceptor.as_ref();
				tasks.push(listeners::managesieve(
					listener,
					data_dir,
					directory.clone(),
					acceptor,
					max_conn,
					&mailbox_limits,
				)?);
			}
			ListenerKind::Smtp | ListenerKind::Submission | ListenerKind::Submissions => {
				let listener = tasks::bind(listener_config, &ipv4_any_ports).await?;
				let (mode, auth_protocol) = listeners::smtp_kind(listener_config.kind)?;
				let mut server = Server::new(&config.hostname, Arc::clone(&sink))
					.with_directory(directory.clone())
					.with_auth_protocol(auth_protocol)
					.with_spf(Arc::clone(&spf_dns))
					.with_dnsbl(tasks::screens(&config, &paused))
					.with_first_time_delay(config.first_time_sender_delay_secs)
					.with_inbound_policy(crate::smtp::server::InboundPolicy::from_config(&config))
					.with_max_connections(max_conn)
					.with_max_connections_per_ip(max_connections_per_ip)
					.with_max_message_size(max_message_size)
					.with_max_recipients(max_recipients)
					.with_identification(crate::smtp::identification::Policy::from_config(&config))
					.with_data_rate(data_rate)
					.with_session_limits(session_limits)
					.with_data_dir(config.data_dir.clone())
					.with_crypto(Arc::new(crypto.clone()));
				if let Some(dir) = tasks::dmarc_journal_dir(&config) {
					server = server.with_report_dir(dir);
				}
				if let Some(pool) = &reputation_pool {
					if config.antispam.reputation {
						server = server.with_reputation_pool(pool.clone());
					}
					if let Some((store, _)) = &bayes {
						server = server.with_bayes(Arc::new(store.clone()));
					}
				}
				if let Some(hook) = &scanner_hook {
					server = server.with_hook(Arc::clone(hook));
				}
				server = server.with_attachment_policy(attachment_policy.clone());
				if !scopes.is_inert() {
					server = server.with_scopes(Arc::clone(&scopes));
				}
				if let (Some(llm_hook), Some(_)) = (&llm_hook, &reputation_pool) {
					server = server.with_llm(crate::antispam::llm::LlmHook {
						classifier: Arc::clone(&llm_hook.classifier),
						low: llm_hook.low,
						high: llm_hook.high,
					});
				}
				if let Some(pass) = startup::subjectpass(&config, reputation_pool.is_some())? {
					server = server.with_subjectpass(pass);
				}
				server = server.with_metrics(Arc::clone(&metrics));
				server =
					server.with_refusal(config.smtp.reject_detail, config.smtp.reject_reference);
				if let Some(sealer) = &arc_sealer {
					server = server.with_arc_sealer(Arc::clone(sealer));
				}
				if let Some(store) = &greylist {
					server = server.with_greylist(Arc::clone(store), config.greylist_delay_secs);
				}
				server = server.with_bayes_thresholds(
					config.antispam.bayes_junk_at,
					config.antispam.bayes_reject_at,
				);
				if let Some(limit) = &inbound_ip_limit {
					server = server.with_inbound_ip_limit(crate::smtp::ratelimit::InboundLimit {
						limiter: Arc::clone(&limit.limiter),
						per_min: limit.per_min,
					});
				}
				if let Some(limit) = &inbound_sender_limit {
					server =
						server.with_inbound_sender_limit(crate::smtp::ratelimit::InboundLimit {
							limiter: Arc::clone(&limit.limiter),
							per_min: limit.per_min,
						});
				}
				server = ratelimit::wire_smtp_submission_limits(
					server,
					&config,
					&send_limiter,
					if tenant_limits.is_empty() {
						None
					} else {
						Some(&tenant_limits)
					},
				);
				server = server.with_disk_guard(Arc::clone(&disk_guard));
				server = server.with_quota(Arc::new(crate::smtp::quota::MailboxQuota::on_disk(
					config.data_dir.clone(),
					crypto.clone(),
					config
						.quota_bytes
						.unwrap_or(crate::imap::session::DEFAULT_QUOTA_BYTES),
				)));
				server = server
					.with_correspondents(Arc::clone(&correspondents))
					.with_class_bindings(Arc::clone(&evidence.bindings));
				if daily_new_recipients.is_some() {
					server = server.with_daily_new_recipients(daily_new_recipients);
				}
				if let Some(verifier) = &oauth_verifier {
					server = server.with_oauth(Arc::clone(verifier));
				}
				if let Some(acceptor) = &reloadable_tls {
					server = server.with_tls(acceptor.clone(), mode);
				}
				if let Some(cbind) = &channel_binding {
					server = server.with_channel_binding(cbind.clone());
				}
				server = server.with_scram_enabled(config.auth.scram);
				server = server.with_submission_listener(matches!(
					listener_config.kind,
					ListenerKind::Submission | ListenerKind::Submissions
				));
				server = server.with_drain(Arc::clone(&drain));
				if let Some(budget) = memory_budget.as_ref() {
					server = server.with_memory_budget(Arc::clone(budget));
				}
				tasks.push(Box::pin(Arc::new(server).serve(listener)));
			}
		}
	}
	// Made before the drop: a [dns] credential only root can read is read here.
	let rotations = tasks::prepare_rotations(
		&config,
		role,
		&dkim_signer,
		&domain_signers,
		webhook.as_ref(),
		&live,
	);
	// The drop comes before any listener starts: until this point the
	// sockets are bound but nothing is served, so no request is ever handled
	// with root's authority. A failure to drop aborts the start, and the
	// bound sockets go with it.
	crate::privdrop::drop_privileges(config.privileges.as_ref())?;
	// The decoy key and the staging sweep write and remove files under the data
	// directory, so they run as the service user, not as root.
	startup::prepare_data_dir(&config.data_dir, std::time::SystemTime::now());
	// Runs `timedatectl`: a child started before the drop would be root's.
	crate::clock::check_drift(&metrics);
	// The folders every request reads are settled before a listener serves.
	lease.settle(&config.data_dir, &account_store).await?;
	// The directory refreshes write the external identifier registry, so they
	// start only once the lease is settled.
	tasks::spawn_sql_refresh(&config, &reputation_pool, Arc::clone(&account_store));
	tasks::spawn_ldap_refresh(&config, Arc::clone(&account_store));
	// Every pass that writes under the data directory starts from here on.
	let _fill = fill_ids::run(&config, &account_store, &crypto).await;
	let watcher =
		lifecycle::file_watch::spawn(&config, &account_store, &api_keys_set, &warmup, &live);
	// The blocklist probe and the own IP check run from here on.
	let dnsbl = dnsbl.start();
	background::spawn(background::Inputs {
		config: &config,
		role,
		crypto: &crypto,
		sink: &sink,
		spf_dns: &spf_dns,
		metrics: &metrics,
		webhook: &webhook,
		rotations,
		evidence: &mut evidence,
		reputation_pool: &reputation_pool,
		known_network_window_secs: policy.known_network_window_secs,
		paused,
		api_state: &api_state,
	})?;
	let threads_stop = Arc::new(AtomicBool::new(false));
	let threads = api_state.is_some().then(|| {
		api_listener::spawn_threads_upgrade(&config, &account_store, &crypto, &threads_stop)
	});
	let acme_renewal = tls_tasks.start();
	// Before the queue worker and the listeners: nothing moves mail meanwhile.
	background::start_before_mail(releaser, &config, &drain, &crypto);
	queue::spawn_queue_worker(
		&config,
		crypto.clone(),
		Arc::clone(&sink),
		Arc::clone(&spf_dns),
		&metrics,
		webhook.as_ref(),
		warmup,
		Arc::clone(&evidence.service),
		&tenant_ids,
	)?;
	background::start_alarms(&config, &account_store, &sink, &drain);
	let handles: Vec<_> = tasks.into_iter().map(tokio::spawn).collect();
	let stopped = wait::until_stopped(handles, &drain, acme_renewal, dnsbl).await;
	if stopped.is_ok() {
		evidence::record_stop(&evidence);
	}
	threads_stop.store(true, Ordering::Relaxed);
	if let Some(handle) = threads {
		let _ = tokio::task::spawn_blocking(move || handle.join()).await;
	}
	watcher.abort();
	let _ = watcher.await;
	crate::directory_store::remove_reload_status(&config.data_dir);
	stopped
}
mod ban_policy;
mod certs;
pub(in crate::cli) use certs::requirements as certs_requirements;
mod role;
pub use role::ServeRole;
#[cfg(test)]
mod tests;
mod wait;
