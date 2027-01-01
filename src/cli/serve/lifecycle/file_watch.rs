//! The data directory watcher, started after the privilege drop.

use std::sync::Arc;

use crate::api::ApiKeySet;
use crate::config::Config;
use crate::directory_store::AccountStore;
use crate::directory_store::file_watcher::{
	ApiKeyReloader, FileWatcher, StateReloader, WarmupReloader,
};
use crate::editable::LiveConfig;
use crate::queue::warmup::Warmup;

/// Spawns the watcher that reloads accounts, API keys, warmup and live state.
pub(in super::super) fn spawn(
	config: &Config,
	account_store: &Arc<AccountStore>,
	api_keys: &Arc<ApiKeySet>,
	warmup: &Arc<Warmup>,
	live: &Arc<LiveConfig>,
) -> tokio::task::JoinHandle<()> {
	FileWatcher::new(config.data_dir.clone(), Arc::clone(account_store))
		.with_api_keys(Arc::clone(api_keys) as Arc<dyn ApiKeyReloader>)
		.with_warmup(Arc::clone(warmup) as Arc<dyn WarmupReloader>)
		.with_state(Arc::clone(live) as Arc<dyn StateReloader>)
		.spawn(crate::directory_store::reload_status::POLL_INTERVAL)
}
