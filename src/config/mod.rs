//! Server configuration: loading, validation and secure defaults.
//!
//! The configuration is TOML. Every default is the most restrictive option:
//! listeners bind to localhost, TLS is required wherever a transport supports
//! it, and any validation error aborts loading (fail closed).
//!
//! The schema itself, every field the file may set, is in `schema`; the
//! error type is in `error`; the defaults for the fields a file leaves out
//! are in `defaults`; the format the log is written in is in `log_format`. The
//! remaining modules hold one section of the file each.

mod account;
mod acme;
mod alerts;
mod alias;
mod antispam;
mod antispam_scope;
mod api;
mod api_limiter;
mod arc;
mod attachments;
mod audit;
mod auth;
mod auth_settings;
mod backup;
mod bans;
mod boot;
mod bounds;
mod calendar;
mod clip;
mod database;
mod debug;
pub(crate) use debug::shown_url;
mod defaults;
mod deliverability;
mod dkim;
mod dns;
mod dns_publish;
mod dnsbl_health;
mod domain_role;
mod env;
mod error;
mod forwarding;
mod ldap;
mod limit_scope;
mod listener;
mod load;
mod log_format;
mod metrics_settings;
mod mta_sts;
mod mx_expected;
mod oauth;
mod oauth_lifetimes;
mod oauth_pair;
mod otel;
mod own_ip_blocklist;
mod permissions;
mod privileges;
mod queue;
mod read;
mod scanner;
mod schema;
pub(crate) mod sealed;
mod search;
mod smtp;
mod srs;
mod storage;
mod tenant;
mod tls;
mod transport;
mod undo_send;
mod updates;
mod validate;
mod validate_limits;
mod webhook;
mod wkd;

pub(crate) use alias::usable_list_id;
pub(crate) use validate::validate_addresses::{
	embedded_ipv4, non_global_ipv4_reason, non_global_ipv6_reason,
};
pub(crate) use validate::validate_dns_name;

pub use account::Account;
pub use acme::{Acme, AcmeChallenge};
pub use alerts::{Alert, AlertOp};
pub use alias::Alias;
pub(crate) use antispam::is_operator_network;
pub use antispam::{EndpointClass, Llm, SubjectPass, classify_endpoint};
pub use antispam_scope::{AntispamScope, AttachmentScope, CheckPolicy, CheckScope, SenderLists};
pub use api::Api;
pub use api_limiter::ApiLimiter;
pub use arc::Arc;
pub use attachments::{
	AttachmentMode, Attachments, ContentAction, MAX_EXTENSION_LEN, MAX_EXTENSIONS,
	normalise_extension, valid_extension, valid_mime_pattern,
};
pub use audit::{Audit, MAX_KEEP_DAYS as AUDIT_MAX_KEEP_DAYS};
pub use auth::Auth;
pub use backup::Backup;
pub use bans::Bans;
pub use boot::Boot;
pub use calendar::Calendar;
pub use database::{Database, DatabaseTls};
pub use deliverability::{Deliverability, Portal};
pub use dkim::{DKIM_RSA_REQUIRED_FROM, Dkim, DkimDomain};
pub use dns::{Dns, DnsProviders};
pub(crate) use dns::{SUPPORTED_PROVIDERS, is_supported_provider};
pub use dns_publish::{
	DEFAULT_INTERVAL_SECS as DNS_PUBLISH_DEFAULT_INTERVAL_SECS, DnsPublish, ExtraTxt,
};
pub use dnsbl_health::DnsblHealth;
pub use error::ConfigError;
pub use forwarding::{ForwardPolicy, Forwarding};
pub use ldap::Ldap;
pub use limit_scope::{Caps, Limit, LimitScope, SessionsWhenFull};
pub use listener::{Listener, ListenerKind, Protocol};
pub use log_format::LogFormat;
pub use metrics_settings::MetricsSettings;
pub use mta_sts::{MtaSts, MtaStsMode};
pub use oauth::Oauth;
pub use oauth_lifetimes::DEFAULT_ACCESS_TTL_SECS;
pub use otel::Otel;
pub use own_ip_blocklist::OwnIpBlocklist;
pub use privileges::Privileges;
pub use queue::{AddressFamily, OutboundTls, Queue, SuppressionScope};
pub use reports::Reports;
pub use scanner::{Antispam, ClamdOnError, ClamdOnFound};
pub use schema::Config;
pub use search::Search;
pub use smtp::{MailboxFull, RefusalDetail, Smtp};
pub use srs::SrsDomain;
pub use storage::{
	BlobBackendConfig, Cleanup, CleanupRule, CleanupScope, FolderNames, Folders, S3BlobConfig,
	Storage, cleanup_selector_word,
};
pub use tenant::Tenant;
pub use tls::Tls;
pub use transport::{RelayTls, Transport, TransportKind, select as select_transport};
pub use undo_send::{DEFAULT_MAX_SECS, HARD_MAX_SECS, UndoScope, UndoSend};
pub use updates::Updates;
pub use webhook::{TenantWebhooks, Webhook};
pub use wkd::Wkd;

#[cfg(test)]
mod tests;

mod legacy_values;
mod normalize;
mod parse;
mod reports;
