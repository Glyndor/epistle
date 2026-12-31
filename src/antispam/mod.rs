//! Antispam engine: reputation, scoring and screening.
//!
//! Storage-backed components (reputation, and later the statistical
//! classifier) live here on top of the PostgreSQL pool; stateless screens
//! such as DNSBL live in their own modules.

pub mod arf;
pub mod attachments;
pub mod bans;
pub mod bayes;
pub mod clamd;
pub mod corpus;
mod deadline;
pub mod greylist;
#[path = "greylist_sql.rs"]
mod greylist_sql;
pub use greylist_sql::PgGreylistStore;
pub mod hook;
pub mod learning;
pub mod llm;
pub mod reputation;
pub mod scopes;
pub mod scoring_text;
pub mod sender_lists;
pub mod shared_training;
pub mod subjectpass;
pub mod submission_scan;
pub mod trainer;
pub mod training_queue;
pub mod urls;

#[cfg(test)]
mod tests;
