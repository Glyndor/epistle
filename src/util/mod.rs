//! Cross-cutting helpers shared across modules.

pub mod account_rule;
pub mod address;
pub mod address_reason;
pub mod blocking;
pub mod constant_time;
pub mod encoded_word;
pub mod header;
pub mod header_block;
pub mod label_rule;
pub mod mailbox_path;
pub mod mailto;
pub mod mutf7;
pub mod path_component;
pub mod path_containment;
pub(crate) mod percent;
pub mod quota_size;
pub mod secret;
pub mod validation;
pub mod warn_limited;

pub(crate) mod dir_fd;
pub(crate) mod fs_walk;
pub mod mail_parser;
