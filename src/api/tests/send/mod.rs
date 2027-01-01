pub use super::*;

pub(super) mod auto_submitted;
pub(super) mod class;
pub(super) mod send_as;
pub(super) mod send_bcc;
pub(super) mod send_case;
pub(super) mod send_corrections;
pub(super) mod send_dry_run;
mod send_dry_run_reach;
pub(super) mod send_envelope;
pub(super) mod send_envelope_reach;
pub(super) mod send_envelope_reach_jmap;
pub(super) mod send_identification;
pub(in crate::api::tests) mod send_malformed;
pub(super) mod send_message_id;
pub(super) mod send_names;
pub(super) mod send_names_jmap;
pub(super) mod send_principal;
mod send_unknown_fields;
pub(in crate::api::tests) mod send_unknown_recipient;
pub(super) use class::send_class;

pub(super) mod rich;
pub(super) use rich::send_rich;

pub(super) mod outbound;
pub(super) use outbound::send_outbound;

pub(super) mod safety;
pub(super) use safety::send_virus;
