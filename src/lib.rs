// Interdit hors des tests : une donnée lue ne doit jamais faire planter.
#![cfg_attr(not(test), warn(clippy::unwrap_used))]

pub mod crypto;
pub mod format;
pub mod pipeline;
pub mod util;
