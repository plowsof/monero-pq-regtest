//! Shared by pq-prove, pq-verify and pq-exec.

pub use pq_relation::json::{input_from_json, read_input};

pub const ELF: sp1_sdk::Elf = sp1_sdk::include_elf!("pq-migration-program");
