//! Helios-383 and Selene-383, the curve cycle of tevador's "New elliptic curves for Monero", for measuring FCMP++
//! on 383-bit curves. Built on the Helios/Selene code of monero-oxide.
#![allow(clippy::all)]

use core::hint::black_box;
use zeroize::Zeroize as _;

pub use group;

pub(crate) fn u8_from_bool(bit_ref: &mut bool) -> u8 {
  let bit_ref = black_box(bit_ref);
  let mut bit = black_box(*bit_ref);
  let res = black_box(u8::from(bit));
  bit.zeroize();
  bit_ref.zeroize();
  res
}

mod field;
pub use field::{FieldP, FieldQ, Repr48};

mod point;
pub use point::{Helios383Point, Selene383Point};

mod ciphersuite;
pub use crate::ciphersuite::*;
