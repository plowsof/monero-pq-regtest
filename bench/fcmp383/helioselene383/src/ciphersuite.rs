#[cfg(feature = "alloc")]
#[allow(unused_imports)]
use std_shims::prelude::*;
#[cfg(feature = "alloc")]
use std_shims::io::{self, Read};

use zeroize::Zeroize;

use blake2::{Digest as _, Blake2b512};

use group::Group;
#[cfg(feature = "alloc")]
use group::GroupEncoding;
use crate::{FieldP, FieldQ, Helios383Point, Selene383Point};

use ciphersuite::Ciphersuite;

/// The ciphersuite definition for the Helios elliptic curve.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Zeroize)]
pub struct Helios383;
impl Ciphersuite for Helios383 {
  type F = FieldQ;
  type G = Helios383Point;
  type H = Blake2b512;

  const ID: &'static [u8] = b"Helios-383";

  fn generator() -> Self::G {
    <Helios383Point as Group>::generator()
  }

  fn hash_to_F(dst: &[u8], msg: &[u8]) -> Self::F {
    let mut uniform = [0; 64];
    let mut hash = Blake2b512::digest([dst, msg].concat());
    uniform.copy_from_slice(hash.as_slice());
    let hash_as_mut: &mut [u8] = hash.as_mut();
    hash_as_mut.zeroize();
    let res = <Self::F>::wide_reduce(uniform);
    uniform.zeroize();
    res
  }

  // We override the provided impl, which compares against the reserialization, because
  // `<Helios::G as GroupEncoding>::from_bytes` already enforces canonically encoded points.
  #[cfg(feature = "alloc")]
  #[allow(non_snake_case)]
  fn read_G<R: Read>(reader: &mut R) -> io::Result<Self::G> {
    let mut encoding = <Self::G as GroupEncoding>::Repr::default();
    reader.read_exact(encoding.as_mut())?;

    let point = Option::<Self::G>::from(Self::G::from_bytes(&encoding))
      .ok_or_else(|| io::Error::other("invalid point"))?;
    Ok(point)
  }
}

/// The ciphersuite definition for the Selene elliptic curve.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Zeroize)]
pub struct Selene383;
impl Ciphersuite for Selene383 {
  type F = FieldP;
  type G = Selene383Point;
  type H = Blake2b512;

  const ID: &'static [u8] = b"Selene-383";

  fn generator() -> Self::G {
    <Selene383Point as Group>::generator()
  }

  fn hash_to_F(dst: &[u8], msg: &[u8]) -> Self::F {
    let mut uniform = [0; 64];
    let mut hash = Blake2b512::digest([dst, msg].concat());
    uniform.copy_from_slice(hash.as_slice());
    let hash_as_mut: &mut [u8] = hash.as_mut();
    hash_as_mut.zeroize();
    let res = <Self::F>::wide_reduce(uniform);
    uniform.zeroize();
    res
  }

  // We override the provided impl, which compares against the reserialization, because
  // `<Selene::G as GroupEncoding>::from_bytes` already enforces canonically encoded points.
  #[cfg(feature = "alloc")]
  #[allow(non_snake_case)]
  fn read_G<R: Read>(reader: &mut R) -> io::Result<Self::G> {
    let mut encoding = <Self::G as GroupEncoding>::Repr::default();
    reader.read_exact(encoding.as_mut())?;

    let point = Option::<Self::G>::from(Self::G::from_bytes(&encoding))
      .ok_or_else(|| io::Error::other("invalid point"))?;
    Ok(point)
  }
}
