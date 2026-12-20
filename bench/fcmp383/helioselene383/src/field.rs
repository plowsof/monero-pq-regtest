//! The two 383-bit prime fields of Helios-383 and Selene-383 (tevador's "New elliptic curves for Monero"):
//! p = 2^383 - 187, the base field of Helios-383 and the scalar field of Selene-383, and
//! q = 2^383 - 1808448902127852714856929094364657048653495778980745045745, the other way round.
//! Montgomery arithmetic from crypto-bigint. Written to measure FCMP++ on these curves, not for speed.

use core::{
  iter::{Product, Sum},
  ops::*,
};

use rand_core::RngCore;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use zeroize::DefaultIsZeroes;

use crypto_bigint::{impl_modulus, modular::constant_mod::{Residue, ResidueParams}, Encoding, U384, U768};
use ff::{Field, FieldBits, FromUniformBytes, PrimeField, PrimeFieldBits};

/// 48 bytes, little-endian: the encoding of a field element (and, with the y parity in the top bit, of a point).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Repr48(pub [u8; 48]);
impl Default for Repr48 {
  fn default() -> Self {
    Repr48([0; 48])
  }
}
impl AsRef<[u8]> for Repr48 {
  fn as_ref(&self) -> &[u8] {
    &self.0
  }
}
impl AsMut<[u8]> for Repr48 {
  fn as_mut(&mut self) -> &mut [u8] {
    &mut self.0
  }
}

macro_rules! field {
  ($Field: ident, $Mod: ident, $modulus: literal, $gen: literal, $s: literal, $root: literal, $root_inv: literal,
   $delta: literal, $two_inv: literal) => {
    impl_modulus!($Mod, U384, $modulus);
    type R = Residue<$Mod, { U384::LIMBS }>;

    /// An element of the field.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct $Field(pub(crate) R);

    impl Default for $Field {
      fn default() -> Self {
        Self::ZERO
      }
    }
    impl DefaultIsZeroes for $Field {}

    impl $Field {
      /// The element with this canonical big-endian hex value.
      pub const fn from_be_hex(hex: &str) -> Self {
        $Field(R::new(&U384::from_be_hex(hex)))
      }
      fn to_uint(&self) -> U384 {
        self.0.retrieve()
      }
      /// Reduce 64 uniform bytes (little-endian) into the field.
      pub fn wide_reduce(bytes: [u8; 64]) -> Self {
        let mut wide = [0u8; 96];
        wide[.. 64].copy_from_slice(&bytes);
        let wide = U768::from_le_slice(&wide);
        let (lo, hi) = wide.split();
        // lo + hi * 2^384, both reduced first
        let lo = lo.const_rem(&$Mod::MODULUS).0;
        let hi = hi.const_rem(&$Mod::MODULUS).0;
        let two384 = $Field(R::new(&U384::MAX)) + $Field::ONE;
        $Field(R::new(&lo)) + $Field(R::new(&hi)) * two384
      }
    }

    impl From<u64> for $Field {
      fn from(a: u64) -> Self {
        $Field(R::new(&U384::from_u64(a)))
      }
    }
    impl From<u32> for $Field {
      fn from(a: u32) -> Self {
        Self::from(u64::from(a))
      }
    }
    impl From<u16> for $Field {
      fn from(a: u16) -> Self {
        Self::from(u64::from(a))
      }
    }
    impl From<u8> for $Field {
      fn from(a: u8) -> Self {
        Self::from(u64::from(a))
      }
    }

    impl ConstantTimeEq for $Field {
      fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_montgomery().ct_eq(other.0.as_montgomery())
      }
    }
    impl ConditionallySelectable for $Field {
      fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        $Field(R::from_montgomery(U384::conditional_select(a.0.as_montgomery(), b.0.as_montgomery(), choice)))
      }
    }

    impl Add for $Field {
      type Output = Self;
      fn add(self, o: Self) -> Self {
        $Field(self.0.add(&o.0))
      }
    }
    impl Sub for $Field {
      type Output = Self;
      fn sub(self, o: Self) -> Self {
        $Field(self.0.sub(&o.0))
      }
    }
    impl Mul for $Field {
      type Output = Self;
      fn mul(self, o: Self) -> Self {
        $Field(self.0.mul(&o.0))
      }
    }
    impl Neg for $Field {
      type Output = Self;
      fn neg(self) -> Self {
        $Field(self.0.neg())
      }
    }
    impl<'a> Neg for &'a $Field {
      type Output = $Field;
      fn neg(self) -> $Field {
        -*self
      }
    }
    impl<'a> Add<&'a $Field> for $Field {
      type Output = Self;
      fn add(self, o: &'a Self) -> Self {
        self + *o
      }
    }
    impl<'a> Sub<&'a $Field> for $Field {
      type Output = Self;
      fn sub(self, o: &'a Self) -> Self {
        self - *o
      }
    }
    impl<'a> Mul<&'a $Field> for $Field {
      type Output = Self;
      fn mul(self, o: &'a Self) -> Self {
        self * *o
      }
    }
    impl AddAssign for $Field {
      fn add_assign(&mut self, o: Self) {
        *self = *self + o;
      }
    }
    impl SubAssign for $Field {
      fn sub_assign(&mut self, o: Self) {
        *self = *self - o;
      }
    }
    impl MulAssign for $Field {
      fn mul_assign(&mut self, o: Self) {
        *self = *self * o;
      }
    }
    impl<'a> AddAssign<&'a $Field> for $Field {
      fn add_assign(&mut self, o: &'a Self) {
        *self = *self + *o;
      }
    }
    impl<'a> SubAssign<&'a $Field> for $Field {
      fn sub_assign(&mut self, o: &'a Self) {
        *self = *self - *o;
      }
    }
    impl<'a> MulAssign<&'a $Field> for $Field {
      fn mul_assign(&mut self, o: &'a Self) {
        *self = *self * *o;
      }
    }
    impl Sum for $Field {
      fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, |a, b| a + b)
      }
    }
    impl<'a> Sum<&'a $Field> for $Field {
      fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, |a, b| a + *b)
      }
    }
    impl Product for $Field {
      fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ONE, |a, b| a * b)
      }
    }
    impl<'a> Product<&'a $Field> for $Field {
      fn product<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.fold(Self::ONE, |a, b| a * *b)
      }
    }

    impl Field for $Field {
      const ZERO: Self = $Field(R::ZERO);
      const ONE: Self = $Field(R::ONE);

      fn random(mut rng: impl RngCore) -> Self {
        let mut bytes = [0; 64];
        rng.fill_bytes(&mut bytes);
        Self::wide_reduce(bytes)
      }
      fn square(&self) -> Self {
        $Field(self.0.square())
      }
      fn double(&self) -> Self {
        *self + *self
      }
      fn invert(&self) -> CtOption<Self> {
        let (inv, ok) = self.0.invert();
        CtOption::new($Field(inv), Choice::from(ok))
      }
      fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
        ff::helpers::sqrt_ratio_generic(num, div)
      }
      fn sqrt(&self) -> CtOption<Self> {
        // Tonelli-Shanks: (t - 1) / 2 for p - 1 = 2^S t
        let t = (<$Mod as ResidueParams<{ U384::LIMBS }>>::MODULUS.wrapping_sub(&U384::ONE)) >> $s;
        let tm1d2 = t.wrapping_sub(&U384::ONE) >> 1;
        let limbs = tm1d2.to_words();
        ff::helpers::sqrt_tonelli_shanks(self, limbs)
      }
      fn pow_vartime<S: AsRef<[u64]>>(&self, exp: S) -> Self {
        let mut res = Self::ONE;
        for e in exp.as_ref().iter().rev() {
          for i in (0 .. 64).rev() {
            res = res.square();
            if ((*e >> i) & 1) == 1 {
              res *= *self;
            }
          }
        }
        res
      }
    }

    impl PrimeField for $Field {
      type Repr = Repr48;
      const MODULUS: &'static str = concat!("0x", $modulus);
      const NUM_BITS: u32 = 383;
      const CAPACITY: u32 = 382;
      const TWO_INV: Self = Self::from_be_hex($two_inv);
      const MULTIPLICATIVE_GENERATOR: Self = Self::from_be_hex($gen);
      const S: u32 = $s;
      const ROOT_OF_UNITY: Self = Self::from_be_hex($root);
      const ROOT_OF_UNITY_INV: Self = Self::from_be_hex($root_inv);
      const DELTA: Self = Self::from_be_hex($delta);

      fn from_repr(bytes: Repr48) -> CtOption<Self> {
        let u = U384::from_le_bytes(bytes.0);
        let canonical = subtle::ConstantTimeLess::ct_lt(&u, &<$Mod as ResidueParams<{ U384::LIMBS }>>::MODULUS);
        CtOption::new($Field(R::new(&u)), canonical)
      }
      fn to_repr(&self) -> Repr48 {
        Repr48(self.to_uint().to_le_bytes())
      }
      fn is_odd(&self) -> Choice {
        Choice::from((self.to_uint().as_words()[0] & 1) as u8)
      }
    }

    impl PrimeFieldBits for $Field {
      type ReprBits = [u64; 6];
      fn to_le_bits(&self) -> FieldBits<Self::ReprBits> {
        FieldBits::new(self.to_uint().to_words())
      }
      fn char_le_bits() -> FieldBits<Self::ReprBits> {
        FieldBits::new(<$Mod as ResidueParams<{ U384::LIMBS }>>::MODULUS.to_words())
      }
    }

    impl FromUniformBytes<64> for $Field {
      fn from_uniform_bytes(bytes: &[u8; 64]) -> Self {
        Self::wide_reduce(*bytes)
      }
    }
  };
}

pub mod p {
  use super::*;
  field!(
    FieldP,
    ModP,
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff45",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
    2,
    "24617df95ff4730f48097cfdb015c9a42247112994425c260e338b12dde4b0a4da30b000cb8732e0d43bd5336eddd6da",
    "5b9e8206a00b8cf0b7f683024fea365bddb8eed66bbda3d9f1cc74ed221b4f5b25cf4fff3478cd1f2bc42acc9122286b",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010",
    "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa3"
  );
}

pub mod q {
  use super::*;
  field!(
    FieldQ,
    ModQ,
    "7fffffffffffffffffffffffffffffffffffffffffffffffb63ee99829cad5ad95c413bf422c18410871b8078482190f",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005",
    1,
    "7fffffffffffffffffffffffffffffffffffffffffffffffb63ee99829cad5ad95c413bf422c18410871b8078482190e",
    "7fffffffffffffffffffffffffffffffffffffffffffffffb63ee99829cad5ad95c413bf422c18410871b8078482190e",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000019",
    "3fffffffffffffffffffffffffffffffffffffffffffffffdb1f74cc14e56ad6cae209dfa1160c208438dc03c2410c88"
  );
}

pub use p::FieldP;
pub use q::FieldQ;

#[test]
fn test_field_p() {
  ff_group_tests::prime_field::test_prime_field_bits::<_, FieldP>(&mut rand_core::OsRng);
}
#[test]
fn test_field_q() {
  ff_group_tests::prime_field::test_prime_field_bits::<_, FieldQ>(&mut rand_core::OsRng);
}
