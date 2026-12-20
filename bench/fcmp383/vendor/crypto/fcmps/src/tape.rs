#[allow(unused_imports)]
use std_shims::prelude::*;
use std_shims::{vec, vec::Vec};

use subtle::ConditionallySelectable;
use zeroize::Zeroize;

use generic_array::{typenum::Unsigned as _, GenericArray};

use multiexp::multiexp;
use ciphersuite::{group::ff::PrimeFieldBits, Ciphersuite};

use ec_divisors::Poly;
use generalized_bulletproofs::Generators;

use crate::{
  Variable,
  gadgets::{DiscreteLogParameters, Divisor, PointWithDlog},
};

pub(crate) const COMMITMENT_WORD_LEN: usize = 128;

/// The words a discrete logarithm of `bits` bits takes with `padding_len` padding variables and its extra slot.
pub(crate) const fn dlog_words(bits: usize, padding_len: usize) -> usize {
  (bits + padding_len + 1).div_ceil(COMMITMENT_WORD_LEN)
}

/// The words a divisor takes, with its extra slot.
pub(crate) fn divisor_words<Parameters: DiscreteLogParameters>() -> usize {
  (1 + Parameters::YxCoefficients::USIZE + Parameters::XCoefficientsMinusOne::USIZE + 1 + 1)
    .div_ceil(COMMITMENT_WORD_LEN)
}

/// If the two coordinates of a point fit in the words of a discrete logarithm of `bits` bits, as for Ed25519.
/// Otherwise the coordinates of an input's points take a word of their own.
pub(crate) const fn coordinates_fit(bits: usize) -> bool {
  dlog_words(bits, 2) == dlog_words(bits, 0)
}

/// The variables used for elements in Vector Commitments.
pub(crate) struct VectorCommitmentTape<F: Zeroize + PrimeFieldBits> {
  pub(crate) commitment_len: usize,
  pub(crate) current_j_offset: usize,
  pub(crate) commitments: Vec<Vec<F>>,
  pub(crate) branch_lengths: Vec<usize>,
}

impl<F: Zeroize + PrimeFieldBits> VectorCommitmentTape<F> {
  /// Append a series of variables to the vector commitment tape.
  pub(crate) fn append(&mut self, variables: Option<Vec<F>>) -> Vec<Variable> {
    // Any chunk of variables should be the word-length long
    if let Some(variables) = &variables {
      assert_eq!(variables.len(), COMMITMENT_WORD_LEN);
    }

    #[allow(clippy::unwrap_or_default)]
    let variables = variables.unwrap_or(vec![]);

    if self.current_j_offset == 0 {
      self.commitments.push(variables);
    } else {
      let commitment = self.commitments.last_mut().unwrap();
      commitment.extend(variables);
    }
    let i = self.commitments.len() - 1;
    let j_range = self.current_j_offset .. (self.current_j_offset + COMMITMENT_WORD_LEN);
    let res = j_range.map(|j| Variable::CG { commitment: i, index: j }).collect();

    self.current_j_offset += COMMITMENT_WORD_LEN;
    if self.current_j_offset == self.commitment_len {
      self.current_j_offset = 0;
    }
    res
  }

  // This must be called before all other appends
  pub(crate) fn append_branch(
    &mut self,
    branch_len: usize,
    branch: Option<Vec<F>>,
  ) -> Vec<Variable> {
    // Make sure we're at the start of a commitment as this needs its own dedicated commitment
    assert_eq!(self.current_j_offset, 0);
    // Make sure we haven't pushed any non-branches yet
    assert_eq!(self.branch_lengths.len(), self.commitments.len());
    self.branch_lengths.push(branch_len);
    assert!(branch_len != 0);
    assert!(branch_len <= self.commitment_len);
    let words_in_branch = branch_len.div_ceil(COMMITMENT_WORD_LEN);

    // An empty vector commitment of the word length
    let empty = branch.as_ref().map(|_| vec![F::ZERO; COMMITMENT_WORD_LEN]);

    let branch = branch.map(|mut branch| {
      assert_eq!(branch_len, branch.len());

      // Pad the branch
      while (branch.len() % COMMITMENT_WORD_LEN) != 0 {
        branch.push(F::ZERO);
      }
      branch
    });

    // Append each chunk of the branch
    let mut branch_variables = Vec::with_capacity(branch_len);
    for b in 0 .. words_in_branch {
      branch_variables.extend(&self.append(branch.as_ref().map(|branch| {
        branch[(b * COMMITMENT_WORD_LEN) .. ((b + 1) * COMMITMENT_WORD_LEN)].to_vec()
      })));
    }
    // Truncate any padding we created a variable for
    branch_variables.truncate(branch_len);

    // Append padding to this vector commitment so nothing else is added to this
    for _ in words_in_branch .. (self.commitment_len / COMMITMENT_WORD_LEN) {
      self.append(empty.clone());
    }

    branch_variables
  }

  /// Append a word of up to `COMMITMENT_WORD_LEN` values, padded with zeros.
  pub(crate) fn append_values(&mut self, values: Option<Vec<F>>, count: usize) -> Vec<Variable> {
    assert!(count <= COMMITMENT_WORD_LEN);
    let word = values.map(|mut values| {
      assert_eq!(values.len(), count);
      values.resize(COMMITMENT_WORD_LEN, F::ZERO);
      values
    });
    let mut variables = self.append(word);
    variables.truncate(count);
    variables
  }

  /// Append `words` words holding `witness` (already padded to the full length, if present).
  fn append_words(&mut self, witness: Option<Vec<F>>, words: usize) -> Vec<Variable> {
    let mut variables = Vec::with_capacity(words * COMMITMENT_WORD_LEN);
    for w in 0 .. words {
      let chunk = witness
        .as_ref()
        .map(|witness| witness[(w * COMMITMENT_WORD_LEN) .. ((w + 1) * COMMITMENT_WORD_LEN)].to_vec());
      variables.extend(self.append(chunk));
    }
    variables
  }

  /// Append a discrete logarithm, `padding_len` arbitrary variables after it, and one extra variable in the last
  /// slot. It takes as many words as that needs: two for a 253-bit discrete logarithm with two padding variables
  /// (Ed25519), three for a 383-bit one with none (Helios-383, Selene-383).
  pub(crate) fn append_dlog<Parameters: DiscreteLogParameters>(
    &mut self,
    dlog: Option<&[u64]>,
    padding: Option<Vec<F>>,
    padding_len: usize,
    extra: Option<F>,
  ) -> (GenericArray<Variable, Parameters::ScalarBits>, Vec<Variable>, Variable) {
    let dlog_bits = Parameters::ScalarBits::USIZE;
    let words = dlog_words(dlog_bits, padding_len);
    let slots = words * COMMITMENT_WORD_LEN;

    let witness = dlog.map(|dlog| {
      let mut witness = Vec::with_capacity(slots);
      assert_eq!(dlog.len(), dlog_bits);
      for coeff in dlog {
        witness.push(F::from(*coeff));
      }
      let padding = padding.unwrap();
      assert_eq!(padding.len(), padding_len);
      witness.extend(padding);
      while witness.len() < (slots - 1) {
        witness.push(F::ZERO);
      }
      witness.push(extra.unwrap());
      witness
    });

    let mut variables = self.append_words(witness, words);
    let extra = variables.pop().unwrap();
    let padding = variables[dlog_bits .. (dlog_bits + padding_len)].to_vec();
    let dlog = GenericArray::from_slice(&variables[.. dlog_bits]).clone();
    (dlog, padding, extra)
  }

  pub(crate) fn append_divisor<Parameters: DiscreteLogParameters>(
    &mut self,
    divisor: Option<Poly<F>>,
    extra: Option<F>,
  ) -> (Divisor<Parameters>, Variable) {
    let words = divisor_words::<Parameters>();
    let slots = words * COMMITMENT_WORD_LEN;
    let witness = divisor.map(|divisor| {
      let mut divisor_witness = Vec::with_capacity(slots);
      // Divisor y
      divisor_witness.push(*divisor.y_coefficients.first().unwrap_or(&F::ZERO));

      // Divisor yx
      let empty_vec = vec![];
      let yx = divisor.yx_coefficients.first().unwrap_or(&empty_vec);
      assert!(yx.len() <= Parameters::YxCoefficients::USIZE);
      for i in 0 .. Parameters::YxCoefficients::USIZE {
        divisor_witness.push(*yx.get(i).unwrap_or(&F::ZERO));
      }

      // Divisor x, from 1 given we expect a normalization of the first coefficient
      assert!(divisor.x_coefficients.len() <= Parameters::XCoefficients::USIZE);
      assert_eq!(divisor.x_coefficients[0], F::ONE);
      for i in 1 .. Parameters::XCoefficients::USIZE {
        divisor_witness.push(*divisor.x_coefficients.get(i).unwrap_or(&F::ZERO));
      }

      // Divisor 0
      divisor_witness.push(divisor.zero_coefficient);

      while divisor_witness.len() < (slots - 1) {
        divisor_witness.push(F::ZERO);
      }
      divisor_witness.push(extra.unwrap());
      divisor_witness
    });

    let mut variables = self.append_words(witness, words);
    let extra = variables.pop().unwrap();

    let mut cursor_start = 1;
    let mut cursor_end = cursor_start + Parameters::YxCoefficients::USIZE;
    let yx = GenericArray::from_slice(&variables[cursor_start .. cursor_end]).clone();
    cursor_start = cursor_end;
    cursor_end += Parameters::XCoefficientsMinusOne::USIZE;
    let x_from_power_of_2 =
      GenericArray::from_slice(&variables[cursor_start .. cursor_end]).clone();
    let divisor = Divisor { y: variables[0], yx, x_from_power_of_2, zero: variables[cursor_end] };

    (divisor, extra)
  }

  pub(crate) fn append_claimed_point<Parameters: DiscreteLogParameters>(
    &mut self,
    dlog: Option<&[u64]>,
    divisor: Option<Poly<F>>,
    point: Option<(F, F)>,
    padding: Option<Vec<F>>,
    padding_len: usize,
  ) -> (PointWithDlog<Parameters>, Vec<Variable>) {
    // Append the x coordinate with the discrete logarithm
    let (dlog, padding, x) =
      self.append_dlog::<Parameters>(dlog, padding, padding_len, point.map(|point| point.0));
    // Append the y coordinate with the divisor
    let (divisor, y) = self.append_divisor(divisor, point.map(|point| point.1));

    (PointWithDlog { divisor, dlog, point: (x, y) }, padding)
  }

  pub(crate) fn commit<C: Ciphersuite<F = F, G: ConditionallySelectable>>(
    &self,
    generators: &Generators<C>,
    blinds: &[C::F],
  ) -> Vec<C::G> {
    assert_eq!(self.commitments.len(), blinds.len());

    let mut res = Vec::with_capacity(self.commitments.len());
    for (i, (values, blind)) in self.commitments.iter().zip(blinds).enumerate() {
      let g_generators = generators.g_bold_slice()[.. values.len()].iter().copied();
      let commitment = g_generators.enumerate().map(|(i, g)| (values[i], g));
      let mut commitment = if let Some(branch_length) = self.branch_lengths.get(i) {
        commitment.take(*branch_length).collect::<Vec<_>>()
      } else {
        commitment.collect::<Vec<_>>()
      };
      commitment.push((*blind, generators.h()));
      res.push(multiexp(&commitment));
    }
    res
  }
}
