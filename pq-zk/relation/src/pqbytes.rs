//! Serde for 48-byte PQ values (serde's own arrays stop at 32): written as byte strings.

use crate::poseidon2::BYTES;
use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserializer, Serializer};

/// A PQ value on the wire: one digest, 12 little-endian u32.
pub type Pq = [u8; BYTES];

struct V;

impl<'de> Visitor<'de> for V {
    type Value = Pq;
    fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "{BYTES} bytes")
    }
    fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Pq, E> {
        v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<Pq, A::Error> {
        let mut out = [0u8; BYTES];
        for (i, x) in out.iter_mut().enumerate() {
            *x = s.next_element()?.ok_or_else(|| A::Error::invalid_length(i, &self))?;
        }
        Ok(out)
    }
}

pub fn serialize<S: Serializer>(v: &Pq, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_bytes(v)
}

pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Pq, D::Error> {
    d.deserialize_bytes(V)
}

/// The same for a list of PQ values.
pub mod vec {
    use super::*;
    use serde::ser::SerializeSeq;

    #[derive(serde::Serialize, serde::Deserialize)]
    struct One(#[serde(with = "super")] Pq);

    pub fn serialize<S: Serializer>(v: &[Pq], s: S) -> Result<S::Ok, S::Error> {
        let mut q = s.serialize_seq(Some(v.len()))?;
        for x in v {
            q.serialize_element(&One(*x))?;
        }
        q.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Pq>, D::Error> {
        let v: Vec<One> = serde::Deserialize::deserialize(d)?;
        Ok(v.into_iter().map(|o| o.0).collect())
    }
}
