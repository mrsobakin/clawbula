//! Path classification and ranking keys.
//!
//! Paths rank by [`Class`] first, then IPv6 over IPv4. Because only the leader
//! initiates upward moves (`route`), its local classification governs the pair.
//!
//! Verus verifies that [`Class::from_byte`] inverts [`Class::byte`] and that
//! [`Key::rank`] computes `key_rank`; its agreement with the derived `Ord` is
//! tested.

use vstd::prelude::*;

verus! {

/// Path quality tier ordered from worst to best.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Structural)]
pub enum Class {
    Relay = 0,
    Public = 1,
    Private = 2,
    OnLink = 3,
}

/// A class's wire byte (its discriminant).
pub open spec fn class_byte(c: Class) -> u8 {
    match c {
        Class::Relay => 0,
        Class::Public => 1,
        Class::Private => 2,
        Class::OnLink => 3,
    }
}

impl Class {
    pub fn byte(self) -> (r: u8)
        ensures
            r == class_byte(self),
            r <= 3,
    {
        self as u8
    }

    /// Inverse of [`Class::byte`]: decodes exactly the bytes it produces.
    pub fn from_byte(b: u8) -> (r: Option<Class>)
        ensures
            match r {
                Some(c) => class_byte(c) == b,
                None => b > 3,
            },
    {
        match b {
            0 => Some(Class::Relay),
            1 => Some(Class::Public),
            2 => Some(Class::Private),
            3 => Some(Class::OnLink),
            _ => None,
        }
    }
}

/// Path ranking key: `(Class, is_ipv6)`. Higher is better; `None` (no path)
/// sorts below all keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Structural)]
pub struct Key(pub Class, pub bool);

/// Ranking key for relayed paths (below every direct path).
pub const RELAY_KEY: Key = Key(Class::Relay, false);

pub open spec fn key_rank(k: Key) -> int {
    class_byte(k.0) as int * 2 + if k.1 { 1int } else { 0int }
}

impl Key {
    pub fn rank(self) -> (r: u8)
        ensures
            r == key_rank(self),
    {
        self.0.byte() * 2 + if self.1 { 1 } else { 0 }
    }
}

} // verus!

impl core::fmt::Display for Class {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Class::Relay => "relay",
            Class::Public => "public",
            Class::Private => "private",
            Class::OnLink => "on-link",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLASSES: [Class; 4] = [Class::Relay, Class::Public, Class::Private, Class::OnLink];

    #[test]
    fn bytes_round_trip() {
        for c in CLASSES {
            assert_eq!(Class::from_byte(c.byte()), Some(c));
        }
        assert_eq!(Class::from_byte(4), None);
    }

    /// The verified rank orders keys exactly as their derived `Ord`.
    #[test]
    fn ranks_are_the_derived_order() {
        let keys: alloc::vec::Vec<Key> = CLASSES
            .iter()
            .flat_map(|&c| [Key(c, false), Key(c, true)])
            .collect();
        for a in &keys {
            for b in &keys {
                assert_eq!(a.cmp(b), a.rank().cmp(&b.rank()), "{a:?} {b:?}");
            }
        }
    }
}
