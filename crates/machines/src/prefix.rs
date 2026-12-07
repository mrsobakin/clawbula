//! CIDR prefixes compiled to mask-and-compare form for per-packet checks
//! (`IpNet::contains` recomputes the network on every call).
//!
//! Verus verifies that [`Prefix::new_v4`] (`len <= 32`) and [`Prefix::new_v6`]
//! (`len <= 128`) match exactly the addresses sharing the top `len` bits
//! ([`top`]), including `len == 0` and host prefixes, without shift overflow.

#[cfg(verus_keep_ghost)]
use vstd::arithmetic::power2::pow2;
use vstd::prelude::*;

verus! {

/// Top `len` bits of a `width`-bit integer `x` (`0` when `len == 0`).
pub open spec fn top(x: nat, width: nat, len: nat) -> nat {
    x / pow2((width - len) as nat)
}

pub open spec fn mask_v4(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << ((32 - len) as u32) }
}

pub open spec fn mask_v6(len: u8) -> u128 {
    if len == 0 { 0 } else { u128::MAX << ((128 - len) as u32) }
}

/// Pre-masked CIDR prefix. Always constructed via `new_*`/`host_*` so equal
/// networks compare equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
// `verus!` warns that `net`/`mask` differ in type across variants.
#[allow(inconsistent_fields)]
pub enum Prefix {
    V4 { net: u32, mask: u32, len: u8 },
    V6 { net: u128, mask: u128, len: u8 },
}

impl Prefix {
    pub open spec fn has_v4(self, a: u32) -> bool {
        match self {
            Prefix::V4 { net, mask, .. } => a & mask == net,
            Prefix::V6 { .. } => false,
        }
    }

    pub open spec fn has_v6(self, a: u128) -> bool {
        match self {
            Prefix::V4 { .. } => false,
            Prefix::V6 { net, mask, .. } => a & mask == net,
        }
    }

    /// The IPv4 prefix `ip/len`: it contains exactly the addresses sharing
    /// the top `len` bits of `ip`.
    pub fn new_v4(ip: u32, len: u8) -> (p: Prefix)
        requires
            len <= 32,
        ensures
            p == (Prefix::V4 { net: ip & mask_v4(len), mask: mask_v4(len), len }),
            forall|a: u32|
                #[trigger] p.has_v4(a) == (top(a as nat, 32, len as nat) == top(
                    ip as nat,
                    32,
                    len as nat,
                )),
            forall|a: u128| !#[trigger] p.has_v6(a),
    {
        let mask = if len == 0 {
            0
        } else {
            u32::MAX << (32 - len as u32)
        };
        let p = Prefix::V4 { net: ip & mask, mask, len };
        assert forall|a: u32|
            #[trigger] p.has_v4(a) == (top(a as nat, 32, len as nat) == top(
                ip as nat,
                32,
                len as nat,
            )) by {
            lemma_mask_v4(a, ip, len);
        }
        p
    }

    /// The IPv6 prefix `ip/len`: it contains exactly the addresses sharing
    /// the top `len` bits of `ip`.
    pub fn new_v6(ip: u128, len: u8) -> (p: Prefix)
        requires
            len <= 128,
        ensures
            p == (Prefix::V6 { net: ip & mask_v6(len), mask: mask_v6(len), len }),
            forall|a: u128|
                #[trigger] p.has_v6(a) == (top(a as nat, 128, len as nat) == top(
                    ip as nat,
                    128,
                    len as nat,
                )),
            forall|a: u32| !#[trigger] p.has_v4(a),
    {
        let mask = if len == 0 {
            0
        } else {
            u128::MAX << (128 - len as u32)
        };
        let p = Prefix::V6 { net: ip & mask, mask, len };
        assert forall|a: u128|
            #[trigger] p.has_v6(a) == (top(a as nat, 128, len as nat) == top(
                ip as nat,
                128,
                len as nat,
            )) by {
            lemma_mask_v6(a, ip, len);
        }
        p
    }

    /// The host prefix `h/32`: it contains exactly `h`.
    pub fn host_v4(h: u32) -> (p: Prefix)
        ensures
            p == Prefix::new_v4_spec(h, 32),
            forall|a: u32| #[trigger] p.has_v4(a) == (a == h),
            forall|a: u128| !#[trigger] p.has_v6(a),
    {
        let p = Prefix::new_v4(h, 32);
        assert forall|a: u32| #[trigger] p.has_v4(a) == (a == h) by {
            lemma_top_full(a as nat, 32);
            lemma_top_full(h as nat, 32);
        }
        p
    }

    /// The host prefix `h/128`: it contains exactly `h`.
    pub fn host_v6(h: u128) -> (p: Prefix)
        ensures
            p == Prefix::new_v6_spec(h, 128),
            forall|a: u128| #[trigger] p.has_v6(a) == (a == h),
            forall|a: u32| !#[trigger] p.has_v4(a),
    {
        let p = Prefix::new_v6(h, 128);
        assert forall|a: u128| #[trigger] p.has_v6(a) == (a == h) by {
            lemma_top_full(a as nat, 128);
            lemma_top_full(h as nat, 128);
        }
        p
    }

    pub open spec fn new_v4_spec(ip: u32, len: u8) -> Prefix {
        Prefix::V4 { net: ip & mask_v4(len), mask: mask_v4(len), len }
    }

    pub open spec fn new_v6_spec(ip: u128, len: u8) -> Prefix {
        Prefix::V6 { net: ip & mask_v6(len), mask: mask_v6(len), len }
    }

    pub fn contains_v4(&self, a: u32) -> (r: bool)
        ensures
            r == self.has_v4(a),
    {
        match *self {
            Prefix::V4 { net, mask, .. } => a & mask == net,
            Prefix::V6 { .. } => false,
        }
    }

    pub fn contains_v6(&self, a: u128) -> (r: bool)
        ensures
            r == self.has_v6(a),
    {
        match *self {
            Prefix::V4 { .. } => false,
            Prefix::V6 { net, mask, .. } => a & mask == net,
        }
    }

    pub fn prefix_len(&self) -> (r: u8)
        ensures
            r == match *self {
                Prefix::V4 { len, .. } => len,
                Prefix::V6 { len, .. } => len,
            },
    {
        match *self {
            Prefix::V4 { len, .. } => len,
            Prefix::V6 { len, .. } => len,
        }
    }
}

proof fn lemma_top_full(x: nat, width: nat)
    ensures
        top(x, width, width) == x,
{
    vstd::arithmetic::power2::lemma2_to64();
    vstd::arithmetic::div_mod::lemma_div_basics(x as int);
}

proof fn lemma_top_empty_v4(x: u32)
    ensures
        top(x as nat, 32, 0) == 0,
{
    vstd::bits::lemma_unsigned_int_max_is_pow2_minus_1();
    vstd::arithmetic::div_mod::lemma_basic_div(x as int, pow2(32) as int);
}

proof fn lemma_top_empty_v6(x: u128)
    ensures
        top(x as nat, 128, 0) == 0,
{
    vstd::bits::lemma_unsigned_int_max_is_pow2_minus_1();
    vstd::arithmetic::div_mod::lemma_basic_div(x as int, pow2(128) as int);
}

/// Two IPv4 addresses agree under a length's mask iff their top bits agree.
pub(crate) proof fn lemma_mask_v4(a: u32, b: u32, len: u8)
    requires
        len <= 32,
    ensures
        ((a & mask_v4(len)) == (b & mask_v4(len))) == (top(a as nat, 32, len as nat) == top(
            b as nat,
            32,
            len as nat,
        )),
{
    if len == 0 {
        lemma_top_empty_v4(a);
        lemma_top_empty_v4(b);
        assert(a & 0 == 0 && b & 0 == 0) by (bit_vector);
    } else {
        let s = (32 - len) as u32;
        assert(((a & (u32::MAX << s)) == (b & (u32::MAX << s))) == ((a >> s) == (b >> s)))
            by (bit_vector)
            requires
                s < 32,
        ;
        vstd::bits::lemma_u32_shr_is_div(a, s);
        vstd::bits::lemma_u32_shr_is_div(b, s);
    }
}

/// `x` under the mask of `s` low zero bits is `x` rounded down to a multiple
/// of `2^s`.
proof fn lemma_and_high_v6(x: u128, s: u32)
    requires
        s < 128,
    ensures
        (x & (u128::MAX << s)) as int == pow2(s as nat) * (x as nat / pow2(s as nat)),
{
    let p = pow2(s as nat);
    let sw = s as u128;
    vstd::bits::lemma_u128_pow2_no_overflow(s as nat);
    let low = vstd::bits::low_bits_mask(s as nat) as u128;
    vstd::bits::lemma_u128_low_bits_mask_is_mod(x, s as nat);
    vstd::bits::lemma_u128_shl_is_mul(1, sw);
    assert(u128::MAX << sw == !(((1u128 << sw) - 1) as u128)) by (bit_vector)
        requires
            sw < 128,
    ;
    assert((x & !low) == (x - (x & low)) as u128 && (x & low) <= x) by (bit_vector);
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod(x as int, p as int);
}

/// Two IPv6 addresses agree under a length's mask iff their top bits agree.
pub(crate) proof fn lemma_mask_v6(a: u128, b: u128, len: u8)
    requires
        len <= 128,
    ensures
        ((a & mask_v6(len)) == (b & mask_v6(len))) == (top(a as nat, 128, len as nat) == top(
            b as nat,
            128,
            len as nat,
        )),
{
    if len == 0 {
        lemma_top_empty_v6(a);
        lemma_top_empty_v6(b);
        assert(a & 0 == 0 && b & 0 == 0) by (bit_vector);
    } else {
        let s = (128 - len) as u32;
        let p = pow2(s as nat) as int;
        lemma_and_high_v6(a, s);
        lemma_and_high_v6(b, s);
        vstd::arithmetic::power2::lemma_pow2_pos(s as nat);
        if (a & mask_v6(len)) == (b & mask_v6(len)) {
            vstd::arithmetic::mul::lemma_mul_equality_converse(
                p,
                (a as nat / pow2(s as nat)) as int,
                (b as nat / pow2(s as nat)) as int,
            );
        }
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edges() {
        let p = Prefix::new_v4(0x0a01_0203, 0);
        assert!(p.contains_v4(0) && p.contains_v4(u32::MAX) && !p.contains_v6(0));
        let p = Prefix::new_v4(0x0a01_0203, 8);
        assert!(p.contains_v4(0x0aff_ffff) && !p.contains_v4(0x0b00_0000));
        assert_eq!(Prefix::host_v4(7), Prefix::new_v4(7, 32));
        assert!(Prefix::host_v4(7).contains_v4(7) && !Prefix::host_v4(7).contains_v4(6));
        let p = Prefix::new_v6(1 << 127, 1);
        assert!(p.contains_v6(u128::MAX) && !p.contains_v6(1));
        assert!(Prefix::new_v6(5, 0).contains_v6(u128::MAX));
        assert!(Prefix::host_v6(5).contains_v6(5) && !Prefix::host_v6(5).contains_v6(4));
    }
}
