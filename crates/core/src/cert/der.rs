//! Minimal strict DER reader and writer for the certificate format. The
//! reader accepts only minimal encodings and at most 4 length octets. Typed
//! reads take low-tag-number form only; [`Reader::read_tlv`] also decodes
//! (minimal) high-tag-number form so unknown trailing fields can be walked.

/// A failed read leaves the cursor where it was.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_UTF8_STRING: u8 = 0x0c;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;

/// A decoded identifier: the class and constructed bits of the first octet,
/// and the tag number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tag {
    pub class_form: u8,
    pub number: u32,
}

/// Decodes identifier octets; returns the tag and its encoded length.
/// High-tag-number form must be minimal: no leading zero group, a number of
/// at least 31, at most 4 groups.
fn parse_tag(s: &[u8]) -> Option<(Tag, usize)> {
    let first = *s.first()?;
    let class_form = first & 0xe0;
    if first & 0x1f != 0x1f {
        let number = u32::from(first & 0x1f);
        return Some((Tag { class_form, number }, 1));
    }
    let mut number: u32 = 0;
    for (i, &b) in s[1..].iter().enumerate().take(4) {
        if i == 0 && b == 0x80 {
            return None;
        }
        number = (number << 7) | u32::from(b & 0x7f);
        if b & 0x80 == 0 {
            return (number >= 31).then_some((Tag { class_form, number }, i + 2));
        }
    }
    None
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Reads one element in either tag form: returns (tag, whole element,
    /// header length). On failure the cursor does not move.
    pub(crate) fn read_tlv(&mut self) -> Option<(Tag, &'a [u8], usize)> {
        let s = self.buf;
        let (tag, tag_len) = parse_tag(s)?;
        let len_byte = *s.get(tag_len)?;
        let (length, header_len) = if len_byte & 0x80 == 0 {
            (len_byte as usize + tag_len + 1, tag_len + 1)
        } else {
            let len_len = (len_byte & 0x7f) as usize;
            let start = tag_len + 1;
            if len_len == 0 || len_len > 4 || s.len() < start + len_len {
                return None;
            }
            let mut len32: u32 = 0;
            for &b in &s[start..start + len_len] {
                len32 = (len32 << 8) | b as u32;
            }
            if len32 < 128 {
                return None;
            }
            if len32 >> ((len_len - 1) * 8) == 0 {
                return None;
            }
            let header_len = start + len_len;
            (header_len.checked_add(len32 as usize)?, header_len)
        };
        if s.len() < length {
            return None;
        }
        self.buf = &s[length..];
        Some((tag, &s[..length], header_len))
    }

    /// Reads one low-tag-number element: returns (tag, whole element, header
    /// length).
    fn read_any(&mut self) -> Option<(u8, &'a [u8], usize)> {
        let save = *self;
        match self.read_tlv() {
            Some((_, el, hl)) if el[0] & 0x1f != 0x1f => Some((el[0], el, hl)),
            _ => {
                *self = save;
                None
            }
        }
    }

    /// Reads an element with `tag` and returns its contents.
    pub(crate) fn read(&mut self, tag: u8) -> Option<&'a [u8]> {
        let save = *self;
        match self.read_any() {
            Some((t, el, hl)) if t == tag => Some(&el[hl..]),
            _ => {
                *self = save;
                None
            }
        }
    }

    /// Like `read`, but keeps the header.
    pub(crate) fn read_element(&mut self, tag: u8) -> Option<&'a [u8]> {
        let save = *self;
        match self.read_any() {
            Some((t, el, _)) if t == tag => Some(el),
            _ => {
                *self = save;
                None
            }
        }
    }

    pub(crate) fn peek_tag(&self, tag: u8) -> bool {
        self.buf.first() == Some(&tag)
    }

    /// Returns `None` on a malformed element, or `Some(None)` if the next
    /// element does not have `tag`.
    pub(crate) fn read_optional(&mut self, tag: u8) -> Option<Option<&'a [u8]>> {
        if !self.peek_tag(tag) {
            return Some(None);
        }
        self.read(tag).map(Some)
    }

    pub(crate) fn read_int64_with_tag(&mut self, tag: u8) -> Option<i64> {
        let save = *self;
        let r = self.read(tag).filter(|b| check_integer(b)).and_then(signed);
        if r.is_none() {
            *self = save;
        }
        r
    }
}

fn check_integer(b: &[u8]) -> bool {
    match b.len() {
        0 => false,
        1 => true,
        _ => !((b[0] == 0 && b[1] & 0x80 == 0) || (b[0] == 0xff && b[1] & 0x80 == 0x80)),
    }
}

fn signed(b: &[u8]) -> Option<i64> {
    if b.len() > 8 {
        return None;
    }
    let mut out: i64 = 0;
    for &x in b {
        out = (out << 8) | x as i64;
    }
    let shift = 64 - (b.len() as u32) * 8;
    if shift == 64 {
        return Some(0);
    }
    Some((out << shift) >> shift)
}

/// Length of an element with `content_len` content octets and a one octet tag.
pub(crate) fn element_len(content_len: usize) -> usize {
    let len_octets = if content_len < 0x80 {
        0
    } else {
        (usize::BITS - content_len.leading_zeros()).div_ceil(8) as usize
    };
    2 + len_octets + content_len
}

/// DER builder, the counterpart of [`Reader`].
#[derive(Default, Debug)]
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Writer::default()
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub(crate) fn add_bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    pub(crate) fn add_u8(&mut self, b: u8) {
        self.buf.push(b);
    }

    pub(crate) fn add_asn1(&mut self, tag: u8, f: impl FnOnce(&mut Writer)) {
        let mut child = Writer::new();
        f(&mut child);
        self.add_element(tag, &child.buf);
    }

    pub(crate) fn add_element(&mut self, tag: u8, contents: &[u8]) {
        self.buf.push(tag);
        let len = contents.len();
        if len < 0x80 {
            self.buf.push(len as u8);
        } else {
            let bytes = (len as u64).to_be_bytes();
            let skip = bytes.iter().take_while(|&&b| b == 0).count();
            self.buf.push(0x80 | (8 - skip) as u8);
            self.buf.extend_from_slice(&bytes[skip..]);
        }
        self.buf.extend_from_slice(contents);
    }

    /// Minimal two's complement encoding.
    pub(crate) fn add_int64_with_tag(&mut self, v: i64, tag: u8) {
        let mut length = 1;
        let mut i = v;
        while !(-0x80..0x80).contains(&i) {
            length += 1;
            i >>= 8;
        }
        self.add_asn1(tag, |c| {
            for n in (0..length).rev() {
                c.add_u8(((v >> (n * 8)) & 0xff) as u8);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int64_roundtrip() {
        for v in [
            0i64,
            1,
            -1,
            127,
            128,
            -128,
            -129,
            255,
            256,
            1 << 40,
            i64::MAX,
            i64::MIN,
            831_536_000,
        ] {
            let mut w = Writer::new();
            w.add_int64_with_tag(v, 0x85);
            let b = w.into_bytes();
            let mut r = Reader::new(&b);
            assert_eq!(r.read_int64_with_tag(0x85), Some(v), "{v}");
            assert!(r.is_empty());
        }
    }

    #[test]
    fn rejects_non_minimal() {
        // non-minimal integer
        assert_eq!(
            Reader::new(&[0x85, 0x02, 0x00, 0x01]).read_int64_with_tag(0x85),
            None
        );
        assert_eq!(
            Reader::new(&[0x85, 0x02, 0xff, 0x80]).read_int64_with_tag(0x85),
            None
        );
        // long form length below 128
        assert_eq!(Reader::new(&[0x04, 0x81, 0x01, 0x00]).read(0x04), None);
        // leading zero length byte
        let mut v = vec![0x04, 0x82, 0x00, 0x80];
        v.extend(std::iter::repeat_n(0u8, 0x80));
        assert_eq!(Reader::new(&v).read(0x04), None);
        // high tag number
        assert_eq!(Reader::new(&[0x1f, 0x00]).read(0x1f), None);
        // truncated
        assert_eq!(Reader::new(&[0x04, 0x02, 0x00]).read(0x04), None);
    }

    #[test]
    fn high_tag_numbers() {
        // [31] and [200] in high-tag-number form.
        let mut r = Reader::new(&[0x9f, 0x1f, 0x01, 0xaa, 0xbf, 0x81, 0x48, 0x00]);
        let (t, el, hl) = r.read_tlv().unwrap();
        assert_eq!((t.class_form, t.number, el.len(), hl), (0x80, 31, 4, 3));
        let (t, _, hl) = r.read_tlv().unwrap();
        assert_eq!((t.class_form, t.number, hl), (0xa0, 200, 4));
        assert!(r.is_empty());
        // Typed reads refuse high-tag-number form.
        assert_eq!(Reader::new(&[0x9f, 0x1f, 0x00]).read_any(), None);
        // Numbers below 31, a leading zero group, more than 4 groups, truncated.
        for bad in [
            &[0x9f, 0x08, 0x00][..],
            &[0x9f, 0x80, 0x08, 0x00],
            &[0x9f, 0x80, 0x1f, 0x00],
            &[0x9f, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00],
            &[0x9f, 0x81],
            &[0x9f, 0x1f],
        ] {
            let mut r = Reader::new(bad);
            assert_eq!(r.read_tlv(), None, "{bad:02x?}");
            assert!(!r.is_empty());
        }
    }

    #[test]
    fn element_lengths() {
        for n in [0usize, 1, 127, 128, 255, 256, 300, 65535, 65536] {
            let mut w = Writer::new();
            w.add_element(0x04, &vec![0; n]);
            assert_eq!(w.into_bytes().len(), element_len(n), "{n}");
        }
    }

    #[test]
    fn long_lengths() {
        let data = vec![7u8; 300];
        let mut w = Writer::new();
        w.add_element(0x04, &data);
        let b = w.into_bytes();
        assert_eq!(&b[..4], &[0x04, 0x82, 0x01, 0x2c]);
        assert_eq!(Reader::new(&b).read(0x04), Some(&data[..]));
    }
}
