//! Wire payload for path probes (`0x05`) and probe replies (`0x06`): a token,
//! then padding up to the probe's size (a reply mirrors its probe's size, up
//! to the replier's cap, so an answer never outweighs its question).

pub const PROBE_TOKEN_LEN: usize = 16;

pub type Token = [u8; PROBE_TOKEN_LEN];

/// The token of a probe or reply body; the padding after it is ignored.
pub fn parse_probe(body: &[u8]) -> Option<Token> {
    body.get(..PROBE_TOKEN_LEN)?.try_into().ok()
}
