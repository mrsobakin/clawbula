//! Wire payload for path probes (`0x05`) and probe replies (`0x06`).

pub const PROBE_TOKEN_LEN: usize = 16;

pub type Token = [u8; PROBE_TOKEN_LEN];

pub fn parse_probe(body: &[u8]) -> Option<Token> {
    body.try_into().ok()
}
