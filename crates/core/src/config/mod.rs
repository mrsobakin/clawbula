//! Typed TOML configuration: [`Config`] groups subsystem structs where
//! unknown keys are errors and omitted fields use `Default`.
//!
//! Drivers parse individual files with [`parse_table`], merge them with
//! [`merge_tables`], and deserialize via [`Config::from_table`]. Drivers use
//! `PartialEq` on sub-structs to detect OS-level config changes.

mod types;

#[cfg(test)]
mod tests;

pub use types::*;

use std::fmt;

pub const MAX_ROUTINES: usize = 1 << 16;
const MAX_JUNK_COUNT: u32 = crate::obfs::Junk::MAX_COUNT;
const MAX_JUNK_SIZE: usize = crate::obfs::Junk::MAX_SIZE;
const MAX_DATA_PAD: usize = crate::obfs::DataPad::MAX;

/// A config that failed to parse or validate. The message names the key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// TOML syntax or a value of the wrong type or shape.
    #[error("{0}")]
    Parse(String),
    /// A well-formed value outside its allowed range.
    #[error("{path}: {reason}")]
    Invalid { path: &'static str, reason: String },
}

fn parse_error<E: fmt::Display>(e: serde_path_to_error::Error<E>) -> ConfigError {
    let path = e.path().to_string();
    let inner = e.into_inner().to_string();
    let inner = inner.trim_end();
    if path.is_empty() || path == "." {
        ConfigError::Parse(inner.to_string())
    } else {
        ConfigError::Parse(format!("{path}: {inner}"))
    }
}

/// Parses one TOML document into a table, for [`merge_tables`].
pub fn parse_table(s: &str) -> Result<toml::Table, ConfigError> {
    s.parse::<toml::Table>()
        .map_err(|e| ConfigError::Parse(e.to_string().trim_end().to_string()))
}

/// Merges `overlay` (a file read later) into `base`: tables merge key by
/// key, an array of tables (like `[[firewall.inbound]]`) is appended to
/// the earlier one, and any other value in `overlay` replaces the one in
/// `base`.
pub fn merge_tables(base: &mut toml::Table, overlay: toml::Table) {
    use toml::Value;
    fn is_table_array(a: &[Value]) -> bool {
        a.iter().all(Value::is_table)
    }
    for (k, v) in overlay {
        match (base.get_mut(&k), v) {
            (Some(Value::Table(b)), Value::Table(o)) => merge_tables(b, o),
            (Some(Value::Array(b)), Value::Array(o)) if is_table_array(b) && is_table_array(&o) => {
                b.extend(o)
            }
            (_, v) => {
                base.insert(k, v);
            }
        }
    }
}

impl Config {
    /// Parses and validates one TOML document. Errors carry the key path
    /// and the position in the document.
    pub fn from_toml_str(s: &str) -> Result<Config, ConfigError> {
        let de = toml::Deserializer::parse(s)
            .map_err(|e| ConfigError::Parse(e.to_string().trim_end().to_string()))?;
        let cfg: Config = serde_path_to_error::deserialize(de).map_err(parse_error)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Deserializes and validates an already parsed (possibly merged) table.
    pub fn from_table(t: toml::Table) -> Result<Config, ConfigError> {
        let cfg: Config =
            serde_path_to_error::deserialize(toml::Value::Table(t)).map_err(parse_error)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn to_toml_string(&self) -> String {
        toml::to_string(self).expect("config serializes to TOML")
    }

    /// Range checks serde cannot express.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |path, reason: &str| {
            Err(ConfigError::Invalid {
                path,
                reason: reason.to_string(),
            })
        };
        if !(1..=MAX_ROUTINES).contains(&self.routines) {
            return invalid("routines", &format!("must be between 1 and {MAX_ROUTINES}"));
        }
        if self.listen.batch == 0 {
            return invalid("listen.batch", "must be at least 1");
        }
        if self.listen.so_mark == 0 {
            return invalid(
                "listen.so_mark",
                "must not be 0 (it tells our own traffic apart)",
            );
        }
        if matches!(self.tun.route_table, 0 | 253..=255) {
            return invalid(
                "tun.route_table",
                "must not be 0 or a reserved table (253 default, 254 main, 255 local)",
            );
        }
        if !(1..32765).contains(&self.tun.rule_priority) {
            return invalid(
                "tun.rule_priority",
                "must be between 1 and 32764 (both rules come before the main rule, 32766)",
            );
        }
        if let Err(e) = crate::dns::parse_zone(&self.dns.suffix) {
            return invalid("dns.suffix", &e);
        }
        if self.dns.ttl.as_secs() > crate::dns::MAX_TTL as u64 {
            return invalid(
                "dns.ttl",
                &format!("must be at most {}s", crate::dns::MAX_TTL),
            );
        }
        if self.dns.listen.is_some_and(|a| a.port() == 0) {
            return invalid("dns.listen", "port must not be 0");
        }
        if self.book.seed.as_deref() == Some("") {
            return invalid("book.seed", "must be a path (omit it for no seed)");
        }
        let psk = &self.psk;
        if !psk.keys.is_empty() && !psk.key_files.is_empty() {
            return invalid("psk", "set either keys or key_files, not both");
        }
        let n = psk.keys.len() + psk.key_files.len();
        if n > crate::crypto::MAX_PSKS {
            return invalid(
                "psk",
                &format!("at most {} keys are allowed", crate::crypto::MAX_PSKS),
            );
        }
        for k in &psk.keys {
            // The error names neither the key nor its position's content.
            crate::crypto::Psk::from_base64(k).map_err(|e| ConfigError::Invalid {
                path: "psk.keys",
                reason: e.to_string(),
            })?;
        }
        let a = &self.android;
        if !a.included_apps.is_empty() && !a.excluded_apps.is_empty() {
            return invalid(
                "android",
                "set either included_apps or excluded_apps, not both",
            );
        }
        if let Some(p) = a.included_apps.iter().chain(&a.excluded_apps).find(|p| {
            p.is_empty()
                || !p
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
        }) {
            return invalid("android", &format!("{p:?} is not a package name"));
        }
        if let Some(d) = a.search_domains.iter().find(|d| {
            d.is_empty()
                || !d
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        }) {
            return invalid("android", &format!("{d:?} is not a domain name"));
        }
        let o = &self.obfuscation;
        if o.junk_count > MAX_JUNK_COUNT {
            return invalid(
                "obfuscation.junk_count",
                &format!("must be at most {MAX_JUNK_COUNT}"),
            );
        }
        let [lo, hi] = o.junk_size;
        if lo == 0 || lo > hi || hi as usize > MAX_JUNK_SIZE {
            return invalid(
                "obfuscation.junk_size",
                &format!("must be [min, max] with 1 <= min <= max <= {MAX_JUNK_SIZE}"),
            );
        }
        let [lo, hi] = o.pad_data;
        if lo > hi || hi as usize > MAX_DATA_PAD {
            return invalid(
                "obfuscation.pad_data",
                &format!("must be [min, max] with min <= max <= {MAX_DATA_PAD}"),
            );
        }
        Ok(())
    }
}
