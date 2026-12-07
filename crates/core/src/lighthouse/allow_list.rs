//! CIDR allow/deny lists for underlay addresses, and the interface name rules
//! of the local list.

use std::collections::BTreeMap;
use std::net::IpAddr;

use ipnet::IpNet;
use regex::Regex;

use crate::config::LocalAllowListConfig;
use crate::firewall::prefix::Prefix;

/// An allow list that is well-formed TOML but inconsistent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct AllowListError(pub String);

/// `p` with its address unmapped, or `None` if that is not a valid prefix
/// (a v4-mapped rule longer than 32 bits); such rules are skipped.
fn unmap_prefix(p: IpNet) -> Option<IpNet> {
    match p.addr().to_canonical() {
        IpAddr::V4(v4) if p.addr().is_ipv6() => {
            ipnet::Ipv4Net::new(v4, p.prefix_len()).ok().map(IpNet::V4)
        }
        _ => Some(p),
    }
}

/// Longest-prefix-match table.
/// Entries are kept longest prefix first so a lookup is a linear scan that
/// stops at the first match; the tables are small.
#[derive(Debug, Clone)]
pub(crate) struct PrefixTable<V> {
    entries: Vec<(Prefix, V)>,
}

impl<V> Default for PrefixTable<V> {
    fn default() -> Self {
        PrefixTable {
            entries: Vec::new(),
        }
    }
}

impl<V> PrefixTable<V> {
    pub(crate) fn insert(&mut self, n: IpNet, v: V) {
        let b = Prefix::new(&n);
        if let Some(e) = self.entries.iter_mut().find(|(k, _)| *k == b) {
            e.1 = v;
            return;
        }
        let pos = self
            .entries
            .iter()
            .position(|(k, _)| k.len() < b.len())
            .unwrap_or(self.entries.len());
        self.entries.insert(pos, (b, v));
    }

    #[inline]
    pub(crate) fn lookup(&self, a: IpAddr) -> Option<&V> {
        self.entries
            .iter()
            .find(|(k, _)| k.contains(a))
            .map(|(_, v)| v)
    }
}

/// A CIDR tree of allow/deny values with an implicit default
/// for each address family.
#[derive(Debug, Clone, Default)]
pub struct AllowList {
    tree: PrefixTable<bool>,
    /// The same rules, longest prefix first, for the path machine
    /// ([`clawbula_machines::path::Allow::Rules`]).
    rules: Vec<(IpNet, bool)>,
}

impl AllowList {
    /// Whether `addr` is allowed by the longest matching rule.
    #[inline]
    pub fn allow(&self, addr: IpAddr) -> bool {
        self.tree.lookup(addr).copied().unwrap_or(false)
    }

    fn insert(&mut self, n: IpNet, v: bool) {
        self.tree.insert(n, v);
        let n = n.trunc();
        if let Some(e) = self.rules.iter_mut().find(|(k, _)| *k == n) {
            e.1 = v;
            return;
        }
        let pos = self
            .rules
            .iter()
            .position(|(k, _)| k.prefix_len() < n.prefix_len())
            .unwrap_or(self.rules.len());
        self.rules.insert(pos, (n, v));
    }

    #[cfg(test)]
    pub(crate) fn from_entries(entries: &[(&str, bool)]) -> AllowList {
        let mut l = AllowList::default();
        for (n, v) in entries {
            l.insert(n.parse().unwrap(), *v);
        }
        l
    }
}

/// [`AllowList::allow`], where a missing list allows everything.
#[inline]
fn opt_allow(al: Option<&AllowList>, addr: IpAddr) -> bool {
    al.is_none_or(|al| al.allow(addr))
}

#[derive(Clone, Copy)]
struct Rules {
    first_value: bool,
    all_values_match: bool,
    default_set: bool,
    all_values: bool,
}

/// Builds an allow list from CIDR rules; `None` for an empty list. If every
/// rule of an address family has the same value, the family's default is the
/// opposite; with mixed values the default (`0.0.0.0/0` / `::/0`) must be given.
fn new_allow_list(
    k: &str,
    entries: &BTreeMap<IpNet, bool>,
) -> Result<Option<AllowList>, AllowListError> {
    if entries.is_empty() {
        return Ok(None);
    }
    let mut list = AllowList::default();
    let fresh = Rules {
        first_value: true,
        all_values_match: true,
        default_set: false,
        all_values: false,
    };
    let mut rules4 = fresh;
    let mut rules6 = fresh;

    for (&ip_net, &value) in entries {
        let is4 = ip_net.addr().to_canonical().is_ipv4();
        let unmapped = unmap_prefix(ip_net);
        if let Some(n) = unmapped {
            list.insert(n, value);
        }

        let rules = if is4 { &mut rules4 } else { &mut rules6 };
        if rules.first_value {
            rules.all_values = value;
            rules.first_value = false;
        } else if value != rules.all_values {
            rules.all_values_match = false;
        }

        if unmapped.is_some_and(|n| n.prefix_len() == 0) {
            rules.default_set = true;
        }
    }

    for (rules, default) in [(rules4, "0.0.0.0/0"), (rules6, "::/0")] {
        if rules.default_set {
            continue;
        }
        if !rules.all_values_match {
            return Err(AllowListError(format!(
                "{k} contains both true and false rules, but no default set for {default}"
            )));
        }
        list.insert(default.parse().unwrap(), !rules.all_values);
    }

    Ok(Some(list))
}

/// One `interfaces:` rule of a [`LocalAllowList`].
#[derive(Debug, Clone)]
pub struct AllowListNameRule {
    pub name: Regex,
    pub allow: bool,
}

/// `lighthouse.local_allow_list`: CIDR rules plus interface name rules.
#[derive(Debug, Clone, Default)]
pub struct LocalAllowList {
    allow_list: Option<AllowList>,
    /// All rules are true or all are false (so their order does not
    /// matter).
    name_rules: Vec<AllowListNameRule>,
}

impl LocalAllowList {
    /// Builds the list from its config; `k` names the setting in errors.
    pub fn from_config(
        c: &LocalAllowListConfig,
        k: &str,
    ) -> Result<LocalAllowList, AllowListError> {
        Ok(LocalAllowList {
            allow_list: new_allow_list(k, &c.networks)?,
            name_rules: allow_list_interfaces(k, &c.interfaces)?,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_name_rules(rules: &[(&str, bool)]) -> LocalAllowList {
        LocalAllowList {
            allow_list: None,
            name_rules: rules
                .iter()
                .map(|(n, a)| AllowListNameRule {
                    name: Regex::new(n).unwrap(),
                    allow: *a,
                })
                .collect(),
        }
    }

    /// Whether the local address `udp_addr` may be advertised.
    pub fn allow(&self, udp_addr: IpAddr) -> bool {
        opt_allow(self.allow_list.as_ref(), udp_addr)
    }

    /// The value of the `interfaces` rule matching `name`, or `None` when no
    /// rule does: then the driver's default decides (see
    /// [`crate::node::LocalInterface::default_exclude`]). So `true` rules
    /// add interfaces to the default and `false` rules remove them.
    pub fn interface_rule(&self, name: &str) -> Option<bool> {
        self.name_rules
            .iter()
            .find(|r| r.name.is_match(name))
            .map(|r| r.allow)
    }
}

/// Parses the `interfaces:` rules: each name is an anchored regex and all
/// values must be the same.
fn allow_list_interfaces(
    k: &str,
    raw_rules: &BTreeMap<String, bool>,
) -> Result<Vec<AllowListNameRule>, AllowListError> {
    let mut rules = Vec::new();
    let mut all_values: Option<bool> = None;
    for (name, &allow) in raw_rules {
        let name_re = Regex::new(&format!("^{name}$")).map_err(|e| {
            AllowListError(format!("{k}.interfaces has an invalid regex {name:?}: {e}"))
        })?;
        rules.push(AllowListNameRule {
            name: name_re,
            allow,
        });
        match all_values {
            None => all_values = Some(allow),
            Some(a) if a != allow => {
                return Err(AllowListError(format!(
                    "{k}.interfaces values must all be the same true/false value"
                )));
            }
            Some(_) => {}
        }
    }
    Ok(rules)
}

/// Immutable `lighthouse.remote_allow_list`.
#[derive(Debug, Clone, Default)]
pub struct RemoteAllowList {
    allow_list: Option<AllowList>,
}

impl RemoteAllowList {
    pub fn from_config(list: &BTreeMap<IpNet, bool>) -> Result<RemoteAllowList, AllowListError> {
        Ok(RemoteAllowList {
            allow_list: new_allow_list("lighthouse.remote_allow_list", list)?,
        })
    }

    /// Whether `udp` may be used as a remote of any host.
    #[inline]
    pub fn allow(&self, udp: IpAddr) -> bool {
        opt_allow(self.allow_list.as_ref(), udp)
    }

    /// The rules, longest prefix first; `None` allows everything.
    pub fn rules(&self) -> Option<&[(IpNet, bool)]> {
        self.allow_list.as_ref().map(|l| &l.rules[..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, LighthouseConfig};

    fn lh(toml: &str) -> LighthouseConfig {
        Config::from_toml_str(toml)
            .unwrap_or_else(|e| panic!("{e}"))
            .lighthouse
    }

    fn remote(toml: &str) -> Result<RemoteAllowList, AllowListError> {
        let c = lh(toml);
        RemoteAllowList::from_config(&c.remote_allow_list)
    }

    fn local(toml: &str) -> Result<LocalAllowList, AllowListError> {
        LocalAllowList::from_config(&lh(toml).local_allow_list, "lighthouse.local_allow_list")
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn new_allow_list_from_config() {
        let e = remote(
            "[lighthouse.remote_allow_list]\n\"192.168.0.0/16\" = true\n\"10.0.0.0/8\" = false\n",
        )
        .unwrap_err();
        assert_eq!(
            e.0,
            "lighthouse.remote_allow_list contains both true and false rules, but no default set for 0.0.0.0/0"
        );

        let e = remote(
            "[lighthouse.remote_allow_list]\n\"0.0.0.0/0\" = true\n\"10.0.0.0/8\" = false\n\"10.42.42.0/24\" = true\n\"fd00::/8\" = true\n\"fd00:fd00::/16\" = false\n",
        )
        .unwrap_err();
        assert_eq!(
            e.0,
            "lighthouse.remote_allow_list contains both true and false rules, but no default set for ::/0"
        );

        remote("[lighthouse.remote_allow_list]\n\"0.0.0.0/0\" = true\n\"10.0.0.0/8\" = false\n\"10.42.42.0/24\" = true\n")
            .unwrap();

        let r = remote(
            "[lighthouse.remote_allow_list]\n\"0.0.0.0/0\" = true\n\"10.0.0.0/8\" = false\n\"10.42.42.0/24\" = true\n\"::/0\" = false\n\"fd00::/8\" = true\n\"fd00:fd00::/16\" = false\n",
        )
        .unwrap();
        assert!(r.allow(ip("1.1.1.1")));
        assert!(!r.allow(ip("10.1.1.1")));
        assert!(r.allow(ip("10.42.42.1")));
        assert!(!r.allow(ip("::1")));
        assert!(r.allow(ip("fd01::1")));
        assert!(!r.allow(ip("fd00::1")));
        // The path machine's copy of the rules decides the same.
        let rules = clawbula_machines::path::Allow::Rules(r.rules().unwrap());
        for a in [
            "1.1.1.1",
            "10.1.1.1",
            "10.42.42.1",
            "::1",
            "fd01::1",
            "fd00::1",
            "::ffff:10.42.42.1",
        ] {
            assert_eq!(rules.allows(ip(a)), r.allow(ip(a)), "{a}");
        }

        // Only allow rules: everything else is denied.
        let r = remote("[lighthouse.remote_allow_list]\n\"10.0.0.0/8\" = true\n").unwrap();
        assert!(r.allow(ip("10.1.1.1")));
        assert!(!r.allow(ip("1.1.1.1")));

        // Interface names.
        let e = local(
            "[lighthouse.local_allow_list.interfaces]\n\"docker.*\" = false\n\"eth.*\" = true\n",
        )
        .unwrap_err();
        assert_eq!(
            e.0,
            "lighthouse.local_allow_list.interfaces values must all be the same true/false value"
        );
        let e = local("[lighthouse.local_allow_list.interfaces]\n\"(\" = false\n").unwrap_err();
        assert!(e.0.contains("invalid regex"), "{e}");

        let lr = local("[lighthouse.local_allow_list.interfaces]\n\"docker.*\" = false\n").unwrap();
        assert_eq!(lr.interface_rule("docker0"), Some(false));
        assert_eq!(lr.interface_rule("eth0"), None);
        // No CIDR rules besides interfaces: everything allowed.
        assert!(lr.allow(ip("10.0.0.1")));

        let lr = local("[lighthouse.local_allow_list]\n\"10.0.0.0/8\" = false\ninterfaces = { \"tun0\" = false }\n").unwrap();
        assert!(!lr.allow(ip("10.0.0.1")));
        assert!(lr.allow(ip("192.168.0.1")));
        assert_eq!(lr.interface_rule("tun0"), Some(false));
    }

    #[test]
    fn allow_list_allow() {
        assert!(opt_allow(None, ip("1.1.1.1")));

        let al = AllowList::from_entries(&[
            ("0.0.0.0/0", true),
            ("10.0.0.0/8", false),
            ("10.42.42.42/32", true),
            ("10.42.0.0/16", true),
            ("10.42.42.0/24", true),
            ("10.42.42.0/24", false),
            ("::1/128", true),
            ("::2/128", false),
        ]);
        assert!(al.allow(ip("1.1.1.1")));
        assert!(!al.allow(ip("10.0.0.4")));
        assert!(al.allow(ip("10.42.42.42")));
        assert!(!al.allow(ip("10.42.42.41")));
        assert!(al.allow(ip("10.42.0.1")));
        assert!(al.allow(ip("::1")));
        assert!(!al.allow(ip("::2")));
    }

    #[test]
    fn local_allow_list_interface_rule() {
        assert_eq!(LocalAllowList::default().interface_rule("docker0"), None);

        let al = LocalAllowList::from_name_rules(&[("^docker.*$", false), ("^tun.*$", false)]);
        assert_eq!(al.interface_rule("docker0"), Some(false));
        assert_eq!(al.interface_rule("tun0"), Some(false));
        assert_eq!(al.interface_rule("eth0"), None);

        // Unmatched names are left to the default, also with true rules.
        let al = LocalAllowList::from_name_rules(&[("^eth.*$", true), ("^ens.*$", true)]);
        assert_eq!(al.interface_rule("docker0"), None);
        assert_eq!(al.interface_rule("eth0"), Some(true));
        assert_eq!(al.interface_rule("ens5"), Some(true));
    }
}
