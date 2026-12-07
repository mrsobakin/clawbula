//! Helpers to mint throwaway CAs and host certificates for tests; they panic
//! on invalid input.

use ipnet::{IpNet, Ipv6Net};

use super::{
    Certificate, TbsCertificate, ed25519_keypair, marshal_private_key_to_pem, x25519_keypair,
};

#[derive(Debug, Clone)]
pub struct TestCa {
    pub cert: Certificate,
    pub public_key: Vec<u8>,
    /// 64 byte Ed25519 key (seed and public key).
    pub private_key: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct TestHost {
    pub cert: Certificate,
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
    pub private_key_pem: Vec<u8>,
}

/// Creates a self-signed CA valid from `not_before` to `not_after` (unix
/// seconds). Without networks, `10.0.0.0/8` and `fd00::/8` are used. Empty
/// groups mean "unconstrained", empty unsafe networks "none allowed".
pub fn new_test_ca(
    not_before: u64,
    not_after: u64,
    networks: &[IpNet],
    unsafe_networks: &[IpNet],
    groups: &[&str],
) -> TestCa {
    new_test_ca_derived(
        not_before,
        not_after,
        networks,
        unsafe_networks,
        groups,
        None,
    )
}

/// [`new_test_ca`] with a `derivedV6` prefix.
pub fn new_test_ca_derived(
    not_before: u64,
    not_after: u64,
    networks: &[IpNet],
    unsafe_networks: &[IpNet],
    groups: &[&str],
    derived_v6: Option<Ipv6Net>,
) -> TestCa {
    let networks = if networks.is_empty() {
        vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()]
    } else {
        networks.to_vec()
    };
    let (public_key, private_key) = ed25519_keypair();
    let tbs = TbsCertificate {
        name: "test ca".into(),
        networks,
        unsafe_networks: unsafe_networks.to_vec(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        is_ca: true,
        not_before,
        not_after,
        public_key: public_key.clone(),
        derived_v6,
    };
    let cert = tbs.sign(None, &private_key).expect("signing test CA");
    TestCa {
        cert,
        public_key,
        private_key,
    }
}

/// Signs a host certificate with `ca`. Without networks, `10.0.0.123/8` is
/// used.
#[allow(clippy::too_many_arguments)]
pub fn try_new_test_cert(
    ca: &TestCa,
    name: &str,
    not_before: u64,
    not_after: u64,
    networks: &[IpNet],
    unsafe_networks: &[IpNet],
    groups: &[&str],
) -> Result<TestHost, super::CertError> {
    let networks = if networks.is_empty() {
        vec!["10.0.0.123/8".parse().unwrap()]
    } else {
        networks.to_vec()
    };
    let (public_key, private_key) = x25519_keypair();
    let tbs = TbsCertificate {
        name: name.into(),
        networks,
        unsafe_networks: unsafe_networks.to_vec(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        is_ca: false,
        not_before,
        not_after,
        public_key: public_key.clone(),
        derived_v6: None,
    };
    let cert = tbs.sign(Some(&ca.cert), &ca.private_key)?;
    let private_key_pem = marshal_private_key_to_pem(&private_key);
    Ok(TestHost {
        cert,
        public_key,
        private_key,
        private_key_pem,
    })
}

/// [`try_new_test_cert`] that panics on error.
pub fn new_test_cert(
    ca: &TestCa,
    name: &str,
    not_before: u64,
    not_after: u64,
    networks: &[IpNet],
    unsafe_networks: &[IpNet],
    groups: &[&str],
) -> TestHost {
    try_new_test_cert(
        ca,
        name,
        not_before,
        not_after,
        networks,
        unsafe_networks,
        groups,
    )
    .expect("signing test cert")
}
