//! Minimal rtnetlink client for TUN addresses, routes, policy rules, IPv6
//! address generation mode, and multicast change subscriptions.
//!
//! Requests set `NLM_F_ACK` so kernel errors surface as `io::Error`.

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use ipnet::IpNet;

use crate::linux::localaddrs::Link;
use crate::linux::sys::cvt;

// <linux/netlink.h>
pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;
pub(crate) const NLM_F_REQUEST: u16 = 0x1;
pub(crate) const NLM_F_ACK: u16 = 0x4;
pub(crate) const NLM_F_DUMP_INTR: u16 = 0x10;
pub(crate) const NLM_F_REPLACE: u16 = 0x100;
pub(crate) const NLM_F_EXCL: u16 = 0x200;
pub(crate) const NLM_F_CREATE: u16 = 0x400;
pub(crate) const NLM_F_DUMP: u16 = 0x300;
const NLMSG_HDRLEN: usize = 16;

// <linux/rtnetlink.h>
pub(crate) const RTM_NEWLINK: u16 = 16;
pub(crate) const RTM_DELLINK: u16 = 17;
pub(crate) const RTM_GETLINK: u16 = 18;
pub(crate) const RTM_SETLINK: u16 = 19;
pub(crate) const RTM_NEWADDR: u16 = 20;
pub(crate) const RTM_DELADDR: u16 = 21;
pub(crate) const RTM_GETADDR: u16 = 22;
pub(crate) const RTM_NEWROUTE: u16 = 24;
pub(crate) const RTM_DELROUTE: u16 = 25;
pub(crate) const RTM_GETROUTE: u16 = 26;
pub(crate) const RTM_NEWRULE: u16 = 32;
pub(crate) const RTM_DELRULE: u16 = 33;
pub(crate) const RTM_GETRULE: u16 = 34;

pub(crate) const RTA_DST: u16 = 1;
pub(crate) const RTA_OIF: u16 = 4;
pub(crate) const RTA_PRIORITY: u16 = 6;
pub(crate) const RTA_PREFSRC: u16 = 7;
pub(crate) const RTA_METRICS: u16 = 8;
pub(crate) const RTA_MULTIPATH: u16 = 9;
pub(crate) const RTA_TABLE: u16 = 15;
pub(crate) const RTAX_MTU: u16 = 2;
pub(crate) const RTAX_ADVMSS: u16 = 8;

/// Placeholder `rtm_table` for table IDs > 255 (actual ID goes in `RTA_TABLE`).
const RT_TABLE_COMPAT: u8 = 252;
pub(crate) const RT_TABLE_MAIN: u32 = 254;
#[cfg(test)]
pub(crate) const RTPROT_KERNEL: u8 = 2;
pub(crate) const RTPROT_BOOT: u8 = 3;
#[cfg(test)]
pub(crate) const RTPROT_STATIC: u8 = 4;
/// `rtm_protocol` value (`proto 176`) tagging clawbula-owned routes.
pub(crate) const RTPROT_CLAWBULA: u8 = 176;
pub(crate) const RT_SCOPE_UNIVERSE: u8 = 0;
pub(crate) const RT_SCOPE_LINK: u8 = 253;
pub(crate) const RTN_UNICAST: u8 = 1;
/// `RTN_UNREACHABLE`: fail lookups with `EHOSTUNREACH`.
pub(crate) const RTN_UNREACHABLE: u8 = 7;
/// `RTN_THROW`: stop searching this table and continue to the next policy rule.
pub(crate) const RTN_THROW: u8 = 9;

// <linux/fib_rules.h>
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
/// `FRA_PROTOCOL`: rule owner metadata, not a match selector.
const FRA_PROTOCOL: u16 = 21;
const FR_ACT_TO_TBL: u8 = 1;
const FIB_RULE_INVERT: u32 = 0x2;

// <linux/if_addr.h>
pub(crate) const IFA_ADDRESS: u16 = 1;
pub(crate) const IFA_LOCAL: u16 = 2;
pub(crate) const IFA_BROADCAST: u16 = 4;
const IFA_FLAGS: u16 = 8;
/// Suppresses the kernel's automatic prefix route (we install it in our own table).
const IFA_F_NOPREFIXROUTE: u32 = 0x200;

// <linux/if_link.h>
pub(crate) const IFLA_IFNAME: u16 = 3;
pub(crate) const IFLA_MASTER: u16 = 10;
pub(crate) const IFLA_TXQLEN: u16 = 13;
pub(crate) const IFLA_OPERSTATE: u16 = 16;
pub(crate) const IFLA_LINKINFO: u16 = 18;
pub(crate) const IFLA_INFO_KIND: u16 = 1;
pub(crate) const IFLA_AF_SPEC: u16 = 26;
pub(crate) const IFLA_INET6_ADDR_GEN_MODE: u16 = 8;
/// `IN6_ADDR_GEN_MODE_NONE`: disables automatic IPv6 link-local generation.
pub(crate) const IN6_ADDR_GEN_MODE_NONE: u8 = 1;

// Multicast groups (`RTMGRP_*`, <linux/rtnetlink.h>).
pub(crate) const RTMGRP_LINK: u32 = 0x1;
pub(crate) const RTMGRP_IPV4_IFADDR: u32 = 0x10;
pub(crate) const RTMGRP_IPV6_IFADDR: u32 = 0x100;
pub(crate) const RTMGRP_IPV4_ROUTE: u32 = 0x40;
pub(crate) const RTMGRP_IPV6_ROUTE: u32 = 0x400;
pub(crate) const RTMGRP_IPV4_RULE: u32 = 0x80;
/// `RTNLGRP_IPV6_RULE` (19) lacks an `RTMGRP_*` constant; bit 18 of the legacy group mask.
pub(crate) const RTMGRP_IPV6_RULE: u32 = 1 << 18;

const NLA_TYPE_MASK: u16 = !(0x8000 | 0x4000);
const RECV_BUF: usize = 64 * 1024;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn family_of(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    }
}

fn ip_bytes(ip: &IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

pub(crate) struct MsgBuilder {
    buf: Vec<u8>,
}

impl MsgBuilder {
    pub fn new(ty: u16, flags: u16) -> MsgBuilder {
        let mut buf = vec![0u8; NLMSG_HDRLEN];
        buf[4..6].copy_from_slice(&ty.to_ne_bytes());
        buf[6..8].copy_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
        MsgBuilder { buf }
    }

    pub fn raw(&mut self, data: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(data);
        self.buf.resize(align4(self.buf.len()), 0);
        self
    }

    pub fn attr(&mut self, ty: u16, data: &[u8]) -> &mut Self {
        let len = 4 + data.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.buf.resize(align4(self.buf.len()), 0);
        self
    }

    pub fn attr_u32(&mut self, ty: u16, v: u32) -> &mut Self {
        self.attr(ty, &v.to_ne_bytes())
    }

    pub fn begin_nest(&mut self, ty: u16) -> usize {
        let pos = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        pos
    }

    pub fn end_nest(&mut self, pos: usize) -> &mut Self {
        let len = (self.buf.len() - pos) as u16;
        self.buf[pos..pos + 2].copy_from_slice(&len.to_ne_bytes());
        self
    }

    pub fn finish(&mut self, seq: u32) -> &[u8] {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        &self.buf
    }
}

pub(crate) struct NlMsg<'a> {
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    pub payload: &'a [u8],
}

/// Iterates netlink messages in a datagram, stopping on the first malformed header.
pub(crate) fn messages(mut buf: &[u8]) -> impl Iterator<Item = NlMsg<'_>> {
    std::iter::from_fn(move || {
        if buf.len() < NLMSG_HDRLEN {
            return None;
        }
        let len = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        if len < NLMSG_HDRLEN || len > buf.len() {
            return None;
        }
        let msg = NlMsg {
            ty: u16::from_ne_bytes(buf[4..6].try_into().unwrap()),
            flags: u16::from_ne_bytes(buf[6..8].try_into().unwrap()),
            seq: u32::from_ne_bytes(buf[8..12].try_into().unwrap()),
            payload: &buf[NLMSG_HDRLEN..len],
        };
        buf = &buf[align4(len).min(buf.len())..];
        Some(msg)
    })
}

/// Iterates `(type, payload)` attributes in `buf` with nested/byte-order flags masked off.
pub(crate) fn attrs(mut buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if buf.len() < 4 {
            return None;
        }
        let len = u16::from_ne_bytes(buf[0..2].try_into().unwrap()) as usize;
        if len < 4 || len > buf.len() {
            return None;
        }
        let ty = u16::from_ne_bytes(buf[2..4].try_into().unwrap()) & NLA_TYPE_MASK;
        let payload = &buf[4..len];
        buf = &buf[align4(len).min(buf.len())..];
        Some((ty, payload))
    })
}

pub(crate) fn parse_ip(family: u8, b: &[u8]) -> Option<IpAddr> {
    match (family as i32, b.len()) {
        (libc::AF_INET, 4) => Some(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
        (libc::AF_INET6, 16) => Some(IpAddr::from(<[u8; 16]>::try_from(b).ok()?)),
        _ => None,
    }
}

/// `NETLINK_ROUTE` socket. Left unbound so the kernel autobinds on first send,
/// which Android's sandbox permits.
pub(crate) struct Netlink {
    fd: OwnedFd,
    seq: u32,
    buf: Vec<u8>,
}

impl Netlink {
    pub fn new() -> io::Result<Netlink> {
        let fd = cvt(unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        })?;
        Ok(Netlink {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            seq: 0,
            buf: vec![0; RECV_BUF],
        })
    }

    fn send(&mut self, msg: &mut MsgBuilder) -> io::Result<u32> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let data = msg.finish(seq);
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        crate::linux::sys::retry_eintr(|| {
            cvt(unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    data.as_ptr().cast(),
                    data.len(),
                    0,
                    (&sa as *const libc::sockaddr_nl).cast(),
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            })
        })?;
        Ok(seq)
    }

    fn recv(&mut self) -> io::Result<usize> {
        let fd = self.fd.as_raw_fd();
        let buf = &mut self.buf;
        crate::linux::sys::retry_eintr(|| {
            cvt(unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) })
                .map(|n| n as usize)
        })
    }

    /// Sends a request with `NLM_F_ACK` and waits for the kernel's ACK/error.
    pub fn request(&mut self, msg: &mut MsgBuilder) -> io::Result<()> {
        let seq = self.send(msg)?;
        loop {
            let n = self.recv()?;
            for m in messages(&self.buf[..n]) {
                if m.seq != seq {
                    continue;
                }
                if m.ty == NLMSG_ERROR {
                    return ack_result(m.payload);
                }
            }
        }
    }

    /// Runs a dump request, passing each reply message to `f`. Returns `true`
    /// if `NLM_F_DUMP_INTR` was set (results may be incomplete).
    pub fn dump(
        &mut self,
        msg: &mut MsgBuilder,
        mut f: impl FnMut(&NlMsg<'_>),
    ) -> io::Result<bool> {
        let seq = self.send(msg)?;
        let mut interrupted = false;
        loop {
            let n = self.recv()?;
            for m in messages(&self.buf[..n]) {
                if m.seq != seq {
                    continue;
                }
                if m.flags & NLM_F_DUMP_INTR != 0 {
                    interrupted = true;
                }
                match m.ty {
                    NLMSG_DONE => return Ok(interrupted),
                    NLMSG_ERROR => {
                        ack_result(m.payload)?;
                        return Ok(interrupted);
                    }
                    _ => f(&m),
                }
            }
        }
    }
}

/// Non-blocking `NETLINK_ROUTE` socket bound to multicast `groups` (`RTMGRP_*`).
pub(crate) struct Subscription {
    fd: OwnedFd,
    buf: parking_lot::Mutex<Vec<u8>>,
}

impl Subscription {
    pub fn new(groups: u32) -> io::Result<Subscription> {
        let fd = cvt(unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        })?;
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        sa.nl_groups = groups;
        cvt(unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&sa as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        })?;
        Ok(Subscription {
            fd,
            buf: parking_lot::Mutex::new(vec![0; RECV_BUF]),
        })
    }

    /// Drains queued datagrams without blocking and returns whether any message
    /// matched `types`. Treats `ENOBUFS` (dropped notifications) as a match.
    pub fn drain(&self, types: &[u16]) -> io::Result<bool> {
        self.drain_matching(|m| types.contains(&m.ty))
    }

    pub fn drain_matching(&self, mut matches: impl FnMut(&NlMsg<'_>) -> bool) -> io::Result<bool> {
        let fd = self.fd.as_raw_fd();
        let mut buf = self.buf.lock();
        let mut hit = false;
        loop {
            let r = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if r >= 0 {
                for m in messages(&buf[..r as usize]) {
                    hit |= matches(&m);
                }
                continue;
            }
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EAGAIN) => return Ok(hit),
                Some(libc::EINTR) => {}
                Some(libc::ENOBUFS) => hit = true,
                _ => return Err(e),
            }
        }
    }

    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

fn ack_result(payload: &[u8]) -> io::Result<()> {
    let Some(code) = payload.get(0..4) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short netlink error message",
        ));
    };
    let code = i32::from_ne_bytes(code.try_into().unwrap());
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(-code))
    }
}

fn ifaddrmsg(family: u8, prefixlen: u8, index: u32) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[0] = family;
    h[1] = prefixlen;
    // flags, scope: 0 (no flags, RT_SCOPE_UNIVERSE).
    h[4..8].copy_from_slice(&index.to_ne_bytes());
    h
}

/// Builds `RTM_NEWADDR`/`RTM_DELADDR` for `addr` on `index`.
///
/// Sets `IFA_BROADCAST` for IPv4 prefixes shorter than /31 and
/// `IFA_F_NOPREFIXROUTE` on adds so the prefix route goes into our own table.
/// `IFA_F_NODAD` is unnecessary because TUN devices have `IFF_NOARP`.
pub(crate) fn addr_msg(ty: u16, flags: u16, index: u32, addr: IpNet) -> MsgBuilder {
    let ip = addr.addr();
    let mut m = MsgBuilder::new(ty, flags);
    m.raw(&ifaddrmsg(family_of(ip), addr.prefix_len(), index));
    let b = ip_bytes(&ip);
    m.attr(IFA_LOCAL, &b);
    m.attr(IFA_ADDRESS, &b);
    if let IpNet::V4(n) = addr
        && n.prefix_len() < 31
    {
        m.attr(IFA_BROADCAST, &n.broadcast().octets());
    }
    if ty == RTM_NEWADDR {
        m.attr_u32(IFA_FLAGS, IFA_F_NOPREFIXROUTE);
    }
    m
}

/// Subset of rtnetlink route attributes used by clawbula.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KernelRoute {
    pub dst: IpNet,
    /// 0 omits `RTA_OIF` (e.g., throw routes).
    pub oif: u32,
    pub mtu: u32,
    pub advmss: u32,
    pub scope: u8,
    pub prefsrc: Option<IpAddr>,
    /// 0 uses the message default (`RTPROT_BOOT` on replace).
    pub protocol: u8,
    /// 0 uses the message default (`RTN_UNICAST` on replace).
    pub rtype: u8,
    /// 0 selects the main table.
    pub table: u32,
    /// 0 omits `RTA_PRIORITY`.
    pub priority: u32,
}

/// Builds `RTM_NEWROUTE` (create/replace) or `RTM_DELROUTE` for `r`.
pub(crate) fn route_msg(r: &KernelRoute, replace: bool) -> MsgBuilder {
    let (ty, flags) = if replace {
        (RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK)
    } else {
        (RTM_DELROUTE, NLM_F_ACK)
    };
    let dst = r.dst.trunc();
    let mut m = MsgBuilder::new(ty, flags);
    let (mut protocol, mut rtype) = if replace {
        (RTPROT_BOOT, RTN_UNICAST)
    } else {
        (0, 0)
    };
    if r.protocol > 0 {
        protocol = r.protocol;
    }
    if r.rtype > 0 {
        rtype = r.rtype;
    }
    let table = if r.table > 0 { r.table } else { RT_TABLE_MAIN };
    let rtmsg = [
        family_of(dst.addr()),
        dst.prefix_len(),
        0, // src_len
        0, // tos
        u8::try_from(table).unwrap_or(RT_TABLE_COMPAT),
        protocol,
        r.scope,
        rtype,
        0,
        0,
        0,
        0, // flags
    ];
    m.raw(&rtmsg);
    if table != RT_TABLE_MAIN {
        m.attr_u32(RTA_TABLE, table);
    }
    m.attr(RTA_DST, &ip_bytes(&dst.addr()));
    if let Some(src) = r.prefsrc {
        m.attr(RTA_PREFSRC, &ip_bytes(&src));
    }
    if r.priority > 0 {
        m.attr_u32(RTA_PRIORITY, r.priority);
    }
    if r.mtu > 0 || r.advmss > 0 {
        let nest = m.begin_nest(RTA_METRICS);
        if r.mtu > 0 {
            m.attr_u32(RTAX_MTU, r.mtu);
        }
        if r.advmss > 0 {
            m.attr_u32(RTAX_ADVMSS, r.advmss);
        }
        m.end_nest(nest);
    }
    if r.oif > 0 {
        m.attr_u32(RTA_OIF, r.oif);
    }
    m
}

/// Policy routing rule (`[not] fwmark <mark> lookup <table>` at `priority`,
/// or unconditional when `fwmark` is `None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KernelRule {
    pub family: u8,
    pub priority: u32,
    pub table: u32,
    /// Matched with an all-ones mask.
    pub fwmark: Option<u32>,
    /// Negates the `fwmark` match (`not fwmark`).
    pub invert: bool,
    /// Set when a parsed rule has selectors we never configure (non-full
    /// fwmask, src/dst/tos, interface, uid, etc.), marking it as foreign.
    pub other: bool,
}

/// Builds `RTM_NEWRULE` (exclusive create) or `RTM_DELRULE` for `r`.
pub(crate) fn rule_msg(r: &KernelRule, add: bool) -> MsgBuilder {
    let (ty, flags) = if add {
        (RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK)
    } else {
        (RTM_DELRULE, NLM_F_ACK)
    };
    let mut m = MsgBuilder::new(ty, flags);
    // struct fib_rule_hdr: family, dst_len, src_len, tos, table, res1, res2, action, flags (u32).
    let mut hdr = [0u8; 12];
    hdr[0] = r.family;
    hdr[4] = u8::try_from(r.table).unwrap_or(0);
    hdr[7] = FR_ACT_TO_TBL;
    if r.invert {
        hdr[8..12].copy_from_slice(&FIB_RULE_INVERT.to_ne_bytes());
    }
    m.raw(&hdr);
    m.attr_u32(FRA_PRIORITY, r.priority);
    m.attr_u32(FRA_TABLE, r.table);
    if let Some(mark) = r.fwmark {
        m.attr_u32(FRA_FWMARK, mark);
        m.attr_u32(FRA_FWMASK, u32::MAX);
    }
    m
}

/// Parses an `RTM_NEWRULE` message; returns `None` for non-table-lookup actions.
pub(crate) fn parse_rule_msg(msg: &NlMsg<'_>) -> Option<KernelRule> {
    let p = msg.payload;
    if msg.ty != RTM_NEWRULE || p.len() < 12 || p[7] != FR_ACT_TO_TBL {
        return None;
    }
    let flags = u32::from_ne_bytes(p[8..12].try_into().unwrap());
    let mut r = KernelRule {
        family: p[0],
        priority: 0,
        table: p[4] as u32,
        fwmark: None,
        invert: flags & FIB_RULE_INVERT != 0,
        // dst_len, src_len, tos.
        other: p[1] != 0 || p[2] != 0 || p[3] != 0,
    };
    let mut mask = None;
    for (ty, data) in attrs(&p[12..]) {
        let v = <[u8; 4]>::try_from(data).map(u32::from_ne_bytes).ok();
        match (ty, v) {
            (FRA_PRIORITY, Some(v)) => r.priority = v,
            (FRA_TABLE, Some(v)) => r.table = v,
            (FRA_FWMARK, Some(v)) => r.fwmark = Some(v),
            (FRA_FWMASK, Some(v)) => mask = Some(v),
            (FRA_PROTOCOL, _) => {}
            // FRA_SUPPRESS_IFGROUP, FRA_SUPPRESS_PREFIXLEN: -1 is unset.
            (13 | 14, Some(u32::MAX)) => {}
            _ => r.other = true,
        }
    }
    let full_mask = match r.fwmark {
        Some(_) => mask == Some(u32::MAX),
        None => mask.unwrap_or(0) == 0,
    };
    r.other |= !full_mask;
    Some(r)
}

/// Parsed route from a dump or notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RouteEntry {
    pub dst: IpNet,
    pub table: u32,
    pub rtype: u8,
    /// 0 if `RTA_OIF` is absent (e.g., multipath, throw, unreachable).
    pub oif: u32,
    pub priority: u32,
    /// `rtm_protocol` ([`RTPROT_CLAWBULA`] for clawbula-owned routes).
    pub protocol: u8,
    /// `rtm_scope` (IPv6 reports [`RT_SCOPE_UNIVERSE`] for all routes).
    pub scope: u8,
    /// `RTAX_MTU` from `RTA_METRICS`; 0 if unset.
    pub mtu: u32,
    /// `RTAX_ADVMSS` from `RTA_METRICS`; 0 if unset.
    pub advmss: u32,
}

pub(crate) fn link_msg_index(msg: &NlMsg<'_>) -> Option<u32> {
    let p = msg.payload;
    if !matches!(msg.ty, RTM_NEWLINK | RTM_DELLINK) || p.len() < 8 {
        return None;
    }
    Some(u32::from_ne_bytes(p[4..8].try_into().unwrap()))
}

pub(crate) fn addr_msg_index(msg: &NlMsg<'_>) -> Option<u32> {
    let p = msg.payload;
    if !matches!(msg.ty, RTM_NEWADDR | RTM_DELADDR) || p.len() < 8 {
        return None;
    }
    Some(u32::from_ne_bytes(p[4..8].try_into().unwrap()))
}

/// Parses `RTM_NEWROUTE`/`RTM_DELROUTE`, skipping source-routed entries (`src_len > 0`).
pub(crate) fn parse_route_msg(msg: &NlMsg<'_>) -> Option<RouteEntry> {
    let p = msg.payload;
    if !matches!(msg.ty, RTM_NEWROUTE | RTM_DELROUTE) || p.len() < 12 || p[2] != 0 {
        return None;
    }
    let (family, dst_len) = (p[0], p[1]);
    let mut r = RouteEntry {
        dst: match family as i32 {
            libc::AF_INET => IpNet::new(IpAddr::from([0u8; 4]), dst_len).ok()?,
            libc::AF_INET6 => IpNet::new(IpAddr::from([0u8; 16]), dst_len).ok()?,
            _ => return None,
        },
        table: p[4] as u32,
        rtype: p[7],
        oif: 0,
        priority: 0,
        protocol: p[5],
        scope: p[6],
        mtu: 0,
        advmss: 0,
    };
    for (ty, data) in attrs(&p[12..]) {
        match ty {
            RTA_DST => r.dst = IpNet::new(parse_ip(family, data)?, dst_len).ok()?,
            RTA_METRICS => {
                for (m, v) in attrs(data) {
                    let Ok(v) = <[u8; 4]>::try_from(v).map(u32::from_ne_bytes) else {
                        continue;
                    };
                    match m {
                        RTAX_MTU => r.mtu = v,
                        RTAX_ADVMSS => r.advmss = v,
                        _ => {}
                    }
                }
            }
            RTA_TABLE | RTA_OIF | RTA_PRIORITY if data.len() == 4 => {
                let v = u32::from_ne_bytes(data.try_into().unwrap());
                match ty {
                    RTA_TABLE => r.table = v,
                    RTA_OIF => r.oif = v,
                    _ => r.priority = v,
                }
            }
            _ => {}
        }
    }
    Some(r)
}

/// Builds `RTM_SETLINK` to set `IFLA_INET6_ADDR_GEN_MODE` under `IFLA_AF_SPEC/AF_INET6`.
pub(crate) fn addr_gen_mode_msg(index: u32, mode: u8) -> MsgBuilder {
    let mut m = MsgBuilder::new(RTM_SETLINK, NLM_F_ACK);
    let mut ifi = [0u8; 16];
    ifi[4..8].copy_from_slice(&(index as i32).to_ne_bytes());
    m.raw(&ifi);
    let spec = m.begin_nest(IFLA_AF_SPEC);
    let inet6 = m.begin_nest(libc::AF_INET6 as u16);
    m.attr(IFLA_INET6_ADDR_GEN_MODE, &[mode]);
    m.end_nest(inet6);
    m.end_nest(spec);
    m
}

/// Builds `RTM_SETLINK` to set `IFLA_TXQLEN`.
pub(crate) fn txqlen_msg(index: u32, qlen: u32) -> MsgBuilder {
    let mut m = MsgBuilder::new(RTM_SETLINK, NLM_F_ACK);
    let mut ifi = [0u8; 16];
    ifi[4..8].copy_from_slice(&(index as i32).to_ne_bytes());
    m.raw(&ifi);
    m.attr_u32(IFLA_TXQLEN, qlen);
    m
}

impl Netlink {
    pub fn set_txqlen(&mut self, index: u32, qlen: u32) -> io::Result<()> {
        self.request(&mut txqlen_msg(index, qlen))
    }

    pub fn addr_replace(&mut self, index: u32, addr: IpNet) -> io::Result<()> {
        self.request(&mut addr_msg(
            RTM_NEWADDR,
            NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK,
            index,
            addr,
        ))
    }

    pub fn addr_del(&mut self, index: u32, addr: IpNet) -> io::Result<()> {
        self.request(&mut addr_msg(RTM_DELADDR, NLM_F_ACK, index, addr))
    }

    /// Lists addresses on `index` (all families). The bool indicates `NLM_F_DUMP_INTR`.
    pub fn addr_list(&mut self, index: u32) -> io::Result<(Vec<IpNet>, bool)> {
        let mut m = MsgBuilder::new(RTM_GETADDR, NLM_F_DUMP);
        m.raw(&ifaddrmsg(libc::AF_UNSPEC as u8, 0, 0));
        let mut out = Vec::new();
        let interrupted = self.dump(&mut m, |msg| {
            if let Some((idx, net)) = parse_addr_msg(msg)
                && idx == index
            {
                out.push(net);
            }
        })?;
        Ok((out, interrupted))
    }

    /// Returns interface indices for main-table default routes (`0.0.0.0/0` or
    /// `::/0`), including all multipath nexthops. `family = 0` queries both.
    pub fn default_route_ifs(&mut self, family: u8) -> io::Result<Vec<u32>> {
        let mut m = MsgBuilder::new(RTM_GETROUTE, NLM_F_DUMP);
        let mut rtmsg = [0u8; 12];
        rtmsg[0] = family;
        m.raw(&rtmsg);
        let mut out = Vec::new();
        self.dump(&mut m, |msg| {
            for i in parse_default_route_msg(msg) {
                if !out.contains(&i) {
                    out.push(i);
                }
            }
        })?;
        Ok(out)
    }

    /// Lists all links (`RTM_GETLINK`). The bool indicates `NLM_F_DUMP_INTR`.
    pub fn link_list(&mut self) -> io::Result<(Vec<Link>, bool)> {
        let mut m = MsgBuilder::new(RTM_GETLINK, NLM_F_DUMP);
        m.raw(&[0u8; 16]);
        let mut out = Vec::new();
        let interrupted = self.dump(&mut m, |msg| {
            if let Some(l) = parse_link_msg(msg) {
                out.push(l);
            }
        })?;
        Ok((out, interrupted))
    }

    pub fn route_replace(&mut self, r: &KernelRoute) -> io::Result<()> {
        self.request(&mut route_msg(r, true))
    }

    pub fn route_del(&mut self, r: &KernelRoute) -> io::Result<()> {
        self.request(&mut route_msg(r, false))
    }

    /// Lists all routes of `family` across all tables. The bool indicates `NLM_F_DUMP_INTR`.
    pub fn route_list(&mut self, family: u8) -> io::Result<(Vec<RouteEntry>, bool)> {
        let mut m = MsgBuilder::new(RTM_GETROUTE, NLM_F_DUMP);
        let mut rtmsg = [0u8; 12];
        rtmsg[0] = family;
        m.raw(&rtmsg);
        let mut out = Vec::new();
        let interrupted = self.dump(&mut m, |msg| {
            if let Some(r) = parse_route_msg(msg) {
                out.push(r);
            }
        })?;
        Ok((out, interrupted))
    }

    pub fn route_entry_del(&mut self, r: &RouteEntry) -> io::Result<()> {
        self.route_del(&KernelRoute {
            dst: r.dst,
            oif: r.oif,
            mtu: 0,
            advmss: 0,
            // RT_SCOPE_NOWHERE: any scope.
            scope: 255,
            prefsrc: None,
            protocol: r.protocol,
            rtype: r.rtype,
            table: r.table,
            priority: r.priority,
        })
    }

    pub fn rule_add(&mut self, r: &KernelRule) -> io::Result<()> {
        self.request(&mut rule_msg(r, true))
    }

    pub fn rule_del(&mut self, r: &KernelRule) -> io::Result<()> {
        self.request(&mut rule_msg(r, false))
    }

    /// Lists all table-lookup rules of `family`.
    pub fn rule_list(&mut self, family: u8) -> io::Result<Vec<KernelRule>> {
        let mut m = MsgBuilder::new(RTM_GETRULE, NLM_F_DUMP);
        let mut hdr = [0u8; 12];
        hdr[0] = family;
        m.raw(&hdr);
        let mut out = Vec::new();
        self.dump(&mut m, |msg| {
            if let Some(r) = parse_rule_msg(msg) {
                out.push(r);
            }
        })?;
        Ok(out)
    }

    pub fn set_addr_gen_mode(&mut self, index: u32, mode: u8) -> io::Result<()> {
        self.request(&mut addr_gen_mode_msg(index, mode))
    }
}

/// Returns output interface indices for a unicast main-table default route
/// (`RTA_OIF` or all `RTA_MULTIPATH` nexthops), or empty otherwise.
pub(crate) fn parse_default_route_msg(msg: &NlMsg<'_>) -> Vec<u32> {
    let p = msg.payload;
    if msg.ty != RTM_NEWROUTE || p.len() < 12 || p[1] != 0 || p[7] != RTN_UNICAST {
        return Vec::new();
    }
    let mut table = p[4] as u32;
    let mut ifs = Vec::new();
    for (ty, data) in attrs(&p[12..]) {
        match ty {
            RTA_TABLE if data.len() == 4 => table = u32::from_ne_bytes(data.try_into().unwrap()),
            RTA_OIF if data.len() == 4 => ifs.push(u32::from_ne_bytes(data.try_into().unwrap())),
            RTA_MULTIPATH => {
                // struct rtnexthop { len: u16, flags: u8, hops: u8, ifindex: i32 }, attrs.
                let mut nh = data;
                while nh.len() >= 8 {
                    let len = u16::from_ne_bytes(nh[0..2].try_into().unwrap()) as usize;
                    if len < 8 || len > nh.len() {
                        break;
                    }
                    ifs.push(u32::from_ne_bytes(nh[4..8].try_into().unwrap()));
                    nh = &nh[align4(len).min(nh.len())..];
                }
            }
            _ => {}
        }
    }
    if table != RT_TABLE_MAIN {
        ifs.clear();
    }
    ifs.retain(|&i| i != 0);
    ifs
}

pub(crate) fn parse_link_msg(msg: &NlMsg<'_>) -> Option<Link> {
    if msg.ty != RTM_NEWLINK || msg.payload.len() < 16 {
        return None;
    }
    let p = msg.payload;
    let mut l = Link {
        index: u32::from_ne_bytes(p[4..8].try_into().unwrap()),
        flags: u32::from_ne_bytes(p[8..12].try_into().unwrap()),
        ..Link::default()
    };
    let cstr = |b: &[u8]| {
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).into_owned()
    };
    for (ty, data) in attrs(&p[16..]) {
        match ty {
            IFLA_IFNAME => l.name = cstr(data),
            IFLA_MASTER if data.len() == 4 => {
                l.master = u32::from_ne_bytes(data.try_into().unwrap())
            }
            IFLA_OPERSTATE if !data.is_empty() => l.operstate = data[0],
            IFLA_LINKINFO => {
                for (ty, data) in attrs(data) {
                    if ty == IFLA_INFO_KIND {
                        l.kind = cstr(data);
                    }
                }
            }
            _ => {}
        }
    }
    Some(l)
}

/// Parses `RTM_NEWADDR` into `(ifindex, addr/prefix)`, preferring `IFA_LOCAL`
/// over `IFA_ADDRESS` (which holds the peer address on point-to-point links).
pub(crate) fn parse_addr_msg(msg: &NlMsg<'_>) -> Option<(u32, IpNet)> {
    if msg.ty != RTM_NEWADDR || msg.payload.len() < 8 {
        return None;
    }
    let family = msg.payload[0];
    let prefix = msg.payload[1];
    let index = u32::from_ne_bytes(msg.payload[4..8].try_into().unwrap());
    let mut local = None;
    let mut address = None;
    for (ty, data) in attrs(&msg.payload[8..]) {
        match ty {
            IFA_LOCAL => local = parse_ip(family, data),
            IFA_ADDRESS => address = parse_ip(family, data),
            _ => {}
        }
    }
    let ip = local.or(address)?;
    IpNet::new(ip, prefix).ok().map(|n| (index, n))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_attrs(payload: &[u8]) -> Vec<(u16, Vec<u8>)> {
        attrs(payload).map(|(t, d)| (t, d.to_vec())).collect()
    }

    #[test]
    fn addr_msg_v4_layout() {
        let mut m = addr_msg(RTM_NEWADDR, NLM_F_ACK, 7, "10.1.2.3/24".parse().unwrap());
        let data = m.finish(9).to_vec();
        let msg = messages(&data).next().unwrap();
        assert_eq!(msg.ty, RTM_NEWADDR);
        assert_eq!(msg.seq, 9);
        assert_eq!(msg.flags, NLM_F_ACK | NLM_F_REQUEST);
        assert_eq!(&msg.payload[..4], &[libc::AF_INET as u8, 24, 0, 0]);
        assert_eq!(u32::from_ne_bytes(msg.payload[4..8].try_into().unwrap()), 7);
        let a = collect_attrs(&msg.payload[8..]);
        assert_eq!(
            a,
            vec![
                (IFA_LOCAL, vec![10, 1, 2, 3]),
                (IFA_ADDRESS, vec![10, 1, 2, 3]),
                (IFA_BROADCAST, vec![10, 1, 2, 255]),
                (IFA_FLAGS, IFA_F_NOPREFIXROUTE.to_ne_bytes().to_vec()),
            ]
        );
        let mut m = addr_msg(RTM_DELADDR, NLM_F_ACK, 7, "10.1.2.3/24".parse().unwrap());
        let data = m.finish(9).to_vec();
        let msg = messages(&data).next().unwrap();
        assert_eq!(collect_attrs(&msg.payload[8..]).len(), 3);
    }

    #[test]
    fn addr_msg_no_broadcast_for_31_and_v6() {
        let mut m = addr_msg(RTM_NEWADDR, 0, 1, "10.0.0.0/31".parse().unwrap());
        let data = m.finish(1).to_vec();
        let msg = messages(&data).next().unwrap();
        assert_eq!(collect_attrs(&msg.payload[8..]).len(), 3);

        let mut m = addr_msg(RTM_NEWADDR, 0, 1, "fd00::1/64".parse().unwrap());
        let data = m.finish(1).to_vec();
        let msg = messages(&data).next().unwrap();
        assert_eq!(msg.payload[0], libc::AF_INET6 as u8);
        let a = collect_attrs(&msg.payload[8..]);
        assert_eq!(a.len(), 3);
        assert_eq!(a[0].1.len(), 16);
        let mut fake = msg.payload.to_vec();
        fake.truncate(msg.payload.len());
        let parsed = parse_addr_msg(&NlMsg {
            ty: RTM_NEWADDR,
            flags: 0,
            seq: 0,
            payload: &fake,
        });
        assert_eq!(parsed, Some((1, "fd00::1/64".parse().unwrap())));
    }

    #[test]
    fn route_msg_layout() {
        let r = KernelRoute {
            dst: "10.1.2.3/16".parse().unwrap(),
            oif: 5,
            mtu: 1300,
            advmss: 1260,
            scope: RT_SCOPE_LINK,
            prefsrc: Some("10.1.2.3".parse().unwrap()),
            protocol: RTPROT_KERNEL,
            rtype: RTN_UNICAST,
            table: RT_TABLE_MAIN,
            priority: 0,
        };
        let mut m = route_msg(&r, true);
        let data = m.finish(1).to_vec();
        let msg = messages(&data).next().unwrap();
        assert_eq!(msg.ty, RTM_NEWROUTE);
        assert_eq!(
            msg.flags,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK
        );
        assert_eq!(
            &msg.payload[..8],
            &[
                libc::AF_INET as u8,
                16,
                0,
                0,
                RT_TABLE_MAIN as u8,
                RTPROT_KERNEL,
                RT_SCOPE_LINK,
                RTN_UNICAST
            ]
        );
        let a = collect_attrs(&msg.payload[12..]);
        assert_eq!(a[0], (RTA_DST, vec![10, 1, 0, 0]));
        assert_eq!(a[1], (RTA_PREFSRC, vec![10, 1, 2, 3]));
        assert_eq!(a[2].0, RTA_METRICS);
        let metrics = collect_attrs(&a[2].1);
        assert_eq!(
            metrics,
            vec![
                (RTAX_MTU, 1300u32.to_ne_bytes().to_vec()),
                (RTAX_ADVMSS, 1260u32.to_ne_bytes().to_vec())
            ]
        );
        assert_eq!(a[3], (RTA_OIF, 5u32.to_ne_bytes().to_vec()));

        // Deletes keep the route's scope but leave protocol/type unset.
        let r = KernelRoute {
            protocol: 0,
            rtype: 0,
            prefsrc: None,
            mtu: 0,
            advmss: 0,
            priority: 100,
            ..r
        };
        let mut m = route_msg(&r, false);
        let data = m.finish(1).to_vec();
        let msg = messages(&data).next().unwrap();
        assert_eq!(msg.ty, RTM_DELROUTE);
        assert_eq!(
            &msg.payload[4..8],
            &[RT_TABLE_MAIN as u8, 0, RT_SCOPE_LINK, 0]
        );
        let a = collect_attrs(&msg.payload[12..]);
        assert_eq!(
            a,
            vec![
                (RTA_DST, vec![10, 1, 0, 0]),
                (RTA_PRIORITY, 100u32.to_ne_bytes().to_vec()),
                (RTA_OIF, 5u32.to_ne_bytes().to_vec()),
            ]
        );
    }

    #[test]
    fn route_msg_other_table_and_throw() {
        let r = KernelRoute {
            dst: "192.168.1.0/24".parse().unwrap(),
            oif: 0,
            mtu: 0,
            advmss: 0,
            scope: 0,
            prefsrc: None,
            protocol: RTPROT_STATIC,
            rtype: RTN_THROW,
            table: 42420,
            priority: 0,
        };
        let mut m = route_msg(&r, true);
        let data = m.finish(1).to_vec();
        let msg = messages(&data).next().unwrap();
        // A table above 255 goes in RTA_TABLE, rtm_table says "compat".
        assert_eq!(msg.payload[4], RT_TABLE_COMPAT);
        assert_eq!(msg.payload[7], RTN_THROW);
        let a = collect_attrs(&msg.payload[12..]);
        assert_eq!(
            a,
            vec![
                (RTA_TABLE, 42420u32.to_ne_bytes().to_vec()),
                (RTA_DST, vec![192, 168, 1, 0]),
            ]
        );
        assert_eq!(
            parse_route_msg(&msg),
            Some(RouteEntry {
                dst: r.dst,
                table: 42420,
                rtype: RTN_THROW,
                oif: 0,
                priority: 0,
                protocol: r.protocol,
                scope: r.scope,
                mtu: r.mtu,
                advmss: r.advmss,
            })
        );
        // A default route has no RTA_DST; a small table id fits rtm_table.
        let d = KernelRoute {
            dst: "::/0".parse().unwrap(),
            oif: 3,
            rtype: RTN_UNICAST,
            table: 100,
            priority: 1024,
            ..r
        };
        let mut m = route_msg(&d, true);
        let data = m.finish(1).to_vec();
        let mut msg = messages(&data).next().unwrap();
        let mut payload = msg.payload.to_vec();
        payload.truncate(12);
        for (ty, v) in collect_attrs(&msg.payload[12..]) {
            if ty != RTA_DST {
                payload.extend_from_slice(&((4 + v.len()) as u16).to_ne_bytes());
                payload.extend_from_slice(&ty.to_ne_bytes());
                payload.extend_from_slice(&v);
            }
        }
        msg.payload = &payload;
        assert_eq!(msg.payload[4], 100);
        assert_eq!(
            parse_route_msg(&msg),
            Some(RouteEntry {
                dst: d.dst,
                table: 100,
                rtype: RTN_UNICAST,
                oif: 3,
                priority: 1024,
                protocol: d.protocol,
                scope: d.scope,
                mtu: d.mtu,
                advmss: d.advmss,
            })
        );
    }

    #[test]
    fn rule_msg_layout_and_parse() {
        let r = KernelRule {
            family: libc::AF_INET6 as u8,
            priority: 32421,
            table: 42420,
            fwmark: Some(42420),
            invert: true,
            other: false,
        };
        let mut m = rule_msg(&r, true);
        let data = m.finish(1).to_vec();
        let msg = messages(&data).next().unwrap();
        assert_eq!(msg.ty, RTM_NEWRULE);
        assert_eq!(
            msg.flags,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK
        );
        assert_eq!(
            &msg.payload[..8],
            &[libc::AF_INET6 as u8, 0, 0, 0, 0, 0, 0, FR_ACT_TO_TBL]
        );
        assert_eq!(
            u32::from_ne_bytes(msg.payload[8..12].try_into().unwrap()),
            FIB_RULE_INVERT
        );
        assert_eq!(
            collect_attrs(&msg.payload[12..]),
            vec![
                (FRA_PRIORITY, 32421u32.to_ne_bytes().to_vec()),
                (FRA_TABLE, 42420u32.to_ne_bytes().to_vec()),
                (FRA_FWMARK, 42420u32.to_ne_bytes().to_vec()),
                (FRA_FWMASK, u32::MAX.to_ne_bytes().to_vec()),
            ]
        );
        assert_eq!(parse_rule_msg(&msg), Some(r));
        let main = KernelRule {
            family: libc::AF_INET as u8,
            priority: 32420,
            table: RT_TABLE_MAIN,
            fwmark: Some(7),
            invert: false,
            other: false,
        };
        let mut m = rule_msg(&main, false);
        let data = m.finish(1).to_vec();
        let msg = messages(&data).next().unwrap();
        assert_eq!(msg.ty, RTM_DELRULE);
        assert_eq!(msg.payload[4], RT_TABLE_MAIN as u8);
        let mut fake = msg.payload.to_vec();
        let parsed = parse_rule_msg(&NlMsg {
            ty: RTM_NEWRULE,
            flags: 0,
            seq: 0,
            payload: &fake,
        });
        assert_eq!(parsed, Some(main));
        let parse = |p: &[u8]| {
            parse_rule_msg(&NlMsg {
                ty: RTM_NEWRULE,
                flags: 0,
                seq: 0,
                payload: p,
            })
            .unwrap()
        };
        // Someone else's rules that look alike are not equal to ours: a
        // mark with another mask, a source prefix, an input interface.
        let with = |f: &dyn Fn(&mut MsgBuilder)| {
            let mut m = rule_msg(&main, true);
            f(&mut m);
            let data = m.finish(1).to_vec();
            messages(&data).next().unwrap().payload.to_vec()
        };
        let masked = {
            let mut m = MsgBuilder::new(RTM_NEWRULE, 0);
            let mut hdr = [0u8; 12];
            hdr[0] = libc::AF_INET as u8;
            hdr[4] = RT_TABLE_MAIN as u8;
            hdr[7] = FR_ACT_TO_TBL;
            m.raw(&hdr);
            m.attr_u32(FRA_PRIORITY, 32420);
            m.attr_u32(FRA_TABLE, RT_TABLE_MAIN);
            m.attr_u32(FRA_FWMARK, 7);
            m.attr_u32(FRA_FWMASK, 0xff);
            m.finish(1).to_vec()
        };
        let masked = parse(messages(&masked).next().unwrap().payload);
        assert!(masked.other);
        assert_ne!(masked, main);
        let iif = with(&|m| {
            m.attr(3, b"eth0\0");
        });
        assert!(parse(&iif).other);
        let mut src = with(&|_| {});
        src[2] = 24;
        assert!(parse(&src).other);
        // The rule protocol is no selector.
        let proto = with(&|m| {
            m.attr(FRA_PROTOCOL, &[3]);
        });
        assert_eq!(parse(&proto), main);
        // Other actions (goto, blackhole, ...) are not lookups.
        fake[7] = 6;
        assert!(
            parse_rule_msg(&NlMsg {
                ty: RTM_NEWRULE,
                flags: 0,
                seq: 0,
                payload: &fake,
            })
            .is_none()
        );
    }

    #[test]
    fn addr_gen_mode_layout() {
        let mut m = addr_gen_mode_msg(3, IN6_ADDR_GEN_MODE_NONE);
        let data = m.finish(1).to_vec();
        let msg = messages(&data).next().unwrap();
        assert_eq!(msg.ty, RTM_SETLINK);
        let a = collect_attrs(&msg.payload[16..]);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].0, IFLA_AF_SPEC);
        let inner = collect_attrs(&a[0].1);
        assert_eq!(inner[0].0, libc::AF_INET6 as u16);
        assert_eq!(
            collect_attrs(&inner[0].1),
            vec![(IFLA_INET6_ADDR_GEN_MODE, vec![1])]
        );
    }

    #[test]
    fn parse_default_route() {
        let parse = |r: &KernelRoute| {
            let mut m = route_msg(r, true);
            let data = m.finish(1).to_vec();
            parse_default_route_msg(&messages(&data).next().unwrap())
        };
        let r = KernelRoute {
            dst: "0.0.0.0/0".parse().unwrap(),
            oif: 5,
            mtu: 0,
            advmss: 0,
            scope: 0,
            prefsrc: None,
            protocol: RTPROT_BOOT,
            rtype: RTN_UNICAST,
            table: RT_TABLE_MAIN,
            priority: 100,
        };
        assert_eq!(parse(&r), [5]);
        let v6 = KernelRoute {
            dst: "::/0".parse().unwrap(),
            ..r.clone()
        };
        assert_eq!(parse(&v6), [5]);
        // Not a default route, another table, not unicast.
        let net = KernelRoute {
            dst: "10.0.0.0/8".parse().unwrap(),
            ..r.clone()
        };
        assert!(parse(&net).is_empty());
        let other = KernelRoute {
            table: 100,
            ..r.clone()
        };
        assert!(parse(&other).is_empty());
        let unreachable = KernelRoute {
            rtype: RTN_UNREACHABLE,
            ..r.clone()
        };
        assert!(parse(&unreachable).is_empty());

        // A multipath default route: every nexthop's interface.
        let mut m = MsgBuilder::new(RTM_NEWROUTE, 0);
        m.raw(&[
            libc::AF_INET as u8,
            0,
            0,
            0,
            RT_TABLE_MAIN as u8,
            RTPROT_BOOT,
            0,
            RTN_UNICAST,
            0,
            0,
            0,
            0,
        ]);
        let mut nh = Vec::new();
        for i in [3u32, 4] {
            nh.extend_from_slice(&8u16.to_ne_bytes());
            nh.extend_from_slice(&[0, 0]);
            nh.extend_from_slice(&i.to_ne_bytes());
        }
        m.attr(RTA_MULTIPATH, &nh);
        let data = m.finish(1).to_vec();
        assert_eq!(
            parse_default_route_msg(&messages(&data).next().unwrap()),
            [3, 4]
        );
    }

    #[test]
    fn parse_link_layout() {
        let mut m = MsgBuilder::new(RTM_NEWLINK, 0);
        let mut ifi = [0u8; 16];
        ifi[4..8].copy_from_slice(&7i32.to_ne_bytes());
        ifi[8..12].copy_from_slice(&0x1_0043u32.to_ne_bytes());
        m.raw(&ifi);
        m.attr(IFLA_IFNAME, b"veth0\0");
        m.attr_u32(IFLA_MASTER, 3);
        m.attr(IFLA_OPERSTATE, &[6]);
        let info = m.begin_nest(IFLA_LINKINFO);
        m.attr(IFLA_INFO_KIND, b"veth\0");
        m.attr(2, &[1, 2, 3, 4]); // IFLA_INFO_DATA, ignored
        m.end_nest(info);
        let data = m.finish(1).to_vec();
        let msg = messages(&data).next().unwrap();
        assert_eq!(
            parse_link_msg(&msg),
            Some(Link {
                index: 7,
                name: "veth0".into(),
                flags: 0x1_0043,
                operstate: 6,
                kind: "veth".into(),
                master: 3,
                default_route: false,
            })
        );
        // No attributes: an unnamed link without kind or master.
        let mut m = MsgBuilder::new(RTM_NEWLINK, 0);
        m.raw(&[0u8; 16]);
        let data = m.finish(1).to_vec();
        let l = parse_link_msg(&messages(&data).next().unwrap()).unwrap();
        assert_eq!((l.kind.as_str(), l.master), ("", 0));
        assert!(
            parse_link_msg(&NlMsg {
                ty: RTM_NEWLINK,
                flags: 0,
                seq: 0,
                payload: &[0; 8],
            })
            .is_none()
        );
    }

    #[test]
    fn malformed_input_does_not_panic() {
        assert_eq!(messages(&[1, 2, 3]).count(), 0);
        let mut bad = vec![0u8; 20];
        bad[0..4].copy_from_slice(&1000u32.to_ne_bytes());
        assert_eq!(messages(&bad).count(), 0);
        assert_eq!(attrs(&[0xff, 0xff, 1, 0, 0]).count(), 0);
        assert_eq!(attrs(&[2, 0, 1, 0]).count(), 0);
        assert!(ack_result(&[]).is_err());
        assert!(ack_result(&0i32.to_ne_bytes()).is_ok());
        let e = ack_result(&(-libc::EEXIST).to_ne_bytes()).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EEXIST));
    }
}
