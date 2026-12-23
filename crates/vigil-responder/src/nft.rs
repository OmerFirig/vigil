// SPDX-License-Identifier: Apache-2.0
//! Vigil's own nftables table, written through `NETLINK_NETFILTER` batches
//! (no C library, no `nft` binary; DESIGN §8.4, §19).
//!
//! ```text
//! table inet vigil {
//!   set blocked_tcp { type inet_service; }
//!   set blocked_udp { type inet_service; }
//!   set blocked_v4 { type ipv4_addr; }
//!   set blocked_v6 { type ipv6_addr; }            # /64 prefixes
//!   set banned_v4 { type ipv4_addr; }
//!   set banned_v6 { type ipv6_addr; }             # /64 prefixes
//!   chain prerouting { type filter hook prerouting priority -150; policy accept;
//!     iiftype != loopback fib daddr type != unicast meta l4proto tcp tcp dport @blocked_tcp tcp flags & (syn|ack) == syn drop
//!     iiftype != loopback fib daddr type != unicast meta l4proto udp udp dport @blocked_udp ct state new drop
//!     iiftype != loopback fib daddr type != unicast meta nfproto ipv4 ct direction original ip saddr @banned_v4 drop
//!     iiftype != loopback fib daddr type != unicast meta nfproto ipv6 ct direction original ip6 saddr & ffff:ffff:ffff:ffff:: @banned_v6 drop
//!   }
//!   chain output { type filter hook output priority 0; policy accept;
//!     meta nfproto ipv4 ct direction original ip daddr @blocked_v4 drop
//!     meta nfproto ipv6 ct direction original ip6 daddr & ffff:ffff:ffff:ffff:: @blocked_v6 drop
//!   }
//! }
//! ```
//! Blocked addresses (phase 2A) drop every packet of connections this host
//! starts towards them, so an open command-and-control connection is cut
//! too; replies to connections the address opened to this host still go
//! out (a blocked CDN edge keeps serving the site; review 2D I5).
//! Banned addresses may start nothing towards this host; answers to connections
//! this host opened to them still come in. What they started before ends too,
//! except when this was the first rule of the table: conntrack only then begins
//! to look, and may take the connection's middle for its other direction (sshd
//! ends such a connection by itself after a few wrong passwords).
//! For blocked ports only new connections are dropped, so open connections and replies to the
//! host's own outgoing traffic that happen to use a blocked port are not
//! affected. TCP is matched statelessly (SYN without ACK) because
//! connections older than the first conntrack rule look "new" to conntrack.

use anyhow::{bail, Context, Result};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use vigil_proto::Proto;

pub const TABLE: &str = "vigil";
/// Port blocks run in prerouting before DNAT (priority -150 < -100): a
/// port Docker publishes through DNAT never reaches the input hook.
pub const CHAIN: &str = "prerouting";
pub const OUT_CHAIN: &str = "output";
/// Acknowledged messages that create the table: table, 2 chains, 6 sets, 6 rules.
pub const SETUP_MESSAGES: usize = 15;

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_GETTABLE: u16 = 1;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;
const NFT_MSG_NEWSET: u16 = 9;
const NFT_MSG_NEWSETELEM: u16 = 12;
const NFT_MSG_DELSETELEM: u16 = 14;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;
const NLMSG_ERROR: u16 = 2;
const NLA_F_NESTED: u16 = 0x8000;

const NFPROTO_INET: u8 = 1;
const NF_INET_PRE_ROUTING: u32 = 0;
/// mangle priority: before the NAT hooks (dstnat is -100).
const PREROUTING_PRIORITY: i32 = -150;
const NFT_FIB_RESULT_ADDRTYPE: u32 = 3;
const NFTA_FIB_F_DADDR: u32 = 1 << 1;
/// Forwarded to another host; anything else (local, broadcast,
/// multicast, anycast) is for this host.
const RTN_UNICAST: u32 = 1;
const NF_INET_LOCAL_OUT: u32 = 3;
const NFT_META_NFPROTO: u32 = 15;
const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
const NFPROTO_IPV4: u8 = 2;
const NFPROTO_IPV6: u8 = 10;
/// nft's datatype ids for `ipv4_addr` and `ipv6_addr`.
const TYPE_IPADDR: u32 = 7;
const TYPE_IP6ADDR: u32 = 8;
const NF_ACCEPT: u32 = 1;
const NF_DROP: u32 = 0;
const NFT_REG_VERDICT: u32 = 0;
const NFT_REG_1: u32 = 1;
const NFT_META_IIFTYPE: u32 = 8;
const NFT_META_L4PROTO: u32 = 16;
const ARPHRD_LOOPBACK: u16 = 772;
const NFT_CMP_EQ: u32 = 0;
const NFT_CMP_NEQ: u32 = 1;
const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;
const NFT_CT_STATE: u32 = 0;
const NFT_CT_DIRECTION: u32 = 1;
const IP_CT_DIR_ORIGINAL: u8 = 0;
/// `NF_CT_STATE_BIT(IP_CT_NEW)`.
const CT_STATE_NEW: u32 = 1 << 3;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;
/// nft's datatype id for `inet_service` (userspace display only).
const TYPE_INET_SERVICE: u32 = 13;

/// Name of the set holding blocked ports of a protocol.
pub fn set_name(proto: Proto) -> Option<&'static str> {
    match proto {
        Proto::Tcp => Some("blocked_tcp"),
        Proto::Udp => Some("blocked_udp"),
        Proto::Other(_) => None,
    }
}

fn l4(proto: Proto) -> u8 {
    match proto {
        Proto::Tcp => 6,
        Proto::Udp => 17,
        Proto::Other(p) => p as u8,
    }
}

/// Netlink attribute builder.
#[derive(Default)]
struct Attrs(Vec<u8>);

impl Attrs {
    fn raw(&mut self, ty: u16, payload: &[u8]) -> &mut Self {
        let len = 4 + payload.len();
        self.0.extend_from_slice(&(len as u16).to_ne_bytes());
        self.0.extend_from_slice(&ty.to_ne_bytes());
        self.0.extend_from_slice(payload);
        while self.0.len() % 4 != 0 {
            self.0.push(0);
        }
        self
    }
    fn str(&mut self, ty: u16, s: &str) -> &mut Self {
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        self.raw(ty, &b)
    }
    fn be32(&mut self, ty: u16, v: u32) -> &mut Self {
        self.raw(ty, &v.to_be_bytes())
    }
    fn nest(&mut self, ty: u16, inner: &Attrs) -> &mut Self {
        self.raw(ty | NLA_F_NESTED, &inner.0)
    }
}

fn attrs(f: impl FnOnce(&mut Attrs)) -> Attrs {
    let mut a = Attrs::default();
    f(&mut a);
    a
}

/// One expression: `{ name, data }`.
fn expr(name: &str, data: Attrs) -> Attrs {
    attrs(|a| {
        a.str(1, name).nest(2, &data);
    })
}

/// `NFTA_DATA_VALUE` wrapper.
fn data_value(bytes: &[u8]) -> Attrs {
    attrs(|a| {
        a.raw(1, bytes);
    })
}

struct Batch {
    buf: Vec<u8>,
    seq: u32,
}

impl Batch {
    fn new(seq: u32) -> Batch {
        let mut b = Batch { buf: Vec::new(), seq };
        b.msg(NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, 0, NFNL_SUBSYS_NFTABLES, &Attrs::default());
        b
    }

    fn msg(&mut self, ty: u16, flags: u16, family: u8, res_id: u16, a: &Attrs) {
        let len = 16 + 4 + a.0.len();
        self.buf.extend_from_slice(&(len as u32).to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&self.seq.to_ne_bytes());
        self.buf.extend_from_slice(&0u32.to_ne_bytes());
        self.buf.push(family);
        self.buf.push(0); // NFNETLINK_V0
        self.buf.extend_from_slice(&res_id.to_be_bytes());
        self.buf.extend_from_slice(&a.0);
        self.seq += 1;
    }

    fn nft(&mut self, cmd: u16, extra_flags: u16, a: &Attrs) {
        self.msg((NFNL_SUBSYS_NFTABLES << 8) | cmd, NLM_F_REQUEST | NLM_F_ACK | extra_flags, NFPROTO_INET, 0, a);
    }

    fn finish(mut self) -> Vec<u8> {
        self.msg(NFNL_MSG_BATCH_END, NLM_F_REQUEST, 0, NFNL_SUBSYS_NFTABLES, &Attrs::default());
        self.buf
    }
}

/// Not from loopback, and for this host.
fn from_outside(l: &mut Attrs) {
    // Never loopback: local clients keep working (review C2).
    l.nest(1, &expr("meta", attrs(|a| {
        a.be32(1, NFT_REG_1).be32(2, NFT_META_IIFTYPE);
    })));
    l.nest(1, &expr("cmp", attrs(|a| {
        a.be32(1, NFT_REG_1).be32(2, NFT_CMP_NEQ).nest(3, &data_value(&ARPHRD_LOOPBACK.to_ne_bytes()));
    })));
    // Packets for this host only (before DNAT rewrites them): local,
    // broadcast and multicast destinations; a router's forwarded
    // unicast traffic to other machines passes (review M5).
    l.nest(1, &expr("fib", attrs(|a| {
        a.be32(1, NFT_REG_1).be32(2, NFT_FIB_RESULT_ADDRTYPE).be32(3, NFTA_FIB_F_DADDR);
    })));
    l.nest(1, &expr("cmp", attrs(|a| {
        a.be32(1, NFT_REG_1).be32(2, NFT_CMP_NEQ).nest(3, &data_value(&RTN_UNICAST.to_ne_bytes()));
    })));
}

fn drop_rule(proto: Proto, set: &str, set_id: u32) -> Attrs {
    let exprs = attrs(|l| {
        from_outside(l);
        l.nest(1, &expr("meta", attrs(|a| {
            a.be32(1, NFT_REG_1).be32(2, NFT_META_L4PROTO);
        })));
        l.nest(1, &expr("cmp", attrs(|a| {
            a.be32(1, NFT_REG_1).be32(2, NFT_CMP_EQ).nest(3, &data_value(&[l4(proto)]));
        })));
        // Destination port: 2 bytes at offset 2 of the transport header.
        l.nest(1, &expr("payload", attrs(|a| {
            a.be32(1, NFT_REG_1).be32(2, NFT_PAYLOAD_TRANSPORT_HEADER).be32(3, 2).be32(4, 2);
        })));
        l.nest(1, &expr("lookup", attrs(|a| {
            a.str(1, set).be32(2, NFT_REG_1).be32(4, set_id);
        })));
        if proto == Proto::Tcp {
            // A connection attempt: SYN set, ACK clear (`tcp flags & (syn|ack) == syn`).
            // Stateless on purpose: connections that existed before the
            // first block are unknown to conntrack and would look "new".
            l.nest(1, &expr("payload", attrs(|a| {
                a.be32(1, NFT_REG_1).be32(2, NFT_PAYLOAD_TRANSPORT_HEADER).be32(3, 13).be32(4, 1);
            })));
            l.nest(1, &expr("bitwise", attrs(|a| {
                a.be32(1, NFT_REG_1).be32(2, NFT_REG_1).be32(3, 1).nest(4, &data_value(&[TCP_SYN | TCP_ACK])).nest(5, &data_value(&[0]));
            })));
            l.nest(1, &expr("cmp", attrs(|a| {
                a.be32(1, NFT_REG_1).be32(2, NFT_CMP_EQ).nest(3, &data_value(&[TCP_SYN]));
            })));
        } else {
            l.nest(1, &expr("ct", attrs(|a| {
                a.be32(1, NFT_REG_1).be32(2, NFT_CT_STATE);
            })));
            l.nest(1, &expr("bitwise", attrs(|a| {
                a.be32(1, NFT_REG_1)
                    .be32(2, NFT_REG_1)
                    .be32(3, 4)
                    .nest(4, &data_value(&CT_STATE_NEW.to_ne_bytes()))
                    .nest(5, &data_value(&0u32.to_ne_bytes()));
            })));
            l.nest(1, &expr("cmp", attrs(|a| {
                a.be32(1, NFT_REG_1).be32(2, NFT_CMP_NEQ).nest(3, &data_value(&0u32.to_ne_bytes()));
            })));
        }
        l.nest(1, &expr("immediate", attrs(|a| {
            let verdict = attrs(|v| {
                v.be32(1, NF_DROP);
            });
            a.be32(1, NFT_REG_VERDICT).nest(2, &attrs(|d| {
                d.nest(2, &verdict);
            }));
        })));
    });
    attrs(|a| {
        a.str(1, TABLE).str(2, CHAIN).nest(4, &exprs);
    })
}

fn drop_verdict() -> Attrs {
    expr("immediate", attrs(|a| {
        let verdict = attrs(|v| {
            v.be32(1, NF_DROP);
        });
        a.be32(1, NFT_REG_VERDICT).nest(2, &attrs(|d| {
            d.nest(2, &verdict);
        }));
    }))
}

/// `meta nfproto <v> ip[6] {s,d}addr [& /64] @set drop` in `chain`; `source`:
/// packets from banned addresses for this host.
fn addr_rule(chain: &str, v6: bool, source: bool) -> Attrs {
    let (set, id, len, off) = match (v6, source) {
        (false, true) => ("banned_v4", 5u32, 4u32, 12u32),
        (false, false) => ("blocked_v4", 3, 4, 16),
        (true, true) => ("banned_v6", 6, 16, 8),
        (true, false) => ("blocked_v6", 4, 16, 24),
    };
    let exprs = attrs(|l| {
        if source {
            from_outside(l);
        }
        l.nest(1, &expr("meta", attrs(|a| {
            a.be32(1, NFT_REG_1).be32(2, NFT_META_NFPROTO);
        })));
        l.nest(1, &expr("cmp", attrs(|a| {
            a.be32(1, NFT_REG_1).be32(2, NFT_CMP_EQ).nest(3, &data_value(&[if v6 { NFPROTO_IPV6 } else { NFPROTO_IPV4 }]));
        })));
        l.nest(1, &expr("ct", attrs(|a| {
            a.be32(1, NFT_REG_1).be32(2, NFT_CT_DIRECTION);
        })));
        l.nest(1, &expr("cmp", attrs(|a| {
            a.be32(1, NFT_REG_1).be32(2, NFT_CMP_EQ).nest(3, &data_value(&[IP_CT_DIR_ORIGINAL]));
        })));
        l.nest(1, &expr("payload", attrs(|a| {
            a.be32(1, NFT_REG_1).be32(2, NFT_PAYLOAD_NETWORK_HEADER).be32(3, off).be32(4, len);
        })));
        if v6 {
            let mut mask = [0u8; 16];
            mask[..8].fill(0xff);
            l.nest(1, &expr("bitwise", attrs(|a| {
                a.be32(1, NFT_REG_1).be32(2, NFT_REG_1).be32(3, 16).nest(4, &data_value(&mask)).nest(5, &data_value(&[0u8; 16]));
            })));
        }
        l.nest(1, &expr("lookup", attrs(|a| {
            a.str(1, set).be32(2, NFT_REG_1).be32(4, id);
        })));
        l.nest(1, &drop_verdict());
    });
    attrs(|a| {
        a.str(1, TABLE).str(2, chain).nest(4, &exprs);
    })
}

/// An address and whether it is kept from coming in (`banned`) or this host
/// from going to it (`blocked`).
pub type AddrBlock = (std::net::IpAddr, bool);

/// The set key of a blocked address: an IPv4 address, or the /64 of an IPv6 one.
pub fn addr_key((addr, source): AddrBlock) -> (&'static str, Vec<u8>) {
    match addr {
        std::net::IpAddr::V4(a) => (if source { "banned_v4" } else { "blocked_v4" }, a.octets().to_vec()),
        std::net::IpAddr::V6(a) => {
            let mut k = a.octets();
            k[8..].fill(0);
            (if source { "banned_v6" } else { "blocked_v6" }, k.to_vec())
        }
    }
}

fn add_addr_element(b: &mut Batch, addr: AddrBlock, add: bool) {
    let (name, key) = addr_key(addr);
    let elem = attrs(|e| {
        e.nest(1, &data_value(&key));
    });
    let list = attrs(|l| {
        l.nest(1, &elem);
    });
    let a = attrs(|a| {
        a.str(1, TABLE).str(2, name).nest(3, &list);
    });
    if add {
        b.nft(NFT_MSG_NEWSETELEM, NLM_F_CREATE, &a);
    } else {
        b.nft(NFT_MSG_DELSETELEM, 0, &a);
    }
}

/// Adds (`add`) or deletes a blocked address.
pub fn addr_element_batch(seq: u32, addr: AddrBlock, add: bool) -> Vec<u8> {
    let mut b = Batch::new(seq);
    add_addr_element(&mut b, addr, add);
    b.finish()
}

/// Creates the table, chain, sets and rules in one transaction.
pub fn setup_batch(seq: u32) -> Vec<u8> {
    let mut b = Batch::new(seq);
    add_setup(&mut b);
    b.finish()
}

fn add_element(b: &mut Batch, proto: Proto, port: u16, add: bool) {
    let name = set_name(proto).unwrap_or("blocked_tcp");
    let elem = attrs(|e| {
        e.nest(1, &data_value(&port.to_be_bytes()));
    });
    let list = attrs(|l| {
        l.nest(1, &elem);
    });
    let a = attrs(|a| {
        a.str(1, TABLE).str(2, name).nest(3, &list);
    });
    if add {
        b.nft(NFT_MSG_NEWSETELEM, NLM_F_CREATE, &a);
    } else {
        b.nft(NFT_MSG_DELSETELEM, 0, &a);
    }
}

/// Rebuilds the whole table with `blocked` in one transaction (after
/// someone flushed or edited it). `exists`: delete the old table first.
pub fn sync_batch(seq: u32, exists: bool, blocked: &[(Proto, u16)], addrs: &[AddrBlock]) -> Vec<u8> {
    let mut b = Batch::new(seq);
    if exists {
        b.nft(NFT_MSG_DELTABLE, 0, &attrs(|a| {
            a.str(1, TABLE);
        }));
    }
    add_setup(&mut b);
    for (proto, port) in blocked.iter().filter(|(p, _)| set_name(*p).is_some()) {
        add_element(&mut b, *proto, *port, true);
    }
    for a in addrs {
        add_addr_element(&mut b, *a, true);
    }
    b.finish()
}

fn add_setup(b: &mut Batch) {
    b.nft(NFT_MSG_NEWTABLE, NLM_F_CREATE, &attrs(|a| {
        a.str(1, TABLE);
    }));
    b.nft(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &attrs(|a| {
        let hook = attrs(|h| {
            h.be32(1, NF_INET_PRE_ROUTING).be32(2, PREROUTING_PRIORITY as u32);
        });
        a.str(1, TABLE).str(3, CHAIN).nest(4, &hook).be32(5, NF_ACCEPT).str(7, "filter");
    }));
    b.nft(NFT_MSG_NEWCHAIN, NLM_F_CREATE, &attrs(|a| {
        let hook = attrs(|h| {
            h.be32(1, NF_INET_LOCAL_OUT).be32(2, 0);
        });
        a.str(1, TABLE).str(3, OUT_CHAIN).nest(4, &hook).be32(5, NF_ACCEPT).str(7, "filter");
    }));
    for (id, proto) in [(1u32, Proto::Tcp), (2u32, Proto::Udp)] {
        let name = set_name(proto).expect("tcp/udp");
        b.nft(NFT_MSG_NEWSET, NLM_F_CREATE, &attrs(|a| {
            a.str(1, TABLE).str(2, name).be32(3, 0).be32(4, TYPE_INET_SERVICE).be32(5, 2).be32(10, id);
        }));
    }
    for (id, name, ty, len) in [(3u32, "blocked_v4", TYPE_IPADDR, 4u32), (4u32, "blocked_v6", TYPE_IP6ADDR, 16u32), (5, "banned_v4", TYPE_IPADDR, 4), (6, "banned_v6", TYPE_IP6ADDR, 16)] {
        b.nft(NFT_MSG_NEWSET, NLM_F_CREATE, &attrs(|a| {
            a.str(1, TABLE).str(2, name).be32(3, 0).be32(4, ty).be32(5, len).be32(10, id);
        }));
    }
    for (id, proto) in [(1u32, Proto::Tcp), (2u32, Proto::Udp)] {
        b.nft(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, &drop_rule(proto, set_name(proto).expect("tcp/udp"), id));
    }
    for v6 in [false, true] {
        b.nft(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, &addr_rule(OUT_CHAIN, v6, false));
        b.nft(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, &addr_rule(CHAIN, v6, true));
    }
}

/// Adds (`add`) or deletes a port in the protocol's set. `proto` must be
/// TCP or UDP.
pub fn element_batch(seq: u32, proto: Proto, port: u16, add: bool) -> Vec<u8> {
    let mut b = Batch::new(seq);
    add_element(&mut b, proto, port, add);
    b.finish()
}

pub fn delete_table_batch(seq: u32) -> Vec<u8> {
    let mut b = Batch::new(seq);
    b.nft(NFT_MSG_DELTABLE, 0, &attrs(|a| {
        a.str(1, TABLE);
    }));
    b.finish()
}

fn get_table_msg(seq: u32) -> Vec<u8> {
    let mut b = Batch { buf: Vec::new(), seq };
    b.nft(NFT_MSG_GETTABLE, 0, &attrs(|a| {
        a.str(1, TABLE);
    }));
    b.buf
}

/// What the responder needs from a firewall (a trait so tests run without
/// netlink).
pub trait Firewall: Send {
    fn block(&self, proto: Proto, port: u16) -> Result<()>;
    fn unblock(&self, proto: Proto, port: u16) -> Result<()>;
    /// Deletes Vigil's table (and so every block).
    fn remove_all(&self) -> Result<()>;
    /// Drops connections to or from an address (an IPv6 address: its /64).
    fn block_addr(&self, addr: AddrBlock) -> Result<()>;
    fn unblock_addr(&self, addr: AddrBlock) -> Result<()>;
    /// Rebuilds the table so it holds exactly `blocked` and `addrs`
    /// (repairs a flushed or edited table, restores blocks after a reboot).
    fn sync(&self, blocked: &[(Proto, u16)], addrs: &[AddrBlock]) -> Result<()>;
}

/// The kernel firewall through netlink.
pub struct Nft;

fn socket() -> Result<OwnedFd> {
    // SAFETY: plain syscalls with valid arguments; the fd is owned below.
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_NETFILTER);
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("netlink socket");
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as u16;
        if libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_nl).cast(), std::mem::size_of::<libc::sockaddr_nl>() as u32) != 0 {
            return Err(std::io::Error::last_os_error()).context("netlink bind");
        }
        let tv = libc::timeval { tv_sec: 2, tv_usec: 0 };
        libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&tv as *const libc::timeval).cast(), std::mem::size_of::<libc::timeval>() as u32);
        Ok(fd)
    }
}

/// Sends a request and collects the error codes of every acknowledgement
/// (0 = success, otherwise a negative errno), stopping after `expected`.
fn transact(msg: &[u8], expected: usize) -> Result<Vec<i32>> {
    let fd = socket()?;
    // SAFETY: valid fd and buffer.
    let n = unsafe { libc::send(fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
    if n < 0 || n as usize != msg.len() {
        return Err(std::io::Error::last_os_error()).context("netlink send");
    }
    let mut codes = Vec::new();
    let mut buf = vec![0u8; 65536];
    while codes.len() < expected {
        // SAFETY: valid fd and buffer.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            return Err(std::io::Error::last_os_error()).context("netlink receive");
        }
        let mut off = 0;
        let n = n as usize;
        while off + 16 <= n {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().expect("4 bytes")) as usize;
            let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().expect("2 bytes"));
            if len < 16 || off + len > n {
                break;
            }
            if ty == NLMSG_ERROR && len >= 20 {
                let code = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().expect("4 bytes"));
                codes.push(code);
                // A rejected batch aborts: later acks may never come, and the
                // first error is the one worth reporting.
                if code != 0 {
                    return Ok(codes);
                }
            } else if ty != NLMSG_ERROR {
                codes.push(0); // a data reply (GETTABLE found the table)
            }
            off += (len + 3) & !3;
        }
    }
    Ok(codes)
}

fn errno_text(code: i32) -> String {
    std::io::Error::from_raw_os_error(-code).to_string()
}

/// Runs a batch of `count` acknowledged messages; ENOENT counts as success
/// when `missing_ok` (undoing what is already gone).
fn run_batch(batch: &[u8], count: usize, missing_ok: bool) -> Result<()> {
    for code in transact(batch, count)? {
        if code != 0 && !(missing_ok && code == -libc::ENOENT) {
            bail!("nftables: {}", errno_text(code));
        }
    }
    Ok(())
}

impl Nft {
    fn table_exists(&self) -> Result<bool> {
        let codes = transact(&get_table_msg(1), 1)?;
        match codes.first() {
            Some(0) => Ok(true),
            Some(c) if *c == -libc::ENOENT => Ok(false),
            Some(c) => bail!("nftables: {}", errno_text(*c)),
            None => Ok(false),
        }
    }

    fn ensure(&self) -> Result<()> {
        if !self.table_exists()? {
            run_batch(&setup_batch(1), SETUP_MESSAGES, false).context("creating table inet vigil")?;
        }
        Ok(())
    }
}

impl Firewall for Nft {
    fn block(&self, proto: Proto, port: u16) -> Result<()> {
        if set_name(proto).is_none() {
            bail!("only tcp and udp ports can be blocked");
        }
        self.ensure()?;
        run_batch(&element_batch(1, proto, port, true), 1, false)
    }

    fn unblock(&self, proto: Proto, port: u16) -> Result<()> {
        if set_name(proto).is_none() {
            return Ok(());
        }
        run_batch(&element_batch(1, proto, port, false), 1, true)
    }

    fn remove_all(&self) -> Result<()> {
        run_batch(&delete_table_batch(1), 1, true)
    }

    fn block_addr(&self, addr: AddrBlock) -> Result<()> {
        self.ensure()?;
        run_batch(&addr_element_batch(1, addr, true), 1, false)
    }

    fn unblock_addr(&self, addr: AddrBlock) -> Result<()> {
        run_batch(&addr_element_batch(1, addr, false), 1, true)
    }

    fn sync(&self, blocked: &[(Proto, u16)], addrs: &[AddrBlock]) -> Result<()> {
        let exists = self.table_exists()?;
        let n = blocked.iter().filter(|(p, _)| set_name(*p).is_some()).count() + addrs.len();
        run_batch(&sync_batch(1, exists, blocked, addrs), usize::from(exists) + SETUP_MESSAGES + n, false).context("rebuilding table inet vigil")
    }
}
