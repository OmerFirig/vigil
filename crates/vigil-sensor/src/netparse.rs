// SPDX-License-Identifier: Apache-2.0
//! Parsers for the payload bytes `lsm/socket_sendmsg` copies (spec 1E §4.2):
//! the first question of a DNS query and a TLS ClientHello, plus the JA4
//! TLS client fingerprint (FoxIO, BSD-3-Clause; JA4 only, no other JA4+
//! method). The input is attacker-controlled: every read is bounds-checked
//! and nothing here panics.

use sha2::{Digest, Sha256};

/// A cursor that fails (None) instead of reading past the end.
struct Cur<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cur<'a> {
    fn new(b: &'a [u8]) -> Self {
        Cur { b, i: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.i.checked_add(n)?;
        let s = self.b.get(self.i..end)?;
        self.i = end;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_be_bytes([s[0], s[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        self.take(3).map(|s| (usize::from(s[0]) << 16) | (usize::from(s[1]) << 8) | usize::from(s[2]))
    }
    fn rest(&self) -> &'a [u8] {
        self.b.get(self.i..).unwrap_or(&[])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuery {
    /// Lowercase; bytes outside printable ASCII are written as `\xNN`.
    pub name: String,
    pub qtype: u16,
}

/// One byte of a name: lowercase printable ASCII; anything else, a
/// backslash, and a dot inside a DNS label (not a separator) as `\xNN`.
fn push_label_byte(out: &mut String, b: u8, dot_is_data: bool) {
    if b.is_ascii_graphic() && b != b'\\' && !(dot_is_data && b == b'.') {
        out.push(b.to_ascii_lowercase() as char);
    } else {
        out.push_str(&format!("\\x{b:02x}"));
    }
}

/// The first question of a DNS query (not a response). Compression
/// pointers are not used in queries and are refused.
pub fn parse_dns_query(b: &[u8]) -> Option<DnsQuery> {
    let mut c = Cur::new(b);
    let _id = c.u16()?;
    let flags = c.u16()?;
    if flags & 0x8000 != 0 {
        return None; // a response
    }
    if c.u16()? == 0 {
        return None; // no question
    }
    c.take(6)?; // answer, authority, additional counts
    let mut name = String::new();
    let mut total = 0usize;
    loop {
        let len = c.u8()?;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        total += usize::from(len) + 1;
        if total > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for &x in c.take(usize::from(len))? {
            push_label_byte(&mut name, x, true);
        }
    }
    let qtype = c.u16()?;
    Some(DnsQuery { name, qtype })
}

/// The same over TCP, where two bytes in front tell the length; a program
/// may have sent those before, by themselves.
pub fn parse_dns_tcp(b: &[u8]) -> Option<DnsQuery> {
    // What was copied of a long one ends before it does.
    let framed = b.len() >= 500 || b.get(..2).is_some_and(|l| usize::from(u16::from_be_bytes([l[0], l[1]])) + 2 <= b.len());
    framed.then(|| parse_dns_query(&b[2..])).flatten().or_else(|| parse_dns_query(b))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientHello {
    /// The ClientHello's own (legacy) version field.
    pub version: u16,
    pub ciphers: Vec<u16>,
    /// Extension types in order.
    pub extensions: Vec<u16>,
    pub sni: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub sig_algs: Vec<u16>,
    pub supported_versions: Vec<u16>,
    /// Every extension header was read (the hello was not cut).
    pub complete: bool,
}

fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
}

fn parse_extension(h: &mut ClientHello, kind: u16, body: &[u8]) {
    let mut c = Cur::new(body);
    match kind {
        0x0000 => {
            // server_name list: type 0 = host_name
            let _ = (|| {
                c.u16()?;
                if c.u8()? == 0 {
                    let n = c.u16()?;
                    let mut s = String::new();
                    for &x in c.take(usize::from(n))? {
                        push_label_byte(&mut s, x, false);
                    }
                    // "x.ngrok.io." is the same name as "x.ngrok.io".
                    if s.ends_with('.') {
                        s.pop();
                    }
                    h.sni = Some(s);
                }
                Some(())
            })();
        }
        0x0010 => {
            let _ = (|| {
                let len = usize::from(c.u16()?);
                let mut l = Cur::new(c.take(len)?);
                while let Some(n) = l.u8() {
                    h.alpn.push(l.take(usize::from(n))?.to_vec());
                }
                Some(())
            })();
        }
        0x000d => {
            let _ = (|| {
                let len = usize::from(c.u16()?);
                let mut l = Cur::new(c.take(len)?);
                while let Some(v) = l.u16() {
                    h.sig_algs.push(v);
                }
                Some(())
            })();
        }
        0x002b => {
            let _ = (|| {
                let len = usize::from(c.u8()?);
                let mut l = Cur::new(c.take(len)?);
                while let Some(v) = l.u16() {
                    h.supported_versions.push(v);
                }
                Some(())
            })();
        }
        _ => {}
    }
}

/// The handshake bytes of the TLS records at the start of `b`, joined: a
/// ClientHello may be split over several records in one write. A record
/// that is not a handshake ends the bytes there.
fn handshake_bytes(b: &[u8]) -> Option<Vec<u8>> {
    let mut c = Cur::new(b);
    let mut out = Vec::new();
    while !c.rest().is_empty() {
        if c.u8()? != 0x16 {
            break;
        }
        if c.u8()? != 0x03 {
            break;
        }
        c.u8()?;
        let len = usize::from(c.u16()?);
        let avail = c.rest().len();
        out.extend_from_slice(c.take(len.min(avail))?);
        if len > avail {
            break; // the copy was cut inside this record
        }
    }
    Some(out)
}

/// A TLS record carrying a ClientHello. A hello cut short (the kernel
/// copies at most 2048 bytes) returns what was read with `complete =
/// false`; None when not even the cipher list is there.
pub fn parse_client_hello(b: &[u8]) -> Option<ClientHello> {
    if b.len() < 5 || b[0] != 0x16 || b[1] != 0x03 {
        return None;
    }
    let hs = handshake_bytes(b)?;
    let mut c = Cur::new(&hs);
    if c.u8()? != 0x01 {
        return None;
    }
    let _hs_len = c.u24()?;
    let mut h = ClientHello { version: c.u16()?, ..Default::default() };
    c.take(32)?;
    let sid = c.u8()?;
    c.take(usize::from(sid))?;
    let clen = usize::from(c.u16()?);
    let mut cl = Cur::new(c.take(clen)?);
    while let Some(v) = cl.u16() {
        h.ciphers.push(v);
    }
    let comp = c.u8();
    let ok = comp.and_then(|n| c.take(usize::from(n))).is_some();
    if !ok {
        return Some(h);
    }
    let Some(elen) = c.u16() else { return Some(h) };
    let avail = c.rest();
    let ext_bytes = &avail[..usize::from(elen).min(avail.len())];
    let mut e = Cur::new(ext_bytes);
    loop {
        if e.rest().is_empty() {
            h.complete = ext_bytes.len() == usize::from(elen);
            break;
        }
        let (Some(kind), Some(len)) = (e.u16(), e.u16()) else { break };
        h.extensions.push(kind);
        match e.take(usize::from(len)) {
            Some(body) => parse_extension(&mut h, kind, body),
            None => break, // cut inside this extension: its header counts
        }
    }
    Some(h)
}

fn hash12(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().take(6).map(|b| format!("{b:02x}")).collect()
}

fn hex_list(v: &[u16]) -> String {
    v.iter().map(|x| format!("{x:04x}")).collect::<Vec<_>>().join(",")
}

fn alpn_chars(a: Option<&Vec<u8>>) -> String {
    let Some(v) = a.filter(|v| !v.is_empty()) else { return "00".into() };
    let (f, l) = (v[0], v[v.len() - 1]);
    if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() {
        return format!("{}{}", f as char, l as char);
    }
    let hex: String = v.iter().map(|b| format!("{b:02x}")).collect();
    let cs: Vec<char> = hex.chars().collect();
    format!("{}{}", cs[0], cs[cs.len() - 1])
}

/// The JA4 TLS client fingerprint (`t13d1516h2_8daaf6152771_e5627efa2ab1`).
pub fn ja4(h: &ClientHello) -> String {
    let version = h.supported_versions.iter().copied().filter(|v| !is_grease(*v)).max().unwrap_or(h.version);
    let ver = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    };
    let sni = if h.extensions.contains(&0x0000) { 'd' } else { 'i' };
    let mut ciphers: Vec<u16> = h.ciphers.iter().copied().filter(|v| !is_grease(*v)).collect();
    let exts: Vec<u16> = h.extensions.iter().copied().filter(|v| !is_grease(*v)).collect();
    let a = format!("t{ver}{sni}{:02}{:02}{}", ciphers.len().min(99), exts.len().min(99), alpn_chars(h.alpn.first()));
    ciphers.sort_unstable();
    let b = if ciphers.is_empty() { "000000000000".to_string() } else { hash12(&hex_list(&ciphers)) };
    let mut ce: Vec<u16> = exts.into_iter().filter(|v| *v != 0x0000 && *v != 0x0010).collect();
    ce.sort_unstable();
    let c = if ce.is_empty() {
        "000000000000".to_string()
    } else {
        let sigs: Vec<u16> = h.sig_algs.iter().copied().filter(|v| !is_grease(*v)).collect();
        let s = if sigs.is_empty() { hex_list(&ce) } else { format!("{}_{}", hex_list(&ce), hex_list(&sigs)) };
        hash12(&s)
    };
    format!("{a}_{b}_{c}")
}
