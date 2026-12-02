use super::*;
use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes128Gcm, Aes256Gcm,
};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384};
use std::collections::{BTreeMap, VecDeque};
use zeroize::Zeroizing;
type Secret = Zeroizing<Vec<u8>>;
#[derive(Clone, Default)]
pub struct KeyLog {
    entries: BTreeMap<[u8; 32], BTreeMap<String, Secret>>,
    pub revision: u64,
}
fn hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || s.len() > 1024 {
        return None;
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|c| Some((c[0] as char).to_digit(16)? as u8 * 16 + (c[1] as char).to_digit(16)? as u8))
        .collect()
}
impl KeyLog {
    pub fn append(&mut self, lines: &str) -> Result<(), String> {
        if lines.len() > 4 * 1024 * 1024 {
            return Err("TLS key log exceeds limit".into());
        }
        let mut staged: BTreeMap<[u8; 32], BTreeMap<String, Secret>> = BTreeMap::new();
        for line in lines.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<_> = line.split_whitespace().collect();
            if parts.len() != 3 {
                return Err("Invalid TLS key log line".into());
            }
            if !matches!(
                parts[0],
                "CLIENT_RANDOM"
                    | "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
                    | "SERVER_HANDSHAKE_TRAFFIC_SECRET"
                    | "CLIENT_TRAFFIC_SECRET_0"
                    | "SERVER_TRAFFIC_SECRET_0"
            ) {
                continue;
            }
            let random: [u8; 32] = hex(parts[1])
                .ok_or("Invalid TLS client random")?
                .try_into()
                .map_err(|_| "Invalid TLS client random")?;
            let secret = Zeroizing::new(hex(parts[2]).ok_or("Invalid TLS secret")?);
            if (parts[0] == "CLIENT_RANDOM" && secret.len() != 48)
                || (parts[0] != "CLIENT_RANDOM" && !matches!(secret.len(), 32 | 48))
            {
                return Err("Invalid TLS secret length".into());
            }
            let previous = staged
                .get(&random)
                .and_then(|m| m.get(parts[0]))
                .or_else(|| self.entries.get(&random).and_then(|m| m.get(parts[0])));
            if previous.is_some_and(|v| v.as_slice() != secret.as_slice()) {
                return Err("Conflicting TLS key log secret".into());
            }
            staged
                .entry(random)
                .or_default()
                .insert(parts[0].into(), secret);
        }
        let keys = self
            .entries
            .keys()
            .chain(staged.keys())
            .collect::<BTreeSet<_>>()
            .len();
        let size = self
            .entries
            .values()
            .chain(staged.values())
            .flat_map(|m| m.iter())
            .map(|(k, v)| 64 + k.len() + v.len())
            .sum::<usize>();
        if keys > 8192 || size > 4 * 1024 * 1024 {
            return Err("TLS key log exceeds limit".into());
        }
        if !staged.is_empty() {
            for (r, values) in staged {
                self.entries.entry(r).or_default().extend(values);
            }
            self.revision = self.revision.wrapping_add(1);
        }
        Ok(())
    }
    fn find(&self, random: &[u8; 32], label: &str) -> Option<&[u8]> {
        self.entries.get(random)?.get(label).map(|v| v.as_slice())
    }
}
#[derive(Clone, Copy)]
struct Cipher {
    key_len: usize,
    iv_len: usize,
    sha384: bool,
    chacha: bool,
}
fn cipher(suite: u16, tls13: bool) -> Option<Cipher> {
    let (key_len, iv_len, sha384, chacha) = if tls13 {
        match suite {
            0x1301 => (16, 12, false, false),
            0x1302 => (32, 12, true, false),
            0x1303 => (32, 12, false, true),
            _ => return None,
        }
    } else {
        match suite {
            0x009c | 0x009e | 0xc02b | 0xc02f => (16, 4, false, false),
            0x009d | 0x009f | 0xc02c | 0xc030 => (32, 4, true, false),
            0xcca8..=0xccaa => (32, 12, false, true),
            _ => return None,
        }
    };
    Some(Cipher {
        key_len,
        iv_len,
        sha384,
        chacha,
    })
}
fn hmac(secret: &[u8], input: &[u8], sha384: bool) -> Secret {
    if sha384 {
        let mut m =
            <Hmac<Sha384> as Mac>::new_from_slice(secret).expect("HMAC accepts every key length");
        m.update(input);
        Zeroizing::new(m.finalize().into_bytes().to_vec())
    } else {
        let mut m =
            <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC accepts every key length");
        m.update(input);
        Zeroizing::new(m.finalize().into_bytes().to_vec())
    }
}
fn prf(secret: &[u8], seed: &[u8], size: usize, sha384: bool) -> Secret {
    let mut out = Zeroizing::new(Vec::new());
    let mut a = hmac(secret, seed, sha384);
    while out.len() < size {
        let mut data = Zeroizing::new(a.to_vec());
        data.extend_from_slice(seed);
        out.extend_from_slice(&hmac(secret, &data, sha384));
        a = hmac(secret, &a, sha384);
    }
    out.truncate(size);
    out
}
fn expand(secret: &[u8], label: &str, size: usize, sha384: bool) -> ParseResult<Secret> {
    let name = format!("tls13 {label}");
    let mut info = (size as u16).to_be_bytes().to_vec();
    info.push(name.len() as u8);
    info.extend_from_slice(name.as_bytes());
    info.push(0);
    let mut out = Zeroizing::new(vec![0; size]);
    let success = if sha384 {
        hkdf::Hkdf::<Sha384>::from_prk(secret)
            .map_err(|_| ())?
            .expand(&info, &mut out)
            .map_err(|_| ())
    } else {
        hkdf::Hkdf::<Sha256>::from_prk(secret)
            .map_err(|_| ())?
            .expand(&info, &mut out)
            .map_err(|_| ())
    };
    success.map_err(|_| ParseError::incomplete("Invalid TLS traffic secret"))?;
    Ok(out)
}
impl From<()> for ParseError {
    fn from(_: ()) -> Self {
        Self::incomplete("Invalid TLS traffic secret")
    }
}
fn decrypt(c: Cipher, key: &[u8], iv: &[u8], aad: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    if iv.len() != 12 || body.len() < 16 {
        return None;
    }
    let split = body.len() - 16;
    let mut plain = body[..split].to_vec();
    let tag = aes_gcm::Tag::from_slice(&body[split..]);
    let nonce = aes_gcm::Nonce::from_slice(iv);
    let result = if c.chacha {
        ChaCha20Poly1305::new_from_slice(key)
            .ok()?
            .decrypt_in_place_detached(nonce, aad, &mut plain, tag)
    } else if c.key_len == 16 {
        Aes128Gcm::new_from_slice(key)
            .ok()?
            .decrypt_in_place_detached(nonce, aad, &mut plain, tag)
    } else {
        Aes256Gcm::new_from_slice(key)
            .ok()?
            .decrypt_in_place_detached(nonce, aad, &mut plain, tag)
    };
    result.ok()?;
    Some(plain)
}
#[derive(Default)]
struct Direction {
    secret: Secret,
    key: Secret,
    iv: Secret,
    handshakes: Vec<u8>,
    sources: Vec<SourceSpan>,
    handshake_base: u64,
    sequence: u64,
    encrypted: bool,
    application: bool,
    failed: bool,
    plaintext: Vec<u8>,
}
#[derive(Clone)]
struct Record {
    side: usize,
    offset: usize,
    length: usize,
    kind: u8,
    version: u16,
    packet: u64,
}
#[derive(Clone)]
pub struct TlsResult {
    pub analysis: Analysis,
    pub plaintext: [Input; 2],
    pub alpn: String,
    pub decrypted: bool,
}
struct Decoder<'a> {
    input: &'a [Input; 2],
    keys: &'a KeyLog,
    result: TlsResult,
    dirs: [Direction; 2],
    client: Option<usize>,
    client_random: [u8; 32],
    server_random: [u8; 32],
    have_client: bool,
    have_server: bool,
    is13: bool,
    suite: u16,
    cipher: Option<Cipher>,
    read_at: [usize; 2],
    pending: [VecDeque<Record>; 2],
}
impl Decoder<'_> {
    fn status(&mut self, status: AnalysisStatus, text: &str) {
        if self.result.analysis.status == AnalysisStatus::Complete
            || matches!(
                status,
                AnalysisStatus::AuthenticationFailed | AnalysisStatus::Limited
            )
        {
            self.result.analysis.status = status;
            self.result.analysis.error = text.into();
        }
    }
    fn traffic(&mut self, side: usize, application: bool) -> ParseResult<()> {
        let (Some(c), Some(client)) = (self.cipher, self.client) else {
            return Ok(());
        };
        let label = format!(
            "{}_{}",
            if side == client { "CLIENT" } else { "SERVER" },
            if application {
                "TRAFFIC_SECRET_0"
            } else {
                "HANDSHAKE_TRAFFIC_SECRET"
            }
        );
        self.dirs[side].application = application;
        let Some(secret) = self.keys.find(&self.client_random, &label) else {
            self.dirs[side].secret = Secret::default();
            self.dirs[side].key = Secret::default();
            self.dirs[side].iv = Secret::default();
            self.dirs[side].sequence = 0;
            self.dirs[side].failed = true;
            self.status(AnalysisStatus::MissingKeys, "TLS keys are missing");
            return Ok(());
        };
        if secret.len() != if c.sha384 { 48 } else { 32 } {
            return Err(ParseError::incomplete("TLS secret hash length differs"));
        }
        let d = &mut self.dirs[side];
        d.secret = Zeroizing::new(secret.to_vec());
        d.key = expand(secret, "key", c.key_len, c.sha384)?;
        d.iv = expand(secret, "iv", 12, c.sha384)?;
        d.sequence = 0;
        Ok(())
    }
    fn legacy_keys(&mut self) -> ParseResult<()> {
        let (Some(c), Some(client)) = (self.cipher, self.client) else {
            return Ok(());
        };
        let Some(master) = self.keys.find(&self.client_random, "CLIENT_RANDOM") else {
            self.status(AnalysisStatus::MissingKeys, "TLS keys are missing");
            return Ok(());
        };
        let mut seed = b"key expansion".to_vec();
        seed.extend_from_slice(&self.server_random);
        seed.extend_from_slice(&self.client_random);
        let material = prf(master, &seed, 2 * (c.key_len + c.iv_len), c.sha384);
        for i in 0..2 {
            let side = if i == 0 { client } else { 1 - client };
            self.dirs[side].key =
                Zeroizing::new(material[i * c.key_len..(i + 1) * c.key_len].to_vec());
            let at = 2 * c.key_len + i * c.iv_len;
            self.dirs[side].iv = Zeroizing::new(material[at..at + c.iv_len].to_vec());
        }
        Ok(())
    }
    fn extensions(&mut self, m: &mut Message, mut at: usize, server: bool) -> ParseResult<()> {
        let bytes = m.bytes.clone();
        if at == bytes.len() {
            return Ok(());
        }
        let len = be(&bytes, at, 2)? as usize;
        at += 2;
        if len != bytes.len() - at {
            return Err(ParseError::incomplete("Invalid TLS extensions length"));
        }
        let mut seen = BTreeSet::new();
        while at < bytes.len() {
            let kind = be(&bytes, at, 2)?;
            let n = be(&bytes, at + 2, 2)? as usize;
            at += 4;
            let ext = slice(&bytes, at, n)?;
            if !seen.insert(kind) {
                return Err(ParseError::incomplete("Duplicate TLS extension"));
            }
            match kind {
                0 if !server => {
                    let len = be(ext, 0, 2)? as usize;
                    if len + 2 != n {
                        return Err(ParseError::incomplete("Invalid TLS server name list"));
                    }
                    let mut p = 2;
                    while p < n {
                        let typ = be(ext, p, 1)?;
                        let count = be(ext, p + 1, 2)? as usize;
                        p += 3;
                        let name = slice(ext, p, count)?;
                        if typ == 0 {
                            m.field(
                                "Server name",
                                "tls.sni",
                                String::from_utf8_lossy(name).into_owned(),
                                at + p,
                                count,
                            )?;
                        }
                        p += count;
                    }
                }
                16 => {
                    let len = be(ext, 0, 2)? as usize;
                    if len + 2 != n {
                        return Err(ParseError::incomplete("Invalid TLS ALPN list"));
                    }
                    let mut p = 2;
                    while p < n {
                        let count = be(ext, p, 1)? as usize;
                        p += 1;
                        if count == 0 {
                            return Err(ParseError::incomplete("Invalid TLS ALPN protocol"));
                        }
                        let value = String::from_utf8_lossy(slice(ext, p, count)?).into_owned();
                        m.field("ALPN", "tls.alpn", value.clone(), at + p, count)?;
                        if server {
                            self.result.alpn = value;
                        }
                        p += count;
                    }
                }
                43 if server => {
                    if n != 2 {
                        return Err(ParseError::incomplete("Invalid TLS selected version"));
                    }
                    let version = be(ext, 0, 2)?;
                    m.field("Version", "tls.version", version, at, 2)?;
                    self.is13 = version == 0x0304;
                }
                _ => {}
            }
            at += n;
        }
        Ok(())
    }
    fn hello(&mut self, m: &mut Message, side: usize, kind: u8) -> ParseResult<()> {
        let bytes = m.bytes.clone();
        let version = be(&bytes, 4, 2)?;
        m.field("Version", "tls.legacy_version", version, 4, 2)?;
        let random: [u8; 32] = slice(&bytes, 6, 32)?.try_into().unwrap();
        if kind == 1 {
            if self.have_client && self.have_server && !self.is13 {
                self.status(
                    AnalysisStatus::Unsupported,
                    "TLS renegotiation is unsupported",
                );
                self.dirs[side].failed = true;
                return Ok(());
            }
            self.client = Some(side);
            self.client_random = random;
            self.have_client = true;
        } else {
            self.server_random = random;
            self.have_server = true;
        }
        let mut at = 38;
        let session = be(&bytes, at, 1)? as usize;
        at += 1;
        if session > 32 {
            return Err(ParseError::incomplete("Invalid TLS session ID"));
        }
        slice(&bytes, at, session)?;
        at += session;
        if kind == 1 {
            let count = be(&bytes, at, 2)? as usize;
            at += 2;
            if count == 0 || count % 2 != 0 {
                return Err(ParseError::incomplete("Invalid TLS cipher list"));
            }
            slice(&bytes, at, count)?;
            at += count;
            let count = be(&bytes, at, 1)? as usize;
            at += 1;
            if count == 0 {
                return Err(ParseError::incomplete("Invalid TLS compression list"));
            }
            slice(&bytes, at, count)?;
            at += count;
        } else {
            self.suite = be(&bytes, at, 2)? as u16;
            m.field("Cipher suite", "tls.cipher", self.suite, at, 2)?;
            at += 2;
            if be(&bytes, at, 1)? != 0 {
                return Err(ParseError::incomplete("Unsupported TLS compression"));
            }
            at += 1;
        }
        self.extensions(m, at, kind == 2)?;
        if kind == 2 && self.have_client {
            if !self.is13 {
                m.field("Version", "tls.version", version, 4, 2)?;
            }
            if random
                == [
                    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e,
                    0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e,
                    0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
                ]
            {
                self.have_server = false;
                return Ok(());
            }
            if !self.is13 && version != 0x0303 {
                self.status(AnalysisStatus::Unsupported, "Unsupported TLS version");
                return Ok(());
            }
            self.cipher = cipher(self.suite, self.is13);
            if self.cipher.is_none() {
                self.status(AnalysisStatus::Unsupported, "Unsupported TLS cipher suite");
                return Ok(());
            }
            if self.is13 {
                self.traffic(0, false)?;
                self.traffic(1, false)?;
            } else {
                self.legacy_keys()?;
            }
        }
        Ok(())
    }
    fn handshake(
        &mut self,
        side: usize,
        payload: &[u8],
        sources: Vec<SourceSpan>,
        decrypted: bool,
    ) -> ParseResult<()> {
        let d = &mut self.dirs[side];
        if payload.len() > HEADER_LIMIT - d.handshakes.len() {
            return Err(ParseError::limited("TLS handshake limit reached"));
        }
        let old = d.handshakes.len();
        let source_start = sources.first().map_or(0, |s| s.buffer_offset);
        d.handshakes.extend_from_slice(payload);
        for mut source in sources {
            source.buffer_offset = if decrypted {
                old
            } else {
                old + source.buffer_offset.saturating_sub(source_start)
            };
            source.buffer_length = if decrypted {
                payload.len()
            } else {
                source.length
            };
            d.sources.push(source);
        }
        loop {
            let d = &self.dirs[side];
            if d.handshakes.len() < 4 {
                break;
            }
            let kind = d.handshakes[0];
            let n = be(&d.handshakes, 1, 3)? as usize;
            if n > HEADER_LIMIT - 4 {
                return Err(ParseError::limited("TLS handshake limit reached"));
            }
            if n + 4 > d.handshakes.len() {
                break;
            }
            let input = Input {
                bytes: Arc::from(&d.handshakes[..n + 4]),
                sources: d.sources.clone(),
                direction: side,
                source: if decrypted {
                    DataSource::Decrypted
                } else {
                    DataSource::Reassembled
                },
                stream_offset: d.handshake_base,
                ..Default::default()
            };
            let mut m = Message::new(&input, "TLS", 0, n + 4);
            m.key = format!("TLS:handshake:{side}:{}", d.handshake_base);
            m.summary = format!("Handshake {kind}");
            m.field("Handshake type", "tls.handshake.type", kind, 0, 1)?;
            match kind {
                1 | 2 => self.hello(&mut m, side, kind)?,
                8 => self.extensions(&mut m, 4, true)?,
                20 if self.is13 && self.cipher.is_some() => self.traffic(side, true)?,
                24 if self.is13 && self.cipher.is_some() => {
                    let d = &mut self.dirs[side];
                    if n != 1 || m.bytes[4] > 1 || !d.application {
                        return Err(ParseError::incomplete("Invalid TLS KeyUpdate"));
                    }
                    let c = self.cipher.unwrap();
                    d.secret = expand(&d.secret, "traffic upd", d.secret.len(), c.sha384)?;
                    d.key = expand(&d.secret, "key", c.key_len, c.sha384)?;
                    d.iv = expand(&d.secret, "iv", 12, c.sha384)?;
                    d.sequence = 0;
                }
                _ => {}
            }
            self.result.analysis.append(m)?;
            let d = &mut self.dirs[side];
            d.handshakes.drain(..n + 4);
            d.handshake_base += (n + 4) as u64;
            d.sources.retain_mut(|s| {
                let logical = if s.buffer_length == 0 {
                    s.length
                } else {
                    s.buffer_length
                };
                let end = s.buffer_offset + logical;
                if end <= n + 4 {
                    return false;
                }
                let cut = (n + 4).saturating_sub(s.buffer_offset);
                s.buffer_offset = s.buffer_offset.saturating_sub(n + 4);
                if !decrypted {
                    s.raw_offset += cut;
                    s.length = s.length.saturating_sub(cut);
                }
                s.buffer_length = logical - cut;
                true
            });
        }
        Ok(())
    }
    fn open(&mut self, r: &Record, payload: &[u8]) -> ParseResult<Option<Vec<u8>>> {
        let Some(c) = self.cipher else {
            self.status(
                AnalysisStatus::Incomplete,
                "TLS decryption context is missing",
            );
            return Ok(None);
        };
        let d = &mut self.dirs[r.side];
        if d.key.is_empty() {
            self.status(AnalysisStatus::MissingKeys, "TLS keys are missing");
            return Ok(None);
        }
        if d.sequence == u64::MAX {
            return Err(ParseError::limited("TLS sequence limit reached"));
        }
        let mut iv = d.iv.to_vec();
        let mut aad = Vec::new();
        let mut body = payload;
        if self.is13 {
            for i in 0..8 {
                iv[11 - i] ^= (d.sequence >> (i * 8)) as u8;
            }
            aad.extend_from_slice(&self.input[r.side].bytes[r.offset..r.offset + 5]);
        } else {
            if c.chacha {
                for i in 0..8 {
                    iv[11 - i] ^= (d.sequence >> (i * 8)) as u8;
                }
            } else {
                if body.len() < 24 {
                    return Ok(None);
                }
                iv.extend_from_slice(&body[..8]);
                body = &body[8..];
            }
            if body.len() < 16 {
                return Ok(None);
            }
            aad.extend_from_slice(&d.sequence.to_be_bytes());
            aad.push(r.kind);
            aad.extend_from_slice(&r.version.to_be_bytes());
            aad.extend_from_slice(&((body.len() - 16) as u16).to_be_bytes());
        }
        let plaintext = decrypt(c, &d.key, &iv, &aad, body);
        d.sequence += 1;
        Ok(plaintext)
    }
    fn process(&mut self, r: &Record) -> ParseResult<()> {
        if self.dirs[r.side].failed {
            return Ok(());
        }
        let input = &self.input[r.side];
        let payload = &input.bytes[r.offset + 5..r.offset + 5 + r.length];
        let sources = input.spans(r.offset, r.length + 5);
        if r.kind == 20 {
            if payload != [1] {
                return Err(ParseError::incomplete("Invalid TLS ChangeCipherSpec"));
            }
            if !self.is13 {
                self.dirs[r.side].encrypted = true;
                self.dirs[r.side].sequence = 0;
            }
            return Ok(());
        }
        let encrypted = (self.is13 && r.kind == 23) || (!self.is13 && self.dirs[r.side].encrypted);
        let mut kind = r.kind;
        let mut plain = if encrypted {
            match self.open(r, payload)? {
                Some(p) => p,
                None => {
                    if self.cipher.is_some() && !self.dirs[r.side].key.is_empty() {
                        self.status(
                            AnalysisStatus::AuthenticationFailed,
                            "TLS authentication failed",
                        );
                    }
                    self.dirs[r.side].failed = true;
                    return Ok(());
                }
            }
        } else {
            payload.to_vec()
        };
        if encrypted && self.is13 {
            while plain.last() == Some(&0) {
                plain.pop();
            }
            kind = plain
                .pop()
                .ok_or_else(|| ParseError::incomplete("Invalid TLS inner plaintext"))?;
            if !matches!(kind, 21..=23) {
                return Err(ParseError::incomplete("Invalid TLS inner content type"));
            }
        }
        if encrypted {
            self.result.decrypted = true;
        }
        if kind == 22 {
            self.handshake(
                r.side,
                &plain,
                if encrypted {
                    sources
                } else {
                    input.spans(r.offset + 5, r.length)
                },
                encrypted,
            )?;
        } else if kind == 23 && encrypted {
            let d = &mut self.dirs[r.side];
            let at = d.plaintext.len();
            if plain.len() > INPUT_LIMIT / 2 - at {
                return Err(ParseError::limited("TLS plaintext limit reached"));
            }
            d.plaintext.extend_from_slice(&plain);
            let output = &mut self.result.plaintext[r.side];
            output.start_known = true;
            for mut s in sources {
                s.buffer_offset = at;
                s.buffer_length = plain.len();
                output.sources.push(s);
            }
            let mut m = Message::new(output, "TLS", at, plain.len());
            m.key = format!(
                "TLS:application:{}:{}",
                r.side,
                output.stream_offset + at as u64
            );
            m.summary = "Application data".into();
            m.field("Decrypted", "tls.decrypted", true, at, 0)?;
            self.result.analysis.append(m)?;
        } else if kind == 23 {
            self.status(AnalysisStatus::Unsupported, "TLS early data is unsupported");
        }
        Ok(())
    }
    fn run(&mut self, cancel: &AtomicBool) -> ParseResult<()> {
        let mut records = std::mem::take(&mut self.pending);
        for (side, list) in records.iter_mut().enumerate() {
            let input = &self.input[side];
            if input.bytes.is_empty() {
                continue;
            }
            if !input.start_known {
                self.status(
                    AnalysisStatus::Incomplete,
                    "TLS connection prefix is missing",
                );
                self.dirs[side].failed = true;
                continue;
            }
            let mut at = self.read_at[side];
            while at < input.bytes.len() {
                check_cancel(cancel)?;
                if list.len() >= 2048 {
                    return Err(ParseError::limited("TLS record limit reached"));
                }
                if input.bytes.len() - at < 5 {
                    self.status(AnalysisStatus::Incomplete, "Incomplete TLS record");
                    break;
                }
                let n = be(&input.bytes, at + 3, 2)? as usize;
                if n > 18432 {
                    return Err(ParseError::incomplete("Invalid TLS record length"));
                }
                if n > input.bytes.len() - at - 5 {
                    self.status(AnalysisStatus::Incomplete, "Incomplete TLS record");
                    break;
                }
                let kind = input.bytes[at];
                let version = be(&input.bytes, at + 1, 2)? as u16;
                if !(20..=24).contains(&kind) || !(0x0301..=0x0303).contains(&version) {
                    return Err(ParseError::incomplete("Invalid TLS record header"));
                }
                let packet = input
                    .spans(at, n + 5)
                    .iter()
                    .map(|s| s.packet_id)
                    .max()
                    .unwrap_or(0);
                list.push_back(Record {
                    side,
                    offset: at,
                    length: n,
                    kind,
                    version,
                    packet,
                });
                at += n + 5;
                self.read_at[side] = at;
            }
            if input.incomplete {
                self.status(AnalysisStatus::Incomplete, "TLS stream is incomplete");
            }
        }
        while !records[0].is_empty() || !records[1].is_empty() {
            check_cancel(cancel)?;
            let available = [records[0].front(), records[1].front()];
            let mut side = if available[0].is_some() { 0 } else { 1 };
            if let [Some(a), Some(b)] = available {
                if b.packet < a.packet {
                    side = 1;
                }
                if !self.have_client {
                    for (s, r) in available.iter().enumerate() {
                        let r = r.unwrap();
                        if r.kind == 22 && r.length > 0 && self.input[s].bytes[r.offset + 5] == 1 {
                            side = s;
                        }
                    }
                } else if !self.have_server {
                    side = 1 - self.client.unwrap();
                }
            }
            if self.have_client && !self.have_server && self.client == Some(side) {
                break;
            }
            if !self.have_client {
                let r = records[side].front().unwrap();
                if r.kind == 22 && r.length > 0 && self.input[side].bytes[r.offset + 5] != 1 {
                    break;
                }
            }
            let record = records[side].pop_front().unwrap();
            self.process(&record)?;
        }
        self.pending = records;
        Ok(())
    }
    fn finish(&mut self) {
        for side in 0..2 {
            if !self.dirs[side].handshakes.is_empty() {
                self.status(AnalysisStatus::Incomplete, "Incomplete TLS handshake");
            }
            self.result.plaintext[side].bytes = Arc::from(self.dirs[side].plaintext.as_slice());
            self.result.plaintext[side].end_known = self.input[side].end_known;
            self.result.plaintext[side].incomplete =
                self.input[side].incomplete || self.dirs[side].failed;
        }
        let mut result = Analysis {
            status: self.result.analysis.status,
            error: self.result.analysis.error.clone(),
            ..Default::default()
        };
        for mut message in std::mem::take(&mut self.result.analysis.messages) {
            if message.summary == "Application data" {
                message.bytes = self.result.plaintext[message.direction].bytes.clone();
            }
            if let Err(e) = result.append(message) {
                result.failure(e);
                break;
            }
        }
        self.result.analysis = result;
    }
}
pub fn decode(input: &[Input; 2], keys: &KeyLog, cancel: &AtomicBool) -> TlsResult {
    Stream::default().update(input, keys, cancel)
}
#[derive(Default)]
pub struct Stream {
    continuation: Option<Continuation>,
    previous: [Input; 2],
    key_revision: u64,
}
struct Continuation {
    result: TlsResult,
    dirs: [Direction; 2],
    client: Option<usize>,
    client_random: [u8; 32],
    server_random: [u8; 32],
    have_client: bool,
    have_server: bool,
    is13: bool,
    suite: u16,
    cipher: Option<Cipher>,
    read_at: [usize; 2],
    pending: [VecDeque<Record>; 2],
}
impl Stream {
    /// Append new contiguous bytes, preserving keys and epochs while releasing
    /// processed ciphertext and returning only newly produced plaintext.
    pub fn append(&mut self, parts: &[Input; 2], keys: &KeyLog, cancel: &AtomicBool) -> TlsResult {
        let mut input = self.previous.clone();
        for side in 0..2 {
            let target = &mut input[side];
            let part = &parts[side];
            let old = target.bytes.len();
            let mut bytes = target.bytes.to_vec();
            bytes.extend_from_slice(&part.bytes);
            target.bytes = bytes.into();
            for mut source in part.sources.clone() {
                source.buffer_offset += old;
                target.sources.push(source);
            }
            target.direction = side;
            target.source = part.source;
            target.start_known |= part.start_known;
            target.end_known = part.end_known;
            target.incomplete = part.incomplete;
        }
        let result = self.update(&input, keys, cancel);
        if let Some(state) = &mut self.continuation {
            if state.pending.iter().all(VecDeque::is_empty) {
                for side in 0..2 {
                    let n = state.read_at[side].min(input[side].bytes.len());
                    let mut remaining = input[side].spans(n, input[side].bytes.len() - n);
                    for s in &mut remaining {
                        s.buffer_offset = s.buffer_offset.saturating_sub(n);
                    }
                    self.previous[side].bytes = Arc::from(&input[side].bytes[n..]);
                    self.previous[side].sources = remaining;
                    self.previous[side].stream_offset += n as u64;
                    state.read_at[side] -= n;
                }
            }
            for side in 0..2 {
                let output = &mut state.result.plaintext[side];
                output.stream_offset += state.dirs[side].plaintext.len() as u64;
                output.bytes = Arc::from([]);
                output.sources.clear();
                state.dirs[side].plaintext.clear();
            }
            state.result.analysis.messages.clear();
            state.result.analysis.estimated_bytes = 0;
        }
        result
    }
    pub fn update(&mut self, input: &[Input; 2], keys: &KeyLog, cancel: &AtomicBool) -> TlsResult {
        if self.key_revision != keys.revision
            || (0..2).any(|side| !input[side].bytes.starts_with(&self.previous[side].bytes))
        {
            self.continuation = None;
        }
        self.key_revision = keys.revision;
        let plaintext = std::array::from_fn(|side| Input {
            direction: side,
            source: DataSource::Decrypted,
            end_known: input[side].end_known,
            ..Default::default()
        });
        let mut decoder = Decoder {
            input,
            keys,
            result: TlsResult {
                analysis: Analysis::default(),
                plaintext,
                alpn: String::new(),
                decrypted: false,
            },
            dirs: Default::default(),
            client: None,
            client_random: [0; 32],
            server_random: [0; 32],
            have_client: false,
            have_server: false,
            is13: false,
            suite: 0,
            cipher: None,
            read_at: [0; 2],
            pending: Default::default(),
        };
        if let Some(state) = self.continuation.take() {
            decoder.result = state.result;
            decoder.dirs = state.dirs;
            decoder.client = state.client;
            decoder.client_random = state.client_random;
            decoder.server_random = state.server_random;
            decoder.have_client = state.have_client;
            decoder.have_server = state.have_server;
            decoder.is13 = state.is13;
            decoder.suite = state.suite;
            decoder.cipher = state.cipher;
            decoder.read_at = state.read_at;
            decoder.pending = state.pending;
            if decoder.result.analysis.status == AnalysisStatus::Incomplete {
                decoder.result.analysis.status = AnalysisStatus::Complete;
                decoder.result.analysis.error.clear();
            }
        }
        if let Err(e) = decoder.run(cancel) {
            decoder.result.analysis.failure(e);
        }
        decoder.finish();
        let snapshot = decoder.result.clone();
        self.previous = input.clone();
        self.continuation = Some(Continuation {
            result: decoder.result,
            dirs: decoder.dirs,
            client: decoder.client,
            client_random: decoder.client_random,
            server_random: decoder.server_random,
            have_client: decoder.have_client,
            have_server: decoder.have_server,
            is13: decoder.is13,
            suite: decoder.suite,
            cipher: decoder.cipher,
            read_at: decoder.read_at,
            pending: decoder.pending,
        });
        snapshot
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keylog_transaction_and_conflicts() {
        let mut k = KeyLog::default();
        let r = "00".repeat(32);
        let s = "11".repeat(48);
        k.append(&format!("CLIENT_RANDOM {r} {s}")).unwrap();
        let revision = k.revision;
        assert!(k
            .append(&format!("CLIENT_RANDOM {r} {}", "22".repeat(48)))
            .is_err());
        assert_eq!(k.revision, revision);
        assert_eq!(k.find(&[0; 32], "CLIENT_RANDOM").unwrap(), [17; 48]);
    }
    #[test]
    fn malformed_records_are_bounded() {
        for n in 0..32 {
            let i = [
                Input {
                    bytes: vec![22; n].into(),
                    start_known: true,
                    ..Default::default()
                },
                Input::default(),
            ];
            let r = decode(&i, &KeyLog::default(), &AtomicBool::new(false));
            assert!(r.analysis.messages.is_empty());
        }
    }
}
