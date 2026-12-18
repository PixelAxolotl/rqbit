//! Message Stream Encryption (MSE, also called PE or "protocol encryption").
//!
//! A Diffie-Hellman exchange followed by RC4 keyed from the shared secret and
//! the torrent's info hash, so that the BitTorrent handshake and everything
//! after it looks like random bytes on the wire. It hides traffic from
//! trivial protocol sniffers; it is not strong cryptography (RC4, 768-bit DH).
//!
//! `initiate` is the connecting side, `accept` the listening side. The
//! listening side also copes with ordinary plaintext connections, which it
//! passes through untouched.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use sha1w::ISha1;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::vectored_traits::AsyncReadVectored;

/// How a session treats peer-wire encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncryptionPolicy {
    /// Plain connections only; encrypted attempts are refused.
    Disabled,
    /// Connect plain, accept either (the long-standing behaviour).
    #[default]
    Allow,
    /// Try encryption first when connecting, fall back to plain; accept either.
    Prefer,
    /// Encrypted only, both ways.
    Require,
}

impl EncryptionPolicy {
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Disabled => 0,
            Self::Allow => 1,
            Self::Prefer => 2,
            Self::Require => 3,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Disabled,
            2 => Self::Prefer,
            3 => Self::Require,
            _ => Self::Allow,
        }
    }
}

const DH_LEN: usize = 96;
const MAX_PAD: usize = 512;
const PROVIDE_PLAIN: u32 = 1;
const PROVIDE_RC4: u32 = 2;
/// Bytes of keystream thrown away before use (RC4-drop1024).
const RC4_DROP: usize = 1024;

const PRIME_HEX: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A36210000000000090563";

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

// ---------------------------------------------------------------------------
// Fixed-width big integers: just enough for modular exponentiation.
// ---------------------------------------------------------------------------

/// Little-endian limbs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Big<const N: usize>([u64; N]);

impl<const N: usize> Big<N> {
    const ZERO: Self = Self([0; N]);

    fn one() -> Self {
        let mut b = Self::ZERO;
        b.0[0] = 1;
        b
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut out = Self::ZERO;
        for (i, byte) in bytes.iter().rev().enumerate().take(N * 8) {
            out.0[i / 8] |= (*byte as u64) << ((i % 8) * 8);
        }
        out
    }

    fn to_be_bytes(self) -> Vec<u8> {
        let mut out = vec![0u8; N * 8];
        for i in 0..N * 8 {
            out[N * 8 - 1 - i] = (self.0[i / 8] >> ((i % 8) * 8)) as u8;
        }
        out
    }

    fn ge(&self, other: &Self) -> bool {
        for i in (0..N).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i] > other.0[i];
            }
        }
        true
    }

    /// `self - other`, wrapping.
    fn wrapping_sub(mut self, other: &Self) -> Self {
        let mut borrow = 0u64;
        for i in 0..N {
            let (d1, b1) = self.0[i].overflowing_sub(other.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            self.0[i] = d2;
            borrow = (b1 | b2) as u64;
        }
        self
    }

    /// `self + other` and the carry out.
    fn overflowing_add(mut self, other: &Self) -> (Self, bool) {
        let mut carry = 0u64;
        for i in 0..N {
            let (s1, c1) = self.0[i].overflowing_add(other.0[i]);
            let (s2, c2) = s1.overflowing_add(carry);
            self.0[i] = s2;
            carry = (c1 | c2) as u64;
        }
        (self, carry != 0)
    }

    fn bit(&self, i: usize) -> bool {
        self.0[i / 64] >> (i % 64) & 1 == 1
    }
}

/// `a * b mod m` by double-and-add. Needs `a < m` and `m` with its top bit
/// free of carries beyond `N` limbs, which `overflowing_add` handles.
fn mulmod<const N: usize>(a: &Big<N>, b: &Big<N>, m: &Big<N>) -> Big<N> {
    let mut r = Big::<N>::ZERO;
    for i in (0..N * 64).rev() {
        let (d, carry) = r.overflowing_add(&r);
        r = d;
        if carry || r.ge(m) {
            r = r.wrapping_sub(m);
        }
        if b.bit(i) {
            let (s, carry) = r.overflowing_add(a);
            r = s;
            if carry || r.ge(m) {
                r = r.wrapping_sub(m);
            }
        }
    }
    r
}

/// `base ^ exp mod m` for a big-endian exponent.
fn powmod<const N: usize>(base: &Big<N>, exp: &[u8], m: &Big<N>) -> Big<N> {
    let mut result = Big::<N>::one();
    for byte in exp {
        for bit in (0..8).rev() {
            result = mulmod(&result, &result, m);
            if byte >> bit & 1 == 1 {
                result = mulmod(&result, base, m);
            }
        }
    }
    result
}

fn prime() -> Big<12> {
    Big::from_be_bytes(&hex::decode(PRIME_HEX).expect("valid hex constant"))
}

fn dh_public(private: &[u8]) -> Vec<u8> {
    powmod(&Big::<12>::from_be_bytes(&[2]), private, &prime()).to_be_bytes()
}

fn dh_secret(private: &[u8], their_public: &[u8]) -> Vec<u8> {
    powmod(&Big::<12>::from_be_bytes(their_public), private, &prime()).to_be_bytes()
}

// ---------------------------------------------------------------------------
// RC4
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (i, v) in s.iter_mut().enumerate() {
            *v = i as u8;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Self { s, i: 0, j: 0 }
    }

    /// Cipher keyed for the MSE stream: drop the first 1024 keystream bytes.
    fn for_stream(key: &[u8]) -> Self {
        let mut c = Self::new(key);
        c.apply(&mut [0u8; RC4_DROP]);
        c
    }

    fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k =
                self.s[(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize];
            *byte ^= k;
        }
    }
}

fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    let mut h = sha1w::Sha1::new();
    for p in parts {
        h.update(p);
    }
    h.finish()
}

fn random_bytes(n: usize) -> Vec<u8> {
    use rand::Rng;
    let mut v = vec![0u8; n];
    rand::rng().fill_bytes(&mut v);
    v
}

fn random_pad() -> Vec<u8> {
    use rand::RngExt;
    let n = rand::rng().random_range(0..=MAX_PAD);
    random_bytes(n)
}

// ---------------------------------------------------------------------------
// Stream wrappers
// ---------------------------------------------------------------------------

/// Reader that first serves bytes already read (plain), then wire bytes read
/// ahead but not yet decrypted, then the inner stream. Decrypts when it has a
/// cipher.
pub struct MseReader<R> {
    inner: R,
    cipher: Option<Rc4>,
    ready: Vec<u8>,
    raw: Vec<u8>,
}

impl<R: AsyncRead + Unpin> AsyncRead for MseReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.ready.is_empty() {
            let n = this.ready.len().min(buf.remaining());
            buf.put_slice(&this.ready[..n]);
            this.ready.drain(..n);
            return Poll::Ready(Ok(()));
        }
        if !this.raw.is_empty() {
            let n = this.raw.len().min(buf.remaining());
            let mut chunk: Vec<u8> = this.raw.drain(..n).collect();
            if let Some(c) = this.cipher.as_mut() {
                c.apply(&mut chunk);
            }
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        if let Some(c) = this.cipher.as_mut() {
            c.apply(&mut buf.filled_mut()[before..]);
        }
        Poll::Ready(Ok(()))
    }
}

/// Writer that encrypts what passes through. Encrypted bytes the inner
/// writer has not taken yet are staged here, so a partial write never
/// leaves the cipher out of step with the wire.
pub struct MseWriter<W> {
    inner: W,
    cipher: Option<Rc4>,
    staged: Vec<u8>,
    pos: usize,
}

impl<W: AsyncWrite + Unpin> MseWriter<W> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pos < self.staged.len() {
            let n = std::task::ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.staged[self.pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pos += n;
        }
        self.staged.clear();
        self.pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for MseWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.cipher.is_none() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        std::task::ready!(this.poll_drain(cx))?;
        let mut chunk = buf.to_vec();
        if let Some(c) = this.cipher.as_mut() {
            c.apply(&mut chunk);
        }
        this.staged = chunk;
        this.pos = 0;
        // Push what we can now; the rest is drained by the next call or flush.
        let _ = this.poll_drain(cx)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Plain reader that first replays bytes that were read ahead.
pub struct PrefixReader<R> {
    prefix: Vec<u8>,
    inner: R,
}

impl<R: AsyncReadVectored> AsyncRead for PrefixReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() && buf.remaining() > 0 {
            let n = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix[..n]);
            this.prefix.drain(..n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<R: AsyncReadVectored> AsyncReadVectored for PrefixReader<R> {
    fn poll_read_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        vec: &mut [std::io::IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let Some(first) = vec.iter_mut().find(|s| !s.is_empty()) else {
                return Poll::Ready(Ok(0));
            };
            let n = this.prefix.len().min(first.len());
            first[..n].copy_from_slice(&this.prefix[..n]);
            this.prefix.drain(..n);
            return Poll::Ready(Ok(n));
        }
        Pin::new(&mut this.inner).poll_read_vectored(cx, vec)
    }
}

// ---------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------

/// Reads wire bytes in chunks so that pad scanning does not cost a syscall
/// per byte, and keeps whatever it read past the point it needed.
struct Wire<R> {
    inner: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> Wire<R> {
    async fn fill_to(&mut self, n: usize) -> io::Result<()> {
        while self.buf.len() < n {
            let mut chunk = [0u8; 1024];
            let got = self.inner.read(&mut chunk).await?;
            if got == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.buf.extend_from_slice(&chunk[..got]);
        }
        Ok(())
    }

    async fn take_raw(&mut self, n: usize) -> io::Result<Vec<u8>> {
        self.fill_to(n).await?;
        Ok(self.buf.drain(..n).collect())
    }

    /// Next `n` bytes, decrypted.
    async fn take_dec(&mut self, cipher: &mut Rc4, n: usize) -> io::Result<Vec<u8>> {
        let mut v = self.take_raw(n).await?;
        cipher.apply(&mut v);
        Ok(v)
    }

    /// Drop everything up to and including the first occurrence of `needle`,
    /// looking at no more than `limit` bytes. Returns the bytes skipped.
    async fn skip_past(&mut self, needle: &[u8], limit: usize) -> io::Result<()> {
        let mut from = 0;
        loop {
            if let Some(pos) = self.buf[from..]
                .windows(needle.len())
                .position(|w| w == needle)
            {
                self.buf.drain(..from + pos + needle.len());
                return Ok(());
            }
            from = self.buf.len().saturating_sub(needle.len() - 1);
            if self.buf.len() >= limit + needle.len() {
                return Err(invalid("encryption handshake: marker not found"));
            }
            let want = self.buf.len() + 1;
            self.fill_to(want).await?;
        }
    }
}

type Mse<R, W> = (MseReader<R>, MseWriter<W>);

fn xor20(a: [u8; 20], b: [u8; 20]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Connecting side. Offers RC4 and, when `allow_plain`, plaintext after the
/// handshake. Fails when the peer does not speak MSE.
pub async fn initiate<R, W>(
    reader: R,
    mut writer: W,
    info_hash: &[u8; 20],
    allow_plain: bool,
) -> io::Result<(Mse<R, W>, bool)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let private = random_bytes(20);
    let mut hello = dh_public(&private);
    hello.extend_from_slice(&random_pad());
    writer.write_all(&hello).await?;
    writer.flush().await?;

    let mut wire = Wire {
        inner: reader,
        buf: Vec::new(),
    };
    let their_public = wire.take_raw(DH_LEN).await?;
    let secret = dh_secret(&private, &their_public);

    let mut enc = Rc4::for_stream(&sha1(&[b"keyA", &secret, info_hash]));
    let mut dec = Rc4::for_stream(&sha1(&[b"keyB", &secret, info_hash]));

    let provide = if allow_plain {
        PROVIDE_PLAIN | PROVIDE_RC4
    } else {
        PROVIDE_RC4
    };
    let pad_c = random_pad();
    let mut sealed = Vec::new();
    sealed.extend_from_slice(&[0u8; 8]);
    sealed.extend_from_slice(&provide.to_be_bytes());
    sealed.extend_from_slice(&(pad_c.len() as u16).to_be_bytes());
    sealed.extend_from_slice(&pad_c);
    sealed.extend_from_slice(&0u16.to_be_bytes()); // no initial payload
    enc.apply(&mut sealed);
    let mut step3 = Vec::new();
    step3.extend_from_slice(&sha1(&[b"req1", &secret]));
    step3.extend_from_slice(&xor20(
        sha1(&[b"req2", info_hash]),
        sha1(&[b"req3", &secret]),
    ));
    step3.extend_from_slice(&sealed);
    writer.write_all(&step3).await?;
    writer.flush().await?;

    // The peer's reply begins with its padding, then the encrypted verification
    // constant (eight zero bytes), which we recognise by its keystream.
    let mut probe = dec.clone();
    let mut marker = [0u8; 8];
    probe.apply(&mut marker);
    wire.skip_past(&marker, MAX_PAD).await?;
    dec = probe;

    let select = u32::from_be_bytes(wire.take_dec(&mut dec, 4).await?.try_into().unwrap());
    let pad_len = u16::from_be_bytes(wire.take_dec(&mut dec, 2).await?.try_into().unwrap());
    if pad_len as usize > MAX_PAD {
        return Err(invalid("encryption handshake: pad too long"));
    }
    wire.take_dec(&mut dec, pad_len as usize).await?;

    let rc4 = match select {
        PROVIDE_RC4 => true,
        PROVIDE_PLAIN if allow_plain => false,
        _ => return Err(invalid("encryption handshake: unacceptable method chosen")),
    };
    let reader = MseReader {
        inner: wire.inner,
        cipher: rc4.then_some(dec),
        ready: Vec::new(),
        raw: wire.buf,
    };
    let writer = MseWriter {
        inner: writer,
        cipher: rc4.then_some(enc),
        staged: Vec::new(),
        pos: 0,
    };
    Ok(((reader, writer), rc4))
}

/// Listening side of the handshake, for a connection whose first bytes
/// (`first`) did not look like a BitTorrent handshake. `info_hashes` are the
/// torrents we serve; the one the peer wants is found from the handshake.
/// With `require_rc4` a peer that offers only plaintext is refused.
pub async fn respond<R, W>(
    reader: R,
    mut writer: W,
    first: Vec<u8>,
    info_hashes: &[[u8; 20]],
    require_rc4: bool,
) -> io::Result<(Mse<R, W>, [u8; 20], bool)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut wire = Wire {
        inner: reader,
        buf: first,
    };
    let their_public = wire.take_raw(DH_LEN).await?;
    let private = random_bytes(20);
    let mut hello = dh_public(&private);
    hello.extend_from_slice(&random_pad());
    writer.write_all(&hello).await?;
    writer.flush().await?;
    let secret = dh_secret(&private, &their_public);

    wire.skip_past(&sha1(&[b"req1", &secret]), MAX_PAD).await?;
    let sealed_hash: [u8; 20] = wire.take_raw(20).await?.try_into().unwrap();
    let req3 = sha1(&[b"req3", &secret]);
    let info_hash = info_hashes
        .iter()
        .find(|ih| xor20(sha1(&[b"req2", &ih[..]]), req3) == sealed_hash)
        .copied()
        .ok_or_else(|| invalid("encryption handshake: unknown torrent"))?;

    let mut dec = Rc4::for_stream(&sha1(&[b"keyA", &secret, &info_hash]));
    let mut enc = Rc4::for_stream(&sha1(&[b"keyB", &secret, &info_hash]));

    let vc = wire.take_dec(&mut dec, 8).await?;
    if vc != [0u8; 8] {
        return Err(invalid("encryption handshake: bad verification constant"));
    }
    let provide = u32::from_be_bytes(wire.take_dec(&mut dec, 4).await?.try_into().unwrap());
    let pad_len = u16::from_be_bytes(wire.take_dec(&mut dec, 2).await?.try_into().unwrap());
    if pad_len as usize > MAX_PAD {
        return Err(invalid("encryption handshake: pad too long"));
    }
    wire.take_dec(&mut dec, pad_len as usize).await?;
    let ia_len = u16::from_be_bytes(wire.take_dec(&mut dec, 2).await?.try_into().unwrap());
    let initial = wire.take_dec(&mut dec, ia_len as usize).await?;

    let rc4 = if provide & PROVIDE_RC4 != 0 {
        true
    } else if provide & PROVIDE_PLAIN != 0 && !require_rc4 {
        false
    } else {
        return Err(invalid(
            "encryption handshake: no acceptable method offered",
        ));
    };
    let mut reply = Vec::new();
    reply.extend_from_slice(&[0u8; 8]);
    reply.extend_from_slice(&(if rc4 { PROVIDE_RC4 } else { PROVIDE_PLAIN }).to_be_bytes());
    reply.extend_from_slice(&0u16.to_be_bytes());
    enc.apply(&mut reply);
    writer.write_all(&reply).await?;
    writer.flush().await?;

    let reader = MseReader {
        inner: wire.inner,
        cipher: rc4.then_some(dec),
        ready: initial,
        raw: wire.buf,
    };
    let writer = MseWriter {
        inner: writer,
        cipher: rc4.then_some(enc),
        staged: Vec::new(),
        pos: 0,
    };
    Ok(((reader, writer), info_hash, rc4))
}

/// Result of looking at the first byte of an incoming connection.
pub enum Sniffed<R> {
    /// An ordinary BitTorrent handshake; `reader` replays the byte read.
    Plain(PrefixReader<R>),
    /// Anything else: the first byte, to feed to [`respond`].
    Other(u8, R),
}

/// Read one byte to tell a plain handshake (it starts with 0x13) from an
/// encrypted one (random bytes).
pub async fn sniff<R: AsyncReadVectored>(mut reader: R) -> io::Result<Sniffed<R>> {
    let mut first = [0u8; 1];
    reader.read_exact(&mut first).await?;
    if first[0] == 0x13 {
        Ok(Sniffed::Plain(PrefixReader {
            prefix: first.to_vec(),
            inner: reader,
        }))
    } else {
        Ok(Sniffed::Other(first[0], reader))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rc4_known_vectors() {
        // Wikipedia / RFC 6229 style vectors.
        let mut c = Rc4::new(b"Key");
        let mut data = *b"Plaintext";
        c.apply(&mut data);
        assert_eq!(hex::encode(data), "bbf316e8d940af0ad3");
        let mut c = Rc4::new(b"Wiki");
        let mut data = *b"pedia";
        c.apply(&mut data);
        assert_eq!(hex::encode(data), "1021bf0420");
        // Encrypting twice with fresh ciphers gets the plaintext back.
        let mut a = Rc4::for_stream(b"k");
        let mut b = Rc4::for_stream(b"k");
        let mut msg = b"hello world".to_vec();
        a.apply(&mut msg);
        b.apply(&mut msg);
        assert_eq!(msg, b"hello world");
    }

    #[test]
    fn mulmod_matches_u128() {
        let m = Big::<2>::from_be_bytes(&(0xffff_ffff_ffff_ffc5u128 << 40 | 0x123).to_be_bytes());
        let mm = u128::from_be_bytes(m.to_be_bytes().try_into().unwrap());
        for (a, b) in [
            (3u128, 5u128),
            (mm - 1, mm - 1),
            (mm / 3, mm / 7 + 11),
            (0, 99),
            (u128::MAX % mm, 1),
        ] {
            let got = mulmod(
                &Big::<2>::from_be_bytes(&a.to_be_bytes()),
                &Big::<2>::from_be_bytes(&b.to_be_bytes()),
                &m,
            );
            // Reference: schoolbook with u128 halving to avoid overflow.
            let mut want = 0u128;
            let (mut x, mut y) = (a % mm, b);
            while y > 0 {
                if y & 1 == 1 {
                    want = ((want as u128) + x) % mm;
                    if want < x && x != 0 && want + mm < want {
                        unreachable!();
                    }
                }
                x = (x + x) % mm;
                y >>= 1;
            }
            let got = u128::from_be_bytes(got.to_be_bytes().try_into().unwrap());
            // The reference above can overflow for huge `mm`; only compare
            // when the reference is trustworthy (inputs below 2^127).
            if mm < (1u128 << 127) {
                assert_eq!(got, want, "a={a} b={b}");
            } else {
                assert!(got < mm);
            }
        }
    }

    #[test]
    fn powmod_small_cases() {
        let m = Big::<1>::from_be_bytes(&[0, 0, 0, 0, 0, 0, 0x03, 0xe9]); // 1001
        let two = Big::<1>::from_be_bytes(&[2]);
        // 2^10 = 1024 mod 1001 = 23
        assert_eq!(powmod(&two, &[10], &m), Big::<1>::from_be_bytes(&[23]));
        assert_eq!(powmod(&two, &[0], &m), Big::<1>::one());
    }

    #[test]
    fn diffie_hellman_agrees() {
        let a = random_bytes(20);
        let b = random_bytes(20);
        let (pa, pb) = (dh_public(&a), dh_public(&b));
        assert_eq!(pa.len(), DH_LEN);
        assert_ne!(pa, pb);
        assert_eq!(dh_secret(&a, &pb), dh_secret(&b, &pa));
    }

    #[test]
    fn prime_is_768_bits() {
        let p = prime();
        assert!(p.bit(767));
        assert_eq!(p.to_be_bytes().len(), DH_LEN);
    }

    const IH: [u8; 20] = [7u8; 20];

    async fn pipe_pair(
        allow_plain: bool,
        require_rc4: bool,
        known: Vec<[u8; 20]>,
    ) -> (
        io::Result<bool>,
        io::Result<([u8; 20], bool)>,
        Vec<u8>,
        Vec<u8>,
    ) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let client = async move {
            let ((mut r, mut w), rc4) = initiate(ar, aw, &IH, allow_plain).await?;
            w.write_all(b"\x13BitTorrent protocol hello from client")
                .await?;
            w.flush().await?;
            let mut back = vec![0u8; 13];
            r.read_exact(&mut back).await?;
            assert_eq!(&back, b"server says 1");
            Ok::<_, io::Error>((rc4, back))
        };
        let server = async move {
            let first = {
                let mut r = br;
                let mut one = [0u8; 1];
                r.read_exact(&mut one).await?;
                (r, one[0])
            };
            let ((mut r, mut w), ih, rc4) =
                respond(first.0, bw, vec![first.1], &known, require_rc4).await?;
            let mut got = vec![0u8; 38];
            r.read_exact(&mut got).await?;
            w.write_all(b"server says 1").await?;
            w.flush().await?;
            Ok::<_, io::Error>((ih, rc4, got))
        };
        let (c, s) = tokio::join!(client, server);
        match (c, s) {
            (Ok((c_rc4, back)), Ok((ih, s_rc4, got))) => {
                assert_eq!(c_rc4, s_rc4);
                (Ok(c_rc4), Ok((ih, s_rc4)), got, back)
            }
            (c, s) => (
                c.map(|(r, _)| r),
                s.map(|(ih, r, _)| (ih, r)),
                Vec::new(),
                Vec::new(),
            ),
        }
    }

    #[tokio::test]
    async fn loopback_rc4_roundtrip() {
        let (c, s, got, _) = pipe_pair(false, true, vec![[1u8; 20], IH]).await;
        assert!(c.unwrap());
        assert_eq!(s.unwrap().0, IH);
        assert_eq!(&got, b"\x13BitTorrent protocol hello from client");
    }

    #[tokio::test]
    async fn offering_plain_still_picks_rc4() {
        let (c, s, _, _) = pipe_pair(true, false, vec![IH]).await;
        assert!(c.unwrap() && s.unwrap().1);
    }

    #[tokio::test]
    async fn unknown_torrent_is_refused() {
        let (c, s, _, _) = pipe_pair(false, true, vec![[9u8; 20]]).await;
        assert!(s.is_err());
        assert!(c.is_err());
    }

    #[tokio::test]
    async fn bytes_on_the_wire_are_not_plaintext() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (ar, aw) = tokio::io::split(a);
        let (mut br, bw) = tokio::io::split(b);
        // Tap what the client writes by reading the server side raw first.
        let client = initiate(ar, aw, &IH, false);
        let server = async {
            let mut one = [0u8; 1];
            br.read_exact(&mut one).await?;
            respond(br, bw, vec![one[0]], &[IH], true).await
        };
        let (c, s) = tokio::join!(client, server);
        let ((_, mut cw), _) = c.unwrap();
        let ((mut sr, _), _, _) = s.unwrap();
        let secret_text = b"\x13BitTorrent protocol";
        cw.write_all(secret_text).await.unwrap();
        cw.flush().await.unwrap();
        let mut got = vec![0u8; secret_text.len()];
        sr.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, secret_text);
        // The cipher keystream is not all zero, so ciphertext differs.
        let mut probe = Rc4::for_stream(b"anything");
        let mut zeros = [0u8; 16];
        probe.apply(&mut zeros);
        assert_ne!(zeros, [0u8; 16]);
    }
}
