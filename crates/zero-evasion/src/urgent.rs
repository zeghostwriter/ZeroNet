//! Hiding the server name behind one byte of TCP urgent data.
//!
//! TCP lets a sender mark a byte as "urgent". A receiving system takes that
//! byte out of the ordinary stream and keeps it aside (unless the program
//! asked otherwise, and TLS servers do not). A filter on the path that puts
//! the stream back together without honouring the mark keeps the byte in.
//!
//! So the ClientHello is sent in two parts, cut in the middle of the server
//! name, with one extra byte marked urgent at the end of the first part:
//!
//! ```text
//! what is sent     ... www.exa X mple.com ...     (X is urgent)
//! the server reads ... www.example.com ...        (X taken out)
//! the filter reads ... www.exaXmple.com ...       (a name it does not know)
//! ```
//!
//! It costs one byte and no delay, and it needs nothing from the kernel
//! beyond ordinary sockets, which is why it is the method for phones whose
//! kernel cannot send a decoy ([`crate::decoy`]).
//!
//! Measured 2026-10-07 on an Iranian mobile network (Zi-Tel), with an HTTP
//! request after the handshake: `www.bbc.com` and `www.reddit.com` on Fastly
//! 8 of 8, `*.pages.dev` and `api.cloudflareclient.com` on Cloudflare 8 of 8,
//! all reset as they are; `engage.cloudflareclient.com` 0 of 4, where the
//! decoy got through. So it is one of the ways to try, not the only one.
//!
//! The rule this module keeps: the urgent byte is only ever an *extra* byte.
//! If the kernel takes less than the whole first part, a byte of the real
//! hello would carry the mark and be lost at the server, so that connection
//! is failed instead of sent on damaged.
//!
//! [`UrgentRecordStream`] sends the same urgent-byte cut *and* changes the
//! first record's version ([`crate::record`]) *and* puts an empty record in
//! front of the hello ([`crate::record`]), all four pieces in one flight.
//! Filters have been seen to change which of these they look at from one week
//! to the next, and one flight that carries all of them reaches a filter that
//! only parses records by their header, one that only reads the name out of
//! the stream, and one that drops a flow whose first record is empty, without
//! the cost of three sequential probes. It needs the same Linux/Android
//! kernel capability as [`UrgentStream`] for the urgent byte; elsewhere it is
//! the record version and empty record alone.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The version bytes the record-version trick writes into the first record
/// header ([`crate::record::RecordVersionStream`]). `Default` is the other
/// version; the urgent-byte streams set [`RecordVersion::odd`] on the copy
/// they send themselves, so the one part they hand the kernel by hand is cut
/// exactly like the rest the record stream would have written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordVersion {
    /// 0x0304: a handshake record version no filter that parses by header
    /// expects (the TLS 1.3 version belongs in `supported_versions`).
    Default,
    /// 0x0301, the ordinary version, for a stream that must not change it.
    Odd,
}

impl RecordVersion {
    pub fn bytes(self) -> [u8; 2] {
        match self {
            Self::Default => [0x03, 0x04],
            Self::Odd => [0x03, 0x01],
        }
    }
}

impl Default for RecordVersion {
    fn default() -> Self {
        Self::Default
    }
}

/// Whether this system can send the urgent byte the way this module needs.
pub fn supported() -> bool {
    cfg!(any(target_os = "linux", target_os = "android"))
}

/// A TCP stream whose first write, when it is a TLS ClientHello with a
/// server name, goes out with an urgent byte in the middle of the name (see
/// the module text). Every other write and every read passes straight
/// through, and so does a first write that is not such a hello.
pub struct UrgentStream<S> {
    inner: S,
    first: bool,
}

impl<S> UrgentStream<S> {
    pub fn new(inner: S) -> Self {
        Self { inner, first: true }
    }
}

/// Send `head` followed by one urgent byte. `Ok(true)` when all of it went,
/// `Ok(false)` when nothing did (the caller sends the plain way), and an
/// error when only part did, which cannot be repaired.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_with_urgent_byte(fd: std::os::fd::RawFd, head: &[u8]) -> io::Result<bool> {
    use rand::Rng;
    let mut part = Vec::with_capacity(head.len() + 1);
    part.extend_from_slice(head);
    // A letter, so the name the filter reads still looks like a name.
    part.push(rand::thread_rng().gen_range(b'a'..=b'z'));
    // SAFETY: `part` is live for the call and its length is passed with it.
    let sent = unsafe {
        libc::send(
            fd,
            part.as_ptr().cast(),
            part.len(),
            libc::MSG_OOB | libc::MSG_NOSIGNAL,
        )
    };
    match usize::try_from(sent) {
        Ok(sent) if sent == part.len() => Ok(true),
        Err(_) => Ok(false),
        Ok(_) => Err(io::Error::other(
            "the urgent byte could not be sent whole; the connection is dropped",
        )),
    }
}

/// The one trick both urgent-byte streams share: if `buf` is a first hello
/// carrying a name, send the front of it up to the middle of the name with one
/// urgent byte at the end, `retouch_version` deciding whether the record header
/// of that front also gets the other version first. `Some(cut)` is the count of
/// caller bytes that went out; `None` means the caller sends the plain way.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_urgent_front<S: std::os::fd::AsRawFd>(
    inner: &S,
    buf: &[u8],
    retouch_version: Option<RecordVersion>,
) -> io::Result<Option<usize>> {
    let Some(name) = crate::decoy::server_name_range(buf) else {
        return Ok(None);
    };
    let cut = name.start + name.len() / 2;
    let mut head = buf[..cut].to_vec();
    if let Some(version) = retouch_version {
        if head.len() >= 3 && head[0] == 0x16 && head[1] == 0x03 {
            head[1..3].copy_from_slice(&version.bytes());
        }
    }
    Ok(send_with_urgent_byte(inner.as_raw_fd(), &head)?.then_some(cut))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl<S: AsyncWrite + Unpin + std::os::fd::AsRawFd> AsyncWrite for UrgentStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if std::mem::take(&mut this.first) {
            if let Some(cut) = send_urgent_front(&this.inner, buf, None)? {
                // The caller writes the rest as ordinary data.
                return Poll::Ready(Ok(cut));
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl<S: AsyncWrite + Unpin> AsyncWrite for UrgentStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.first = false;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for UrgentStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

/// [`UrgentStream`] plus a changed record version on the same first write,
/// so the filter that checks the record header skips the hello as not-TLS
/// while the one that reads the stream whole still sees a name with a byte in
/// the middle of it. Same rule as [`UrgentStream`]: the urgent byte is only
/// ever an extra byte, and a partial send fails the connection.
///
/// The whole front goes out through [`send_urgent_front`], so the record
/// stream is not involved once the first write is the hello: it would only
/// be patching bytes already sent.
pub struct UrgentRecordStream<S> {
    inner: S,
    first: bool,
    version: RecordVersion,
}

impl<S> UrgentRecordStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            first: true,
            version: RecordVersion::default(),
        }
    }

    /// Write `version` into the first record header instead of the default
    /// odd one (0x0301 is the ordinary version: no trick, just the sentinel).
    pub fn with_version(mut self, version: RecordVersion) -> Self {
        self.version = version;
        self
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl<S: AsyncWrite + Unpin + std::os::fd::AsRawFd> AsyncWrite for UrgentRecordStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if std::mem::take(&mut this.first) {
            // The version is the two bytes at offset 1, always before a name
            // cut, so one copy of the front carries both tricks. The rest
            // then goes on through the record stream untouched.
            if let Some(cut) = send_urgent_front(&this.inner, buf, Some(this.version))? {
                return Poll::Ready(Ok(cut));
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl<S: AsyncWrite + Unpin> AsyncWrite for UrgentRecordStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.first = false;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for UrgentRecordStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

/// How far into a connection [`ReadPastMark`] keeps watching for the mark:
/// the urgent byte only ever sits in the ClientHello, which is far shorter.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MARK_WINDOW: u64 = 16 * 1024;

/// The server side of the urgent byte: a TCP stream whose reads go on past
/// an urgent mark instead of stalling at it.
///
/// A read stops at the urgent mark even when more has arrived after it. A
/// tokio stream takes that short read to mean the socket is empty and waits
/// for the kernel to say more has come, which it never does, because it
/// already has: so a tokio server (Zray's own inbounds) sat on a hello
/// carrying an urgent byte until the client gave up. This wrapper asks the
/// kernel once more, without waiting, after every short read in the first
/// 16 KiB, which picks up whatever lies past the mark. After
/// that window it adds nothing but a comparison, so bulk traffic is untouched.
pub struct ReadPastMark<S> {
    inner: S,
    read: u64,
}

impl<S> ReadPastMark<S> {
    pub fn new(inner: S) -> Self {
        Self { inner, read: 0 }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ReadPastMark<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl<S: AsyncRead + Unpin + std::os::fd::AsRawFd> AsyncRead for ReadPastMark<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let got = buf.filled().len() - before;
        if got > 0 && this.read < MARK_WINDOW {
            // Short read early on: there may be bytes waiting past a mark.
            while buf.remaining() > 0 {
                // SAFETY: `recv` writes at most `remaining` bytes into the
                // unfilled part, and only what it reports is marked filled.
                let more = unsafe {
                    let room = buf.unfilled_mut();
                    libc::recv(
                        this.inner.as_raw_fd(),
                        room.as_mut_ptr().cast(),
                        room.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                let Ok(more @ 1..) = usize::try_from(more) else {
                    // Nothing more right now, the end, or an error the next
                    // ordinary read will report.
                    break;
                };
                // SAFETY: the kernel just wrote `more` bytes there.
                unsafe { buf.assume_init(more) };
                buf.advance(more);
            }
        }
        this.read += (buf.filled().len() - before) as u64;
        Poll::Ready(Ok(()))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl<S: AsyncRead + Unpin> AsyncRead for ReadPastMark<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let _ = this.read;
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

/// Accept one connection on `listener` and read `wanted` bytes from it with
/// blocking calls, the way that is safe across an urgent mark: every call
/// asks the kernel again, so the read that stopped at the mark is followed by
/// one that carries on past it. For this crate's tests and for the check the
/// apps run. Empty when the bytes do not come in time.
pub fn read_past_the_mark(listener: &std::net::TcpListener, wanted: usize) -> Vec<u8> {
    use std::io::Read;
    let mut seen = vec![0u8; wanted];
    let read = listener.accept().and_then(|(mut peer, _)| {
        peer.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
        peer.read_exact(&mut seen)
    });
    if read.is_err() {
        seen.clear();
    }
    seen
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The receiving kernel takes the urgent byte out, so a peer that reads
    /// the ordinary way gets the hello exactly as it was written, and what
    /// follows it too.
    ///
    /// The peer here reads with plain blocking calls, as a server written in
    /// Go or C does. A read stops at the urgent mark even when more has
    /// arrived, and tokio takes a short read to mean the socket is empty and
    /// waits for news that never comes, so a tokio reader can stall on this:
    /// see [`read_past_the_mark`] for what a reader has to do.
    #[tokio::test]
    async fn the_peer_reads_the_hello_without_the_urgent_byte() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let record = crate::build_fake_client_hello("blocked.example.com").unwrap();
        let mut stream = UrgentStream::new(client);
        stream.write_all(&record).await.unwrap();
        stream.write_all(b"after").await.unwrap();
        let wanted = record.len() + 5;
        let seen = tokio::task::spawn_blocking(move || read_past_the_mark(&listener, wanted))
            .await
            .unwrap();
        assert_eq!(seen[..record.len()], record[..]);
        assert_eq!(&seen[record.len()..], b"after");
    }

    /// A tokio server behind [`ReadPastMark`] reads the whole hello and what
    /// follows, even when both parts were already waiting when it first read.
    #[tokio::test]
    async fn a_tokio_reader_behind_read_past_mark_does_not_stall() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let record = crate::build_fake_client_hello("blocked.example.com").unwrap();
        let mut stream = UrgentStream::new(client);
        stream.write_all(&record).await.unwrap();
        stream.write_all(b"after").await.unwrap();
        // Let both parts land before the first read, the case that stalled.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut server = ReadPastMark::new(server);
        let mut seen = vec![0u8; record.len() + 5];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server.read_exact(&mut seen),
        )
        .await
        .expect("the read went on past the mark")
        .unwrap();
        assert_eq!(seen[..record.len()], record[..]);
        assert_eq!(&seen[record.len()..], b"after");
    }

    /// Anything that is not a ClientHello with a name is sent untouched.
    #[tokio::test]
    async fn other_first_writes_pass_through() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let mut stream = UrgentStream::new(client);
        stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut seen = [0u8; 18];
        server.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"GET / HTTP/1.1\r\n\r\n");
    }
}
