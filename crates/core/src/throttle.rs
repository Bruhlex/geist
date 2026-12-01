//! Throttling: a slower network than the one there is, for what the `throttle` rule
//! matches ([`crate::rules::file::Throttle`]).
//!
//! **Bandwidth** is a token bucket per direction ([`Bucket`]): one pair per client
//! connection ([`Pair`], in the connection's context), or, when the rule says `per_host`,
//! one pair for every connection to a host together ([`Hosts`]). It is applied where the
//! bytes are copied — the bodies of HTTP/1, HTTP/2 and HTTP/3 exchanges as they pass
//! ([`Shaper::download`], [`Shaper::upload`]), the bytes of tunnels and WebSockets
//! ([`Shaper::copy`]) — a piece at a time, cut to [`quantum`] bytes: what waits for its turn
//! is one such piece, never a body. Nothing is read ahead of what may be passed on, so a
//! slow direction slows the side that sends into it, as a slow network would.
//!
//! **Latency** is added once per request, before the first byte of its response: the
//! response head is not delivered earlier than `latency` after the request was sent, as
//! Chrome DevTools has it ("minimum latency from request sent to response headers
//! received", in the DevTools protocol's `Network.emulateNetworkConditions`). A tunnel's
//! first byte from the site is held back the same way, once; a WebSocket's `101`.
//!
//! **The presets** are Chrome DevTools' own ([`preset`]), with its adjustment factors.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use crate::rules::{CompiledThrottle, Throttle, ThrottlePreset};
use crate::upstream::BodyStream;

/// How fast each direction goes and the latency of a request, as a throttle sets them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Speeds {
    /// From the site to the client, in bytes per second; `0.0`: not limited.
    pub down: f64,
    /// From the client to the site, in bytes per second; `0.0`: not limited.
    pub up: f64,
    pub latency_ms: f64,
    /// The preset these are, when they are one.
    pub preset: Option<ThrottlePreset>,
}

/// Bytes per second in kbit/s, as Chrome DevTools shows them.
fn kbps(bytes_per_second: f64) -> f64 {
    bytes_per_second * 8.0 / 1000.0
}

impl Speeds {
    /// What a record says of them: `Slow 4G as Chrome DevTools defines it (1440 kbit/s
    /// down, 675 kbit/s up, 562.5 ms latency)`, or the three numbers alone.
    pub fn said(&self) -> String {
        let rate = |bytes: f64, way: &str| if bytes > 0.0 { format!("{} kbit/s {way}", kbps(bytes)) } else { format!("{way} not limited") };
        let latency = if self.latency_ms > 0.0 { format!("{} ms latency", self.latency_ms) } else { "no latency".to_string() };
        let numbers = format!("{}, {}, {latency}", rate(self.down, "down"), rate(self.up, "up"));
        match self.preset {
            Some(preset) => format!("{} as Chrome DevTools defines it ({numbers})", preset.title()),
            None => numbers,
        }
    }
}

/// Chrome DevTools' network throttling presets, from `front_end/core/sdk/NetworkManager.ts`
/// of the devtools-frontend repository (read 2026-12-01; the menu,
/// `front_end/panels/mobile_throttling/ThrottlingPresets.ts`, lists Fast 4G, Slow 4G, 3G and
/// Offline in that order). The expressions are Chrome's own — bits per second over 8, times
/// its adjustment factors "to make DevTools' emulation more accurate", and the target
/// round-trip time times another — so the values are exactly what Chrome emulates:
///
/// ```text
/// Fast 4G  download: 9 * 1000 * 1000 / 8 * .9      upload: 1.5 * 1000 * 1000 / 8 * .9   latency: 60 * 2.75
/// Slow 4G  download: 1.6 * 1000 * 1000 / 8 * .9    upload: 750 * 1000 / 8 * .9          latency: 150 * 3.75
/// 3G       download: 500 * 1000 / 8 * .8           upload: 500 * 1000 / 8 * .8          latency: 400 * 5
/// ```
///
/// "Slow 4G" was called "Fast 3G" until May 2024 (crbug.com/342406608), and "3G" was "Slow
/// 3G". Offline is not a throttle here: a block rule that drops is.
pub fn preset(preset: ThrottlePreset) -> Speeds {
    let (down, up, latency_ms) = match preset {
        ThrottlePreset::Fast4g => (9.0 * 1000.0 * 1000.0 / 8.0 * 0.9, 1.5 * 1000.0 * 1000.0 / 8.0 * 0.9, 60.0 * 2.75),
        ThrottlePreset::Slow4g => (1.6 * 1000.0 * 1000.0 / 8.0 * 0.9, 750.0 * 1000.0 / 8.0 * 0.9, 150.0 * 3.75),
        ThrottlePreset::ThreeG => (500.0 * 1000.0 / 8.0 * 0.8, 500.0 * 1000.0 / 8.0 * 0.8, 400.0 * 5.0),
    };
    Speeds { down, up, latency_ms, preset: Some(preset) }
}

/// What a throttle sets: its preset's values, or its own numbers.
pub fn speeds(throttle: &Throttle) -> Speeds {
    match throttle.preset {
        Some(chosen) => preset(chosen),
        None => Speeds { down: throttle.down_kbps as f64 * 1000.0 / 8.0, up: throttle.up_kbps as f64 * 1000.0 / 8.0, latency_ms: throttle.latency_ms as f64, preset: None },
    }
}

/// The most that is passed on at once at `rate` bytes per second: a twentieth of a second's
/// worth, between 512 bytes and 16 KiB. What a throttled copy reads at a time, and the size
/// a body's pieces are cut to.
pub(crate) fn quantum(rate: f64) -> usize {
    (rate * 0.05).clamp(512.0, 16384.0) as usize
}

/// How much a bucket holds when it is full: a quantum, or 20 ms worth at a high rate (a
/// timer wakes a millisecond late, now and then: a bucket that held less would lose that).
fn burst(rate: f64) -> f64 {
    (quantum(rate) as f64).max(rate * 0.02)
}

/// A token bucket: bytes may pass at `rate` a second, a [`burst`] of them at once after a
/// pause. A taker that finds it short waits for what it took (the debt is the next taker's
/// to wait for too): however many take from one bucket, together they get its rate.
#[derive(Debug, Default)]
pub(crate) struct Bucket {
    state: Mutex<Option<(f64, Instant)>>,
}

impl Bucket {
    /// Waits until `n` bytes may pass at `rate` bytes per second. `rate` `0.0`: at once.
    pub(crate) async fn take(&self, n: usize, rate: f64) {
        if rate <= 0.0 || n == 0 {
            return;
        }
        let wait = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let full = burst(rate);
            let (tokens, at) = state.unwrap_or((full, now));
            let tokens = (tokens + now.saturating_duration_since(at).as_secs_f64() * rate).min(full) - n as f64;
            *state = Some((tokens, now));
            (tokens < 0.0).then(|| Duration::from_secs_f64(-tokens / rate))
        };
        if let Some(wait) = wait {
            tokio::time::sleep(wait).await;
        }
    }
}

/// The two buckets of one connection, or of one host.
#[derive(Debug, Default)]
pub(crate) struct Pair {
    pub down: Bucket,
    pub up: Bucket,
}

/// The pairs of the hosts a `per_host` throttle has been applied to: each is there while a
/// transfer to that host uses it, and forgotten after.
#[derive(Default)]
pub(crate) struct Hosts {
    pairs: Mutex<HashMap<String, Weak<Pair>>>,
}

impl Hosts {
    pub(crate) fn pair(&self, host: &str) -> Arc<Pair> {
        let mut pairs = self.pairs.lock().unwrap_or_else(|e| e.into_inner());
        let host = host.to_ascii_lowercase();
        if let Some(pair) = pairs.get(&host).and_then(Weak::upgrade) {
            return pair;
        }
        // Those nobody uses any more go, before the map is larger than what is in use.
        if pairs.len() >= 256 {
            pairs.retain(|_, pair| pair.strong_count() > 0);
        }
        let pair = Arc::new(Pair::default());
        pairs.insert(host, Arc::downgrade(&pair));
        pair
    }
}

/// What one exchange or tunnel is slowed by: the buckets it takes from, the rates, the
/// latency, and what its record says of it.
#[derive(Clone)]
pub(crate) struct Shaper {
    pair: Arc<Pair>,
    down: f64,
    up: f64,
    pub latency: Duration,
    /// For the record: `throttle: Slow 4G … for this connection`.
    pub note: String,
}

impl Shaper {
    /// The throttle as it applies to a transfer to `host`: on the connection's own buckets,
    /// or on the host's when it says `per_host`.
    pub(crate) fn new(throttle: &CompiledThrottle, connection: &Arc<Pair>, hosts: &Hosts, host: &str) -> Shaper {
        let (pair, whose) = match throttle.per_host {
            true => (hosts.pair(host), format!("shared by every connection to {host}")),
            false => (connection.clone(), "for this client connection".to_string()),
        };
        Shaper { pair, down: throttle.down, up: throttle.up, latency: throttle.latency, note: format!("throttle: {}, {whose}", throttle.said) }
    }

    /// A body from the site to the client, passed on as the down bucket lets it.
    pub(crate) fn download(&self, body: BodyStream) -> BodyStream {
        paced(body, self.pair.clone(), true, self.down)
    }

    /// Whether a body from the client to the site is slowed at all.
    pub(crate) fn slows_uploads(&self) -> bool {
        self.up > 0.0
    }

    /// A body from the client to the site, passed on as the up bucket lets it.
    pub(crate) fn upload(&self, body: BodyStream) -> BodyStream {
        paced(body, self.pair.clone(), false, self.up)
    }

    /// Copies `from` to `to` until `from` ends, as fast as this direction may go: `down`
    /// is the site's way to the client. The first byte waits until `hold_until`, when that
    /// is given (a tunnel's latency). `passed` is shown what went through, after it did.
    pub(crate) async fn copy<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &self,
        down: bool,
        from: &mut R,
        to: &mut W,
        mut hold_until: Option<Instant>,
        mut passed: impl FnMut(&[u8]),
    ) -> std::io::Result<()> {
        let (bucket, rate) = if down { (&self.pair.down, self.down) } else { (&self.pair.up, self.up) };
        let mut buf = vec![0u8; if rate > 0.0 { quantum(rate) } else { 32 * 1024 }];
        loop {
            let n = from.read(&mut buf).await?;
            if n == 0 {
                let _ = to.shutdown().await;
                return Ok(());
            }
            if let Some(at) = hold_until.take() {
                tokio::time::sleep_until(at).await;
            }
            bucket.take(n, rate).await;
            to.write_all(&buf[..n]).await?;
            to.flush().await?;
            passed(&buf[..n]);
        }
    }
}

/// `body`, its pieces cut to a [`quantum`] each and each let through when `pair`'s bucket of
/// that direction has room for it. One piece is held at a time; the next is not asked for
/// before this one has gone.
fn paced(body: BodyStream, pair: Arc<Pair>, down: bool, rate: f64) -> BodyStream {
    if rate <= 0.0 {
        return body;
    }
    let most = quantum(rate);
    Box::pin(futures_util::stream::unfold((body, None::<Bytes>, pair), move |(mut body, rest, pair)| async move {
        let mut piece = match rest {
            Some(rest) => rest,
            None => match body.next().await {
                Some(Ok(piece)) => piece,
                Some(Err(e)) => return Some((Err(e), (body, None, pair))),
                None => return None,
            },
        };
        let now = if piece.len() > most { piece.split_to(most) } else { std::mem::take(&mut piece) };
        let bucket = if down { &pair.down } else { &pair.up };
        bucket.take(now.len(), rate).await;
        Some((Ok(now), (body, (!piece.is_empty()).then_some(piece), pair)))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_presets_are_chrome_devtools_own() {
        // In bytes per second, as Chrome's expressions give them.
        let speeds = |preset: ThrottlePreset| {
            let s = super::preset(preset);
            (s.down, s.up, s.latency_ms)
        };
        assert_eq!(speeds(ThrottlePreset::Fast4g), (1_012_500.0, 168_750.0, 165.0));
        assert_eq!(speeds(ThrottlePreset::Slow4g), (180_000.0, 84_375.0, 562.5));
        assert_eq!(speeds(ThrottlePreset::ThreeG), (50_000.0, 50_000.0, 2000.0));
        // Said as DevTools shows them, in kbit/s.
        assert_eq!(super::preset(ThrottlePreset::Slow4g).said(), "Slow 4G as Chrome DevTools defines it (1440 kbit/s down, 675 kbit/s up, 562.5 ms latency)");
        assert_eq!(super::preset(ThrottlePreset::ThreeG).said(), "3G as Chrome DevTools defines it (400 kbit/s down, 400 kbit/s up, 2000 ms latency)");
        assert_eq!(super::preset(ThrottlePreset::Fast4g).said(), "Fast 4G as Chrome DevTools defines it (8100 kbit/s down, 1350 kbit/s up, 165 ms latency)");
        // A preset is what is in force; the numbers are kept for when it is taken off.
        let custom = Throttle { on: true, preset: None, down_kbps: 1600, up_kbps: 0, latency_ms: 150, ..Throttle::default() };
        assert_eq!(speeds_of(&custom), (200_000.0, 0.0, 150.0));
        assert_eq!(super::speeds(&custom).said(), "1600 kbit/s down, up not limited, 150 ms latency");
        assert_eq!(speeds_of(&Throttle { preset: Some(ThrottlePreset::ThreeG), ..custom }), (50_000.0, 50_000.0, 2000.0));
    }

    fn speeds_of(throttle: &Throttle) -> (f64, f64, f64) {
        let s = super::speeds(throttle);
        (s.down, s.up, s.latency_ms)
    }

    /// Whether `took` seconds is `expected`, give or take what a busy machine adds (a
    /// timer that wakes late, a thread that is not scheduled at once).
    fn about(took: f64, expected: f64) -> bool {
        took >= expected - 0.02 && took <= expected + 0.25
    }

    #[tokio::test]
    async fn a_bucket_lets_through_its_rate_and_its_takers_share_it() {
        let bucket = Bucket::default();
        let rate = 200_000.0;
        let began = Instant::now();
        // A full bucket lets its burst through at once; what is beyond waits for its turn.
        for _ in 0..20 {
            bucket.take(5_000, rate).await;
        }
        let took = began.elapsed().as_secs_f64();
        let expected = (100_000.0 - burst(rate)) / rate;
        assert!(about(took, expected), "{took} s, expected {expected} s");
        // Two takers at once get the rate between them, not each.
        let began = Instant::now();
        let shared = Arc::new(Bucket::default());
        let one = |b: Arc<Bucket>| async move {
            for _ in 0..10 {
                b.take(5_000, rate).await;
            }
        };
        tokio::join!(one(shared.clone()), one(shared.clone()));
        let took = began.elapsed().as_secs_f64();
        assert!(about(took, expected), "{took} s, expected {expected} s");
        // Not limited: nothing waits.
        let began = Instant::now();
        Bucket::default().take(1 << 30, 0.0).await;
        assert!(began.elapsed() < Duration::from_millis(5));
    }

    #[tokio::test]
    async fn a_paced_body_is_the_same_bytes_in_pieces_of_a_quantum() {
        let body: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let pieces: Vec<std::io::Result<Bytes>> = body.chunks(40_000).map(|c| Ok(Bytes::copy_from_slice(c))).collect();
        let rate = 200_000.0;
        let mut paced = paced(Box::pin(futures_util::stream::iter(pieces)), Arc::new(Pair::default()), true, rate);
        let (mut got, mut largest) = (Vec::new(), 0);
        let began = Instant::now();
        while let Some(piece) = paced.next().await {
            let piece = piece.unwrap();
            largest = largest.max(piece.len());
            got.extend_from_slice(&piece);
        }
        assert_eq!(got, body);
        assert_eq!(largest, quantum(rate));
        let took = began.elapsed().as_secs_f64();
        let expected = (100_000.0 - burst(rate)) / rate;
        assert!(about(took, expected), "{took} s, expected {expected} s");
    }
}
