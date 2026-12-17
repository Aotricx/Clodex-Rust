//! Empirical constant-time checks in the style of dudect ("dude, is my code constant time?",
//! Reparaz, Balasch and Verbauwhede, eprint 2016/1123).
//!
//! Each check feeds one primitive two classes of secret input, interleaved at random: class 0
//! (usually a fixed or specially shaped value) and class 1 (usually fresh random values). The
//! harness times every measurement with the cycle or tick counter and runs Welch's t-test
//! between the two timing distributions: on the raw data, after cropping at a range of upper
//! percentiles (to drop interrupts and other one-sided noise), and as a second-order (variance)
//! test. A primitive whose running time depends on the secret shows a |t| that keeps growing
//! with the sample count; |t| > 4.5 is the usual leak threshold. One run that crosses it is
//! re-measured, and a check fails only if every attempt crosses it (a sustained leak).
//!
//! The checks are `#[ignore]` tests and only mean something in an optimized build, pinned to one
//! core on a quiet machine. See PORTING.md ("Constant-time checks") for how to run them.
//! `CLODEX_DUDECT_SAMPLES` overrides the number of measurements per attempt (default 1e6).

use super::aead::{Aead, TAG_LEN};
use super::aes::AesKey;
use super::chacha20poly1305::{ChaCha20Poly1305, Poly1305, chacha20_block};
use super::ct::constant_time_eq;
use super::ec::p256_ecdh;
use super::gcm::{Aes128Gcm, Aes256Gcm, Ghash};
use super::hash::{HashAlg, hkdf_expand, hmac};
use super::random::fill_random;
use super::sha256::sha256;
use super::x25519::{x25519, x25519_base};
use std::hint::black_box;

/// |t| above this means the two classes are distinguishable.
const THRESHOLD: f64 = 4.5;
/// Attempts before a check is declared leaky (every one must exceed the threshold).
const ATTEMPTS: usize = 3;
/// Measurements generated and timed together; inputs are produced before the chunk is timed.
const CHUNK: usize = 1024;
/// Upper-percentile crops (dudect uses 1 - 0.5^(10 (i+1) / P)).
const PERCENTILES: usize = 24;
/// Each test needs this many samples per class before it is taken into account.
const MIN_PER_CLASS: f64 = 10_000.0;

/// Small fast PRNG for input generation (splitmix64, seeded from the OS).
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new() -> Self {
        let mut seed = [0u8; 8];
        fill_random(&mut seed);
        Rng(u64::from_le_bytes(seed))
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    pub(crate) fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    pub(crate) fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        self.fill(&mut b);
        b
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// Serializing read of the highest-resolution counter userspace has: the TSC on x86_64 (fenced
/// so the measured code cannot drift across it), the virtual counter on aarch64 (24 MHz on Apple
/// silicon, hence the batching below), `Instant` elsewhere.
#[inline(always)]
fn ticks() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let (lo, hi): (u32, u32);
        // SAFETY: lfence/rdtsc only read the timestamp counter; no memory is touched.
        unsafe {
            std::arch::asm!("lfence", "rdtsc", "lfence", out("eax") lo, out("edx") hi, options(nostack));
        }
        ((hi as u64) << 32) | lo as u64
    }
    #[cfg(target_arch = "aarch64")]
    {
        let t: u64;
        // SAFETY: isb + reading CNTVCT_EL0 is permitted at EL0 on Linux and macOS.
        unsafe {
            std::arch::asm!("isb", "mrs {t}, cntvct_el0", "isb", t = out(reg) t, options(nostack))
        };
        t
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        use std::sync::OnceLock;
        use std::time::Instant;
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_nanos() as u64
    }
}

/// Welford running mean/variance per class and the resulting Welch t statistic.
#[derive(Clone, Default)]
struct TTest {
    n: [f64; 2],
    mean: [f64; 2],
    m2: [f64; 2],
}

impl TTest {
    fn push(&mut self, class: usize, x: f64) {
        self.n[class] += 1.0;
        let d = x - self.mean[class];
        self.mean[class] += d / self.n[class];
        self.m2[class] += d * (x - self.mean[class]);
    }

    fn t(&self) -> Option<f64> {
        if self.n[0] < MIN_PER_CLASS || self.n[1] < MIN_PER_CLASS {
            return None;
        }
        let v0 = self.m2[0] / (self.n[0] - 1.0);
        let v1 = self.m2[1] / (self.n[1] - 1.0);
        let den = (v0 / self.n[0] + v1 / self.n[1]).sqrt();
        Some(if den == 0.0 {
            0.0
        } else {
            (self.mean[0] - self.mean[1]) / den
        })
    }
}

/// The outcome of one attempt.
struct Attempt {
    max_t: f64,
    which: String,
    samples: usize,
    mean: [f64; 2],
}

fn test_name(i: usize, thresholds: &[f64]) -> String {
    match i {
        0 => "raw".into(),
        i if i <= thresholds.len() => format!("crop{}", i - 1),
        _ => "2nd-order".into(),
    }
}

/// One attempt: `samples` measurements, each timing `batch` consecutive inputs of one class.
fn attempt<T, R>(
    samples: usize,
    batch: usize,
    make: &mut impl FnMut(usize, &mut Rng) -> T,
    op: &mut impl FnMut(&T) -> R,
) -> Attempt {
    let mut rng = Rng::new();
    let mut inputs: Vec<T> = Vec::with_capacity(CHUNK * batch);
    let mut classes = [0usize; CHUNK];
    let mut times = [0u64; CHUNK];
    let mut run_chunk = |rng: &mut Rng, inputs: &mut Vec<T>, times: &mut [u64; CHUNK]| {
        inputs.clear();
        for c in classes.iter_mut() {
            *c = rng.below(2);
            for _ in 0..batch {
                inputs.push(make(*c, rng));
            }
        }
        for (m, t) in times.iter_mut().enumerate() {
            let slice = &inputs[m * batch..(m + 1) * batch];
            let t0 = ticks();
            for x in slice {
                black_box(op(black_box(x)));
            }
            let t1 = ticks();
            *t = t1.wrapping_sub(t0);
        }
        classes
    };

    // Warm up caches, branch predictors and clocks, then derive the crop thresholds from the
    // pooled distribution of a few chunks that are not otherwise used.
    let mut warm = Vec::new();
    for _ in 0..(samples / 50).clamp(CHUNK, 16 * CHUNK) / CHUNK {
        run_chunk(&mut rng, &mut inputs, &mut times);
        warm.extend(times.iter().map(|&t| t as f64));
    }
    warm.sort_by(f64::total_cmp);
    let thresholds: Vec<f64> = (0..PERCENTILES)
        .map(|i| {
            let p = 1.0 - 0.5f64.powf(10.0 * (i + 1) as f64 / PERCENTILES as f64);
            warm[((warm.len() as f64 * p) as usize).min(warm.len() - 1)]
        })
        .collect();

    let mut tests = vec![TTest::default(); PERCENTILES + 2];
    let mut done = 0;
    while done < samples {
        let classes = run_chunk(&mut rng, &mut inputs, &mut times);
        for (&c, &t) in classes.iter().zip(times.iter()) {
            let x = t as f64;
            tests[0].push(c, x);
            for (test, &th) in tests[1..=PERCENTILES].iter_mut().zip(&thresholds) {
                if x < th {
                    test.push(c, x);
                }
            }
            // Second order: squared deviation from the class mean, on the tightest crop (about
            // the 25th percentile, so interrupts cannot dominate the variance).
            if x < thresholds[0] {
                let d = x - tests[1].mean[c];
                tests[PERCENTILES + 1].push(c, d * d);
            }
        }
        done += CHUNK;
    }

    let (mut max_t, mut which) = (0.0f64, String::from("none"));
    for (i, test) in tests.iter().enumerate() {
        if let Some(t) = test.t()
            && t.abs() > max_t.abs()
        {
            max_t = t;
            which = test_name(i, &thresholds);
        }
    }
    Attempt {
        max_t,
        which,
        samples: done,
        mean: [
            tests[0].mean[0] / batch as f64,
            tests[0].mean[1] / batch as f64,
        ],
    }
}

fn samples() -> usize {
    let n: f64 = std::env::var("CLODEX_DUDECT_SAMPLES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1e6);
    (n as usize).max(4 * CHUNK)
}

/// Runs a check and panics on a sustained leak. `make(class, rng)` builds one input outside the
/// timed region; `op` is the secret-dependent work being timed. `batch` inputs (all of the same
/// class) are timed per measurement so fast operations stay well above the counter resolution.
pub(crate) fn check<T, R>(
    name: &str,
    batch: usize,
    make: impl FnMut(usize, &mut Rng) -> T,
    op: impl FnMut(&T) -> R,
) {
    if let Some(worst) = run(name, batch, make, op) {
        panic!("dudect {name}: sustained |t| >= {worst:.2} over {ATTEMPTS} attempts (leak)");
    }
}

/// Like `check` but only reports: for effects that are known to come from the hardware rather
/// than from our code (see the entries that use it), kept so they can be re-measured.
fn observe<T, R>(
    name: &str,
    batch: usize,
    make: impl FnMut(usize, &mut Rng) -> T,
    op: impl FnMut(&T) -> R,
) {
    if let Some(worst) = run(name, batch, make, op) {
        println!("dudect {name:<44} verdict: sustained |t| >= {worst:.2} (report only)");
    }
}

/// `check` where the CPU can be put in data-independent-timing mode, `observe` on x86_64. User
/// space there has no such switch, and the Zen 4 test machine times SHA-256 by operand value
/// (about 0.1%; `sha256_fixed_a_vs_fixed_b` shows it with two fixed blocks and identical code
/// paths, and the release assembly has no data-dependent branch or address), which keeps the
/// SHA-2 entries near or above the threshold there regardless of our code.
fn check_sha2<T, R>(
    name: &str,
    batch: usize,
    make: impl FnMut(usize, &mut Rng) -> T,
    op: impl FnMut(&T) -> R,
) {
    if cfg!(target_arch = "x86_64") {
        observe(name, batch, make, op);
    } else {
        check(name, batch, make, op);
    }
}

/// Returns the smallest |t| seen if every attempt exceeded the threshold.
fn run<T, R>(
    name: &str,
    batch: usize,
    mut make: impl FnMut(usize, &mut Rng) -> T,
    mut op: impl FnMut(&T) -> R,
) -> Option<f64> {
    let n = samples();
    #[cfg(target_arch = "aarch64")]
    if std::env::var_os("CLODEX_DUDECT_DIT").is_some() {
        // Keep DIT set for the rest of this thread's run. The guard checks for FEAT_DIT and
        // uses the generic register name: `msr dit, #1` only assembles where the target
        // enables FEAT_DIT (Apple), not on generic aarch64 Linux or Windows.
        std::mem::forget(crate::crypto::ct::DitGuard::new());
    }
    let mut worst = f64::INFINITY;
    for i in 1..=ATTEMPTS {
        let a = attempt(n, batch, &mut make, &mut op);
        println!(
            "dudect {name:<44} attempt {i}: n={:<8} max|t|={:>7.2} ({}) ticks/op class0={:.2} class1={:.2}",
            a.samples,
            a.max_t.abs(),
            a.which,
            a.mean[0],
            a.mean[1],
        );
        worst = worst.min(a.max_t.abs());
        if a.max_t.abs() <= THRESHOLD {
            println!("dudect {name:<44} verdict: no leak detected");
            return None;
        }
    }
    Some(worst)
}

/// Flips one bit of byte `at` (first or last) to build a near-miss of `good`.
fn near_miss<const N: usize>(good: &[u8; N], class: usize) -> [u8; N] {
    let mut b = *good;
    b[if class == 0 { 0 } else { N - 1 }] ^= 1;
    b
}

// ---- Comparisons -------------------------------------------------------------------------

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn ct_eq_mismatch_first_vs_last_byte() {
    check(
        "constant_time_eq 32B: mismatch byte 0 vs 31",
        64,
        |c, r| {
            let a: [u8; 32] = r.bytes();
            (a, near_miss(&a, c))
        },
        |(a, b)| constant_time_eq(a, b),
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn ct_eq_equal_vs_random() {
    check(
        "constant_time_eq 32B: equal vs random",
        64,
        |c, r| {
            let a: [u8; 32] = r.bytes();
            (a, if c == 0 { a } else { r.bytes() })
        },
        |(a, b)| constant_time_eq(a, b),
    );
}

// ---- AEAD tag verification ---------------------------------------------------------------

fn tag_check<A: Aead>(name: &str, aead: A) {
    check(
        name,
        4,
        |c, r| {
            let nonce: [u8; 12] = r.bytes();
            let sealed = aead.seal(&nonce, b"hdr", &r.bytes::<64>());
            let mut good = [0u8; 64 + TAG_LEN];
            good.copy_from_slice(&sealed);
            let mut bad = good;
            bad[if c == 0 { 64 } else { 64 + TAG_LEN - 1 }] ^= 1;
            (nonce, bad)
        },
        |(nonce, ct)| aead.open(nonce, b"hdr", ct),
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn aes128gcm_open_tag_mismatch_first_vs_last_byte() {
    tag_check(
        "AES-128-GCM open 64B: bad tag byte 0 vs 15",
        Aes128Gcm::new(&Rng::new().bytes()),
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn aes256gcm_open_tag_mismatch_first_vs_last_byte() {
    tag_check(
        "AES-256-GCM open 64B: bad tag byte 0 vs 15",
        Aes256Gcm::new(&Rng::new().bytes()),
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn chacha20poly1305_open_tag_mismatch_first_vs_last_byte() {
    tag_check(
        "ChaCha20-Poly1305 open 64B: bad tag byte 0 vs 15",
        ChaCha20Poly1305::new(&Rng::new().bytes()),
    );
}

// ---- AES, GHASH, AES-GCM -----------------------------------------------------------------

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn aes128_key_schedule_and_block_zero_vs_random_key() {
    check(
        "AES-128 expand+encrypt: zero vs random key",
        8,
        |c, r| if c == 0 { [0u8; 16] } else { r.bytes() },
        |k| {
            let key = AesKey::new(k);
            let mut b = [0x42u8; 16];
            key.encrypt_block(&mut b);
            b
        },
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn aes256_block_zero_vs_random_plaintext() {
    let key = AesKey::new(&Rng::new().bytes::<32>());
    check(
        "AES-256 encrypt4: zero vs random blocks",
        16,
        |c, r| if c == 0 { [0u8; 64] } else { r.bytes() },
        |b| {
            let mut b = *b;
            key.encrypt4(&mut b);
            b
        },
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn ghash_zero_vs_random_h() {
    let data: [u8; 64] = Rng::new().bytes();
    check(
        "GHASH 64B: zero vs random H",
        16,
        |c, r| if c == 0 { [0u8; 16] } else { r.bytes() },
        |h| {
            let mut g = Ghash::new(h);
            g.update_padded(&data);
            g.finish()
        },
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn ghash_fixed_h_zero_vs_random_data() {
    let h: [u8; 16] = Rng::new().bytes();
    check(
        "GHASH 64B: zero vs random data",
        16,
        |c, r| if c == 0 { [0u8; 64] } else { r.bytes() },
        |d| {
            let mut g = Ghash::new(&h);
            g.update_padded(d);
            g.finish()
        },
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn aes128gcm_seal_fixed_vs_random_key() {
    let fixed: [u8; 16] = Rng::new().bytes();
    check(
        "AES-128-GCM new+seal 64B: fixed vs random key",
        4,
        |c, r| if c == 0 { fixed } else { r.bytes() },
        |k| Aes128Gcm::new(k).seal(&[7; 12], b"hdr", &[0x5a; 64]),
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn aes256gcm_seal_zero_vs_random_key() {
    check(
        "AES-256-GCM new+seal 64B: zero vs random key",
        4,
        |c, r| if c == 0 { [0u8; 32] } else { r.bytes() },
        |k| Aes256Gcm::new(k).seal(&[7; 12], b"hdr", &[0x5a; 64]),
    );
}

// ---- ChaCha20, Poly1305 ------------------------------------------------------------------

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn chacha20_zero_vs_random_key() {
    check(
        "ChaCha20 block: zero vs random key",
        16,
        |c, r| {
            if c == 0 {
                [0u32; 8]
            } else {
                std::array::from_fn(|_| r.next_u64() as u32)
            }
        },
        |k| chacha20_block(k, 1, &[0, 0, 0x4a]),
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn poly1305_zero_vs_random_key() {
    let data: [u8; 64] = Rng::new().bytes();
    check(
        "Poly1305 64B: zero vs random key",
        16,
        |c, r| if c == 0 { [0u8; 32] } else { r.bytes() },
        |k| {
            let mut p = Poly1305::new(k);
            p.update_padded(&data);
            p.finish()
        },
    );
}

/// Hits the final conditional subtraction (h >= p) both ways: all-0xff accumulators vs random.
#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn poly1305_ff_vs_random_message() {
    let key: [u8; 32] = Rng::new().bytes();
    check(
        "Poly1305 64B: 0xff.. vs random message",
        16,
        |c, r| if c == 0 { [0xffu8; 64] } else { r.bytes() },
        |m| {
            let mut p = Poly1305::new(&key);
            p.update_padded(m);
            p.finish()
        },
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn chacha20poly1305_seal_fixed_vs_random_key() {
    let fixed: [u8; 32] = Rng::new().bytes();
    check(
        "ChaCha20-Poly1305 new+seal 64B: fixed vs random key",
        4,
        |c, r| if c == 0 { fixed } else { r.bytes() },
        |k| ChaCha20Poly1305::new(k).seal(&[7; 12], b"hdr", &[0x5a; 64]),
    );
}

// ---- X25519 ------------------------------------------------------------------------------

/// A scalar whose bits are set with probability 1/8 (Hamming weight about 32 of 256).
fn sparse_scalar(r: &mut Rng) -> [u8; 32] {
    std::array::from_fn(|_| {
        let v = r.next_u64();
        (0..8).fold(0u8, |acc, i| acc | ((((v >> (3 * i)) & 7 == 0) as u8) << i))
    })
}

fn x25519_check(name: &str, mut class0: impl FnMut(&mut Rng) -> [u8; 32]) {
    let peer = x25519_base(&Rng::new().bytes());
    check(
        name,
        1,
        |c, r| if c == 0 { class0(r) } else { r.bytes() },
        |k| x25519(k, &peer),
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn x25519_fixed_vs_random_scalar() {
    let fixed = Rng::new().bytes();
    x25519_check("X25519: fixed vs random scalar", |_| fixed);
}

/// After clamping, an all-zero scalar has a single set bit (2^254): the lowest-weight scalar.
#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn x25519_low_weight_vs_random_scalar() {
    x25519_check("X25519: low-weight (2^254) vs random scalar", |_| [0; 32]);
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn x25519_high_weight_vs_random_scalar() {
    x25519_check("X25519: all-ones vs random scalar", |_| [0xff; 32]);
}

/// Fresh sparse scalars: catches timing that tracks the Hamming weight (or the number of
/// ladder swaps) rather than one particular value.
#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn x25519_sparse_vs_random_scalar() {
    x25519_check(
        "X25519: sparse (weight ~32) vs random scalar",
        sparse_scalar,
    );
}

// ---- P-256 ECDH --------------------------------------------------------------------------

fn p256_check(name: &str, mut class0: impl FnMut(&mut Rng) -> [u8; 32]) {
    let peer = super::ec::p256_public(&Rng::new().bytes());
    check(
        name,
        1,
        |c, r| if c == 0 { class0(r) } else { r.bytes() },
        |k| p256_ecdh(k, &peer),
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn p256_ecdh_fixed_vs_random_scalar() {
    let fixed = Rng::new().bytes();
    p256_check("P-256 ECDH: fixed vs random scalar", |_| fixed);
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn p256_ecdh_low_weight_vs_random_scalar() {
    let mut one = [0u8; 32];
    one[31] = 1;
    p256_check("P-256 ECDH: scalar 1 vs random scalar", |_| one);
}

/// Fresh random scalars below 2^128: their leading zero bits must not show up in the timing.
#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn p256_ecdh_short_vs_random_scalar() {
    p256_check("P-256 ECDH: 128-bit vs random scalar", |r| {
        let mut k = [0u8; 32];
        r.fill(&mut k[16..]);
        k
    });
}

/// Fresh full-length sparse scalars: the timing must not track the Hamming weight.
#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn p256_ecdh_sparse_vs_random_scalar() {
    p256_check("P-256 ECDH: sparse (weight ~32) vs random scalar", |r| {
        let mut k = sparse_scalar(r);
        k[0] |= 0x80;
        k
    });
}

// ---- Hashing, HMAC, HKDF -----------------------------------------------------------------

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn sha256_fixed_vs_random_data() {
    let fixed: [u8; 64] = Rng::new().bytes();
    check_sha2(
        "SHA-256 64B: fixed vs random data",
        8,
        |c, r| if c == 0 { fixed } else { r.bytes() },
        |d| sha256(d),
    );
}

/// Report only. An all-zero block makes the whole message schedule zero, and both test machines
/// time that slightly differently with no branch or table in the code: about 0.8% faster on an
/// Apple M5 (gone with DIT, which bare SHA-256 does not set because it mostly hashes public
/// data; HMAC does) and a 0.03% wobble of either sign on a Zen 4 Threadripper.
#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn sha256_zero_vs_random_data() {
    observe(
        "SHA-256 64B: zero vs random data (report only)",
        8,
        |c, r| if c == 0 { [0u8; 64] } else { r.bytes() },
        |d| sha256(d),
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn hmac_sha256_fixed_vs_random_key() {
    let fixed: [u8; 32] = Rng::new().bytes();
    check_sha2(
        "HMAC-SHA256 64B: fixed vs random key",
        4,
        |c, r| if c == 0 { fixed } else { r.bytes() },
        |k| hmac(HashAlg::Sha256, k, &[0x33; 64]),
    );
}

/// The shape of TLS Finished verification: recompute the MAC and compare to the peer's value.
#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn hmac_verify_mismatch_first_vs_last_byte() {
    let key: [u8; 32] = Rng::new().bytes();
    check(
        "HMAC-SHA256 verify: mismatch byte 0 vs 31",
        4,
        |c, r| {
            let msg: [u8; 48] = r.bytes();
            let good: [u8; 32] = hmac(HashAlg::Sha256, &key, &msg).try_into().unwrap();
            (msg, near_miss(&good, c))
        },
        |(msg, received)| constant_time_eq(&hmac(HashAlg::Sha256, &key, msg), received),
    );
}

#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn hkdf_expand_fixed_vs_random_prk() {
    let fixed: [u8; 32] = Rng::new().bytes();
    check_sha2(
        "HKDF-SHA256 expand 32B: fixed vs random PRK",
        4,
        |c, r| if c == 0 { fixed } else { r.bytes() },
        |prk| hkdf_expand(HashAlg::Sha256, prk, b"tls13 key", 32),
    );
}

// ---- Harness calibration -----------------------------------------------------------------

/// Both classes draw from the same distribution, so this must pass; a failure means the harness
/// or the machine (not the code) is producing the signal.
#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn null_random_vs_random() {
    check(
        "calibration: SHA-256 random vs random",
        8,
        |_, r| r.bytes::<64>(),
        |d| sha256(d),
    );
}

/// Report only: two fixed blocks. A sustained |t| here with no secret-dependent branch or load
/// in the code means the CPU itself times some data values differently.
#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn sha256_fixed_a_vs_fixed_b() {
    let mut r = Rng::new();
    let (a, b): ([u8; 64], [u8; 64]) = (r.bytes(), r.bytes());
    observe(
        "calibration: SHA-256 fixed block A vs B (report only)",
        8,
        |c, _| if c == 0 { a } else { b },
        |d| sha256(d),
    );
}
