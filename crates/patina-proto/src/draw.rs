//! Stateless random draws: `draw(seed, stream, seq) = mix(seed, stream, seq)`.
//! Either side can compute a draw, and a draw in one stream never shifts another.

#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Sched = 1,
    Preempt = 2,
    Entropy = 3,
    FaultFs = 4,
    FaultNet = 5,
    Crash = 6,
    Torn = 7,
    NetDelay = 8,
    /// SDK fault points, knobs and delays (`sdk::point_draw`).
    Sdk = 10,
    /// The run's fault plan: each setting given as a range is resolved by its own draw,
    /// keyed by the setting's name (`faults::plan_draw`).
    FaultPlan = 11,
    /// Compute points: the gap of each segment (`compute::gap`).
    Compute = 12,
    /// Datagrams: delay and faults, keyed by datagram id and a sub-key (`wire::DSUB_*`).
    Dgram = 13,
    /// Load-time points: the instructions a switch walks past its site (`compute::walk`).
    Walk = 14,
    /// Load-time points: whether a switch point the runtime draws ahead stays with its thread
    /// (`compute::chain`).
    Stay = 15,
    /// Machines: the seed's partition schedule, keyed by the partition's ordinal and a sub-key
    /// (`machine::PSUB_*`), so that no draw depends on traffic or on another class.
    Partition = 16,
    /// Machines: each machine's own draws (kill times, down times), keyed by machine, boot and a
    /// sub-key (`machine::NSUB_*`).
    Machine = 17,
    /// Timestamp-counter jitter (`insn::tsc`): deterministic per-read jitter so consecutive
    /// counter reads (`rdtsc`/`rdtscp`/`cntvct_el0`) have non-constant positive deltas.
    Tsc = 18,
}

/// splitmix64 finaliser.
#[inline]
pub const fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[inline]
pub const fn draw(seed: u64, stream: Stream, seq: u64) -> u64 {
    let s = mix64((stream as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5851_f42d_4c95_7f2d);
    mix64(mix64(seed ^ s).wrapping_add(seq.wrapping_mul(0xd6e8_feb8_6659_fd93)) ^ s)
}

/// Piecewise log-uniform in [lo, hi] from the draw `d`: an octave uniformly, then uniform
/// within it.
pub fn log_uniform(d: u64, lo: u64, hi: u64) -> u64 {
    let hi = hi.max(lo);
    if lo == 0 {
        return if hi == u64::MAX { d } else { d % (hi + 1) };
    }
    let mut octaves = 0u64;
    while octaves < 63 && lo <= (hi >> (octaves + 1)) {
        octaves += 1;
    }
    let o = d % (octaves + 1);
    let base = lo << o;
    let n = base.saturating_add((d >> 8) % base);
    n.min(hi)
}

/// Fill `buf` with bytes derived from one draw: word `i` is `mix64(draw + i * golden)`.
pub fn fill(seed: u64, stream: Stream, seq: u64, buf: &mut [u8]) {
    fill_from(seed, stream, seq, 0, buf)
}

/// The bytes of `fill` from word `word0` on: a buffer filled in pieces, each starting at a
/// multiple of 8 bytes, reads as one `fill`.
pub fn fill_from(seed: u64, stream: Stream, seq: u64, word0: u64, buf: &mut [u8]) {
    let base = draw(seed, stream, seq);
    for (i, chunk) in buf.chunks_mut(8).enumerate() {
        let i = word0 + i as u64;
        let w = mix64(base.wrapping_add((i + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)));
        let b = w.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gcd(mut a: u64, mut b: u64) -> u64 {
        while b != 0 {
            let r = a % b;
            a = b;
            b = r;
        }
        a
    }

    #[test]
    fn tsc_stream_is_deterministic_with_non_constant_deltas() {
        for seed in [1u64, 42, 0xdead_beef_cafe_babe] {
            let mut vclock = 1_000_000_000u64;
            let mut prev = vclock;
            let mut prev_delta = 0u64;
            let mut run = 0u64;
            let mut max_run = 0u64;
            let mut g = 0u64;
            let mut seen = [false; 512];
            let mut distinct = 0usize;

            for seq in 1u64..=512 {
                let d1 = draw(seed, Stream::Tsc, seq);
                let d2 = draw(seed, Stream::Tsc, seq);
                assert_eq!(d1, d2, "Stream::Tsc must be deterministic");
                assert_ne!(
                    d1,
                    draw(seed, Stream::Entropy, seq),
                    "Stream::Tsc must be independent of Stream::Entropy"
                );
                let jitter = d1 & 0x1ff;
                vclock += 1_000 + jitter;
                let delta = vclock - prev;
                assert!((1_000..=1_511).contains(&delta));
                if !seen[jitter as usize] {
                    seen[jitter as usize] = true;
                    distinct += 1;
                }
                run = if delta == prev_delta { run + 1 } else { 1 };
                max_run = max_run.max(run);
                prev_delta = delta;
                g = gcd(g, delta);
                prev = vclock;
            }
            assert!(
                distinct > 200,
                "seed {seed}: too few distinct deltas ({distinct})",
            );
            assert!(max_run < 16, "seed {seed}: constant delta run {max_run}");
            assert_eq!(g, 1, "seed {seed}: delta GCD must be 1");
        }
    }

    #[test]
    fn log_uniform_handles_extremes_without_panicking() {
        for d in [0u64, 1, 7, 100 << 8, u64::MAX / 2, u64::MAX] {
            assert_eq!(log_uniform(d, 0, 0), 0);
            assert!(log_uniform(d, 0, 10) <= 10);
            assert_eq!(log_uniform(d, 0, u64::MAX), d);

            let v = log_uniform(d, 1 << 63, u64::MAX);
            assert!(v >= (1 << 63));

            let v = log_uniform(d, u64::MAX - 10, u64::MAX);
            assert!(v >= u64::MAX - 10);

            assert_eq!(log_uniform(d, u64::MAX, 0), u64::MAX);
        }
    }
}
