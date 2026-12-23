//! Who commits for everyone (§21.19.10): the rank of a member at an epoch
//! and the delays derived from it.

use std::time::Duration;

use rand::RngExt;
use rand_chacha::ChaCha12Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

use crate::config::limits::meet::coordination as limits;

/// The leaf indices in committer order: sorted, then shuffled with a
/// generator seeded with the epoch. Members have to agree on it, so the
/// sampling is written out here rather than left to `rand`, whose
/// algorithms change between versions.
pub fn committer_order(epoch: u64, leaves: &[u32]) -> Vec<u32> {
    let mut order = leaves.to_vec();
    order.sort_unstable();
    let mut rng = ChaCha12Rng::seed_from_u64(epoch);
    for i in (1..order.len()).rev() {
        order.swap(i, below(&mut rng, i as u32 + 1) as usize);
    }
    order
}

/// A uniform number below `range` (> 0): a widening multiplication that
/// rejects low halves above the largest shifted multiple of `range`.
fn below(rng: &mut ChaCha12Rng, range: u32) -> u32 {
    let zone = (range << range.leading_zeros()).wrapping_sub(1);
    loop {
        let m = u64::from(rng.next_u32()) * u64::from(range);
        if m as u32 <= zone {
            return (m >> 32) as u32;
        }
    }
}

/// The rank of leaf `own`: 0 for a room administrator, else its position in
/// the [`committer_order`] of the candidate `leaves`; `None` when it is not
/// a candidate.
pub fn rank(epoch: u64, leaves: &[u32], own: u32, administrator: bool) -> Option<u32> {
    if administrator {
        return Some(0);
    }
    committer_order(epoch, leaves).iter().position(|l| *l == own).map(|p| p as u32)
}

fn staggered(rank: u32, r: u32, step: Duration) -> Duration {
    limits::COMMIT_JITTER_STEP * r + step * (rank / limits::RANKS_PER_STEP)
}

fn draw() -> u32 {
    rand::rng().random_range(0..=limits::COMMIT_JITTER_STEPS)
}

/// The wait before committing the queued proposals, for a drawn `r` of
/// 0–20.
pub fn commit_delay_for(rank: u32, r: u32) -> Duration {
    limits::COMMIT_BASE_DELAY + staggered(rank, r, limits::COMMIT_RANK_DELAY)
}

/// The wait before admitting or removing an agent (§21.19.14), for a drawn
/// `r` of 0–20.
pub fn agent_delay_for(rank: u32, r: u32) -> Duration {
    staggered(rank, r, limits::COMMIT_RANK_DELAY)
}

/// The wait before requesting or dismissing the captions agent
/// (§21.19.14), for a drawn `r` of 0–20.
pub fn captions_delay_for(rank: u32, r: u32) -> Duration {
    staggered(rank, r, limits::CAPTIONS_RANK_DELAY)
}

/// [`commit_delay_for`] with a random `r`.
pub fn commit_delay(rank: u32) -> Duration {
    commit_delay_for(rank, draw())
}

/// [`agent_delay_for`] with a random `r`.
pub fn agent_delay(rank: u32) -> Duration {
    agent_delay_for(rank, draw())
}

/// [`captions_delay_for`] with a random `r`.
pub fn captions_delay(rank: u32) -> Duration {
    captions_delay_for(rank, draw())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// E.35.
    #[test]
    fn e35_committer_order() {
        for (epoch, want) in [
            (1, [0, 7, 5, 3, 2, 1, 4, 6]),
            (7, [5, 1, 4, 2, 7, 6, 0, 3]),
            (8, [4, 0, 1, 6, 3, 7, 2, 5]),
        ] {
            assert_eq!(committer_order(epoch, &[0, 1, 2, 3, 4, 5, 6, 7]), want, "{epoch}");
            assert_eq!(committer_order(epoch, &[7, 3, 1, 0, 2, 6, 5, 4]), want, "sorted first");
        }
        assert!(committer_order(1, &[]).is_empty());
        assert_eq!(committer_order(1, &[9]), [9]);
    }

    #[test]
    fn ranks() {
        let leaves = [0, 1, 2, 3, 4, 5, 6, 7];
        assert_eq!(rank(7, &leaves, 5, false), Some(0));
        assert_eq!(rank(7, &leaves, 3, false), Some(7));
        assert_eq!(rank(7, &leaves, 3, true), Some(0));
        assert_eq!(rank(7, &leaves, 8, false), None);
    }

    #[test]
    fn delays() {
        let ms = Duration::from_millis;
        assert_eq!(commit_delay_for(0, 0), ms(2000));
        assert_eq!(commit_delay_for(2, 20), ms(4000));
        assert_eq!(commit_delay_for(3, 1), ms(7100));
        assert_eq!(agent_delay_for(6, 2), ms(10_200));
        assert_eq!(captions_delay_for(5, 3), ms(8300));
        for _ in 0..200 {
            assert!((ms(2000)..=ms(4000)).contains(&commit_delay(1)));
            assert!(agent_delay(1) <= ms(2000));
            assert!((ms(8000)..=ms(10_000)).contains(&captions_delay(4)));
        }
    }
}
