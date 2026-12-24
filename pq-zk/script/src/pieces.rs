//! Round amounts for migrations, as Zcash's draft ZIP 318 does it. A migration shows its amount, so a wallet first
//! splits its coins into pieces of 1, 2 or 5 times a power of ten, which many wallets have, and then migrates each
//! piece on its own, at a random time.

/// The smallest piece: 0.01 XMR. What is left below it stays behind.
pub const SMALLEST: u64 = 10_000_000_000;
/// The largest piece: 10,000 XMR.
pub const LARGEST: u64 = 10_000_000_000_000_000;
/// The average wait between two pieces, in seconds: ZIP 318's 66 blocks of 75 seconds.
pub const MEAN_DELAY: f64 = 4950.0;
/// The longest wait, in average waits: ZIP 318's 576 blocks for 66.
const LONGEST: f64 = 576.0 / 66.0;

/// The pieces of an amount, the largest first.
pub fn split(mut amount: u64) -> Vec<u64> {
    let mut pieces = Vec::new();
    let mut unit = LARGEST;
    while unit >= SMALLEST {
        for n in [5, 2, 1] {
            // no piece above the largest
            while n * unit <= LARGEST && amount >= n * unit {
                amount -= n * unit;
                pieces.push(n * unit);
            }
        }
        unit /= 10;
    }
    pieces
}

pub fn is_piece(amount: u64) -> bool {
    split(amount) == [amount]
}

/// The wait before the next piece, in seconds, from random numbers: exponential, so that one piece says nothing about
/// when the next one comes; a wait over the longest is drawn again.
pub fn delay(mean: f64, mut random: impl FnMut() -> u64) -> f64 {
    loop {
        // 53 random bits: from 0 up to, not including, 1
        let u = (random() >> 11) as f64 / (1u64 << 53) as f64;
        let d = -(1.0 - u).ln();
        if d <= LONGEST {
            return d * mean;
        }
    }
}

/// Puts the list in a random order.
pub fn shuffle<T>(list: &mut [T], mut random: impl FnMut() -> u64) {
    for i in (1..list.len()).rev() {
        list.swap(i, (random() % (i as u64 + 1)) as usize);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XMR: u64 = 1_000_000_000_000;

    fn numbers() -> impl FnMut() -> u64 {
        let mut n = 0u64;
        move || {
            n += 1;
            let h = pq_relation::keccak(&[&n.to_le_bytes()]);
            u64::from_le_bytes(h[..8].try_into().unwrap())
        }
    }

    #[test]
    fn splits_into_round_amounts() {
        let cents = |list: &[u64]| list.iter().map(|c| c * SMALLEST).collect::<Vec<_>>();
        // the examples of ZIP 318
        assert_eq!(split(12345 * SMALLEST), cents(&[10000, 2000, 200, 100, 20, 20, 5]));
        assert_eq!(split(540 * XMR), [500 * XMR, 20 * XMR, 20 * XMR]);
        assert_eq!(split(25000 * XMR), [10000 * XMR, 10000 * XMR, 5000 * XMR]);
        // the rest under the smallest piece stays behind
        assert_eq!(split(XMR + SMALLEST - 1), [XMR]);
        assert!(split(SMALLEST - 1).is_empty() && split(0).is_empty());
        let mut random = numbers();
        for _ in 0..1000 {
            let amount = random() % (100_000 * XMR);
            let pieces = split(amount);
            assert_eq!(pieces.iter().sum::<u64>(), amount - amount % SMALLEST);
            assert!(pieces.iter().all(|p| is_piece(*p)));
        }
    }

    #[test]
    fn knows_a_round_amount() {
        for a in [SMALLEST, 2 * XMR, XMR / 2, 5000 * XMR, LARGEST] {
            assert!(is_piece(a), "{a}");
        }
        for a in [0, 1, 3 * XMR, XMR + 1, XMR + XMR / 10, SMALLEST / 2, 2 * LARGEST, u64::MAX] {
            assert!(!is_piece(a), "{a}");
        }
    }

    #[test]
    fn waits_at_random() {
        let mut random = numbers();
        let waits: Vec<f64> = (0..20_000).map(|_| delay(100.0, &mut random)).collect();
        assert!(waits.iter().all(|w| (0.0..=100.0 * LONGEST).contains(w)));
        let mean = waits.iter().sum::<f64>() / waits.len() as f64;
        assert!((mean - 100.0).abs() < 3.0, "{mean}");
        // half of an exponential's waits are under 0.69 of its average
        let short = waits.iter().filter(|w| **w < 69.3).count();
        assert!((9_600..10_400).contains(&short), "{short}");
    }

    #[test]
    fn shuffles() {
        let mut list: Vec<u32> = (0..50).collect();
        shuffle(&mut list, numbers());
        assert_ne!(list, (0..50).collect::<Vec<_>>());
        list.sort();
        assert_eq!(list, (0..50).collect::<Vec<_>>());
    }
}
