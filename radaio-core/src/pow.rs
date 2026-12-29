//! Hashcash-style proof of work for self-registration: `SHA-256(nonce ‖ solution)` must have at
//! least `bits` leading zero bits. The service hands out the nonce and difficulty; the endpoint solves.

use sha2::{Digest, Sha256};

/// True if `SHA-256(nonce ‖ solution)` has at least `bits` leading zero bits.
pub fn valid(nonce: &[u8; 16], solution: &[u8; 8], bits: u32) -> bool {
    if bits == 0 {
        return true;
    }
    if bits > 256 {
        return false;
    }
    let h: [u8; 32] = Sha256::new()
        .chain_update(nonce)
        .chain_update(solution)
        .finalize()
        .into();
    leading_zero_bits(&h) >= bits
}

/// Brute-force an 8-byte big-endian counter solution. Returns `None` only if the search space is exhausted.
pub fn solve(nonce: &[u8; 16], bits: u32) -> Option<[u8; 8]> {
    (0u64..=u64::MAX)
        .map(u64::to_be_bytes)
        .find(|s| valid(nonce, s, bits))
}

fn leading_zero_bits(h: &[u8; 32]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 {
            n += 8;
        } else {
            n += b.leading_zeros();
            break;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solve_and_validate() {
        let nonce = [7u8; 16];
        let s = solve(&nonce, 12).unwrap();
        assert!(valid(&nonce, &s, 12));
        assert!(valid(&nonce, &s, 0));
        assert!(
            !valid(&nonce, &[0xffu8; 8], 40),
            "a random solution almost never has 40 zero bits"
        );
        assert!(!valid(&nonce, &s, 257));
    }

    #[test]
    fn matches_service_definition() {
        // The Elixir side computes `n >>> (256 - bits) == 0` on the big-endian hash: identical to leading zero bits.
        let nonce = [0u8; 16];
        for bits in [1u32, 8, 9, 15] {
            let s = solve(&nonce, bits).unwrap();
            let h: [u8; 32] = Sha256::new()
                .chain_update(nonce)
                .chain_update(s)
                .finalize()
                .into();
            assert!(leading_zero_bits(&h) >= bits);
        }
    }
}
