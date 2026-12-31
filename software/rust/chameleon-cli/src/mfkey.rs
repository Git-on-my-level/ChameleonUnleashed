//! Offline MIFARE Classic key recovery from passive reader authentication taps.
//!
//! The solver follows the public Moebius / `mfkey32v2` method (two reader
//! answers with different card nonces) and the Proxmark3/Crapto1 LFSR recovery
//! core. SPDX-License-Identifier: GPL-3.0-or-later
//! Copyright (C) 2008-2014 bla <blapost@gmail.com>
//! Copyright (C) Proxmark3 contributors.
use nfc_native::crypto1::{
    LF_POLY_EVEN, LF_POLY_ODD, State, bebit, filter, parity32 as parity, prng_successor,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthTap {
    pub uid: u32,
    pub nt: u32,
    pub nr_enc: u32,
    pub ar_enc: u32,
}

impl AuthTap {
    pub fn from_bytes(uid: [u8; 4], nt: [u8; 4], nr: [u8; 4], ar: [u8; 4]) -> Self {
        Self {
            uid: u32::from_be_bytes(uid),
            nt: u32::from_be_bytes(nt),
            nr_enc: u32::from_be_bytes(nr),
            ar_enc: u32::from_be_bytes(ar),
        }
    }
}

// The LFSR inversion below is adapted from Proxmark3/Crapto1 recovery code.
static FILTER_PAIRS: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
    (0..0x80000)
        .map(|value| (filter(value << 1) | (filter(value << 1 | 1) << 1)) as u8)
        .collect()
});

#[inline]
fn filter_pair(value: u32) -> (u32, u32) {
    let pair = u32::from(FILTER_PAIRS[((value >> 1) & 0x7ffff) as usize]);
    (pair & 1, pair >> 1)
}

static FILTER_STATES_0: std::sync::LazyLock<Vec<u32>> =
    std::sync::LazyLock::new(|| (0..=0xfffff).filter(|&value| filter(value) == 0).collect());

static FILTER_STATES_1: std::sync::LazyLock<Vec<u32>> =
    std::sync::LazyLock::new(|| (0..=0xfffff).filter(|&value| filter(value) == 1).collect());

fn extend_table_simple(table: &mut Vec<u32>, bit: u32, output: &mut Vec<u32>) {
    output.clear();
    output.reserve(table.len());
    for state in table.iter().map(|entry| entry << 1) {
        let (f, f_one) = filter_pair(state);
        if f ^ f_one != 0 {
            output.push(state | (f ^ bit));
        } else if f == bit {
            output.push(state);
            output.push(state | 1);
        }
    }
    std::mem::swap(table, output);
}

fn extend_table(
    table: &mut Vec<u32>,
    bit: u32,
    m1: u32,
    m2: u32,
    input: u32,
    output: &mut Vec<u32>,
) {
    output.clear();
    output.reserve(table.len() * 2);
    for state in table.iter().map(|entry| entry << 1) {
        let (f, f_one) = filter_pair(state);
        let mut push = |candidate: u32| {
            let mut contribution = candidate >> 25;
            contribution = contribution << 1 | parity(candidate & m1);
            contribution = contribution << 1 | parity(candidate & m2);
            output.push((contribution << 24 | (candidate & 0xffffff)) ^ (input << 24));
        };
        if f ^ f_one != 0 {
            push(state | (f ^ bit));
        } else if f == bit {
            push(state);
            push(state | 1);
        }
    }
    std::mem::swap(table, output);
}

fn recover(
    odd: &mut Vec<u32>,
    even: &mut Vec<u32>,
    mut oks: u32,
    mut eks: u32,
    mut remaining: i32,
    input: u32,
    states: &mut Vec<State>,
) {
    if remaining == -1 {
        for even_state in even.iter_mut() {
            *even_state =
                *even_state << 1 ^ parity(*even_state & LF_POLY_EVEN) ^ ((input & 4) != 0) as u32;
            for odd_state in odd.iter() {
                states.push(State {
                    even: *odd_state,
                    odd: *even_state ^ parity(*odd_state & LF_POLY_ODD),
                });
            }
        }
        return;
    }

    let mut input = input;
    let mut scratch = Vec::new();
    for _ in 0..4 {
        let old_remaining = remaining;
        remaining -= 1;
        if old_remaining == 0 {
            break;
        }
        oks >>= 1;
        eks >>= 1;
        input >>= 2;
        extend_table(
            odd,
            oks & 1,
            LF_POLY_EVEN << 1 | 1,
            LF_POLY_ODD << 1,
            0,
            &mut scratch,
        );
        if odd.is_empty() {
            return;
        }
        extend_table(
            even,
            eks & 1,
            LF_POLY_ODD,
            LF_POLY_EVEN << 1 | 1,
            input & 3,
            &mut scratch,
        );
        if even.is_empty() {
            return;
        }
    }

    let mut odd_buckets: Vec<Vec<u32>> = vec![Vec::new(); 256];
    let mut even_buckets: Vec<Vec<u32>> = vec![Vec::new(); 256];
    for state in odd.drain(..) {
        odd_buckets[(state >> 24) as usize].push(state);
    }
    for state in even.drain(..) {
        even_buckets[(state >> 24) as usize].push(state);
    }
    for (mut odd_bucket, mut even_bucket) in odd_buckets.into_iter().zip(even_buckets) {
        if odd_bucket.is_empty() || even_bucket.is_empty() {
            continue;
        }
        recover(
            &mut odd_bucket,
            &mut even_bucket,
            oks,
            eks,
            remaining,
            input,
            states,
        );
    }
}

fn lfsr_recovery32(keystream: u32, input: u32) -> Vec<State> {
    let mut oks = 0u32;
    let mut eks = 0u32;
    for index in (0..32).rev().filter(|index| index % 2 == 1) {
        oks = oks << 1 | bebit(keystream, index);
    }
    for index in (0..32).rev().filter(|index| index % 2 == 0) {
        eks = eks << 1 | bebit(keystream, index);
    }

    let mut odd = if (oks & 1) == 0 {
        FILTER_STATES_0.clone()
    } else {
        FILTER_STATES_1.clone()
    };
    let mut even = if (eks & 1) == 0 {
        FILTER_STATES_0.clone()
    } else {
        FILTER_STATES_1.clone()
    };
    let mut scratch = Vec::new();
    for _ in 0..4 {
        oks >>= 1;
        eks >>= 1;
        extend_table_simple(&mut odd, oks & 1, &mut scratch);
        extend_table_simple(&mut even, eks & 1, &mut scratch);
    }

    let input = (input >> 16 & 0xff) | (input << 16) | (input & 0xff00);
    let mut states = Vec::new();
    recover(&mut odd, &mut even, oks, eks, 11, input << 1, &mut states);
    states
}

/// Checks whether a candidate key predicts the reader-proof relation encoded in
/// one authentication tap.
pub fn reader_has_key(tap: AuthTap, key: &[u8; 6]) -> bool {
    let mut state = State::from_key_bytes(key);
    let _ = state.clock_word(tap.uid ^ tap.nt, false);
    let _ = state.clock_word(tap.nr_enc, true);
    let ks2 = state.clock_word(0, false);
    (tap.ar_enc ^ ks2) == prng_successor(tap.nt, 64)
}

/// Returns every candidate key consistent with two taps with different card
/// nonces. Callers should verify candidates against additional taps when
/// available because a mismatched pair has a ~2^-16 false-positive rate.
pub fn recover_candidates(first: AuthTap, second: AuthTap) -> Vec<[u8; 6]> {
    if first.nt == second.nt {
        return Vec::new();
    }
    let ks2_first = first.ar_enc ^ prng_successor(first.nt, 64);
    let ks2_second = second.ar_enc ^ prng_successor(second.nt, 64);
    let mut keys = Vec::new();
    for mut state in lfsr_recovery32(ks2_first, 0) {
        state.rollback_word(0, false);
        state.rollback_word(first.nr_enc, true);
        state.rollback_word(first.uid ^ first.nt, false);
        let key = state.key_bytes();
        let mut test = state;
        let _ = test.clock_word(second.uid ^ second.nt, false);
        let _ = test.clock_word(second.nr_enc, true);
        if test.clock_word(0, false) == ks2_second && !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_tap(key: &[u8; 6], uid: u32, nt: u32, nr_enc: u32) -> AuthTap {
        let mut state = State::from_key_bytes(key);
        let _ = state.clock_word(uid ^ nt, false);
        let _ = state.clock_word(nr_enc, true);
        let ks2 = state.clock_word(0, false);
        AuthTap {
            uid,
            nt,
            nr_enc,
            ar_enc: ks2 ^ prng_successor(nt, 64),
        }
    }

    #[test]
    fn recovers_synthetic_key_from_two_reader_taps() {
        let key = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
        let uid = 0xDEAD_BEEF;
        let first = synthetic_tap(&key, uid, 0x1234_5678, 0x0102_0304);
        // Cross-check with the reference PM3/JS Crypto1 forward relation.
        assert_eq!(first.ar_enc, 0x86CD_7C54);
        let second = synthetic_tap(&key, uid, 0x9ABC_DEF0, 0x5566_7788);
        assert!(reader_has_key(first, &key));
        assert!(reader_has_key(second, &key));
        assert_eq!(recover_candidates(first, second), vec![key]);
    }

    #[test]
    fn rejects_repeated_nonce_and_wrong_key() {
        let key = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let tap = synthetic_tap(&key, 0x1122_3344, 0x5566_7788, 0x99AA_BBCC);
        assert!(recover_candidates(tap, tap).is_empty());
        assert!(!reader_has_key(tap, &[0; 6]));
    }
}
