use std::io;

use crate::process::Reader;

pub(super) const WORDS: usize = 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Storage {
    pointer: usize,
    start: usize,
    seed: u64,
}

impl Storage {
    pub(super) fn parse(raw: &[u8]) -> io::Result<Option<Self>> {
        let word = |offset| {
            raw.get(offset..offset + 8)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_le_bytes)
                .ok_or_else(|| io::Error::other("Truncated masked stat descriptor."))
        };
        let pointer = word(0)? as usize;
        if pointer == 0 {
            return Ok(None);
        }
        let length = word(8)? as usize;
        let start = word(16)? as usize;
        if !(0x10000..0x7fff_ffff_f000).contains(&pointer)
            || !pointer.is_multiple_of(8)
            || !(WORDS..=WORDS * 6).contains(&length)
            || start.checked_add(WORDS).is_none_or(|end| end > length)
        {
            return Err(io::Error::other("Invalid masked stat descriptor."));
        }
        Ok(Some(Self {
            pointer,
            start,
            seed: word(24)?,
        }))
    }

    pub(super) fn location(self, slot: usize, keys: [u64; 2]) -> io::Result<(usize, u64)> {
        if slot >= WORDS {
            return Err(io::Error::other("Invalid masked stat slot."));
        }
        let address = self
            .pointer
            .checked_add((self.start + slot) * 8)
            .ok_or_else(|| io::Error::other("Invalid masked stat address."))?;
        Ok((address, mask(keys, self.seed, slot as u64)))
    }
}

pub(super) fn keys(reader: &Reader, address: usize) -> io::Result<[u64; 2]> {
    let mut raw = [0; 16];
    reader.read(address, &mut raw)?;
    Ok([
        u64::from_le_bytes(raw[..8].try_into().unwrap()),
        u64::from_le_bytes(raw[8..].try_into().unwrap()),
    ])
}

fn round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

// Reborn uses SipHash-1-3 of (seed, slot) with a per-process key.
pub(super) fn mask(keys: [u64; 2], seed: u64, slot: u64) -> u64 {
    let [k0, k1] = keys;
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    for word in [seed, slot, 16u64 << 56] {
        v[3] ^= word;
        round(&mut v);
        v[0] ^= word;
    }
    v[2] ^= 0xff;
    for _ in 0..3 {
        round(&mut v);
    }
    v.into_iter().fold(0, |sum, word| sum ^ word)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::hash_map::DefaultHasher, hash::Hasher};

    #[test]
    fn matches_siphash13_for_the_games_two_word_message() {
        for seed in [0, 1, 0x1234_5678_9abc_def0, u64::MAX] {
            for slot in 0..WORDS as u64 {
                let mut expected = DefaultHasher::new();
                expected.write_u64(seed);
                expected.write_u64(slot);
                assert_eq!(mask([0, 0], seed, slot), expected.finish());
            }
        }
    }

    #[test]
    fn rejects_truncated_or_out_of_bounds_masked_storage() {
        let descriptor = |length: u64, start: u64| {
            [0x10000u64, length, start, 42]
                .into_iter()
                .flat_map(u64::to_le_bytes)
                .collect::<Vec<_>>()
        };
        assert!(Storage::parse(&[]).is_err());
        assert!(Storage::parse(&descriptor(13, 0)).is_err());
        assert!(Storage::parse(&descriptor(84, 71)).is_err());
        assert!(Storage::parse(&descriptor(84, u64::MAX)).is_err());
        let storage = Storage::parse(&descriptor(84, 70)).unwrap().unwrap();
        assert_eq!(storage.location(13, [1, 2]).unwrap().0, 0x10000 + 83 * 8);
        assert!(storage.location(14, [1, 2]).is_err());
    }
}
