// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! RFC 1071 Internet checksum and RFC 1624 incremental update helpers.

use super::ip::IpAddress;

#[must_use]
fn sum_u16_words(bytes: &[u8]) -> u32 {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    let mut sum = chunks.iter().fold(0_u32, |sum, word| sum.wrapping_add(u32::from(u16::from_be_bytes(*word))));
    if let Some(high) = remainder.first() {
        sum = sum.wrapping_add(u32::from(*high) << 8);
    }
    sum
}

// A chunk ends on a network word boundary and its native u32 sums fit in u64.
const NATIVE_SUM_CHUNK: usize = 1 << 20;

fn add_with_end_around_carry(left: u64, right: u64) -> u64 {
    let (sum, carry) = left.overflowing_add(right);
    sum + u64::from(carry)
}

fn sum_native_bytes(bytes: &[u8]) -> u64 {
    if bytes.len() < 512 { return sum_native_words(bytes); }
    if bytes.len() <= NATIVE_SUM_CHUNK { return sum_native_word_pairs(bytes); }
    bytes.chunks(NATIVE_SUM_CHUNK).map(sum_native_word_pairs).fold(0, add_with_end_around_carry)
}

fn sum_native_words(bytes: &[u8]) -> u64 {
    let (words, tail) = bytes.as_chunks::<4>();
    let mut sum = words.iter().fold(0_u64, |sum, word| {
        sum.wrapping_add(u64::from(u32::from_ne_bytes(*word)))
    });
    if !tail.is_empty() {
        let mut word = [0_u8; 4];
        if let Some(destination) = word.get_mut(..tail.len()) {
            destination.copy_from_slice(tail);
            sum = sum.wrapping_add(u64::from(u32::from_ne_bytes(word)));
        }
    }
    sum
}

fn sum_native_word_pairs(bytes: &[u8]) -> u64 {
    let (words, tail) = bytes.as_chunks::<8>();
    let mut lower = 0_u64;
    let mut upper = 0_u64;
    for word in words {
        let value = u64::from_ne_bytes(*word);
        lower = lower.wrapping_add(value & u64::from(u32::MAX));
        upper = upper.wrapping_add(value >> 32);
    }
    lower.wrapping_add(upper).wrapping_add(sum_native_words(tail))
}

#[must_use]
fn fold_to_u16(mut sum: u64) -> u16 {
    while sum > u64::from(u16::MAX) {
        sum = (sum & u64::from(u16::MAX)) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

/// Compute the RFC 1071 one's-complement checksum over logical byte parts.
#[must_use]
pub fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0_u64;
    let mut high = None;
    for byte in parts.iter().flat_map(|part| part.iter()).copied() {
        if let Some(first) = high.take() {
            sum = add_with_end_around_carry(sum, u64::from(u16::from_be_bytes([first, byte])));
        } else {
            high = Some(byte);
        }
    }
    if let Some(first) = high {
        sum = add_with_end_around_carry(sum, u64::from(first) << 8);
    }
    fold_to_u16(sum)
}

/// Combine checksum parts whose lengths may be odd without padding each part.
#[must_use]
pub fn checksum_bytes(bytes: &[u8]) -> u16 {
    let sum = match bytes.as_chunks::<4>() {
        // The ordinary IPv4 header is always five words. Keep this frequent
        // fixed-size case free of the general vector loop and tail handling.
        ([first, second, third, fourth, fifth], []) => u64::from(u32::from_ne_bytes(*first))
            + u64::from(u32::from_ne_bytes(*second))
            + u64::from(u32::from_ne_bytes(*third))
            + u64::from(u32::from_ne_bytes(*fourth))
            + u64::from(u32::from_ne_bytes(*fifth)),
        _ => sum_native_bytes(bytes),
    };
    fold_to_u16(sum).to_be()
}

#[must_use]
pub fn pseudo_header_checksum(source: IpAddress, destination: IpAddress, protocol: u8, length: usize) -> u32 {
    let mut sum = match (source, destination) {
        (IpAddress::V4(src), IpAddress::V4(dst)) => {
            sum_u16_words(&src).wrapping_add(sum_u16_words(&dst))
        }
        (IpAddress::V6(src), IpAddress::V6(dst)) => {
            sum_u16_words(&src).wrapping_add(sum_u16_words(&dst))
        }
        _ => return 0,
    };
    if matches!(source, IpAddress::V6(_)) {
        let length = u32::try_from(length).unwrap_or(u32::MAX);
        sum = sum.wrapping_add((length >> 16) & 0xffff);
        sum = sum.wrapping_add(length & 0xffff);
    } else {
        sum = sum.wrapping_add(u32::from(u16::try_from(length).unwrap_or(u16::MAX)));
    }
    sum = sum.wrapping_add(u32::from(protocol));
    sum
}

#[must_use]
pub fn transport_checksum(source: IpAddress, destination: IpAddress, protocol: u8, packet: &[u8]) -> u16 {
    checksum_with_pseudo_header(pseudo_header_checksum(source, destination, protocol, packet.len()), packet)
}

pub(crate) fn checksum_with_pseudo_header(pseudo_header_sum: u32, packet: &[u8]) -> u16 {
    // Folding removes the rotation across 16-bit words from swapping the 32-bit sum.
    let pseudo_native = u64::from(pseudo_header_sum.to_be());
    fold_to_u16(add_with_end_around_carry(sum_native_bytes(packet), pseudo_native)).to_be()
}

/// RFC 1624: HC' = ~(~HC + ~m + m'), with one's-complement arithmetic.
#[must_use]
pub fn incremental_update(checksum: u16, old_word: u16, new_word: u16) -> u16 {
    let mut sum = u64::from(!checksum) + u64::from(!old_word) + u64::from(new_word);
    while sum > u64::from(u16::MAX) {
        sum = (sum & u64::from(u16::MAX)) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::{checksum_bytes, checksum_with_pseudo_header, fold_to_u16};

    #[test]
    fn checksum_wide_carry_agrees_with_a_u128_oracle() {
        for left in [0, 1, u64::MAX / 2, u64::MAX - u64::from(u32::MAX), u64::MAX] {
            for right in [0, 1, u64::from(u16::MAX), u64::from(u32::MAX), u64::MAX] {
                let total = u128::from(left) + u128::from(right);
                let modulus = u128::from(u16::MAX);
                let residue = if total == 0 { 0 } else { 1 + (total - 1) % modulus };
                let expected = !u16::try_from(residue).unwrap();
                assert_eq!(fold_to_u16(super::add_with_end_around_carry(left, right)), expected);
            }
        }
        let data = vec![u8::MAX; super::NATIVE_SUM_CHUNK * 2 + 8];
        assert_eq!(checksum_bytes(&data), 0);
        assert_eq!(super::internet_checksum(&[&data[..1], &[], &data[1..]]), 0);
    }

    #[test]
    fn native_pseudo_header_sum_matches_separate_network_order_folds() {
        let pattern: Vec<_> = (0..1512_u16).map(|index| (index * 17 % 251) as u8).collect();
        for bytes in [&pattern[..], &[0_u8; 1512], &[u8::MAX; 1512]] {
            for offset in [0, 1, 3, 15] {
                for size in [0, 1, 3, 4, 5, 8, 511, 512, 513, 1480] {
                    let packet = &bytes[offset..offset + size];
                    for pseudo in [0, 1, 0xff, 0xffff, 0x0123_4567, 0xffff_0000, u32::MAX] {
                        let expected = fold_to_u16(u64::from(pseudo) + u64::from(!checksum_bytes(packet)));
                        assert_eq!(checksum_with_pseudo_header(pseudo, packet), expected,
                            "size={size} offset={offset} pseudo={pseudo:x}");
                    }
                }
            }
        }
    }

    #[test]
    fn ipv4_header_fast_checksum_matches_independent_scalar_at_all_short_lengths() {
        let patterns = [
            (0..4096_u32).map(|index| u8::try_from(index * 17 % 251).unwrap()).collect::<Vec<_>>(),
            vec![0; 4096],
            vec![u8::MAX; 4096],
        ];
        for pattern in &patterns {
            for offset in 0..8 {
                for length in 0..=2048 {
                    let bytes = &pattern[offset..offset + length];
                    assert_eq!(checksum_bytes(bytes), super::internet_checksum(&[bytes]),
                        "offset={offset} length={length}");
                }
            }
        }
    }

    #[test]
    fn checksum_matches_scalar_across_wire_limits_and_large_inputs() {
        let pattern: Vec<_> = (0..2_097_169_u32)
            .map(|index| u8::try_from(index.wrapping_mul(73) % 251).unwrap()).collect();
        for length in [65_514, 65_515, 65_534, 65_535, 65_536, 65_537, 131_071, 2_097_153] {
            for offset in [0, 1, 7, 15] {
                let packet = &pattern[offset..offset + length];
                let checksum = super::internet_checksum(&[packet]);
                assert_eq!(checksum_bytes(packet), checksum);
                for pseudo in [0, 1, 0xffff, 0x1234_5678, u32::MAX] {
                    assert_eq!(checksum_with_pseudo_header(pseudo, packet),
                        fold_to_u16(u64::from(pseudo) + u64::from(!checksum)));
                }
            }
        }
    }
}
