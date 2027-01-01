//! Opens a file block in the buffer it came in, and seals one in the buffer it
//! goes out in.
//!
//! rPGP copies a block into the packet, into its decryption buffer, into the
//! output and into the literal packet: 28 MiB of fresh memory for 4 MiB of
//! content, which costs more than the cryptography does and does not get faster
//! with more cores. Here the ciphertext becomes the plaintext where it is.
//!
//! Only the everyday block is handled: AES, SEIPDv1, one literal packet. All of
//! its framing is checked before the first byte changes, so anything else is
//! handed back as it came and goes through rPGP.
//!
//! Sealing writes such a block. rPGP needs five buffers of its size for that:
//! the literal packet, its serialized form, the ciphertext, and the output,
//! which grows while it is written.

use std::ops::Range;

use bytes::Bytes;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use rand::CryptoRng;
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;

use super::errors::CryptoError;

/// Packet tags with the two bits of the current packet format.
const SEIPD: u8 = 0xc0 | 18;
const LITERAL: u8 = 0xc0 | 11;
/// The version byte of a SEIPD packet with an MDC.
const VERSION: u8 = 1;
/// One AES block of random bytes, and its last two again, before the payload.
const PREFIX: usize = 18;
/// The MDC packet behind the payload: its header and a SHA-1.
const MDC_HEADER: [u8; 2] = [0xd3, 0x14];
const SHA1: usize = 20;
/// The least a sender may put in the first piece of a packet sent in pieces.
const MIN_FIRST_PIECE: usize = 512;

/// The most the header of a packet takes: the tag and a length of five bytes.
const HEADER_ROOM: usize = 6;
/// The body of a literal packet before its content: binary, no file name, date.
const LITERAL_FIELDS: usize = 6;

/// What became of a block.
#[derive(Debug)]
pub(super) enum Opened {
    /// The content.
    Content(Bytes),
    /// Decrypted and checked, but the payload is not a plain literal packet.
    Payload(Bytes),
    /// Not a block for this module, and unchanged.
    Untouched(Vec<u8>),
}

/// Decrypts `block` and checks its MDC. An error means that the MDC does not
/// match; nothing of the plaintext leaves this function then.
pub(super) fn open(
    algorithm: SymmetricKeyAlgorithm,
    key: &[u8],
    mut block: Vec<u8>,
) -> Result<Opened, CryptoError> {
    let Some(pieces) = pieces(&block, SEIPD).filter(|pieces| {
        let length: usize = pieces.iter().map(Range::len).sum();
        is_aes(algorithm)
            && key.len() == algorithm.key_size()
            && length >= 1 + PREFIX + MDC_HEADER.len() + SHA1
            && block[pieces[0].start] == VERSION
    }) else {
        return Ok(Opened::Untouched(block));
    };

    let mut body = join(&mut block, &pieces);
    body.start += 1;
    let text = &mut block[body.clone()];
    algorithm
        .decrypt_with_iv_regular(key, &[0; 16], text)
        .map_err(|e| CryptoError::Decrypt(format!("block: {e}")))?;

    // The hash covers the prefix, the payload and the header of the MDC itself.
    let (hashed, sum) = text.split_at(text.len() - SHA1);
    let header = &hashed[hashed.len() - MDC_HEADER.len()..];
    let intact = header.ct_eq(&MDC_HEADER) & Sha1::digest(hashed)[..].ct_eq(sum);
    if !bool::from(intact) {
        return Err(CryptoError::Decrypt(
            "block: the integrity check failed".into(),
        ));
    }

    let payload = body.start + PREFIX..body.end - MDC_HEADER.len() - SHA1;
    Ok(match content(&mut block[payload.clone()]) {
        Some(content) => {
            let content = payload.start + content.start..payload.start + content.end;
            Opened::Content(Bytes::from(block).slice(content))
        }
        None => Opened::Payload(Bytes::from(block).slice(payload)),
    })
}

/// Seals `content` as a SEIPDv1 packet around one literal packet dated `date`,
/// the same bytes that rPGP makes of it, but for the random ones.
///
/// `None` if it is not a block for this module: another cipher than AES, a key
/// that does not fit it, or more than a packet can hold.
pub(super) fn seal(
    rng: &mut (impl CryptoRng + ?Sized),
    algorithm: SymmetricKeyAlgorithm,
    key: &[u8],
    date: u32,
    content: &[u8],
) -> Option<Vec<u8>> {
    if !is_aes(algorithm) || key.len() != algorithm.key_size() {
        return None;
    }
    let mut literal = [0; HEADER_ROOM];
    let literal = header(&mut literal, LITERAL, LITERAL_FIELDS + content.len())?;
    let payload = literal.len() + LITERAL_FIELDS + content.len();
    let text = PREFIX + payload + MDC_HEADER.len() + SHA1;
    let mut seipd = [0; HEADER_ROOM];
    let seipd = header(&mut seipd, SEIPD, 1 + text)?;

    let mut block = Vec::with_capacity(seipd.len() + 1 + text);
    block.extend_from_slice(seipd);
    block.push(VERSION);
    let start = block.len();
    let mut prefix = [0; PREFIX];
    rng.fill_bytes(&mut prefix[..PREFIX - 2]);
    prefix.copy_within(PREFIX - 4..PREFIX - 2, PREFIX - 2);
    block.extend_from_slice(&prefix);
    block.extend_from_slice(literal);
    block.extend_from_slice(b"b\0");
    block.extend_from_slice(&date.to_be_bytes());
    block.extend_from_slice(content);
    block.extend_from_slice(&MDC_HEADER);
    let sum = Sha1::digest(&block[start..]);
    block.extend_from_slice(&sum);
    // The same as `encrypt_with_iv_regular`, and the faster of the two.
    algorithm
        .encrypt_with_iv(key, &[0; 16], &mut block[start..])
        .ok()?;
    Some(block)
}

fn is_aes(algorithm: SymmetricKeyAlgorithm) -> bool {
    matches!(
        algorithm,
        SymmetricKeyAlgorithm::AES128
            | SymmetricKeyAlgorithm::AES192
            | SymmetricKeyAlgorithm::AES256
    )
}

/// The header of a packet of `length` bytes, written to `room`. `None` if that
/// is more than a length can say.
fn header(room: &mut [u8; HEADER_ROOM], tag: u8, length: usize) -> Option<&[u8]> {
    room[0] = tag;
    let used = match length {
        0..=191 => {
            room[1] = length as u8;
            2
        }
        192..=8383 => {
            let length = length - 192;
            room[1] = (length >> 8) as u8 + 192;
            room[2] = length as u8;
            3
        }
        _ => {
            room[1] = 255;
            room[2..].copy_from_slice(&u32::try_from(length).ok()?.to_be_bytes());
            HEADER_ROOM
        }
    };
    Some(&room[..used])
}

/// Where the content of a literal packet is. Changes nothing if there is none.
fn content(payload: &mut [u8]) -> Option<Range<usize>> {
    let pieces = pieces(payload, LITERAL)?;
    // The mode, the length of a file name, the name and the date. The first
    // piece holds them all: it is the only one, or has at least 512 bytes.
    let first = &payload[pieces[0].clone()];
    let header = 2 + usize::from(*first.get(1)?) + 4;
    if first.len() < header {
        return None;
    }
    let body = join(payload, &pieces);
    Some(body.start + header..body.end)
}

/// The pieces of the body of the packet at the start of `bytes`. There is one,
/// unless the sender did not know the length when it began.
///
/// `None` if this is another packet, or not all of it is there.
fn pieces(bytes: &[u8], tag: u8) -> Option<Vec<Range<usize>>> {
    if *bytes.first()? != tag {
        return None;
    }
    let mut pieces = Vec::new();
    let mut at = 1;
    loop {
        let octet = |n: usize| bytes.get(at + n).map(|octet| usize::from(*octet));
        let first = octet(0)?;
        let (start, length, last) = match first {
            0..=191 => (at + 1, first, true),
            192..=223 => (at + 2, ((first - 192) << 8) + octet(1)? + 192, true),
            224..=254 => (at + 1, 1 << (first & 0x1f), false),
            _ => {
                let length = bytes.get(at + 1..at + 5)?;
                let length = u32::from_be_bytes(length.try_into().ok()?);
                (at + 5, usize::try_from(length).ok()?, true)
            }
        };
        let end = start
            .checked_add(length)
            .filter(|end| *end <= bytes.len())?;
        if pieces.is_empty() && !last && length < MIN_FIRST_PIECE {
            return None;
        }
        pieces.push(start..end);
        if last {
            return Some(pieces);
        }
        at = end;
    }
}

/// Moves the pieces up against the first one, over the lengths between them.
fn join(bytes: &mut [u8], pieces: &[Range<usize>]) -> Range<usize> {
    let start = pieces[0].start;
    let mut end = pieces[0].end;
    for piece in &pieces[1..] {
        bytes.copy_within(piece.clone(), end);
        end += piece.len();
    }
    start..end
}

#[cfg(test)]
mod tests {
    use super::super::content::ContentKey;
    use super::*;
    use rand::rngs::StdRng;
    use rand::{Rng, RngExt, SeedableRng};

    /// The body of a packet as a sender frames it: whole, or in pieces of
    /// `piece` bytes.
    fn frame(tag: u8, body: &[u8], piece: Option<usize>) -> Vec<u8> {
        let mut packet = vec![tag];
        let mut rest = body;
        if let Some(piece) = piece {
            while rest.len() >= piece {
                packet.push(224 + piece.trailing_zeros() as u8);
                packet.extend(&rest[..piece]);
                rest = &rest[piece..];
            }
        }
        match rest.len() {
            length @ 0..=191 => packet.push(length as u8),
            length @ 192..=8383 => {
                packet.push((((length - 192) >> 8) + 192) as u8);
                packet.push((length - 192) as u8);
            }
            length => {
                packet.push(255);
                packet.extend((length as u32).to_be_bytes());
            }
        }
        packet.extend(rest);
        packet
    }

    fn literal(content: &[u8], name: &str, piece: Option<usize>) -> Vec<u8> {
        let mut body = vec![b'b', name.len() as u8];
        body.extend(name.as_bytes());
        body.extend([0, 0, 0, 1]);
        body.extend(content);
        frame(LITERAL, &body, piece)
    }

    /// `payload` sealed by rPGP, framed again.
    fn seal(key: &ContentKey, payload: &[u8], piece: Option<usize>) -> Vec<u8> {
        let sealed = key.seal_seipd(payload).unwrap();
        let body = pieces(&sealed, SEIPD).unwrap();
        assert_eq!(body.len(), 1);
        frame(SEIPD, &sealed[body[0].clone()], piece)
    }

    /// What rPGP decrypts `block` to, without the random prefix.
    fn payload(key: &ContentKey, block: &[u8]) -> Vec<u8> {
        key.decrypt_seipd(block).unwrap()
    }

    fn noise(length: usize) -> Vec<u8> {
        let mut content = vec![0; length];
        StdRng::seed_from_u64(length as u64).fill_bytes(&mut content);
        content
    }

    fn open_with(key: &ContentKey, block: &[u8]) -> Result<Opened, CryptoError> {
        let algorithm = SymmetricKeyAlgorithm::AES256;
        open(algorithm, &key.export().unwrap(), block.to_vec())
    }

    /// What the block opens to, which must be what rPGP makes of it.
    #[track_caller]
    fn same_as_rpgp(key: &ContentKey, block: &[u8]) -> Option<Bytes> {
        let ours = key.decrypt_block(block).ok();
        let theirs = key.decrypt_block_rpgp(block).ok();
        assert!(ours == theirs, "{ours:?} is not {theirs:?}");
        ours
    }

    const SIZES: [usize; 12] = [
        0, 1, 170, 191, 192, 505, 512, 600, 8383, 8384, 70_000, 300_000,
    ];
    const PIECES: [Option<usize>; 4] = [None, Some(512), Some(4096), Some(65_536)];

    #[test]
    fn every_way_to_frame_a_block_opens_in_its_own_buffer() {
        let key = ContentKey::generate();
        for size in SIZES {
            let content = noise(size);
            for inner in PIECES {
                for outer in PIECES {
                    for name in ["", "a file name"] {
                        let block = seal(&key, &literal(&content, name, inner), outer);
                        assert_eq!(same_as_rpgp(&key, &block).unwrap(), content);

                        let raw = key.export().unwrap();
                        let place = block.as_ptr_range();
                        let opened = open(SymmetricKeyAlgorithm::AES256, &raw, block).unwrap();
                        let Opened::Content(opened) = opened else {
                            panic!("{size} bytes, {inner:?} in {outer:?}: {opened:?}");
                        };
                        assert_eq!(opened, content);
                        assert!(size == 0 || place.contains(&opened.as_ptr()), "copied");
                    }
                }
            }
        }
    }

    #[test]
    fn a_sealed_block_is_the_one_that_rpgp_makes() {
        let key = ContentKey::generate();
        let raw = key.export().unwrap();
        // Around each change in how a length is written, in both packets.
        let sizes = (0..260)
            .chain(8_300..8_400)
            .chain([65_536, 300_000, 4 << 20]);
        for size in sizes {
            let content = noise(size);
            let mut random = StdRng::seed_from_u64(7);
            let aes = SymmetricKeyAlgorithm::AES256;
            let block = super::seal(&mut random, aes, &raw, 1, &content).unwrap();
            assert_eq!(block.capacity(), block.len(), "{size}");

            let literal = literal(&content, "", None);
            assert!(payload(&key, &block) == literal, "{size}");
            // With the same random bytes for the prefix, the two are equal.
            let mut random = StdRng::seed_from_u64(7);
            let theirs = pgp::packet::SymEncryptedProtectedData::encrypt_seipdv1(
                &mut random,
                aes,
                &raw,
                &literal,
            )
            .unwrap();
            let mut expected = Vec::new();
            pgp::packet::PacketTrait::to_writer_with_header(&theirs, &mut expected).unwrap();
            assert!(block == expected, "{size}");
        }
    }

    #[test]
    fn what_cannot_be_sealed_here_is_left_to_rpgp() {
        let mut rng = rand::rng();
        let mut seal = |algorithm, key: &[u8]| super::seal(&mut rng, algorithm, key, 1, b"content");
        assert!(seal(SymmetricKeyAlgorithm::AES256, &[1; 32]).is_some());
        assert!(seal(SymmetricKeyAlgorithm::AES128, &[1; 16]).is_some());
        assert!(seal(SymmetricKeyAlgorithm::AES256, &[1; 31]).is_none());
        assert!(seal(SymmetricKeyAlgorithm::Twofish, &[1; 32]).is_none());
    }

    #[test]
    fn two_blocks_of_the_same_content_differ() {
        let key = ContentKey::generate();
        let [a, b] = [(); 2].map(|()| key.encrypt_block(b"content").unwrap());
        assert_ne!(a[10..], b[10..]);
    }

    #[test]
    fn a_change_of_any_byte_is_noticed_or_read_as_rpgp_reads_it() {
        let key = ContentKey::generate();
        for piece in [None, Some(512)] {
            let content = noise(700);
            let block = seal(&key, &literal(&content, "", piece), piece);
            for at in 0..block.len() {
                for change in [0x01, 0x80, 0xff] {
                    let mut block = block.clone();
                    block[at] ^= change;
                    let opened = same_as_rpgp(&key, &block);
                    assert!(opened.is_none(), "byte {at} changed by {change:#x}");
                }
            }
        }
    }

    #[test]
    fn a_block_cut_off_or_with_more_behind_it_is_read_as_rpgp_reads_it() {
        let key = ContentKey::generate();
        for piece in [None, Some(512)] {
            let content = noise(1200);
            let block = seal(&key, &literal(&content, "", piece), piece);
            for length in 0..block.len() {
                assert!(same_as_rpgp(&key, &block[..length]).is_none(), "{length}");
            }
            let more = [block.clone(), noise(40)].concat();
            assert_eq!(same_as_rpgp(&key, &more).unwrap(), content);
        }
    }

    /// Framing that lies, inside a block that is intact.
    #[test]
    fn a_payload_of_any_shape_is_read_as_rpgp_reads_it() {
        let key = ContentKey::generate();
        let mut random = StdRng::seed_from_u64(1);
        let whole = literal(&noise(900), "name", None);
        let in_pieces = literal(&noise(1800), "name", Some(512));
        let old_format = [&[0xad, 0, 9][..], b"b\0\0\0\0\x01abc"].concat();
        assert!(same_as_rpgp(&key, &seal(&key, &old_format, None)).is_some());
        let two = [whole.clone(), in_pieces.clone()].concat();
        same_as_rpgp(&key, &seal(&key, &two, None));
        let mut odd: Vec<Vec<u8>> = vec![vec![], vec![LITERAL], vec![0], noise(64)];
        for payload in [&whole, &in_pieces] {
            odd.extend((0..payload.len()).step_by(7).map(|n| payload[..n].to_vec()));
            for _ in 0..600 {
                let mut payload = payload.clone();
                // Mostly where the lengths are.
                let at = match random.random_range(0..3) {
                    0 => random.random_range(0..12),
                    1 => random.random_range(510..530),
                    _ => random.random_range(0..payload.len()),
                };
                payload[at] = random.random();
                odd.push(payload);
            }
        }
        for payload in odd {
            for piece in [None, Some(512)] {
                same_as_rpgp(&key, &seal(&key, &payload, piece));
            }
        }
    }

    #[test]
    fn a_block_with_the_wrong_mdc_or_key_gives_nothing() {
        let key = ContentKey::generate();
        let block = seal(&key, &literal(b"content", "", None), None);
        let other = ContentKey::generate();
        assert!(open_with(&other, &block).is_err());
        assert!(same_as_rpgp(&other, &block).is_none());
        for at in block.len() - SHA1 - 2..block.len() {
            let mut block = block.clone();
            block[at] ^= 1;
            assert!(open_with(&key, &block).is_err());
        }
    }

    /// The hash is right, but what stands before it is no MDC packet.
    #[test]
    fn a_right_hash_behind_a_wrong_header_gives_nothing() {
        let key = ContentKey::generate();
        let sealed = |header: [u8; 2]| {
            let mut text = noise(PREFIX);
            text.extend(literal(b"content", "", None));
            text.extend(header);
            let sum = Sha1::digest(&text);
            text.extend(sum);
            let raw = key.export().unwrap();
            SymmetricKeyAlgorithm::AES256
                .encrypt_with_iv_regular(&raw, &[0; 16], &mut text)
                .unwrap();
            frame(SEIPD, &[vec![VERSION], text].concat(), None)
        };
        assert_eq!(same_as_rpgp(&key, &sealed(MDC_HEADER)).unwrap(), "content");
        for header in [[0xd3, 0x15], [0xd2, 0x14], [0, 0]] {
            assert!(same_as_rpgp(&key, &sealed(header)).is_none());
        }
    }

    #[test]
    fn what_is_not_an_everyday_block_comes_back_unchanged() {
        let key = ContentKey::generate();
        let block = seal(&key, &literal(b"content", "", None), None);
        let raw = key.export().unwrap();
        let aead = ContentKey::generate_aead().encrypt_block(b"content");
        let short_first_piece = seal(&key, &literal(&noise(900), "", None), Some(256));
        let mut version = block.clone();
        version[2] = 3;
        let cut = block[..block.len() - 1].to_vec();
        for odd in [aead.unwrap(), short_first_piece, version, cut, Vec::new()] {
            same_as_rpgp(&key, &odd);
            let opened = open(SymmetricKeyAlgorithm::AES256, &raw, odd.clone());
            let Ok(Opened::Untouched(back)) = opened else {
                panic!("{opened:?}");
            };
            assert_eq!(back, odd);
        }
        let twofish = open(SymmetricKeyAlgorithm::Twofish, &raw, block.clone());
        assert!(matches!(twofish, Ok(Opened::Untouched(back)) if back == block));
        let short_key = open(SymmetricKeyAlgorithm::AES256, &raw[1..], block.clone());
        assert!(matches!(short_key, Ok(Opened::Untouched(back)) if back == block));
    }
}
