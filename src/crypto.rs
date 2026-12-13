use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use color_eyre::eyre::{bail, eyre};
use std::io::{self, ErrorKind, Read, Write};

use crate::header::{Header, Key};

/// Maximum plaintext bytes per chunk.
const CHUNK_SIZE: usize = 4096;
const TAG_SIZE: usize = 16;
const MAX_CIPHERTEXT: usize = CHUNK_SIZE + TAG_SIZE;
const LAST_FLAG: u32 = 1 << 31;

fn chunk_nonce(header_nonce: &[u8; 12], counter: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&header_nonce[..4]);
    let counter_bytes = counter.to_le_bytes();
    for i in 0..8 {
        nonce[4 + i] = header_nonce[4 + i] ^ counter_bytes[i];
    }
    Nonce::assume_unique_for_key(nonce)
}

/// Each chunk's AAD is the serialized header followed by the chunk counter and last-chunk flag,
/// so tampering with any header field makes decryption fail.
struct ChunkAad {
    buf: Vec<u8>,
    header_len: usize,
}

impl ChunkAad {
    fn new(header: &Header) -> color_eyre::Result<Self> {
        let mut buf = header.to_bytes()?.to_vec();
        let header_len = buf.len();
        buf.reserve(9);
        Ok(Self { buf, header_len })
    }

    fn for_chunk(&mut self, counter: u64, is_last: bool) -> Aad<&[u8]> {
        self.buf.truncate(self.header_len);
        self.buf.extend_from_slice(&counter.to_le_bytes());
        self.buf.push(is_last as u8);
        Aad::from(self.buf.as_slice())
    }
}

fn make_key(key: &Key) -> color_eyre::Result<LessSafeKey> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| eyre!("invalid key"))?;
    Ok(LessSafeKey::new(unbound))
}

fn fill_buf<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

pub fn encrypt_file<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    key: &Key,
    header: &Header,
) -> color_eyre::Result<()> {
    let key = make_key(key)?;
    let mut aad = ChunkAad::new(header)?;
    let mut buf = Vec::with_capacity(MAX_CIPHERTEXT);
    let mut chunk_counter = 0u64;

    loop {
        buf.resize(CHUNK_SIZE, 0);
        let n = fill_buf(reader, &mut buf)?;
        buf.truncate(n);
        let is_last = n < CHUNK_SIZE;

        key.seal_in_place_append_tag(
            chunk_nonce(header.nonce(), chunk_counter),
            aad.for_chunk(chunk_counter, is_last),
            &mut buf,
        )
        .map_err(|_| eyre!("encryption failed"))?;

        let mut prefix = buf.len() as u32;
        if is_last {
            prefix |= LAST_FLAG;
        }
        writer.write_all(&prefix.to_le_bytes())?;
        writer.write_all(&buf)?;

        chunk_counter += 1;
        if is_last {
            break;
        }
    }

    Ok(())
}

pub fn decrypt_file<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    key: &Key,
    header: &Header,
) -> color_eyre::Result<()> {
    let key = make_key(key)?;
    let mut aad = ChunkAad::new(header)?;
    let mut buf = vec![0u8; MAX_CIPHERTEXT];
    let mut chunk_counter = 0u64;
    let mut total_plaintext = 0u64;

    loop {
        let mut prefix_bytes = [0u8; 4];
        match reader.read_exact(&mut prefix_bytes) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                bail!("file is truncated (missing final chunk)");
            }
            Err(e) => return Err(e.into()),
        }

        let raw = u32::from_le_bytes(prefix_bytes);
        let is_last = raw & LAST_FLAG != 0;
        let len = (raw & !LAST_FLAG) as usize;
        if !(TAG_SIZE..=MAX_CIPHERTEXT).contains(&len) {
            bail!("invalid chunk length");
        }

        let ciphertext = &mut buf[..len];
        reader.read_exact(ciphertext).map_err(|e| {
            if e.kind() == ErrorKind::UnexpectedEof {
                eyre!("file is truncated (incomplete chunk)")
            } else {
                e.into()
            }
        })?;

        let plaintext = key
            .open_in_place(
                chunk_nonce(header.nonce(), chunk_counter),
                aad.for_chunk(chunk_counter, is_last),
                ciphertext,
            )
            .map_err(|_| {
                if chunk_counter == 0 {
                    eyre!("invalid password or corrupted file")
                } else {
                    eyre!("decryption failed (file is corrupted or tampered)")
                }
            })?;

        writer.write_all(plaintext)?;
        total_plaintext += plaintext.len() as u64;

        chunk_counter += 1;
        if is_last {
            break;
        }
    }

    if total_plaintext != header.file_len() {
        bail!("decrypted length mismatch (file may be corrupted or tampered)");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypt(plaintext: &[u8]) -> (Header, Vec<u8>) {
        let header = Header::new(
            plaintext.len() as u64,
            crate::header::KdfPreset::Interactive,
        )
        .unwrap();
        let key = header.derive_key("pw").unwrap();

        let mut encrypted = Vec::new();
        encrypt_file(&mut &plaintext[..], &mut encrypted, &key, &header).unwrap();

        (header, encrypted)
    }

    fn decrypt(header: &Header, encrypted: &[u8], password: &str) -> color_eyre::Result<Vec<u8>> {
        let key = header.derive_key(password)?;
        let mut decrypted = Vec::new();
        decrypt_file(&mut &encrypted[..], &mut decrypted, &key, header)?;
        Ok(decrypted)
    }

    fn round_trip(plaintext: &[u8]) -> Vec<u8> {
        let (header, encrypted) = encrypt(plaintext);
        decrypt(&header, &encrypted, "pw").unwrap()
    }

    #[test]
    fn round_trip_empty() {
        assert_eq!(round_trip(b""), b"");
    }

    #[test]
    fn round_trip_small() {
        assert_eq!(round_trip(b"hello world"), b"hello world");
    }

    #[test]
    fn round_trip_exact_multiple() {
        let data = vec![0xABu8; CHUNK_SIZE * 3];
        assert_eq!(round_trip(&data), data);
    }

    #[test]
    fn round_trip_large_unaligned() {
        let data: Vec<u8> = (0..CHUNK_SIZE * 5 + 123).map(|i| i as u8).collect();
        assert_eq!(round_trip(&data), data);
    }

    #[test]
    fn wrong_password_is_rejected() {
        let (header, encrypted) = encrypt(b"hello world");
        let err = decrypt(&header, &encrypted, "wrong").unwrap_err();
        assert!(err.to_string().contains("invalid password"));
    }

    #[test]
    fn header_tampering_is_detected() {
        let (header, encrypted) = encrypt(b"hello world");

        let mut header_bytes = header.to_bytes().unwrap().to_vec();
        // flip a bit in the last byte of the stored file length
        let last = header_bytes.len() - 1;
        header_bytes[last] ^= 1;
        let tampered = Header::read(&mut header_bytes.as_slice()).unwrap();

        assert!(decrypt(&tampered, &encrypted, "pw").is_err());
    }

    #[test]
    fn truncation_is_detected() {
        let plaintext = vec![7u8; CHUNK_SIZE * 3 + 10];
        let (header, mut encrypted) = encrypt(&plaintext);

        encrypted.truncate(encrypted.len() - MAX_CIPHERTEXT);

        let err = decrypt(&header, &encrypted, "pw").unwrap_err();
        assert!(err.to_string().contains("truncated"));
    }
}
