use std::io::{Read, Write};

use argon2::Argon2;
use color_eyre::eyre::{bail, eyre};
use colored::Colorize;
use rkyv::{Archive, Deserialize, Serialize, rancor, util::AlignedVec};

use crate::utils;

const MAGIC: &[u8; 9] = b"FILECRYPT";
const VERSION: u8 = 2;

pub type Key = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum KdfPreset {
    /// 2 iterations, 64 MiB of memory
    Interactive,
    /// 3 iterations, 256 MiB of memory
    #[default]
    Moderate,
    /// 4 iterations, 1 GiB of memory
    Sensitive,
}

impl KdfPreset {
    /// Returns `(mem_cost_kib, iterations, parallelism)`.
    fn params(self) -> (u32, u32, u32) {
        match self {
            Self::Interactive => (64 * 1024, 2, 1),
            Self::Moderate => (256 * 1024, 3, 1),
            Self::Sensitive => (1024 * 1024, 4, 1),
        }
    }
}

#[derive(Debug, Archive, Serialize, Deserialize)]
pub struct Header {
    magic: [u8; 9],
    version: u8,
    salt: [u8; 16],
    mem_cost_kib: u32,
    iterations: u32,
    parallelism: u32,
    nonce: [u8; 12],
    file_len: u64,
}

fn random_bytes<const N: usize>() -> color_eyre::Result<[u8; N]> {
    let mut buf = [0u8; N];
    aws_lc_rs::rand::fill(&mut buf).map_err(|_| eyre!("failed to generate random bytes"))?;
    Ok(buf)
}

impl Header {
    pub fn nonce(&self) -> &[u8; 12] {
        &self.nonce
    }

    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    /// Creates a header with a fresh random salt and nonce and the given argon2id preset.
    pub fn new(file_len: u64, kdf: KdfPreset) -> color_eyre::Result<Self> {
        let (mem_cost_kib, iterations, parallelism) = kdf.params();

        Ok(Self {
            magic: *MAGIC,
            version: VERSION,
            salt: random_bytes()?,
            mem_cost_kib,
            iterations,
            parallelism,
            nonce: random_bytes()?,
            file_len,
        })
    }

    /// Derives the file encryption key from the password with the header's argon2id parameters.
    pub fn derive_key(&self, password: &str) -> color_eyre::Result<Key> {
        let params =
            argon2::Params::new(self.mem_cost_kib, self.iterations, self.parallelism, None)?;
        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

        let mut key = [0u8; 32];
        argon2.hash_password_into(password.as_bytes(), &self.salt, &mut key)?;

        Ok(key)
    }

    /// The serialized header, as written at the start of the file.
    pub fn to_bytes(&self) -> color_eyre::Result<AlignedVec> {
        Ok(rkyv::to_bytes::<rancor::Error>(self)?)
    }

    pub fn read<R: Read>(reader: &mut R) -> color_eyre::Result<Self> {
        let mut buf = AlignedVec::<16>::new();
        buf.resize(size_of::<ArchivedHeader>(), 0);
        reader.read_exact(&mut buf)?;

        let h = rkyv::from_bytes::<Self, rancor::Error>(&buf)?;

        if &h.magic != MAGIC {
            bail!("invalid magic number");
        }
        if h.version != VERSION {
            bail!(
                "unsupported file version {} (expected {VERSION})",
                h.version
            );
        }

        Ok(h)
    }

    pub fn write<W: Write>(&self, writer: &mut W) -> color_eyre::Result<()> {
        writer.write_all(&self.to_bytes()?)?;

        Ok(())
    }

    pub fn dump(&self) {
        println!("file format: {}", String::from_utf8_lossy(&self.magic));
        println!("version:     {}", self.version);
        println!("file size:   {}", bytesize::ByteSize(self.file_len));
        println!();
        println!("{}", "argon2id parameters:".underline());
        let _ = utils::print_hex_param("  salt:        ", &self.salt, 8);
        println!("  memory cost: {} KiB", self.mem_cost_kib);
        println!("  iterations:  {}", self.iterations);
        println!("  parallelism: {}", self.parallelism);
        println!();
        println!("{}", "AES-GCM parameters:".underline());
        let _ = utils::print_hex_param("  nonce: ", &self.nonce, 4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key_is_deterministic() {
        let header = Header::new(0, KdfPreset::Interactive).unwrap();

        assert_eq!(
            header.derive_key("abc").unwrap(),
            header.derive_key("abc").unwrap()
        );
        assert_ne!(
            header.derive_key("abc").unwrap(),
            header.derive_key("abd").unwrap()
        );
    }

    #[test]
    fn write_and_read_header() {
        let header = Header::new(1234, KdfPreset::Interactive).unwrap();
        let mut buf = Vec::new();
        header.write(&mut buf).unwrap();
        assert_eq!(buf.len(), size_of::<ArchivedHeader>());

        // trailing data after the header must be left unread
        buf.extend_from_slice(b"payload");
        let mut reader = buf.as_slice();
        let read_back = Header::read(&mut reader).unwrap();
        assert_eq!(reader, b"payload");

        assert_eq!(read_back.file_len(), 1234);
        assert_eq!(read_back.nonce(), header.nonce());
        assert_eq!(
            read_back.derive_key("abc").unwrap(),
            header.derive_key("abc").unwrap()
        );
    }

    #[test]
    fn presets_are_valid_argon2_params() {
        for preset in [
            KdfPreset::Interactive,
            KdfPreset::Moderate,
            KdfPreset::Sensitive,
        ] {
            let (m, t, p) = preset.params();
            argon2::Params::new(m, t, p, None).unwrap();
        }
    }
}
