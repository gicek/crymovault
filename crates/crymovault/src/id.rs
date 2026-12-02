//! Random identifiers and their object-name encoding.

use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};

use crate::crypto::random_array;

/// 16 random bytes: entry, directory, device, vault and object identifiers.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct Id(pub [u8; 16]);

impl Id {
    /// The root directory; never stored as an entry.
    pub const ROOT: Id = Id([0; 16]);

    /// A fresh identifier from the operating system's random source (128 random bits, so two
    /// never collide in practice).
    pub fn random() -> Id {
        Id(random_array())
    }

    /// Lowercase Base32 without padding (26 characters).
    pub fn encode(&self) -> String {
        BASE32_NOPAD.encode(&self.0).to_ascii_lowercase()
    }

    /// The identifier [`Id::encode`] spelled; letters of either case are accepted. `None` when
    /// `text` is not the padding-free Base32 of exactly 16 bytes.
    pub fn decode(text: &str) -> Option<Id> {
        let bytes = BASE32_NOPAD.decode(text.to_ascii_uppercase().as_bytes()).ok()?;
        Some(Id(bytes.try_into().ok()?))
    }

    /// Store path of an object under `prefix` (`m` or `b`), sharded by the first two characters.
    pub fn object_path(&self, prefix: &str) -> String {
        let name = self.encode();
        format!("{prefix}/{}/{name}", &name[..2])
    }

    /// First characters of the encoding, for display (conflict suffixes, logs).
    pub fn short(&self) -> String {
        self.encode()[..4].to_string()
    }
}

impl std::fmt::Debug for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Id({})", self.encode())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_round_trip_and_shards() {
        let id = Id::random();
        let text = id.encode();
        assert_eq!(text.len(), 26);
        assert_eq!(Id::decode(&text), Some(id));
        assert_eq!(id.object_path("b"), format!("b/{}/{text}", &text[..2]));
    }
}
