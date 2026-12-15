//! Best-effort cleanup for newly created ciphertext entries on local FAT volumes.
use rustix::fs::{AtFlags, Mode, OFlags, fstatfs, openat, statat, unlinkat};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{LazyLock, Mutex};

// Accept exactly the macOS provenance-only layout, including zero Finder info,
// unused space and the empty resource map. Only the provenance ID varies.
static EMPTY_SIDECAR: LazyLock<[u8; 4096]> = LazyLock::new(|| {
    let mut bytes = [0; 4096];
    bytes[..8].copy_from_slice(&[0, 5, 22, 7, 0, 2, 0, 0]);
    bytes[8..24].copy_from_slice(b"Mac OS X        ");
    bytes[25] = 2;
    for (position, value) in [9u32, 50, 3760, 2, 3810, 286].into_iter().enumerate() {
        let offset = 26 + position * 4;
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    bytes[84..88].copy_from_slice(b"ATTR");
    bytes[92..96].copy_from_slice(&3810u32.to_be_bytes());
    bytes[99] = 152;
    bytes[103] = 11;
    bytes[119] = 1;
    bytes[123] = 152;
    bytes[127] = 11;
    bytes[130] = 21;
    bytes[131..151].copy_from_slice(b"com.apple.provenance");
    bytes[152..155].copy_from_slice(&[1, 2, 0]);
    let fork = &mut bytes[3810..];
    fork[..16].copy_from_slice(&[0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 30]);
    fork[16..62].copy_from_slice(b"This resource fork intentionally left blank   ");
    fork.copy_within(..16, 256);
    fork[280..].copy_from_slice(&[0, 28, 0, 30, 255, 255]);
    bytes
});

// Keep one successful probe per store. Check the actual parent device on
// each write so nested mounts and replaced volumes get their own decision.
#[derive(Debug, Default)]
pub(crate) struct VolumeCache(Mutex<Option<(u64, bool)>>);

impl VolumeCache {
    fn eligible(&self, device: u64, probe: impl FnOnce() -> Option<bool>) -> bool {
        let mut last = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if let Some((previous, enabled)) = *last
            && previous == device
        {
            return enabled;
        }
        let Some(enabled) = probe() else { return false };
        *last = Some((device, enabled));
        enabled
    }

    pub(crate) fn created(&self, path: &Path) {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|s| s.to_str()))
            && let Ok(dir) = File::open(parent)
        {
            self.created_at(&dir, name);
        }
    }

    pub(crate) fn created_at(&self, dir: &File, name: &str) {
        let Ok(meta) = dir.metadata() else { return };
        if self.eligible(meta.dev(), || {
            let kind = fstatfs(dir).ok()?.f_fstypename.map(|c| c as u8);
            Some(kind.starts_with(b"exfat\0") || kind.starts_with(b"msdos\0"))
        }) {
            let _ = clean(dir, &format!("._{name}"));
        }
    }
}

fn clean(dir: &File, name: &str) -> std::io::Result<()> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mut file = File::from(openat(dir, name, flags, Mode::empty())?);
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != 4096 || meta.nlink() != 1 {
        return Ok(());
    }
    let mut bytes = [0; 4096];
    file.read_exact(&mut bytes)?;
    bytes[155..163].fill(0);
    if bytes == *EMPTY_SIDECAR {
        let current = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if current.st_ino == meta.ino() && current.st_dev as u64 == meta.dev() && current.st_size == 4096 {
            unlinkat(dir, name, AtFlags::empty())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_retries_errors_and_rechecks_device_changes() {
        let cache = VolumeCache::default();
        assert!(!cache.eligible(1, || None));
        assert!(cache.eligible(1, || Some(true)));
        assert!(cache.eligible(1, || panic!("duplicate probe")));
        assert!(!cache.eligible(2, || Some(false)));
        assert!(!cache.eligible(2, || panic!("duplicate probe")));
        assert!(cache.eligible(1, || Some(true)));
    }

    #[test]
    fn only_empty_provenance_sidecars_are_removed() {
        let temp = tempfile::tempdir().unwrap();
        let dir = File::open(temp.path()).unwrap();
        let path = temp.path().join("._object");
        for offset in [0, 50, 119, 131, 3900] {
            let mut bytes = *EMPTY_SIDECAR;
            bytes[offset] ^= 1;
            std::fs::write(&path, bytes).unwrap();
            clean(&dir, "._object").unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
        std::fs::write(&path, *EMPTY_SIDECAR).unwrap();
        clean(&dir, "._object").unwrap();
        assert!(!path.exists());
    }
}
