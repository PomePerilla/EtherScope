//! Immutable packet storage. Sealed files are never modified while mapped.
use crate::{Error, Result};
use memmap2::{Mmap, MmapOptions};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    ops::Deref,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
static NEXT: AtomicU64 = AtomicU64::new(0);
enum Storage {
    Owned(Arc<[u8]>),
    Mapped(Chunk),
}
struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}
struct Chunk {
    map: Option<Mmap>,
    path: PathBuf,
    _directory: Arc<Directory>,
}
impl Drop for Chunk {
    fn drop(&mut self) {
        drop(self.map.take());
        let _ = std::fs::remove_file(&self.path);
    }
}
#[derive(Clone)]
pub struct PacketBytes {
    storage: Arc<Storage>,
    offset: usize,
    length: usize,
}
impl Deref for PacketBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        let bytes: &[u8] = match self.storage.as_ref() {
            Storage::Owned(bytes) => bytes,
            Storage::Mapped(chunk) => chunk.map.as_ref().expect("A live chunk owns its mapping"),
        };
        &bytes[self.offset..self.offset + self.length]
    }
}
impl AsRef<[u8]> for PacketBytes {
    fn as_ref(&self) -> &[u8] {
        self
    }
}
impl PartialEq for PacketBytes {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}
impl Eq for PacketBytes {}
impl From<Vec<u8>> for PacketBytes {
    fn from(value: Vec<u8>) -> Self {
        Self::from(Arc::<[u8]>::from(value))
    }
}
impl From<Arc<[u8]>> for PacketBytes {
    fn from(value: Arc<[u8]>) -> Self {
        let length = value.len();
        Self {
            storage: Arc::new(Storage::Owned(value)),
            offset: 0,
            length,
        }
    }
}
impl std::fmt::Debug for PacketBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacketBytes")
            .field("length", &self.length)
            .field("mapped", &self.is_mapped())
            .finish()
    }
}
impl PacketBytes {
    pub fn is_mapped(&self) -> bool {
        matches!(self.storage.as_ref(), Storage::Mapped(_))
    }
}
#[derive(Default)]
pub struct Spool {
    directory: Option<Arc<Directory>>,
}
impl Spool {
    pub fn seal(&mut self, packets: &[PacketBytes]) -> Result<Vec<PacketBytes>> {
        let length = packets
            .iter()
            .try_fold(0usize, |n, p| n.checked_add(p.len()))
            .ok_or_else(|| Error::Invalid("Packet cache size overflow".into()))?;
        if length == 0 {
            return Ok(packets.to_vec());
        }
        if length > 64 * 1024 * 1024 {
            return Err(Error::Invalid("Packet cache chunk exceeds limit".into()));
        }
        if self.directory.is_none() {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "EtherScope-Rust-Cache-{}-{stamp}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
            }
            self.directory = Some(Arc::new(Directory(path)));
        }
        let directory = self.directory.as_ref().unwrap().clone();
        let path = directory
            .0
            .join(format!("{}.cache", NEXT.fetch_add(1, Ordering::Relaxed)));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut out = options.open(&path)?;
        let result = (|| -> Result<Mmap> {
            for packet in packets {
                out.write_all(packet)?;
            }
            out.flush()?;
            drop(out);
            let sealed = File::open(&path)?;
            if sealed.metadata()?.len() != length as u64 {
                return Err(Error::Invalid("Packet cache size changed".into()));
            }
            // SAFETY: this private file was fully written and closed before mapping.
            // The storage module has no API to modify or resize a sealed file. The
            // mapping stays owned by Arc until every packet reader releases it.
            Ok(unsafe { MmapOptions::new().len(length).map(&sealed)? })
        })();
        let map = match result {
            Ok(map) => map,
            Err(error) => {
                let _ = std::fs::remove_file(&path);
                return Err(error);
            }
        };
        let storage = Arc::new(Storage::Mapped(Chunk {
            map: Some(map),
            path,
            _directory: directory,
        }));
        let mut offset = 0;
        Ok(packets
            .iter()
            .map(|p| {
                let bytes = PacketBytes {
                    storage: storage.clone(),
                    offset,
                    length: p.len(),
                };
                offset += p.len();
                bytes
            })
            .collect())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mapped_ranges_survive_the_writer_and_are_removed_after_last_reader() {
        let mut spool = Spool::default();
        let packets = vec![vec![1, 2, 3].into(), vec![4, 5].into()];
        let mapped = spool.seal(&packets).unwrap();
        assert_eq!(&*mapped[0], &[1, 2, 3]);
        assert_eq!(&*mapped[1], &[4, 5]);
        let directory = spool.directory.as_ref().unwrap().0.clone();
        let reader = mapped[0].clone();
        drop(spool);
        drop(mapped);
        assert!(directory.exists());
        assert_eq!(&*reader, &[1, 2, 3]);
        drop(reader);
        assert!(!directory.exists());
    }
}
