use prism_core::{Category, Fault, Result, Source, check_range};
use std::cell::RefCell;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::SystemTime;

const PAGE: u64 = 65536;

/// Immutable view of a regular file with a single bounded, aligned read cache.
/// Callers must still keep the original file stable for the lifetime of a view.
pub struct FileSource {
    cache: RefCell<Cache>,
    len: u64,
    modified: Option<SystemTime>,
}
struct Cache {
    file: File,
    page: Vec<u8>,
    start: u64,
}

fn io(at: u64) -> Fault {
    Fault::new(
        Category::Input,
        "input.io",
        at,
        "could not read the input file",
    )
}
fn unsupported() -> Fault {
    Fault::new(
        Category::Unsupported,
        "input.kind",
        0,
        "only regular files and memory buffers are supported",
    )
}

impl FileSource {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.metadata().map_err(|_| io(0))?.is_file() {
            return Err(unsupported());
        }
        let file = File::open(path).map_err(|_| io(0))?;
        let meta = file.metadata().map_err(|_| io(0))?;
        if !meta.is_file() {
            return Err(unsupported());
        }
        Ok(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            cache: RefCell::new(Cache {
                file,
                page: Vec::new(),
                start: 0,
            }),
        })
    }
    pub fn verify(&self) -> Result<()> {
        let meta = self.cache.borrow().file.metadata().map_err(|_| io(0))?;
        if meta.len() != self.len || meta.modified().ok() != self.modified {
            Err(Fault::new(
                Category::Input,
                "input.changed",
                0,
                "file changed during inspection, reopen it",
            ))
        } else {
            Ok(())
        }
    }
}
impl Source for FileSource {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, mut at: u64, mut dst: &mut [u8]) -> Result<()> {
        check_range(at, dst.len() as u64, self.len)?;
        while !dst.is_empty() {
            let origin = at / PAGE * PAGE;
            let mut cache = self.cache.borrow_mut();
            if cache.page.is_empty() || cache.start != origin {
                drop(cache);
                self.verify()?;
                cache = self.cache.borrow_mut();
                let Cache { file, page, start } = &mut *cache;
                file.seek(SeekFrom::Start(origin)).map_err(|_| io(at))?;
                page.resize((self.len - origin).min(PAGE) as usize, 0);
                if file.read_exact(page).is_err() {
                    page.clear();
                    return Err(io(at));
                }
                *start = origin;
            }
            let bytes = &cache.page[(at - origin) as usize..];
            let n = bytes.len().min(dst.len());
            dst[..n].copy_from_slice(&bytes[..n]);
            dst = &mut dst[n..];
            at += n as u64;
        }
        Ok(())
    }
    fn verify(&self) -> Result<()> {
        FileSource::verify(self)
    }
}
