use std::fs::File;
use std::io;

/// RAII advisory exclusive file lock guard backed by `std::fs::File::lock`.
///
/// Releases the lock automatically on `Drop` or explicitly via [`FileLockGuard::unlock`].
#[derive(Debug)]
pub struct FileLockGuard {
    file: Option<File>,
}

impl FileLockGuard {
    /// Blocks until an exclusive advisory lock is acquired on `file`.
    pub fn acquire_exclusive(file: File) -> io::Result<Self> {
        file.lock()?;
        Ok(Self { file: Some(file) })
    }

    /// Returns a shared reference to the underlying locked file.
    #[must_use]
    pub fn as_file(&self) -> &File {
        self.file
            .as_ref()
            .expect("FileLockGuard file is always present before unlock/drop")
    }

    /// Returns a mutable reference to the underlying locked file.
    #[must_use]
    pub fn as_file_mut(&mut self) -> &mut File {
        self.file
            .as_mut()
            .expect("FileLockGuard file is always present before unlock/drop")
    }

    /// Explicitly unlocks the file and drops the handle, returning any unlock error.
    pub fn unlock(mut self) -> io::Result<()> {
        if let Some(file) = self.file.take() {
            file.unlock()?;
        }
        Ok(())
    }

    /// Unlocks the file and returns ownership of the underlying `File`.
    pub fn into_file(mut self) -> io::Result<File> {
        let file = self
            .file
            .take()
            .expect("FileLockGuard file is always present before unlock/drop");
        file.unlock()?;
        Ok(file)
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = file.unlock();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::sync::{Arc, Barrier};
    use std::thread;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn acquire_and_explicit_unlock() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.lock");
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .unwrap();

        let guard = FileLockGuard::acquire_exclusive(f).unwrap();
        assert!(guard.as_file().metadata().is_ok());
        guard.unlock().unwrap();

        let f2 = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let guard2 = FileLockGuard::acquire_exclusive(f2).unwrap();
        let returned = guard2.into_file().unwrap();
        drop(returned);
    }

    #[test]
    fn serializes_concurrent_threads() {
        let dir = TempDir::new().unwrap();
        let lock_path = dir.path().join("concurrent.lock");
        let counter_path = dir.path().join("counter");
        std::fs::write(&counter_path, "0").unwrap();

        let threads = 4;
        let iters = 15;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);

        for _ in 0..threads {
            let lp = lock_path.clone();
            let cp = counter_path.clone();
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                for _ in 0..iters {
                    let f = OpenOptions::new()
                        .create(true)
                        .read(true)
                        .write(true)
                        .truncate(false)
                        .open(&lp)
                        .unwrap();
                    let _guard = FileLockGuard::acquire_exclusive(f).unwrap();
                    let val: usize = std::fs::read_to_string(&cp)
                        .unwrap()
                        .trim()
                        .parse()
                        .unwrap();
                    std::fs::write(&cp, (val + 1).to_string()).unwrap();
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let final_val: usize = std::fs::read_to_string(&counter_path)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(final_val, threads * iters);
    }
}
