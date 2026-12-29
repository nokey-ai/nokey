//! Template files for `${{NOKEY_FILE:PATH}}`: read once, filled in memory and
//! handed to the command as an inherited descriptor, never written to disk.

use std::io::Read as _;
use std::path::Path;

use nokey_core::sensitive::Zeroizing;

/// Largest template file `${{NOKEY_FILE:PATH}}` accepts (1 MiB).
pub const MAX_TEMPLATE_BYTES: u64 = 1 << 20;

/// Most `${{NOKEY_FILE:PATH}}` placeholders one command may have.
pub const MAX_TEMPLATE_FILES: usize = 16;

/// Reads the template at `path`, which must be an absolute path to a regular
/// file of at most [`MAX_TEMPLATE_BYTES`].
pub fn read_template(path: &str) -> Result<Vec<u8>, String> {
    if !Path::new(path).is_absolute() {
        return Err("the path must be absolute".to_string());
    }
    if path.replace('\\', "/").split('/').any(|s| s == "..") {
        return Err("the path must not contain '..' (path traversal)".to_string());
    }
    // Reject special files before opening them. The path can change between
    // this check and open, so use nonblocking open and check the descriptor too.
    let is_file = |m: std::fs::Metadata| m.is_file();
    if !std::fs::metadata(path).map(is_file).unwrap_or(false) {
        return Err("it is not an existing regular file".to_string());
    }
    #[cfg(unix)]
    let opened = {
        use rustix::fs::{Mode, OFlags, open};

        open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(std::fs::File::from)
        .map_err(std::io::Error::from)
    };
    #[cfg(not(unix))]
    let opened = std::fs::File::open(path);
    let file = opened.map_err(|e| e.to_string())?;
    if !file.metadata().map(is_file).unwrap_or(false) {
        return Err("it is not an existing regular file".to_string());
    }
    let mut data = Vec::new();
    file.take(MAX_TEMPLATE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() as u64 > MAX_TEMPLATE_BYTES {
        return Err(format!("it is larger than {MAX_TEMPLATE_BYTES} bytes"));
    }
    Ok(data)
}

/// Filled template content held in a descriptor that only the command inherits.
///
/// On Linux it is an anonymous in-memory file, which the command can reopen
/// and seek. Elsewhere on Unix it is a pipe, which can be read once.
#[derive(Debug)]
pub struct FilledFile(imp::Handle);

impl FilledFile {
    /// Stores `content` in a new descriptor. Fails on platforms that cannot
    /// pass one to a command.
    pub fn new(content: Zeroizing<Vec<u8>>) -> std::io::Result<Self> {
        imp::create(content).map(Self)
    }

    /// The path the command opens to read the content.
    #[must_use]
    pub fn path(&self) -> String {
        imp::path(&self.0)
    }

    /// Makes `cmd`'s child inherit the descriptor under the same number.
    pub fn inherit(&self, cmd: &mut tokio::process::Command) {
        imp::inherit(&self.0, cmd);
    }
}

#[cfg(unix)]
mod imp {
    use std::io::Write as _;
    use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

    use nokey_core::sensitive::Zeroizing;

    pub(super) type Handle = OwnedFd;

    pub(super) fn create(content: Zeroizing<Vec<u8>>) -> std::io::Result<Handle> {
        #[cfg(target_os = "linux")]
        if let Ok(fd) = memfd(&content) {
            return Ok(fd);
        }
        pipe(content)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn memfd(content: &[u8]) -> std::io::Result<Handle> {
        use rustix::fs::{MemfdFlags, memfd_create};
        let mut file = std::fs::File::from(memfd_create("nokey-filled", MemfdFlags::CLOEXEC)?);
        file.write_all(content)?;
        Ok(file.into())
    }

    /// A pipe whose content is fed by a thread, which ends when the content
    /// is written or the last reader goes away.
    pub(super) fn pipe(content: Zeroizing<Vec<u8>>) -> std::io::Result<Handle> {
        let (reader, mut writer) = std::io::pipe()?;
        std::thread::Builder::new()
            .name("nokey-filled-file".to_string())
            .spawn(move || {
                let _ = writer.write_all(&content);
            })?;
        Ok(reader.into())
    }

    pub(super) fn path(fd: &Handle) -> String {
        format!("/dev/fd/{}", fd.as_raw_fd())
    }

    pub(super) fn inherit(fd: &Handle, cmd: &mut tokio::process::Command) {
        let raw = fd.as_raw_fd();
        // The descriptor stays close-on-exec in this process, so a command
        // started by another request cannot inherit it; only this child
        // clears the flag, between fork and exec.
        //
        // SAFETY: the closure only calls fcntl(2), which is async-signal-safe,
        // and allocates nothing. `raw` is open in the child because the caller
        // keeps the `FilledFile` alive until the command has been spawned.
        #[allow(unsafe_code)]
        unsafe {
            cmd.pre_exec(move || {
                let fd = BorrowedFd::borrow_raw(raw);
                rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::empty())?;
                Ok(())
            });
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use nokey_core::sensitive::Zeroizing;

    pub(super) type Handle = std::convert::Infallible;

    pub(super) fn create(_content: Zeroizing<Vec<u8>>) -> std::io::Result<Handle> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "${{NOKEY_FILE:...}} is not supported on this platform",
        ))
    }

    pub(super) fn path(fd: &Handle) -> String {
        match *fd {}
    }

    pub(super) fn inherit(fd: &Handle, _cmd: &mut tokio::process::Command) {
        match *fd {}
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn read_back(fd: imp::Handle) -> Vec<u8> {
        let mut out = Vec::new();
        std::fs::File::from(fd).read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn pipe_delivers_content_larger_than_its_buffer() {
        let content: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let fd = imp::pipe(Zeroizing::new(content.clone())).unwrap();
        assert_eq!(read_back(fd), content);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memfd_can_be_reopened_by_path() {
        let fd = imp::memfd(b"filled \xff content").unwrap();
        for _ in 0..2 {
            assert_eq!(
                std::fs::read(imp::path(&fd)).unwrap(),
                b"filled \xff content"
            );
        }
    }

    #[test]
    fn read_template_refuses_unsafe_paths() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("t.conf");
        std::fs::write(&file, b"k=\xff${{NOKEY:K}}").unwrap();
        let file = file.to_str().unwrap();

        assert_eq!(read_template(file).unwrap(), b"k=\xff${{NOKEY:K}}");
        assert!(read_template("t.conf").unwrap_err().contains("absolute"));
        let dotted = format!("{}/../t.conf", dir.path().display());
        assert!(read_template(&dotted).unwrap_err().contains(".."));
        let dir_err = read_template(dir.path().to_str().unwrap()).unwrap_err();
        assert!(dir_err.contains("regular file"));
        assert!(read_template(&format!("{file}.missing")).is_err());

        std::fs::write(file, vec![b'a'; MAX_TEMPLATE_BYTES as usize + 1]).unwrap();
        assert!(read_template(file).unwrap_err().contains("larger than"));
    }

    #[tokio::test]
    async fn only_the_command_it_is_given_to_inherits_it() {
        // A pipe, as on macOS, so that path is exercised on Linux too.
        let file = FilledFile(imp::pipe(Zeroizing::new(b"filled".to_vec())).unwrap());
        let cat = || {
            let mut cmd = tokio::process::Command::new("cat");
            cmd.arg(file.path()).stderr(std::process::Stdio::null());
            cmd
        };

        let other = cat().output().await.unwrap();
        assert!(!other.status.success() && other.stdout.is_empty());

        let mut cmd = cat();
        file.inherit(&mut cmd);
        assert_eq!(cmd.output().await.unwrap().stdout, b"filled");
    }
}
