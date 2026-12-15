//! Descriptor-relative filesystem access rooted beneath an administrator-owned
//! directory. All untrusted paths are resolved with openat2 and no symlinks.

use std::{
    ffi::CString,
    fs::{self, File, Metadata},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

pub(crate) struct ScopedRoot {
    root: OwnedFd,
    path: PathBuf,
}

impl ScopedRoot {
    pub(crate) fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "scoped filesystem root must be absolute",
            ));
        }
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "scoped filesystem root must be a real directory",
            ));
        }
        let canonical = fs::canonicalize(path)?;
        let c_path = CString::new(canonical.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "root path contains NUL"))?;
        // SAFETY: c_path is NUL terminated and remains alive for the call.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was returned by open and ownership is transferred here.
        let root = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self {
            root,
            path: canonical,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn root_metadata(&self) -> io::Result<Metadata> {
        // SAFETY: dup returns a new descriptor referring to the same live root.
        let fd = unsafe { libc::dup(self.root.as_raw_fd()) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was returned by dup and ownership is transferred here.
        unsafe { File::from_raw_fd(fd) }.metadata()
    }

    pub(crate) fn validate_path(path: &str, max_len: usize) -> io::Result<()> {
        if path.is_empty()
            || path.len() > max_len
            || path.starts_with('/')
            || path.contains('\0')
            || path
                .split('/')
                .any(|segment| segment.is_empty() || segment == "." || segment == "..")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must be normalized and relative to the configured root",
            ));
        }
        Ok(())
    }

    fn open_relative(&self, path: &str, flags: i32, mode: u32) -> io::Result<File> {
        Self::validate_path(path, 4096)?;
        self.open_relative_unchecked(path, flags, mode)
    }

    fn open_relative_unchecked(&self, path: &str, flags: i32, mode: u32) -> io::Result<File> {
        let c_path = CString::new(path).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "relative path contains NUL")
        })?;
        let how = OpenHow {
            flags: (flags | libc::O_CLOEXEC) as u64,
            mode: mode as u64,
            resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
        };
        // SAFETY: root is a live directory descriptor; c_path and how remain
        // valid for the duration of the syscall. openat2 enforces the root.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                self.root.as_raw_fd(),
                c_path.as_ptr(),
                &how,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was returned by openat2 and ownership is transferred here.
        Ok(unsafe { File::from_raw_fd(fd as i32) })
    }

    fn open_parent(&self, path: &str) -> io::Result<(File, CString)> {
        Self::validate_path(path, 4096)?;
        let (parent, name) = path.rsplit_once('/').unwrap_or((".", path));
        let parent = if parent.is_empty() { "." } else { parent };
        // Mutation and durability syscalls (mkdirat, renameat, unlinkat,
        // fsync) require a real readable directory descriptor, not O_PATH.
        let parent_file = if parent == "." {
            self.open_relative_unchecked(".", libc::O_RDONLY | libc::O_DIRECTORY, 0)?
        } else {
            self.open_relative(parent, libc::O_RDONLY | libc::O_DIRECTORY, 0)?
        };
        let name = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "filename contains NUL"))?;
        Ok((parent_file, name))
    }

    pub(crate) fn metadata(&self, path: &str) -> io::Result<Metadata> {
        self.open_relative(path, libc::O_PATH, 0)?.metadata()
    }

    pub(crate) fn read_file(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> io::Result<(Vec<u8>, Metadata)> {
        let file = self.open_relative(path, libc::O_RDONLY, 0)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > max_bytes as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "scoped file is not regular or exceeds its size limit",
            ));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "scoped file exceeds its size limit",
            ));
        }
        Ok((bytes, metadata))
    }

    pub(crate) fn write_control(&self, path: &str, content: &[u8]) -> io::Result<()> {
        // O_TRUNC is ignored by cgroupfs control files but gives the regular
        // file-backed test provider the same replace-value semantics.
        let mut file = self.open_relative(path, libc::O_WRONLY | libc::O_TRUNC, 0)?;
        file.write_all(content)?;
        file.flush()
    }

    pub(crate) fn write_atomic(&self, path: &str, content: &[u8], mode: u32) -> io::Result<()> {
        let (parent, name) = self.open_parent(path)?;
        let temp_name = CString::new(format!(
            ".eyval-tmp-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
        .unwrap();
        // SAFETY: parent is an open directory and both names are NUL terminated.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                temp_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                mode as libc::mode_t,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was returned by openat and ownership is transferred here.
        let mut temp = unsafe { File::from_raw_fd(fd) };
        // SAFETY: fd is an open regular file created by this operation.
        if unsafe { libc::fchmod(temp.as_raw_fd(), mode as libc::mode_t) } != 0 {
            let error = io::Error::last_os_error();
            // SAFETY: parent remains open and temp_name is NUL terminated.
            unsafe { libc::unlinkat(parent.as_raw_fd(), temp_name.as_ptr(), 0) };
            return Err(error);
        }
        if let Err(error) = temp.write_all(content).and_then(|_| temp.sync_all()) {
            // SAFETY: parent remains open and temp_name is NUL terminated.
            unsafe { libc::unlinkat(parent.as_raw_fd(), temp_name.as_ptr(), 0) };
            return Err(error);
        }
        drop(temp);
        // SAFETY: both paths are relative to the same opened parent directory.
        let result = unsafe {
            libc::renameat(
                parent.as_raw_fd(),
                temp_name.as_ptr(),
                parent.as_raw_fd(),
                name.as_ptr(),
            )
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            // SAFETY: parent remains open and temp_name is NUL terminated.
            unsafe { libc::unlinkat(parent.as_raw_fd(), temp_name.as_ptr(), 0) };
            return Err(error);
        }
        // SAFETY: parent is a live directory descriptor.
        if unsafe { libc::fsync(parent.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn create_dir(&self, path: &str, mode: u32) -> io::Result<()> {
        let (parent, name) = self.open_parent(path)?;
        // SAFETY: parent is an open directory and name is NUL terminated.
        let result =
            unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode as libc::mode_t) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: parent is a live directory descriptor.
        if unsafe { libc::fsync(parent.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn remove_file(&self, path: &str) -> io::Result<()> {
        let (parent, name) = self.open_parent(path)?;
        let mut metadata = unsafe { std::mem::zeroed::<libc::stat>() };
        // SAFETY: parent and name are valid; metadata points to writable memory.
        if unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                &mut metadata,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if (metadata.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to remove a non-regular scoped filesystem entry",
            ));
        }
        // SAFETY: parent is a live directory descriptor and name is NUL terminated.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: parent is a live directory descriptor.
        if unsafe { libc::fsync(parent.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn remove_dir(&self, path: &str) -> io::Result<()> {
        let (parent, name) = self.open_parent(path)?;
        // SAFETY: parent is a live directory descriptor and name is NUL terminated.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: parent is a live directory descriptor.
        if unsafe { libc::fsync(parent.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn temp_root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "rusty-scoped-root-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn atomic_writes_and_reads_stay_beneath_the_scoped_root() {
        let root_path = temp_root();
        fs::create_dir(root_path.join("etc")).unwrap();
        let root = ScopedRoot::open(&root_path).unwrap();

        root.write_atomic("etc/service.conf", b"enabled=true\n", 0o600)
            .unwrap();
        let (bytes, metadata) = root.read_file("etc/service.conf", 1024).unwrap();

        assert_eq!(&bytes, b"enabled=true\n");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        root.remove_file("etc/service.conf").unwrap();
        assert!(root.read_file("etc/service.conf", 1024).is_err());
        fs::remove_dir_all(root_path).unwrap();
    }

    #[test]
    fn rejects_parent_segments_and_symlink_escape_paths() {
        let root_path = temp_root();
        let outside = temp_root();
        fs::write(outside.join("secret"), b"secret").unwrap();
        symlink(&outside, root_path.join("escape")).unwrap();
        let root = ScopedRoot::open(&root_path).unwrap();

        assert!(root.read_file("../secret", 1024).is_err());
        assert!(root.read_file("escape/secret", 1024).is_err());
        fs::remove_dir_all(root_path).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }
}
