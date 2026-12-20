//! Loading a library that ships beside the controller. UNVERIFIED on a real
//! Mac: see the module root.
//!
//! Only the absolute path next to `mastervpn-service` is opened, never a
//! search path. The file and its directory must belong to root and be
//! writable by no one else: whoever could replace the library could then run
//! code as root. A library is never unloaded; its threads may outlive any
//! one handle, and the process ends with it loaded.
use std::{
    ffi::{CStr, CString, c_void},
    io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

pub struct Library {
    handle: *mut c_void,
    name: &'static str,
}

// SAFETY: a dlopen handle is a process-wide reference; dlsym is thread-safe.
unsafe impl Send for Library {}
unsafe impl Sync for Library {}

pub fn beside_executable(name: &str) -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let directory = exe
        .parent()
        .ok_or_else(|| io::Error::other("the controller executable has no directory"))?;
    Ok(directory.join(name))
}

/// Root-owned and writable only by root, without following a link.
fn owned_by_root(path: &Path) -> io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be owned by root and writable by no one else",
                path.display()
            ),
        ));
    }
    Ok(())
}

impl Library {
    pub fn load_beside_executable(name: &'static str) -> io::Result<Self> {
        let path = beside_executable(name)?;
        owned_by_root(path.parent().unwrap_or(Path::new("/")))?;
        owned_by_root(&path)?;
        Self::open(&path, name)
    }

    /// `path` must be absolute. Callers outside tests check ownership first.
    pub fn open(path: &Path, name: &'static str) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::other("a library path must be absolute"));
        }
        let text = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::other("a library path cannot contain NUL"))?;
        // SAFETY: NUL-terminated absolute path; the flags bind every symbol now
        // and keep them out of the global namespace.
        let handle = unsafe { libc::dlopen(text.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            return Err(io::Error::other(format!(
                "{name} could not be loaded: {}",
                last_error()
            )));
        }
        Ok(Self { handle, name })
    }

    /// `symbol` must be NUL-terminated.
    pub fn symbol(&self, symbol: &'static str) -> io::Result<*mut c_void> {
        let text = CStr::from_bytes_with_nul(symbol.as_bytes())
            .map_err(|_| io::Error::other("a symbol name must end with NUL"))?;
        // SAFETY: the library is loaded and never closed; the name is NUL-terminated.
        let pointer = unsafe { libc::dlsym(self.handle, text.as_ptr()) };
        if pointer.is_null() {
            return Err(io::Error::other(format!(
                "{} lacks {}",
                self.name,
                symbol.trim_end_matches('\0')
            )));
        }
        Ok(pointer)
    }
}

fn last_error() -> String {
    // SAFETY: dlerror returns null or a NUL-terminated string owned by the loader.
    let text = unsafe { libc::dlerror() };
    if text.is_null() {
        return "unknown error".to_owned();
    }
    // SAFETY: non-null, NUL-terminated, read before any other dl call.
    unsafe { CStr::from_ptr(text) }
        .to_string_lossy()
        .into_owned()
}

/// A typed export: `export!(library, "name", FnType)`, inside a function
/// returning `io::Result`.
macro_rules! export {
    ($library:expr, $name:literal, $type:ty) => {{
        let pointer = $library.symbol(concat!($name, "\0"))?;
        // SAFETY: the adapter exports this symbol with this C signature
        // (adapter.h); its ABI version is checked before any other call.
        unsafe { std::mem::transmute::<*mut std::ffi::c_void, $type>(pointer) }
    }};
}
pub(super) use export;
