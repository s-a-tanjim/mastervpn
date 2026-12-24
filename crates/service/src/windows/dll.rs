//! Loading a library that ships beside the service.
//!
//! Only the absolute path next to `mastervpn-service.exe` and System32 are
//! searched, never `PATH` or the working directory. The installer build
//! verifies the upstream signatures. There is no Authenticode check at
//! load time: the libraries sit beside the service executable in a directory
//! only Administrators can write, so whoever can replace a library can
//! replace the executable too.
use std::{
    ffi::OsStr,
    io,
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{FreeLibrary, HMODULE},
    System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
        LoadLibraryExW,
    },
};

pub type Export = unsafe extern "system" fn() -> isize;

pub struct Module {
    handle: HMODULE,
    name: &'static str,
}

// SAFETY: a module handle is a process-wide, immutable reference.
unsafe impl Send for Module {}
unsafe impl Sync for Module {}

pub fn beside_executable(name: &str) -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let directory = exe
        .parent()
        .ok_or_else(|| io::Error::other("service executable has no directory"))?;
    Ok(directory.join(name))
}

impl Module {
    pub fn load_beside_executable(name: &'static str) -> io::Result<Self> {
        Self::load(&beside_executable(name)?, name)
    }

    /// `path` must be absolute.
    pub fn load(path: &Path, name: &'static str) -> io::Result<Self> {
        let wide: Vec<u16> = {
            use std::os::windows::ffi::OsStrExt;
            OsStr::new(path).encode_wide().chain(Some(0)).collect()
        };
        let _kept = super::public_files::keep(path)?;
        // SAFETY: NUL-terminated absolute path; flags restrict dependency search.
        let handle = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle, name })
    }

    /// `symbol` must be NUL-terminated.
    pub fn export(&self, symbol: &'static str) -> io::Result<Export> {
        debug_assert!(symbol.ends_with('\0'));
        // SAFETY: the module is loaded; the name is NUL-terminated.
        unsafe { GetProcAddress(self.handle, symbol.as_ptr()) }.ok_or_else(|| {
            io::Error::other(format!(
                "{} lacks {}",
                self.name,
                symbol.trim_end_matches('\0')
            ))
        })
    }
}

impl Drop for Module {
    fn drop(&mut self) {
        // SAFETY: loaded by `load_beside_executable`; owners keep the module
        // alive while any of its functions or objects are in use.
        unsafe { FreeLibrary(self.handle) };
    }
}

/// Look up an export and give it its declared type.
macro_rules! export {
    ($module:expr, $name:literal, $type:ty) => {{
        let function = $module.export(concat!($name, "\0"))?;
        // SAFETY: the library's header declares this export with `$type`.
        unsafe { std::mem::transmute::<crate::windows::dll::Export, $type>(function) }
    }};
}
pub(crate) use export;
