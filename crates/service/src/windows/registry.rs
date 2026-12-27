//! The few registry reads and writes other modules need, below
//! `HKEY_LOCAL_MACHINE`.
use std::{io, ptr};
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, ERROR_UNSUPPORTED_TYPE,
        WIN32_ERROR,
    },
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_MULTI_SZ,
        REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE, RRF_NOEXPAND, RRF_RT_REG_DWORD,
        RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW,
        RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegFlushKey, RegGetValueW,
        RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    },
};

/// Subkeys or values read before giving up on a damaged key.
const MAX_SUBKEYS: u32 = 4096;

fn check(code: WIN32_ERROR) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// A value as it is written.
pub(super) enum Value<'a> {
    Number(u32),
    Text(&'a str),
    List(&'a [String]),
}

pub(super) struct Key(HKEY);

impl Key {
    /// `None` when there is no such key.
    pub(super) fn open(path: &str) -> io::Result<Option<Self>> {
        let mut key = ptr::null_mut();
        // SAFETY: a terminated path; `key` receives a handle that Drop closes.
        match unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(path).as_ptr(),
                0,
                KEY_READ,
                &mut key,
            )
        } {
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => check(code).map(|()| Some(Self(key))),
        }
    }

    pub(super) fn create(path: &str) -> io::Result<Self> {
        let mut key = ptr::null_mut();
        // SAFETY: as in `open`; the unused outputs are optional.
        check(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(path).as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_WRITE,
                ptr::null(),
                &mut key,
                ptr::null_mut(),
            )
        })?;
        Ok(Self(key))
    }

    pub(super) fn subkeys(&self) -> io::Result<Vec<String>> {
        // The longest key name is 255 characters.
        let mut name = [0u16; 256];
        let mut found = Vec::new();
        for index in 0..MAX_SUBKEYS {
            let mut length = name.len() as u32;
            // SAFETY: `name` holds `length` units; the other outputs are optional.
            match unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut length,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            } {
                ERROR_NO_MORE_ITEMS => return Ok(found),
                code => check(code)?,
            }
            found.push(String::from_utf16_lossy(&name[..length as usize]));
        }
        Err(io::Error::other("the registry key has too many entries"))
    }

    /// The names of the subkey's values; none when there is no such subkey.
    pub(super) fn values(&self, subkey: &str) -> io::Result<Vec<String>> {
        let mut key = ptr::null_mut();
        // SAFETY: a terminated path; `key` receives a handle that Drop closes.
        let key =
            match unsafe { RegOpenKeyExW(self.0, wide(subkey).as_ptr(), 0, KEY_READ, &mut key) } {
                ERROR_FILE_NOT_FOUND => return Ok(Vec::new()),
                code => check(code).map(|()| Self(key))?,
            };
        // The longest value name is 16,383 characters.
        let mut name = vec![0u16; 16 * 1024];
        let mut found = Vec::new();
        for index in 0..MAX_SUBKEYS {
            let mut length = name.len() as u32;
            // SAFETY: `name` holds `length` units; the other outputs are optional.
            match unsafe {
                RegEnumValueW(
                    key.0,
                    index,
                    name.as_mut_ptr(),
                    &mut length,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            } {
                ERROR_NO_MORE_ITEMS => return Ok(found),
                code => check(code)?,
            }
            found.push(String::from_utf16_lossy(&name[..length as usize]));
        }
        Err(io::Error::other("the registry key has too many values"))
    }

    /// `None` when the subkey lacks the value or it is of another type.
    pub(super) fn text(&self, subkey: &str, name: &str) -> io::Result<Option<String>> {
        self.read(subkey, name, RRF_RT_REG_SZ)
    }

    /// A text whose `%names%` are left as they stand: [`Self::text`] puts in what
    /// this process's environment says.
    pub(super) fn unexpanded(&self, subkey: &str, name: &str) -> io::Result<Option<String>> {
        self.read(
            subkey,
            name,
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
        )
    }

    /// The entries of a list, separated by NUL.
    pub(super) fn list(&self, subkey: &str, name: &str) -> io::Result<Option<String>> {
        self.read(subkey, name, RRF_RT_REG_MULTI_SZ)
    }

    pub(super) fn number(&self, subkey: &str, name: &str) -> Option<u32> {
        let mut value = 0u32;
        let mut size = size_of::<u32>() as u32;
        // SAFETY: terminated names and a buffer of `size` writable bytes.
        let read = unsafe {
            RegGetValueW(
                self.0,
                wide(subkey).as_ptr(),
                wide(name).as_ptr(),
                RRF_RT_REG_DWORD,
                ptr::null_mut(),
                (&mut value as *mut u32).cast(),
                &mut size,
            )
        };
        (read == ERROR_SUCCESS).then_some(value)
    }

    /// Whether the key has a value of this name, of any type.
    pub(super) fn has(&self, name: &str) -> io::Result<bool> {
        // SAFETY: a terminated name; every output is optional.
        match unsafe {
            RegQueryValueExW(
                self.0,
                wide(name).as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } {
            ERROR_FILE_NOT_FOUND => Ok(false),
            code => check(code).map(|()| true),
        }
    }

    /// Removing what is already gone is success.
    pub(super) fn unset(&self, name: &str) -> io::Result<()> {
        // SAFETY: a terminated name.
        match unsafe { RegDeleteValueW(self.0, wide(name).as_ptr()) } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            code => check(code),
        }
    }

    /// Returns once the hive is on the disk.
    pub(super) fn flush(&self) -> io::Result<()> {
        // SAFETY: an open key.
        check(unsafe { RegFlushKey(self.0) })
    }

    fn read(&self, subkey: &str, name: &str, kind: u32) -> io::Result<Option<String>> {
        // More than any value read here needs.
        let mut value = vec![0u16; 32 * 1024];
        let mut size = size_of_val(value.as_slice()) as u32;
        // SAFETY: terminated names and a buffer of `size` writable bytes.
        let read = unsafe {
            RegGetValueW(
                self.0,
                wide(subkey).as_ptr(),
                wide(name).as_ptr(),
                kind,
                ptr::null_mut(),
                value.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if matches!(read, ERROR_FILE_NOT_FOUND | ERROR_UNSUPPORTED_TYPE) {
            return Ok(None);
        }
        check(read)?;
        value.truncate(size as usize / 2);
        let text = String::from_utf16_lossy(&value);
        Ok(Some(text.trim_end_matches('\0').to_owned()))
    }

    pub(super) fn set(&self, name: &str, value: &Value) -> io::Result<()> {
        let text = |units: Vec<u16>| units.iter().flat_map(|unit| unit.to_ne_bytes()).collect();
        let (kind, bytes): (REG_VALUE_TYPE, Vec<u8>) = match value {
            Value::Number(number) => (REG_DWORD, number.to_ne_bytes().to_vec()),
            Value::Text(value) => (REG_SZ, text(wide(value))),
            Value::List(items) => {
                let entries = items.iter().flat_map(|item| wide(item));
                (REG_MULTI_SZ, text(entries.chain(Some(0)).collect()))
            }
        };
        // SAFETY: `bytes` holds the given number of bytes.
        check(unsafe {
            RegSetValueExW(
                self.0,
                wide(name).as_ptr(),
                0,
                kind,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        })
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

/// Deletes a key with all below it. Removing what is already gone is success.
pub(super) fn delete(path: &str) -> io::Result<()> {
    // SAFETY: a terminated path.
    match unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide(path).as_ptr()) } {
        ERROR_FILE_NOT_FOUND => Ok(()),
        code => check(code),
    }
}
