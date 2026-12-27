//! The profile database names servers, addresses and networks. Android backs up
//! nothing of the app; iOS is told for each directory. UNVERIFIED on a device.
use core_foundation::{
    base::{CFType, TCFType},
    boolean::CFBoolean,
    error::CFError,
    url::{CFURL, CFURLSetResourcePropertyForKey, kCFURLIsExcludedFromBackupKey},
};
use std::{io, path::Path, ptr};

/// Keeps `directory` and all in it out of iCloud's and a computer's backups.
pub(crate) fn exclude_from_backups(directory: &Path) -> io::Result<()> {
    let url = CFURL::from_path(directory, true).ok_or(io::ErrorKind::InvalidInput)?;
    let excluded: CFType = CFBoolean::true_value().as_CFType();
    let mut error = ptr::null_mut();
    // SAFETY: the URL and the value live through the call, the key is a constant
    // of CoreFoundation, and `error` can be written.
    let set = unsafe {
        CFURLSetResourcePropertyForKey(
            url.as_concrete_TypeRef(),
            kCFURLIsExcludedFromBackupKey,
            excluded.as_CFTypeRef(),
            &mut error,
        )
    };
    if set != 0 {
        return Ok(());
    }
    if error.is_null() {
        return Err(io::Error::other("iOS gave no reason"));
    }
    // SAFETY: a failed call hands over an error that the caller releases.
    let error = unsafe { CFError::wrap_under_create_rule(error) };
    Err(io::Error::other(error.description().to_string()))
}
