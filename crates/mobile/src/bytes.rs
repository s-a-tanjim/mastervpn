//! Bytes that cross the C interface. Rust makes and frees every buffer, so no
//! two allocators meet, and wipes it first: one can hold a profile.
use zeroize::Zeroizing;

/// `MasterVpnBytes`. Without data it says that there is nothing.
#[repr(C)]
#[derive(Debug)]
pub struct Bytes {
    data: *mut u8,
    length: usize,
}

impl Bytes {
    pub const NONE: Self = Self {
        data: std::ptr::null_mut(),
        length: 0,
    };

    /// A copy of exactly its size, which [`Self::take`] frees.
    pub fn copy(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::NONE;
        }
        let copy: Box<[u8]> = bytes.into();
        Self {
            length: copy.len(),
            data: Box::into_raw(copy).cast(),
        }
    }

    /// `None` for nothing.
    ///
    /// # Safety
    /// These bytes came from [`Self::copy`] and are taken once.
    pub unsafe fn take(self) -> Option<Zeroizing<Vec<u8>>> {
        if self.data.is_null() {
            return None;
        }
        let whole = std::ptr::slice_from_raw_parts_mut(self.data, self.length);
        // SAFETY: `copy` made this pointer and length from such a box, and the
        // caller hands it back once.
        Some(Zeroizing::new(unsafe { Box::from_raw(whole) }.into_vec()))
    }
}

/// What a caller lends for one call. Nothing if it has no data.
///
/// # Safety
/// `data` is null, or `length` bytes there can be read and do not change for
/// as long as the result is used.
pub unsafe fn lent<'a>(data: *const u8, length: usize) -> &'a [u8] {
    if data.is_null() || length == 0 || length > isize::MAX as usize {
        return &[];
    }
    // SAFETY: the caller's promise; the length fits a slice.
    unsafe { std::slice::from_raw_parts(data, length) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_is_handed_out_and_taken_back_whole() {
        let given = Bytes::copy(b"private");
        assert_eq!(given.length, 7);
        // SAFETY: made above and taken once.
        assert_eq!(unsafe { given.take() }.unwrap().as_slice(), b"private");
    }

    #[test]
    fn nothing_has_no_data_and_can_be_taken() {
        for nothing in [Bytes::NONE, Bytes::copy(&[])] {
            assert!(nothing.data.is_null());
            // SAFETY: made above and taken once.
            assert!(unsafe { nothing.take() }.is_none());
        }
    }

    #[test]
    fn what_a_caller_lends_is_bounded() {
        let bytes = *b"request";
        // SAFETY: null, or the array above with its own length or none.
        unsafe {
            assert!(lent(std::ptr::null(), 7).is_empty());
            assert!(lent(bytes.as_ptr(), 0).is_empty());
            assert!(lent(bytes.as_ptr(), usize::MAX).is_empty());
            assert_eq!(lent(bytes.as_ptr(), bytes.len()), bytes);
        }
    }
}
