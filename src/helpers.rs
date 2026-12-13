//! Small utilities shared by targets: page-aligned IO buffers
//! ([`IoBuf`]) and the [`zero_io_buf!`](crate::zero_io_buf) macro.

use std::cell::Cell;
use std::ops::{Deref, DerefMut};
use std::panic::{RefUnwindSafe, UnwindSafe};

mod sealed {
    pub trait Sealed {}
}

/// Element types an [`IoBuf`] can hold: `u8`, `u16`, `u32` and `u64`.
///
/// For these types every bit pattern is a valid value, all-zero included,
/// and the size is never zero. [`IoBuf`] relies on both, so the trait is
/// sealed and can't be implemented outside this crate.
///
/// Any other element type is rejected at compile time:
///
/// ```compile_fail,E0599
/// let _ = libublk::helpers::IoBuf::<bool>::new(4096);
/// ```
///
/// ```compile_fail,E0599
/// let _ = libublk::helpers::IoBuf::<()>::new(4096);
/// ```
pub trait IoBufElem: sealed::Sealed {}

macro_rules! impl_io_buf_elem {
    ($($t:ty),*) => {$(
        impl sealed::Sealed for $t {}
        impl IoBufElem for $t {}
    )*};
}
impl_io_buf_elem!(u8, u16, u32, u64);

/// Slice like buffer, which address is aligned with 4096.
///
/// Only [`IoBuf::new`] and [`IoBuf::new_uninit`] build one, and both need
/// `T: IoBufElem`, so the element size is never zero.
pub struct IoBuf<T> {
    ptr: *mut T,
    size: usize,
    mlocked: Cell<bool>,
}

// IoBuf owns its allocation like Box<[T]> does, so it is Send/Sync
// exactly when T is.
unsafe impl<T: Send> Send for IoBuf<T> {}
unsafe impl<T: Sync> Sync for IoBuf<T> {}

// Explicitly implement RefUnwindSafe and UnwindSafe since Cell<bool> is not RefUnwindSafe
// This is safe because the mlocked field is only used for tracking state and doesn't
// affect memory safety across panic boundaries
impl<T> RefUnwindSafe for IoBuf<T> {}
impl<T> UnwindSafe for IoBuf<T> {}

impl<T: IoBufElem> IoBuf<T> {
    /// Allocate a zeroed, 4096-aligned buffer of `size` bytes.
    ///
    /// The whole buffer is written with zeroes, so all of it becomes
    /// resident memory right away. A caller that allocates per IO and fills
    /// the buffer before anything reads it can skip that cost with
    /// [`IoBuf::new_uninit`].
    ///
    /// # Panics
    ///
    /// Panics if `size` is zero. The check has to come first: allocating a
    /// zero-sized layout is undefined behaviour by the allocator's own
    /// safety contract, so a guard placed after the allocation is too late
    /// to guard anything.
    ///
    /// Also panics if `size` rounded up to the 4096-byte alignment would
    /// exceed `isize::MAX`, which is what `Layout::from_size_align()` rejects.
    pub fn new(size: usize) -> Self {
        Self::alloc(size, true)
    }

    /// Allocate a 4096-aligned buffer of `size` bytes without zeroing it.
    ///
    /// # Safety
    ///
    /// The contents are uninitialized, and no byte may be read before it
    /// has been written. Until the whole buffer is written, the caller
    /// must not:
    ///
    /// - read through a slice view (`Deref`, [`as_slice`](Self::as_slice),
    ///   [`as_mut_slice`](Self::as_mut_slice), `subslice*`, indexing), or
    ///   pass one to code that reads it;
    /// - let the kernel copy unwritten bytes out. In copy mode the kernel
    ///   copies `res` bytes of the tag's buffer to the reader each time a
    ///   READ request is completed, so those bytes have to be written for
    ///   every READ, for as long as the buffer is registered. The source
    ///   of a write syscall is the same case.
    ///
    /// Ways to write the buffer: through [`as_mut_ptr`](Self::as_mut_ptr),
    /// with [`zero_buf`](Self::zero_buf), or by letting the kernel fill it
    /// (a read syscall, the copy of a WRITE request).
    ///
    /// Passing `as_slice()` to [`BufDesc::Slice`](crate::BufDesc::Slice) or
    /// the buffer to [`BufDesc::from_io_buf`](crate::BufDesc::from_io_buf)
    /// is fine before that: the library takes the address and the length
    /// from it and never reads the bytes.
    ///
    /// # Panics
    ///
    /// Same as [`IoBuf::new`].
    pub unsafe fn new_uninit(size: usize) -> Self {
        Self::alloc(size, false)
    }

    fn alloc(size: usize, zeroed: bool) -> Self {
        assert!(size != 0);

        let layout = std::alloc::Layout::from_size_align(size, 4096).unwrap();
        // SAFETY: the layout has a non-zero size, checked above.
        let ptr = unsafe {
            if zeroed {
                std::alloc::alloc_zeroed(layout)
            } else {
                std::alloc::alloc(layout)
            }
        } as *mut T;
        if ptr.is_null() {
            std::alloc::handle_alloc_error(layout);
        }

        IoBuf {
            ptr,
            size,
            mlocked: Cell::new(false),
        }
    }
}

impl<T> IoBuf<T> {
    /// Check if the buffer is currently locked in memory
    pub fn is_mlocked(&self) -> bool {
        self.mlocked.get()
    }

    /// Lock the buffer in memory using mlock
    /// Returns true if successful, false otherwise
    pub fn mlock(&self) -> bool {
        if self.mlocked.get() {
            return true; // Already locked
        }

        let mlock_result = unsafe { libc::mlock(self.ptr as *const libc::c_void, self.size) };

        if mlock_result == 0 {
            self.mlocked.set(true);
            true
        } else {
            false
        }
    }

    /// Unlock the buffer from memory using munlock
    /// Returns true if successful, false otherwise
    pub fn munlock(&self) -> bool {
        if !self.mlocked.get() {
            return true; // Already unlocked
        }

        let munlock_result = unsafe { libc::munlock(self.ptr as *const libc::c_void, self.size) };

        if munlock_result == 0 {
            self.mlocked.set(false);
            true
        } else {
            false
        }
    }

    /// how many elements in this buffer
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        let elem_size = core::mem::size_of::<T>();
        self.size / elem_size
    }

    /// Return raw address of this buffer
    pub fn as_ptr(&self) -> *const T {
        self.ptr
    }

    /// Return mutable raw address of this buffer
    pub fn as_mut_ptr(&self) -> *mut T {
        self.ptr
    }

    /// fill zero for every bits of this buffer
    pub fn zero_buf(&mut self) {
        unsafe {
            std::ptr::write_bytes(self.as_mut_ptr(), 0, self.len());
        }
    }

    /// Get a safe immutable slice reference to the buffer contents.
    ///
    /// This method provides safe slice access by leveraging the existing Deref
    /// implementation, eliminating the need for unsafe raw pointer operations.
    /// The returned slice is guaranteed to be valid for the lifetime of the IoBuf.
    ///
    /// # Safety Benefits
    /// - Bounds checking through slice operations
    /// - Compile-time lifetime verification
    /// - No manual pointer arithmetic required
    /// - Rust's memory safety guarantees apply
    pub fn as_slice(&self) -> &[T] {
        &*self
    }

    /// Get a safe mutable slice reference to the buffer contents.
    ///
    /// This method provides safe mutable slice access by leveraging the existing
    /// DerefMut implementation, eliminating the need for unsafe raw pointer operations.
    /// The returned slice is guaranteed to be valid for the lifetime of the IoBuf.
    ///
    /// # Safety Benefits
    /// - Bounds checking through slice operations  
    /// - Compile-time lifetime verification
    /// - No manual pointer arithmetic required
    /// - Rust's memory safety guarantees apply
    pub fn as_mut_slice(&mut self) -> &mut [T] {
        &mut *self
    }

    /// Get a safe immutable subslice of the buffer.
    ///
    /// This method provides safe access to a portion of the buffer by leveraging
    /// the existing Deref implementation and standard slice indexing. This eliminates
    /// the need for unsafe pointer arithmetic and provides automatic bounds checking.
    ///
    /// # Arguments
    /// * `range` - A range specifying the subslice bounds (e.g., `0..10`, `5..`, `..20`)
    ///
    /// # Panics
    /// Panics if the range is out of bounds, following standard slice behavior.
    ///
    /// # Safety Benefits
    /// - Automatic bounds checking
    /// - No unsafe pointer operations
    /// - Leverages Rust's slice safety guarantees
    pub fn subslice<R>(&self, range: R) -> &[T]
    where
        R: std::slice::SliceIndex<[T], Output = [T]>,
    {
        &self[range]
    }

    /// Get a safe mutable subslice of the buffer.
    ///
    /// This method provides safe mutable access to a portion of the buffer by leveraging
    /// the existing DerefMut implementation and standard slice indexing. This eliminates
    /// the need for unsafe pointer arithmetic and provides automatic bounds checking.
    ///
    /// # Arguments
    /// * `range` - A range specifying the subslice bounds (e.g., `0..10`, `5..`, `..20`)
    ///
    /// # Panics
    /// Panics if the range is out of bounds, following standard slice behavior.
    ///
    /// # Safety Benefits
    /// - Automatic bounds checking
    /// - No unsafe pointer operations  
    /// - Leverages Rust's slice safety guarantees
    pub fn subslice_mut<R>(&mut self, range: R) -> &mut [T]
    where
        R: std::slice::SliceIndex<[T], Output = [T]>,
    {
        &mut self[range]
    }
}

impl<T> std::fmt::Debug for IoBuf<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ptr {:?} size {} element type {}",
            self.ptr,
            self.size,
            std::any::type_name::<T>()
        )
    }
}

/// Slice reference of this buffer
impl<T> Deref for IoBuf<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        let elem_size = core::mem::size_of::<T>();
        unsafe { std::slice::from_raw_parts(self.ptr, self.size / elem_size) }
    }
}

/// Mutable slice reference of this buffer
impl<T> DerefMut for IoBuf<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        let elem_size = core::mem::size_of::<T>();
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.size / elem_size) }
    }
}

/// Free buffer with same alloc layout
impl<T> Drop for IoBuf<T> {
    fn drop(&mut self) {
        // munlock the buffer if it was mlocked
        if self.mlocked.get() {
            unsafe {
                libc::munlock(self.ptr as *const libc::c_void, self.size);
            }
        }

        let layout = std::alloc::Layout::from_size_align(self.size, 4096).unwrap();
        unsafe { std::alloc::dealloc(self.ptr as *mut u8, layout) };
    }
}

#[macro_export]
/// Zero an [`IoBuf`](crate::helpers::IoBuf) in place.
///
/// `zero_io_buf!(buf)` clears the whole buffer -- the usual way a
/// target serves a read it has no data for. It is the same as calling
/// `buf.zero_buf()`, see [`IoBuf::zero_buf`](crate::helpers::IoBuf::zero_buf),
/// so it needs mutable access to the buffer: an owned `mut` binding or a
/// `&mut IoBuf`.
macro_rules! zero_io_buf {
    ($buffer:expr) => {{
        $buffer.zero_buf()
    }};
}

#[cfg(test)]
mod tests {
    use super::IoBuf;

    /// A zero size must be rejected before anything is allocated, so this
    /// panics rather than reaching alloc() with a zero-sized layout.
    #[test]
    #[should_panic]
    fn io_buf_rejects_zero_size() {
        let _ = IoBuf::<u8>::new(0);
    }

    #[test]
    fn io_buf_is_page_aligned_and_usable() {
        let mut buf = IoBuf::<u8>::new(8192);
        assert!(!buf.as_ptr().is_null());
        assert_eq!(buf.as_ptr() as usize % 4096, 0);
        assert_eq!(buf.len(), 8192);

        // new() hands out zeroed memory.
        assert!(buf.as_slice().iter().all(|b| *b == 0));

        // Alignment and length alone say nothing about whether the memory can
        // actually be used, so touch both ends of it.
        let slice = buf.as_mut_slice();
        slice[0] = 0xa5;
        slice[8191] = 0x5a;
        assert_eq!(buf.as_slice()[0], 0xa5);
        assert_eq!(buf.as_slice()[8191], 0x5a);
        assert_eq!(buf.as_slice()[4096], 0);
    }

    #[test]
    fn io_buf_uninit_is_usable_once_written() {
        // SAFETY: every byte is written through the raw pointer before the
        // slice view is taken.
        let buf = unsafe { IoBuf::<u8>::new_uninit(4096) };
        assert_eq!(buf.as_ptr() as usize % 4096, 0);
        unsafe { std::ptr::write_bytes(buf.as_mut_ptr(), 0x5a, 4096) };
        assert!(buf.as_slice().iter().all(|b| *b == 0x5a));
    }

    #[test]
    fn io_buf_len_counts_elements() {
        let buf = IoBuf::<u64>::new(4096);
        assert_eq!(buf.len(), 512);
        assert!(buf.iter().all(|v| *v == 0));
    }

    #[test]
    fn zero_io_buf_macro_clears_the_buffer() {
        let mut buf = IoBuf::<u8>::new(4096);
        buf.as_mut_slice().fill(0xff);
        crate::zero_io_buf!(buf);
        assert!(buf.as_slice().iter().all(|b| *b == 0));

        // A `&mut IoBuf` held in a non-`mut` binding works too.
        buf.as_mut_slice().fill(0xff);
        let r = &mut buf;
        crate::zero_io_buf!(r);
        assert!(buf.as_slice().iter().all(|b| *b == 0));
    }
}
