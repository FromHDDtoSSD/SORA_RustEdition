//! Exclusive, fixed-size Berkeley DB index. No environment, sharing or cursors.
pub const ENABLED: bool = cfg!(has_bdb);
#[cfg(has_bdb)]
pub use native::Index;
#[cfg(has_bdb)]
mod native {
    use std::{
        ffi::{CString, c_char, c_void},
        path::Path,
        ptr::NonNull,
    };
    unsafe extern "C" {
        fn sora_index_open(path: *const c_char, create: i32) -> *mut c_void;
        fn sora_index_close(db: *mut c_void);
        fn sora_index_sync(db: *mut c_void) -> i32;
        fn sora_index_get(db: *mut c_void, key: *const u8, n: u32, out: *mut u8) -> i32;
        fn sora_index_put(
            db: *mut c_void,
            key: *const u8,
            n: u32,
            value: *const u8,
            len: u32,
        ) -> i32;
    }
    pub struct Index(NonNull<c_void>);
    // SAFETY: The handle has a unique owner, is never shared by reference
    // between threads, and no cursors or database-owned buffers escape.
    unsafe impl Send for Index {}
    impl Index {
        pub fn open(path: &Path, create: bool) -> Option<Self> {
            let name = CString::new(path.to_str()?).ok()?;
            // SAFETY: open consumes the file name during the call.
            NonNull::new(unsafe { sora_index_open(name.as_ptr(), create.into()) }).map(Self)
        }
        pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
            let mut out = [0u8; 32];
            let n = key.len().try_into().ok()?;
            // SAFETY: C reads n key bytes and writes at most 32 bytes.
            let size =
                unsafe { sora_index_get(self.0.as_ptr(), key.as_ptr(), n, out.as_mut_ptr()) };
            Some(out.get(..usize::try_from(size).ok()?)?.to_vec())
        }
        pub fn put(&mut self, key: &[u8], value: &[u8]) -> bool {
            let Ok(n) = key.len().try_into() else {
                return false;
            };
            // SAFETY: DB copies the bytes before returning.
            value.len() <= 32
                && unsafe {
                    sora_index_put(
                        self.0.as_ptr(),
                        key.as_ptr(),
                        n,
                        value.as_ptr(),
                        value.len() as u32,
                    )
                } == 0
        }
        pub fn sync(&mut self) -> bool {
            // SAFETY: the handle is live until Drop.
            unsafe { sora_index_sync(self.0.as_ptr()) == 0 }
        }
    }
    impl Drop for Index {
        fn drop(&mut self) {
            // SAFETY: the handle is uniquely owned and closed exactly once.
            unsafe { sora_index_close(self.0.as_ptr()) }
        }
    }
}
