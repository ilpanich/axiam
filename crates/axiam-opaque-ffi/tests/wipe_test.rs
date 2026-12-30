//! H-095, CONTRACT §23.4 rule 8: the library leaves no message or key in memory
//! it releases.
//!
//! Its own test binary because it watches the allocator. Every value that
//! crosses the ABI is lowercase hex, so a released block with a long run of it
//! is a copy nobody wiped.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ffi::{CStr, CString, c_char};
use std::ptr::null_mut;

use axiam_opaque_ffi::*;

thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static UNWIPED: Cell<usize> = const { Cell::new(0) };
}

/// The system allocator, counting the blocks this thread releases with hex in
/// them. Blocks are zeroed first, so that reading one is always defined.
struct Watching;

unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHING.try_with(Cell::get) == Ok(true) {
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            let is_hex = |b: &u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
            if block.windows(48).any(|run| run.iter().all(is_hex)) {
                UNWIPED.set(UNWIPED.get() + 1);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watching = Watching;

fn watched<T>(call: impl FnOnce() -> T) -> T {
    WATCHING.set(true);
    let result = call();
    WATCHING.set(false);
    result
}

fn assert_wiped(what: &str) {
    assert_eq!(
        UNWIPED.replace(0),
        0,
        "{what}: unwiped copies were released"
    );
}

/// Copies a returned string, then releases it under watch.
fn take(ptr: *mut c_char) -> CString {
    assert!(!ptr.is_null());
    let copy = unsafe { CStr::from_ptr(ptr) }.to_owned();
    watched(|| unsafe { axiam_opaque_string_free(ptr) });
    assert_wiped("string_free");
    copy
}

#[test]
fn no_message_or_key_is_released_unwiped() {
    let password = {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).expect("a CSPRNG");
        CString::new(format!("pw-{}", u64::from_ne_bytes(bytes))).unwrap()
    };
    let password = password.as_ptr();
    let ksf = axiam_opaque_ksf_argon2id(8192, 1, 1);

    let mut request = null_mut();
    let state = watched(|| unsafe { axiam_opaque_registration_start(password, &mut request) });
    assert_wiped("registration_start");
    let request = take(request);
    let (setup, response) =
        axiam_opaque::testing::server_registration_start(request.to_str().unwrap());
    let response = CString::new(response).unwrap();
    // The export key is not asked for: the library must wipe it itself.
    let record = watched(|| unsafe {
        axiam_opaque_registration_finish(state, password, response.as_ptr(), ksf, null_mut())
    });
    assert_wiped("registration_finish");
    let record = take(record);

    let mut ke1 = null_mut();
    let state = watched(|| unsafe { axiam_opaque_login_start(password, &mut ke1) });
    assert_wiped("login_start");
    let ke1 = take(ke1);
    let ke2 = axiam_opaque::testing::server_login_start(
        &setup,
        record.to_str().unwrap(),
        ke1.to_str().unwrap(),
    );
    let ke2 = CString::new(ke2).unwrap();
    let mut session_key = null_mut();
    let ke3 = watched(|| unsafe {
        axiam_opaque_login_finish(
            state,
            password,
            ke2.as_ptr(),
            ksf,
            &mut session_key,
            null_mut(),
        )
    });
    assert_wiped("login_finish");
    take(ke3);
    take(session_key);
    unsafe { axiam_opaque_ksf_free(ksf) };
}
