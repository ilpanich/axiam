//! H-053: `*_finish` consumes the state on every failure, a NULL argument
//! included — the ownership rule `opaque.h` states.
//!
//! Its own test binary because it watches the allocator: reading a handle to
//! see whether it was released would itself be the use-after-free.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ffi::{CStr, c_char};
use std::ptr::{null, null_mut};

use axiam_opaque_ffi::*;

thread_local! {
    static WATCHED: Cell<usize> = const { Cell::new(0) };
    static RELEASED: Cell<bool> = const { Cell::new(false) };
}

/// The system allocator, noting when this thread releases the watched block.
struct Watching;

unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHED.try_with(Cell::get) == Ok(ptr as usize) {
            RELEASED.set(true);
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watching = Watching;

fn watch<T>(handle: *mut T) {
    assert!(!handle.is_null());
    RELEASED.set(false);
    WATCHED.set(handle as usize);
}

/// Every failure must have set an error and released the state.
fn assert_refused_and_consumed(result: *mut c_char, expected: &str) {
    assert!(result.is_null());
    let error = axiam_opaque_last_error();
    assert!(!error.is_null());
    assert_eq!(unsafe { CStr::from_ptr(error) }.to_str(), Ok(expected));
    assert!(RELEASED.get(), "the state outlived a failed finish");
    WATCHED.set(0);
}

#[test]
fn registration_finish_consumes_the_state_when_ksf_is_null() {
    let mut request = null_mut();
    let state = unsafe { axiam_opaque_registration_start(c"pw".as_ptr(), &mut request) };
    unsafe { axiam_opaque_string_free(request) };

    watch(state);
    let record = unsafe {
        axiam_opaque_registration_finish(state, c"pw".as_ptr(), c"00".as_ptr(), null(), null_mut())
    };
    assert_refused_and_consumed(record, "ksf must not be null");
}

#[test]
fn login_finish_consumes_the_state_when_ksf_is_null() {
    let mut ke1 = null_mut();
    let state = unsafe { axiam_opaque_login_start(c"pw".as_ptr(), &mut ke1) };
    unsafe { axiam_opaque_string_free(ke1) };

    watch(state);
    let ke3 = unsafe {
        axiam_opaque_login_finish(
            state,
            c"pw".as_ptr(),
            c"00".as_ptr(),
            null(),
            null_mut(),
            null_mut(),
        )
    };
    assert_refused_and_consumed(ke3, "ksf must not be null");
}

/// The other early failures already consumed it; pinned beside the NULL case.
#[test]
fn login_finish_consumes_the_state_when_an_argument_string_is_null() {
    let mut ke1 = null_mut();
    let state = unsafe { axiam_opaque_login_start(c"pw".as_ptr(), &mut ke1) };
    unsafe { axiam_opaque_string_free(ke1) };
    let ksf = axiam_opaque_ksf_argon2id(8192, 1, 1);

    watch(state);
    let ke3 = unsafe {
        axiam_opaque_login_finish(state, c"pw".as_ptr(), null(), ksf, null_mut(), null_mut())
    };
    assert_refused_and_consumed(ke3, "ke2 must not be null");
    unsafe { axiam_opaque_ksf_free(ksf) };
}
