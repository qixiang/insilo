//! Linux capability ABI helpers shared by `namespace` and `netns` modules.
//!
//! Version 3 of the capability ABI uses a header + two data words to
//! represent 64-bit capability sets.

/// Matches the kernel's `__user_cap_header_struct`.
#[repr(C)]
pub(crate) struct CapHeader {
    pub version: u32,
    pub pid: i32,
}

/// Matches the kernel's `__user_cap_data_struct`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct CapData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

/// Linux capability ABI version 3 (supports 64-bit cap sets via two u32 words).
pub(crate) const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

extern "C" {
    pub(crate) fn capget(hdrp: *mut CapHeader, datap: *mut CapData) -> libc::c_int;
    pub(crate) fn capset(hdrp: *mut CapHeader, datap: *const CapData) -> libc::c_int;
}
