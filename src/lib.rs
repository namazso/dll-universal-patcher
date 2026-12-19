//! DLL Universal Patcher — `no_std` Windows DLL for applying in-memory patches
//! with imports restricted to `ntdll.dll` and `user32.dll`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod config;
pub mod pattern;
pub mod patcher;

#[cfg(target_os = "windows")]
pub mod nt;

#[cfg(target_os = "windows")]
pub mod runtime;

#[cfg(all(not(test), target_os = "windows"))]
#[global_allocator]
static ALLOCATOR: nt::alloc::NtHeapAllocator = nt::alloc::NtHeapAllocator;

#[cfg(all(not(test), target_os = "windows"))]
#[panic_handler]
fn panic_handler(info: &core::panic::PanicInfo<'_>) -> ! {
    use alloc::format;
    nt::fatal(&format!("Internal panic: {info}"))
}

// Required by MSVC linker when compiling without the CRT (`#pragma float_control` / `_fltused`).
#[cfg(all(not(test), target_os = "windows"))]
#[unsafe(export_name = "_fltused")]
static FLTUSED: i32 = 0;

// Precompiled `core`/`alloc` rlibs reference the MSVC C++ EH personality even
// under `panic = "abort"`. Since panics abort, it is never invoked at runtime.
#[cfg(all(not(test), target_os = "windows"))]
#[unsafe(export_name = "__CxxFrameHandler3")]
extern "C" fn cxx_frame_handler3() -> i32 {
    0
}

/// Minimal export so the DLL has a valid export table for import-table patching / proxy loading.
#[cfg(target_os = "windows")]
#[unsafe(no_mangle)]
pub extern "C" fn dummy() -> *mut core::ffi::c_void {
    core::ptr::null_mut()
}

/// Custom PE entry point (`/ENTRY:dll_entry`), avoiding CRT initialization.
#[cfg(target_os = "windows")]
#[unsafe(export_name = "dll_entry")]
extern "system" fn dll_entry(
    _instance: nt::ffi::HINSTANCE,
    reason: u32,
    _reserved: nt::ffi::PVOID,
) -> nt::ffi::BOOL {
    if reason == nt::ffi::DLL_PROCESS_ATTACH {
        runtime::initialize();
    }
    nt::ffi::TRUE
}
