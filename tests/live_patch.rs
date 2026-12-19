//! End-to-end tests that load the compiled `dll_universal_patcher.dll` into
//! the current process and verify live in-memory patching.

#![cfg(target_os = "windows")]

use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(filename: *const u16) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
    fn GetProcAddress(module: *mut c_void, proc_name: *const i8) -> *mut c_void;
}

// Unique sentinel in this test binary's `.rdata` (read-only data) so we can
// test `NtProtectVirtualMemory` + `NtWriteVirtualMemory` + wildcard + offset
// on a real mapped PE section without corrupting anything else.
#[unsafe(no_mangle)]
static LIVE_PATCH_SENTINEL: [u8; 12] = [
    0x6A, 0x51, 0x9E, 0xC3, 0x2F, 0x84, 0xB7, 0x19, 0xD2, 0x4E, 0xA8, 0x73,
];

#[unsafe(no_mangle)]
static LIVE_REGEX_SENTINEL: [u8; 12] = [
    0x3C, 0x71, 0xE5, 0x0A, 0xFE, 0x88, 0x42, 0x91, 0x5D, 0xA3, 0x17, 0xC9,
];

fn built_dll_path() -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    // Locate the freshly built `dll_universal_patcher.dll` in target/debug or target/release.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for profile in ["debug", "release"] {
        let candidate = manifest_dir
            .join("target")
            .join(profile)
            .join("dll_universal_patcher.dll");
        if candidate.exists() {
            return candidate;
        }
    }
    panic!(
        "dll_universal_patcher.dll not found next to {exe:?}; build the DLL before running integration tests"
    );
}

fn copy_dll_with_config(dir: &Path, dll_src: &Path, toml_config: &str) -> PathBuf {
    fs::create_dir_all(dir).expect("create temp dir");
    let dll_dst = dir.join("dll_universal_patcher.dll");
    fs::copy(dll_src, &dll_dst).expect("copy dll");
    fs::write(dir.join("patches.toml"), toml_config).expect("write patches.toml");
    dll_dst
}

#[test]
fn loads_dll_and_patches_live_rodata_section() {
    let dll_src = built_dll_path();
    let temp_dir = std::env::temp_dir().join(format!(
        "dup_live_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&temp_dir);

    let config = r#"
        [[patches]]
        name = "live-sentinel"
        modules = ["{exe}"]
        pattern = "6A 51 9E ? 2F 84 B7 19 D2 4E A8 73"
        replacement = "11 ? 33 44"
        offset = 2
        triggers = ["initialize"]
        section = "data"

        [[patches]]
        name = "live-regex-sentinel"
        modules = ["{exe}"]
        regex = '\x3C\x71.{2,4}(?P<target>\x88\x42)\x91\x5D\xA3\x17\xC9'
        capture = "target"
        replacement = "AA BB"
        triggers = ["initialize"]
        section = "data"
    "#;

    let dll_path = copy_dll_with_config(&temp_dir, &dll_src, config);
    let mut wide: Vec<u16> = dll_path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .collect();
    wide.push(0);

    // Prevent the compiler from constant-folding reads of the sentinels.
    let sentinel_ptr = core::hint::black_box(&raw const LIVE_PATCH_SENTINEL as *const u8);
    let regex_sentinel_ptr = core::hint::black_box(&raw const LIVE_REGEX_SENTINEL as *const u8);
    let before = unsafe { core::slice::from_raw_parts(sentinel_ptr, 12).to_vec() };
    assert_eq!(
        before,
        vec![0x6A, 0x51, 0x9E, 0xC3, 0x2F, 0x84, 0xB7, 0x19, 0xD2, 0x4E, 0xA8, 0x73]
    );

    let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
    assert!(!handle.is_null(), "LoadLibraryW failed for {dll_path:?}");

    let dummy_sym = unsafe { GetProcAddress(handle, c"dummy".as_ptr()) };
    assert!(!dummy_sym.is_null(), "dummy export not found");

    let after = unsafe { core::slice::from_raw_parts(sentinel_ptr, 12).to_vec() };
    assert_eq!(
        after,
        vec![0x6A, 0x51, 0x11, 0xC3, 0x33, 0x44, 0xB7, 0x19, 0xD2, 0x4E, 0xA8, 0x73],
        "expected offset=2 replacement with wildcard at byte 3 to patch live .rdata"
    );

    let regex_after = unsafe { core::slice::from_raw_parts(regex_sentinel_ptr, 12).to_vec() };
    assert_eq!(
        regex_after,
        vec![0x3C, 0x71, 0xE5, 0x0A, 0xFE, 0xAA, 0xBB, 0x91, 0x5D, 0xA3, 0x17, 0xC9],
        "expected capture-anchored regex replacement to patch live .rdata"
    );

    unsafe {
        FreeLibrary(handle);
    }
    let _ = fs::remove_dir_all(&temp_dir);
}
