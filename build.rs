fn main() {
    // Only apply bare-metal DLL linker flags to cdylib artifacts, never to
    // unit/integration test binaries (which link against std and the CRT).
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "windows" {
        let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
        if target_arch == "x86" {
            // x86 link.exe prepends its own `_` to /ENTRY, so the leading underscore
            // must be omitted to hit the stdcall-decorated `_dll_entry@12`. /SAFESEH
            // forces a load-config directory: ntdllp.lib's loadcfg.obj provides one
            // but references the CRT's `__security_cookie`, which /NODEFAULTLIB
            // excludes. This DLL registers no SEH handlers, so SAFESEH is useless here.
            println!("cargo:rustc-cdylib-link-arg=/ENTRY:dll_entry@12");
            println!("cargo:rustc-cdylib-link-arg=/SAFESEH:NO");
        } else {
            println!("cargo:rustc-cdylib-link-arg=/ENTRY:dll_entry");
        }

        for arg in [
            "/NODEFAULTLIB",
            "/OPT:REF",
            "/OPT:ICF",
            "/BREPRO",
            "/PDBALTPATH:%_PDB%",
        ] {
            println!("cargo:rustc-cdylib-link-arg={arg}");
        }
    }
}
