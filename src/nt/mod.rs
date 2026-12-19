//! Safe wrappers over the NT and user32 APIs used by the patcher.

pub mod alloc;
pub mod ffi;

use ::alloc::string::String;
use ::alloc::vec;
use ::alloc::vec::Vec;
use core::mem::{MaybeUninit, size_of};
use core::ptr;

use self::ffi::*;

/// Shows an error dialog via `user32!MessageBoxW` and terminates the process.
pub fn fatal(message: &str) -> ! {
    let mut caption: Vec<u16> = "DLL Universal Patcher failed!".encode_utf16().collect();
    caption.push(0);

    let mut text: Vec<u16> = message.encode_utf16().collect();
    text.push(0);

    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            text.as_ptr(),
            caption.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
        NtTerminateProcess(NT_CURRENT_PROCESS, STATUS_UNSUCCESSFUL);
    }

    loop {
        core::hint::spin_loop();
    }
}

/// Writes `bytes` to `dst`, temporarily elevating page protection to RWX and
/// flushing the instruction cache when requested.
///
/// # Safety
/// `dst` must point to a valid, committed address range of at least `bytes.len()` bytes.
pub unsafe fn write_memory(dst: *mut u8, bytes: &[u8], flush_icache: bool) -> Result<(), NTSTATUS> {
    if bytes.is_empty() {
        return Ok(());
    }

    let mut region_base: PVOID = dst.cast();
    let mut region_size: usize = bytes.len();
    let mut old_protect: ULONG = 0;

    let status = unsafe {
        NtProtectVirtualMemory(
            NT_CURRENT_PROCESS,
            &mut region_base,
            &mut region_size,
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        )
    };
    if !nt_success(status) {
        return Err(status);
    }

    let mut written: usize = 0;
    let write_status = unsafe {
        NtWriteVirtualMemory(
            NT_CURRENT_PROCESS,
            dst.cast(),
            bytes.as_ptr().cast(),
            bytes.len(),
            &mut written,
        )
    };

    let mut ignored: ULONG = 0;
    unsafe {
        NtProtectVirtualMemory(
            NT_CURRENT_PROCESS,
            &mut region_base,
            &mut region_size,
            old_protect,
            &mut ignored,
        );
    }

    if !nt_success(write_status) {
        return Err(write_status);
    }

    if flush_icache {
        unsafe {
            NtFlushInstructionCache(NT_CURRENT_PROCESS, dst.cast(), bytes.len() as ULONG);
        }
    }

    Ok(())
}

/// A mapped PE section discovered in memory.
pub struct MappedSection<'a> {
    pub name: &'a str,
    pub is_executable: bool,
    pub start: *mut u8,
    pub len: usize,
}

/// Returns the mapped sections of a loaded PE image.
///
/// # Safety
/// `image_base` must point to the base of a currently mapped PE image.
pub unsafe fn pe_sections<'a>(image_base: PVOID) -> Vec<MappedSection<'a>> {
    let nt_headers = unsafe { RtlImageNtHeader(image_base) };
    if nt_headers.is_null() {
        return Vec::new();
    }

    let file_header = unsafe { &(*nt_headers).FileHeader };
    let count = file_header.NumberOfSections as usize;
    let opt_size = file_header.SizeOfOptionalHeader as usize;

    // Section table immediately follows the optional header (handles PE32 and PE32+).
    let sections_ptr = unsafe {
        (nt_headers as *const u8)
            .add(size_of::<IMAGE_NT_HEADERS_PREFIX>() + opt_size)
            as *const IMAGE_SECTION_HEADER
    };

    let sections = unsafe { core::slice::from_raw_parts(sections_ptr, count) };
    let mut out = Vec::with_capacity(count);
    for section in sections {
        let len = section.VirtualSize as usize;
        if len == 0 {
            continue;
        }
        let name_end = section
            .Name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(section.Name.len());
        let name = core::str::from_utf8(&section.Name[..name_end]).unwrap_or("");
        let is_executable = (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        let start = unsafe { (image_base as *mut u8).add(section.VirtualAddress as usize) };
        out.push(MappedSection {
            name,
            is_executable,
            start,
            len,
        });
    }
    out
}

/// Snapshot of a loaded module discovered via the loader list.
pub struct LoadedModule {
    pub base: PVOID,
    pub name: String,
    pub is_main_exe: bool,
}

/// Enumerates all currently loaded modules in the process.
pub fn enumerate_loaded_modules() -> Vec<LoadedModule> {
    struct Ctx {
        main_exe_base: PVOID,
        modules: Vec<LoadedModule>,
    }

    unsafe extern "system" fn callback(
        entry: *const LDR_DATA_TABLE_ENTRY,
        param: PVOID,
        _stop: *mut BOOLEAN,
    ) {
        if entry.is_null() || param.is_null() {
            return;
        }
        let entry = unsafe { &*entry };
        let ctx = unsafe { &mut *(param as *mut Ctx) };
        let base = entry.DllBase;
        let name = String::from_utf16_lossy(unsafe { entry.BaseDllName.as_slice() });
        ctx.modules.push(LoadedModule {
            base,
            name,
            is_main_exe: base == ctx.main_exe_base,
        });
    }

    let mut ctx = Ctx {
        main_exe_base: current_image_base(),
        modules: Vec::new(),
    };

    unsafe {
        LdrEnumerateLoadedModules(0, callback, (&raw mut ctx).cast());
    }

    ctx.modules
}

/// Reads an embedded `RCDATA` resource with the given integer ID from this DLL.
pub fn read_embedded_rcdata(resource_id: usize) -> Option<Vec<u8>> {
    let base = this_dll_base();
    let info = LDR_RESOURCE_INFO {
        Type: RT_RCDATA,
        Name: resource_id,
        Language: 0,
    };

    let mut entry: *const IMAGE_RESOURCE_DATA_ENTRY = ptr::null();
    let status = unsafe { LdrFindResource_U(base, &info, RESOURCE_DATA_LEVEL, &mut entry) };
    if !nt_success(status) || entry.is_null() {
        return None;
    }

    let mut data: PVOID = ptr::null_mut();
    let mut size: ULONG = 0;
    let status = unsafe { LdrAccessResource(base, entry, &mut data, &mut size) };
    if !nt_success(status) || data.is_null() {
        return None;
    }

    let slice = unsafe { core::slice::from_raw_parts(data as *const u8, size as usize) };
    Some(slice.to_vec())
}

/// Reads a file located in the same directory as this DLL.
pub fn read_sibling_file(filename: &str) -> Option<Vec<u8>> {
    let mut ldr_entry: *const LDR_DATA_TABLE_ENTRY = ptr::null();
    let status = unsafe { LdrFindEntryForAddress(this_dll_base(), &mut ldr_entry) };
    if !nt_success(status) || ldr_entry.is_null() {
        return None;
    }

    let dll_full_path = unsafe { (*ldr_entry).FullDllName.as_slice() };
    let last_sep = dll_full_path
        .iter()
        .rposition(|&c| c == b'\\' as u16 || c == b'/' as u16)?;

    // Build an NT native path: `\??\<dir>\<filename>`.
    let mut nt_path: Vec<u16> = Vec::with_capacity(4 + last_sep + 1 + filename.len());
    nt_path.extend("\\??\\".encode_utf16());
    nt_path.extend_from_slice(&dll_full_path[..=last_sep]);
    nt_path.extend(filename.encode_utf16());

    read_nt_file(&nt_path)
}

fn read_nt_file(nt_path_utf16: &[u16]) -> Option<Vec<u8>> {
    let byte_len = nt_path_utf16.len().checked_mul(2)?;
    let byte_len_u16 = u16::try_from(byte_len).ok()?;

    let mut unicode = UNICODE_STRING {
        Length: byte_len_u16,
        MaximumLength: byte_len_u16,
        Buffer: nt_path_utf16.as_ptr() as *mut u16,
    };

    let attr = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as ULONG,
        RootDirectory: ptr::null_mut(),
        ObjectName: &mut unicode,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: ptr::null_mut(),
        SecurityQualityOfService: ptr::null_mut(),
    };

    let mut handle: HANDLE = ptr::null_mut();
    let mut io_status = IO_STATUS_BLOCK {
        StatusOrPointer: 0,
        Information: 0,
    };

    let status = unsafe {
        NtOpenFile(
            &mut handle,
            FILE_GENERIC_READ,
            &attr,
            &mut io_status,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_SYNCHRONOUS_IO_NONALERT,
        )
    };
    if !nt_success(status) {
        return None;
    }

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                NtClose(self.0);
            }
        }
    }
    let _guard = HandleGuard(handle);

    let mut std_info = MaybeUninit::<FILE_STANDARD_INFORMATION>::zeroed();
    let status = unsafe {
        NtQueryInformationFile(
            handle,
            &mut io_status,
            std_info.as_mut_ptr().cast(),
            size_of::<FILE_STANDARD_INFORMATION>() as ULONG,
            FILE_STANDARD_INFORMATION_CLASS,
        )
    };
    if !nt_success(status) {
        return None;
    }

    let file_size = unsafe { std_info.assume_init().EndOfFile };
    if file_size < 0 {
        return None;
    }
    let len = usize::try_from(file_size).ok()?;
    if len == 0 {
        return Some(Vec::new());
    }

    let mut buf = vec![0u8; len];
    let mut offset = 0usize;
    while offset < len {
        let chunk = (len - offset).min(u32::MAX as usize) as ULONG;
        let byte_offset = offset as i64;
        let status = unsafe {
            NtReadFile(
                handle,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut io_status,
                buf[offset..].as_mut_ptr().cast(),
                chunk,
                &byte_offset,
                ptr::null(),
            )
        };
        if !nt_success(status) {
            return None;
        }
        let read = io_status.Information;
        if read == 0 {
            break;
        }
        offset += read;
    }
    buf.truncate(offset);
    Some(buf)
}

/// Replaces `PEB::PostProcessInitRoutine` and returns the previous callback, if any.
///
/// # Safety
/// Must be called during process initialization before the loader invokes
/// `PostProcessInitRoutine`.
pub unsafe fn swap_post_process_init_routine(
    new_routine: Option<PPS_POST_PROCESS_INIT_ROUTINE>,
) -> Option<PPS_POST_PROCESS_INIT_ROUTINE> {
    let slot = unsafe {
        current_peb().add(PEB_POST_PROCESS_INIT_OFFSET)
            as *mut Option<PPS_POST_PROCESS_INIT_ROUTINE>
    };
    unsafe { core::ptr::replace(slot, new_routine) }
}

/// Registers an `LdrRegisterDllNotification` callback and returns its cookie.
pub fn register_dll_notification(
    callback: PLDR_DLL_NOTIFICATION_FUNCTION,
) -> Result<PVOID, NTSTATUS> {
    // `LdrRegisterDllNotification` is exported by ntdll.dll at runtime but omitted
    // from the Windows SDK import libraries, so resolve it from ntdll directly.
    let mut ntdll_base: PVOID = ptr::null_mut();
    unsafe {
        RtlPcToFileHeader(RtlPcToFileHeader as *const _, &mut ntdll_base);
    }
    if ntdll_base.is_null() {
        return Err(STATUS_UNSUCCESSFUL);
    }

    const NAME: &[u8] = b"LdrRegisterDllNotification";
    let ansi = ANSI_STRING {
        Length: NAME.len() as USHORT,
        MaximumLength: NAME.len() as USHORT,
        Buffer: NAME.as_ptr().cast(),
    };
    let mut proc_addr: PVOID = ptr::null_mut();
    let status = unsafe { LdrGetProcedureAddress(ntdll_base, &ansi, 0, &mut proc_addr) };
    if !nt_success(status) || proc_addr.is_null() {
        return Err(if nt_success(status) {
            STATUS_UNSUCCESSFUL
        } else {
            status
        });
    }

    let register_fn: LdrRegisterDllNotificationFn =
        unsafe { core::mem::transmute::<PVOID, LdrRegisterDllNotificationFn>(proc_addr) };

    let mut cookie: PVOID = ptr::null_mut();
    let status = unsafe { register_fn(0, callback, ptr::null_mut(), &mut cookie) };
    if nt_success(status) {
        Ok(cookie)
    } else {
        Err(status)
    }
}
