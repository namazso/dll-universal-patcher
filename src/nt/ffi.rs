//! Minimal FFI bindings to `ntdll` and `user32` only.

#![allow(
    non_camel_case_types,
    non_snake_case,
    dead_code,
    clippy::upper_case_acronyms
)]

use core::ffi::{c_char, c_void};

pub type NTSTATUS = i32;
pub type HANDLE = *mut c_void;
pub type PVOID = *mut c_void;
pub type PCVOID = *const c_void;
pub type HWND = *mut c_void;
pub type HINSTANCE = *mut c_void;
pub type ULONG = u32;
pub type USHORT = u16;
pub type BOOL = i32;
pub type BOOLEAN = u8;

pub const TRUE: BOOL = 1;
pub const FALSE: BOOL = 0;

pub const DLL_PROCESS_ATTACH: u32 = 1;

pub const STATUS_SUCCESS: NTSTATUS = 0;
pub const STATUS_UNSUCCESSFUL: NTSTATUS = 0xC000_0001u32 as NTSTATUS;

pub const NT_CURRENT_PROCESS: HANDLE = -1isize as HANDLE;

pub const PAGE_EXECUTE_READWRITE: ULONG = 0x40;

pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

pub const LDR_DLL_NOTIFICATION_REASON_LOADED: ULONG = 1;
pub const RESOURCE_DATA_LEVEL: ULONG = 3;
pub const RT_RCDATA: usize = 10;

pub const OBJ_CASE_INSENSITIVE: ULONG = 0x0000_0040;
pub const FILE_GENERIC_READ: ULONG = 0x0012_0089;
pub const FILE_SHARE_READ: ULONG = 0x0000_0001;
pub const FILE_SHARE_WRITE: ULONG = 0x0000_0002;
pub const FILE_SHARE_DELETE: ULONG = 0x0000_0004;
pub const FILE_SYNCHRONOUS_IO_NONALERT: ULONG = 0x0000_0020;
pub const FILE_STANDARD_INFORMATION_CLASS: ULONG = 5;

pub const MB_OK: u32 = 0x0000_0000;
pub const MB_ICONERROR: u32 = 0x0000_0010;

pub const PEB_POST_PROCESS_INIT_OFFSET: usize = {
    #[cfg(target_pointer_width = "64")]
    {
        0x230
    }
    #[cfg(target_pointer_width = "32")]
    {
        0x14C
    }
};

pub const PEB_IMAGE_BASE_OFFSET: usize = {
    #[cfg(target_pointer_width = "64")]
    {
        0x10
    }
    #[cfg(target_pointer_width = "32")]
    {
        0x08
    }
};

pub const PEB_PROCESS_HEAP_OFFSET: usize = {
    #[cfg(target_pointer_width = "64")]
    {
        0x30
    }
    #[cfg(target_pointer_width = "32")]
    {
        0x18
    }
};

#[inline]
pub const fn nt_success(status: NTSTATUS) -> bool {
    status >= 0
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UNICODE_STRING {
    pub Length: USHORT,
    pub MaximumLength: USHORT,
    pub Buffer: *mut u16,
}

impl UNICODE_STRING {
    /// Returns the UTF-16 code units described by this string.
    ///
    /// # Safety
    /// `Buffer` must be valid for `Length / 2` `u16` reads when `Length > 0`.
    pub unsafe fn as_slice(&self) -> &[u16] {
        if self.Buffer.is_null() || self.Length == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.Buffer, (self.Length / 2) as usize) }
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ANSI_STRING {
    pub Length: USHORT,
    pub MaximumLength: USHORT,
    pub Buffer: *const c_char,
}

#[repr(C)]
pub struct LIST_ENTRY {
    pub Flink: *mut LIST_ENTRY,
    pub Blink: *mut LIST_ENTRY,
}

/// Prefix of `LDR_DATA_TABLE_ENTRY` up through `BaseDllName` (stable across Windows versions).
#[repr(C)]
pub struct LDR_DATA_TABLE_ENTRY {
    pub InLoadOrderLinks: LIST_ENTRY,
    pub InMemoryOrderLinks: LIST_ENTRY,
    pub InInitializationOrderLinks: LIST_ENTRY,
    pub DllBase: PVOID,
    pub EntryPoint: PVOID,
    pub SizeOfImage: ULONG,
    pub FullDllName: UNICODE_STRING,
    pub BaseDllName: UNICODE_STRING,
}

#[repr(C)]
pub struct LDR_DLL_LOADED_NOTIFICATION_DATA {
    pub Flags: ULONG,
    pub FullDllName: *const UNICODE_STRING,
    pub BaseDllName: *const UNICODE_STRING,
    pub DllBase: PVOID,
    pub SizeOfImage: ULONG,
}

#[repr(C)]
pub union LDR_DLL_NOTIFICATION_DATA {
    pub Loaded: core::mem::ManuallyDrop<LDR_DLL_LOADED_NOTIFICATION_DATA>,
}

pub type PLDR_DLL_NOTIFICATION_FUNCTION = unsafe extern "system" fn(
    notification_reason: ULONG,
    notification_data: *const LDR_DLL_NOTIFICATION_DATA,
    context: PVOID,
);

pub type PLDR_ENUM_CALLBACK = unsafe extern "system" fn(
    module_information: *const LDR_DATA_TABLE_ENTRY,
    parameter: PVOID,
    stop: *mut BOOLEAN,
);

pub type PPS_POST_PROCESS_INIT_ROUTINE = unsafe extern "system" fn();

#[repr(C)]
pub struct LDR_RESOURCE_INFO {
    pub Type: usize,
    pub Name: usize,
    pub Language: usize,
}

#[repr(C)]
pub struct IMAGE_RESOURCE_DATA_ENTRY {
    pub OffsetToData: ULONG,
    pub Size: ULONG,
    pub CodePage: ULONG,
    pub Reserved: ULONG,
}

#[repr(C)]
pub struct OBJECT_ATTRIBUTES {
    pub Length: ULONG,
    pub RootDirectory: HANDLE,
    pub ObjectName: *const UNICODE_STRING,
    pub Attributes: ULONG,
    pub SecurityDescriptor: PVOID,
    pub SecurityQualityOfService: PVOID,
}

#[repr(C)]
pub struct IO_STATUS_BLOCK {
    pub StatusOrPointer: usize,
    pub Information: usize,
}

#[repr(C)]
pub struct FILE_STANDARD_INFORMATION {
    pub AllocationSize: i64,
    pub EndOfFile: i64,
    pub NumberOfLinks: ULONG,
    pub DeletePending: BOOLEAN,
    pub Directory: BOOLEAN,
}

#[repr(C)]
pub struct IMAGE_FILE_HEADER {
    pub Machine: u16,
    pub NumberOfSections: u16,
    pub TimeDateStamp: u32,
    pub PointerToSymbolTable: u32,
    pub NumberOfSymbols: u32,
    pub SizeOfOptionalHeader: u16,
    pub Characteristics: u16,
}

#[repr(C)]
pub struct IMAGE_NT_HEADERS_PREFIX {
    pub Signature: u32,
    pub FileHeader: IMAGE_FILE_HEADER,
}

#[repr(C)]
pub struct IMAGE_SECTION_HEADER {
    pub Name: [u8; 8],
    pub VirtualSize: u32,
    pub VirtualAddress: u32,
    pub SizeOfRawData: u32,
    pub PointerToRawData: u32,
    pub PointerToRelocations: u32,
    pub PointerToLinenumbers: u32,
    pub NumberOfRelocations: u16,
    pub NumberOfLinenumbers: u16,
    pub Characteristics: u32,
}

/// Returns the current process's PEB pointer directly from TEB/GS/FS.
#[inline]
pub fn current_peb() -> *mut u8 {
    let peb: *mut u8;
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x60]",
            out(reg) peb,
            options(nostack, pure, readonly)
        );
    }
    #[cfg(target_arch = "x86")]
    unsafe {
        core::arch::asm!(
            "mov {}, fs:[0x30]",
            out(reg) peb,
            options(nostack, pure, readonly)
        );
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(
            "ldr {}, [x18, #0x60]",
            out(reg) peb,
            options(nostack, pure, readonly)
        );
    }
    peb
}

#[inline]
pub fn process_heap() -> PVOID {
    unsafe { *(current_peb().add(PEB_PROCESS_HEAP_OFFSET) as *const PVOID) }
}

#[inline]
pub fn current_image_base() -> PVOID {
    unsafe { *(current_peb().add(PEB_IMAGE_BASE_OFFSET) as *const PVOID) }
}

// Linker-provided symbol pointing to this DLL's DOS header (`__ImageBase`).
unsafe extern "C" {
    pub static __ImageBase: u8;
}

#[inline]
pub fn this_dll_base() -> PVOID {
    (&raw const __ImageBase) as PVOID
}

pub type LdrRegisterDllNotificationFn = unsafe extern "system" fn(
    flags: ULONG,
    notification_function: PLDR_DLL_NOTIFICATION_FUNCTION,
    context: PVOID,
    cookie: *mut PVOID,
) -> NTSTATUS;

#[link(name = "ntdll")]
#[link(name = "ntdllp")]
unsafe extern "system" {
    pub fn RtlAllocateHeap(heap_handle: PVOID, flags: ULONG, size: usize) -> PVOID;
    pub fn RtlReAllocateHeap(heap_handle: PVOID, flags: ULONG, base: PVOID, size: usize) -> PVOID;
    pub fn RtlFreeHeap(heap_handle: PVOID, flags: ULONG, base: PVOID) -> BOOLEAN;

    pub fn RtlImageNtHeader(base: PVOID) -> *const IMAGE_NT_HEADERS_PREFIX;
    pub fn RtlPcToFileHeader(pc_value: PCVOID, base_of_image: *mut PVOID) -> PVOID;

    pub fn LdrGetProcedureAddress(
        module_handle: PVOID,
        function_name: *const ANSI_STRING,
        ordinal: ULONG,
        function_address: *mut PVOID,
    ) -> NTSTATUS;

    pub fn NtProtectVirtualMemory(
        process_handle: HANDLE,
        base_address: *mut PVOID,
        region_size: *mut usize,
        new_protect: ULONG,
        old_protect: *mut ULONG,
    ) -> NTSTATUS;

    pub fn NtWriteVirtualMemory(
        process_handle: HANDLE,
        base_address: PVOID,
        buffer: PCVOID,
        number_of_bytes_to_write: usize,
        number_of_bytes_written: *mut usize,
    ) -> NTSTATUS;

    pub fn NtFlushInstructionCache(
        process_handle: HANDLE,
        base_address: PCVOID,
        length: ULONG,
    ) -> NTSTATUS;

    pub fn NtTerminateProcess(process_handle: HANDLE, exit_status: NTSTATUS) -> NTSTATUS;

    pub fn LdrEnumerateLoadedModules(
        flags: BOOLEAN,
        enum_proc: PLDR_ENUM_CALLBACK,
        context: PVOID,
    ) -> NTSTATUS;

    pub fn LdrFindResource_U(
        dll_handle: PVOID,
        resource_info: *const LDR_RESOURCE_INFO,
        level: ULONG,
        resource_data_entry: *mut *const IMAGE_RESOURCE_DATA_ENTRY,
    ) -> NTSTATUS;

    pub fn LdrAccessResource(
        dll_handle: PVOID,
        resource_data_entry: *const IMAGE_RESOURCE_DATA_ENTRY,
        address: *mut PVOID,
        size: *mut ULONG,
    ) -> NTSTATUS;

    pub fn LdrFindEntryForAddress(
        address: PVOID,
        table_entry: *mut *const LDR_DATA_TABLE_ENTRY,
    ) -> NTSTATUS;

    pub fn NtOpenFile(
        file_handle: *mut HANDLE,
        desired_access: ULONG,
        object_attributes: *const OBJECT_ATTRIBUTES,
        io_status_block: *mut IO_STATUS_BLOCK,
        share_access: ULONG,
        open_options: ULONG,
    ) -> NTSTATUS;

    pub fn NtQueryInformationFile(
        file_handle: HANDLE,
        io_status_block: *mut IO_STATUS_BLOCK,
        file_information: PVOID,
        length: ULONG,
        file_information_class: ULONG,
    ) -> NTSTATUS;

    pub fn NtReadFile(
        file_handle: HANDLE,
        event: HANDLE,
        apc_routine: PVOID,
        apc_context: PVOID,
        io_status_block: *mut IO_STATUS_BLOCK,
        buffer: PVOID,
        length: ULONG,
        byte_offset: *const i64,
        key: *const ULONG,
    ) -> NTSTATUS;

    pub fn NtClose(handle: HANDLE) -> NTSTATUS;
}

#[link(name = "user32")]
unsafe extern "system" {
    pub fn MessageBoxW(hwnd: HWND, text: *const u16, caption: *const u16, kind: u32) -> i32;
}
