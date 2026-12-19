//! Process heap global allocator backed by `ntdll!RtlAllocateHeap` / `RtlFreeHeap`.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr;

use super::ffi::{RtlAllocateHeap, RtlFreeHeap, process_heap};

pub struct NtHeapAllocator;

const HEAP_ALIGN: usize = 2 * core::mem::size_of::<usize>();

unsafe impl GlobalAlloc for NtHeapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align() as *mut u8;
        }

        let heap = process_heap();
        if layout.align() <= HEAP_ALIGN {
            return unsafe { RtlAllocateHeap(heap, 0, layout.size()) as *mut u8 };
        }

        // Over-allocate and store the raw heap pointer immediately before the
        // aligned block so `dealloc` can recover it.
        let total = match layout
            .size()
            .checked_add(layout.align())
            .and_then(|n| n.checked_add(core::mem::size_of::<usize>()))
        {
            Some(n) => n,
            None => return ptr::null_mut(),
        };

        let raw = unsafe { RtlAllocateHeap(heap, 0, total) as *mut u8 };
        if raw.is_null() {
            return ptr::null_mut();
        }

        let start = raw as usize + core::mem::size_of::<usize>();
        let aligned = (start + (layout.align() - 1)) & !(layout.align() - 1);
        let ptr = aligned as *mut u8;
        unsafe {
            *(ptr.sub(core::mem::size_of::<usize>()) as *mut *mut u8) = raw;
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 0 || ptr.is_null() {
            return;
        }

        let raw = if layout.align() <= HEAP_ALIGN {
            ptr
        } else {
            unsafe { *(ptr.sub(core::mem::size_of::<usize>()) as *const *mut u8) }
        };

        unsafe {
            RtlFreeHeap(process_heap(), 0, raw.cast());
        }
    }
}
