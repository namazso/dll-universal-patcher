//! Runtime lifecycle hooks: config loading, `PEB::PostProcessInitRoutine`,
//! and `LdrRegisterDllNotification`.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicPtr, Ordering};

use spin::{Mutex, Once};

use crate::config::{Config, Trigger};
use crate::nt::ffi::{
    LDR_DLL_NOTIFICATION_DATA, LDR_DLL_NOTIFICATION_REASON_LOADED, PPS_POST_PROCESS_INIT_ROUTINE,
    PVOID, ULONG, current_image_base,
};
use crate::nt::{self, fatal};
use crate::patcher::{LiveModule, PatchEngine};

const EMBEDDED_CONFIG_RESOURCE_ID: usize = 1;
const SIBLING_CONFIG_FILENAME: &str = "patches.toml";

static ENGINE: Once<Mutex<PatchEngine>> = Once::new();
static ORIGINAL_POST_INIT: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(core::ptr::null_mut());
static DLL_NOTIFICATION_COOKIE: AtomicPtr<core::ffi::c_void> =
    AtomicPtr::new(core::ptr::null_mut());

/// Loads configuration (embedded `RCDATA` resource #1, falling back to sibling
/// `patches.toml`), registers lifecycle hooks, and runs `initialize` patches.
pub fn initialize() {
    let config = load_config();
    let needs_post_init = config
        .patches
        .iter()
        .any(|p| p.has_trigger(Trigger::ProcessInit));
    let needs_dll_load = config
        .patches
        .iter()
        .any(|p| p.has_trigger(Trigger::DllLoad));

    ENGINE.call_once(|| Mutex::new(PatchEngine::new(config)));

    if needs_post_init {
        let prev = unsafe { nt::swap_post_process_init_routine(Some(post_process_init_callback)) };
        if let Some(prev_fn) = prev {
            ORIGINAL_POST_INIT.store(prev_fn as *mut core::ffi::c_void, Ordering::Release);
        }
    }

    if needs_dll_load {
        match nt::register_dll_notification(dll_notification_callback) {
            Ok(cookie) => DLL_NOTIFICATION_COOKIE.store(cookie, Ordering::Release),
            Err(status) => fatal(&format!(
                "LdrRegisterDllNotification failed with NTSTATUS {:#010X}",
                status as u32
            )),
        }
    }

    apply_all_loaded_modules(Trigger::Initialize);
}

fn load_config() -> Config {
    let raw_bytes = nt::read_embedded_rcdata(EMBEDDED_CONFIG_RESOURCE_ID)
        .or_else(|| nt::read_sibling_file(SIBLING_CONFIG_FILENAME))
        .unwrap_or_else(|| {
            fatal(&format!(
                "Could not load config from RCDATA resource #{EMBEDDED_CONFIG_RESOURCE_ID} or sibling {SIBLING_CONFIG_FILENAME}"
            ))
        });

    let text = core::str::from_utf8(&raw_bytes)
        .unwrap_or_else(|err| fatal(&format!("Config is not valid UTF-8: {err}")));
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    Config::parse_toml(text).unwrap_or_else(|err| fatal(&format!("Invalid config: {err}")))
}

fn apply_all_loaded_modules(trigger: Trigger) {
    let Some(engine) = ENGINE.get() else {
        return;
    };
    let modules = nt::enumerate_loaded_modules();
    let mut guard = engine.lock();
    for module in modules {
        let mut live = unsafe { LiveModule::new(module.base, &module.name, module.is_main_exe) };
        if let Err(failure) = guard.apply_to_module(trigger, &mut live) {
            drop(guard);
            fatal(&format!("{failure}"));
        }
    }
}

unsafe extern "system" fn post_process_init_callback() {
    apply_all_loaded_modules(Trigger::ProcessInit);

    let prev_ptr = ORIGINAL_POST_INIT.swap(core::ptr::null_mut(), Ordering::AcqRel);
    let prev: Option<PPS_POST_PROCESS_INIT_ROUTINE> = if prev_ptr.is_null() {
        None
    } else {
        Some(unsafe { core::mem::transmute::<*mut core::ffi::c_void, PPS_POST_PROCESS_INIT_ROUTINE>(prev_ptr) })
    };

    unsafe {
        nt::swap_post_process_init_routine(prev);
        if let Some(prev_fn) = prev {
            prev_fn();
        }
    }
}

unsafe extern "system" fn dll_notification_callback(
    notification_reason: ULONG,
    notification_data: *const LDR_DLL_NOTIFICATION_DATA,
    _context: PVOID,
) {
    if notification_reason != LDR_DLL_NOTIFICATION_REASON_LOADED || notification_data.is_null() {
        return;
    }

    let Some(engine) = ENGINE.get() else {
        return;
    };

    let loaded = unsafe { &(*notification_data).Loaded };
    if loaded.DllBase.is_null() || loaded.BaseDllName.is_null() {
        return;
    }

    let name = String::from_utf16_lossy(unsafe { (*loaded.BaseDllName).as_slice() });
    let is_main_exe = loaded.DllBase == current_image_base();

    let mut guard = engine.lock();
    let mut live = unsafe { LiveModule::new(loaded.DllBase, &name, is_main_exe) };
    if let Err(failure) = guard.apply_to_module(Trigger::DllLoad, &mut live) {
        drop(guard);
        fatal(&format!("{failure}"));
    }
}
