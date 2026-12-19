//! Core patching engine: scans matching sections and applies byte patches.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::config::{Config, PatchSpec, Trigger};

/// Abstract view of a target module's sections and memory writer so the engine
/// can be unit-tested in-process without touching real PE images or NT syscalls.
pub trait MemoryTarget {
    type Error: core::fmt::Display;

    fn name(&self) -> &str;
    fn is_main_exe(&self) -> bool;

    /// Invokes `visitor` for each section `(name, is_executable, bytes)` of the module.
    fn for_each_section(&mut self, visitor: impl FnMut(&str, bool, &[u8]));

    /// Writes `bytes` at `section_index` + `offset_in_section`.
    fn write_section_bytes(
        &mut self,
        section_index: usize,
        offset_in_section: usize,
        is_executable: bool,
        bytes: &[u8],
    ) -> Result<(), Self::Error>;
}

/// Stateful patch runner holding compiled specs and completion flags.
pub struct PatchEngine {
    entries: Vec<PatchState>,
}

struct PatchState {
    spec: PatchSpec,
    done: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchFailure {
    pub patch_label: String,
    pub module_name: String,
    pub reason: String,
}

impl core::fmt::Display for PatchFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Failed applying patch {} to {}: {}",
            self.patch_label, self.module_name, self.reason
        )
    }
}

struct PlannedWrite {
    section_index: usize,
    offset: usize,
    is_executable: bool,
    bytes: Vec<u8>,
}

impl PatchEngine {
    pub fn new(config: Config) -> Self {
        let entries = config
            .patches
            .into_iter()
            .map(|spec| PatchState { spec, done: false })
            .collect();
        Self { entries }
    }

    /// Evaluates all eligible patches for `trigger` against `target`.
    /// Returns the first non-ignorable failure if any patch fails validation or writes.
    pub fn apply_to_module<T: MemoryTarget>(
        &mut self,
        trigger: Trigger,
        target: &mut T,
    ) -> Result<(), PatchFailure> {
        let module_name = String::from(target.name());
        let is_main_exe = target.is_main_exe();

        for (index, state) in self.entries.iter_mut().enumerate() {
            let spec = &state.spec;
            if !spec.has_trigger(trigger) {
                continue;
            }
            if !spec.multishot && state.done {
                continue;
            }
            if !spec.matches_module(&module_name, is_main_exe) {
                continue;
            }

            let outcome = apply_single_patch(spec, target);
            match outcome {
                Ok(true) => state.done = true,
                Ok(false) => {
                    if !spec.allowed_to_fail {
                        return Err(PatchFailure {
                            patch_label: spec.display_name(index),
                            module_name,
                            reason: String::from("match count outside configured bounds"),
                        });
                    }
                }
                Err(reason) => {
                    if !spec.allowed_to_fail {
                        return Err(PatchFailure {
                            patch_label: spec.display_name(index),
                            module_name,
                            reason,
                        });
                    }
                }
            }
        }

        Ok(())
    }
}

/// Scans matching sections, validates match counts *before* mutating memory, and
/// applies all writes. Returns `Ok(true)` if the patch succeeded, `Ok(false)` if
/// match bounds were not met, or `Err(reason)` on out-of-bounds offset or write error.
fn apply_single_patch<T: MemoryTarget>(spec: &PatchSpec, target: &mut T) -> Result<bool, String> {
    let mut planned: Vec<PlannedWrite> = Vec::new();
    let mut scan_error: Option<String> = None;
    let mut section_idx = 0usize;

    target.for_each_section(|sec_name, is_exec, bytes| {
        let current_idx = section_idx;
        section_idx += 1;

        if scan_error.is_some() || !spec.section.matches(sec_name, is_exec) {
            return;
        }

        let spans = match spec.pattern.find_all_in(bytes) {
            Ok(spans) => spans,
            Err(err) => {
                scan_error = Some(format!("in section {sec_name}: {err}"));
                return;
            }
        };

        for span in spans {
            let match_pos = span.start;
            let Some(write_pos) = match_pos.checked_add_signed(spec.offset) else {
                scan_error = Some(format!(
                    "replacement offset {} underflows match at {sec_name}+{match_pos:#x}",
                    spec.offset
                ));
                return;
            };
            let Some(write_end) = write_pos.checked_add(spec.replacement.len()) else {
                scan_error = Some(format!(
                    "replacement overflows address space at {sec_name}+{write_pos:#x}"
                ));
                return;
            };
            if write_end > bytes.len() {
                scan_error = Some(format!(
                    "replacement [{write_pos:#x}..{write_end:#x}] exceeds section {sec_name} ({:#x} bytes)",
                    bytes.len()
                ));
                return;
            }

            let materialized = spec
                .replacement
                .materialize(&bytes[write_pos..write_end]);
            planned.push(PlannedWrite {
                section_index: current_idx,
                offset: write_pos,
                is_executable: is_exec,
                bytes: materialized,
            });
        }
    });

    if let Some(err) = scan_error {
        return Err(err);
    }

    let match_count = planned.len();
    if !spec.is_match_count_valid(match_count) {
        return Err(format!(
            "found {match_count} match(es), expected {}..={}",
            spec.min_matches,
            spec.max_matches
                .map_or_else(|| String::from("∞"), |m| format!("{m}"))
        ));
    }

    for write in planned {
        target
            .write_section_bytes(
                write.section_index,
                write.offset,
                write.is_executable,
                &write.bytes,
            )
            .map_err(|e| format!("memory write failed: {e}"))?;
    }

    Ok(true)
}

/// Concrete `MemoryTarget` backed by a live mapped Windows PE module.
#[cfg(target_os = "windows")]
pub struct LiveModule<'a> {
    name: &'a str,
    is_main_exe: bool,
    sections: Vec<crate::nt::MappedSection<'a>>,
}

#[cfg(target_os = "windows")]
impl<'a> LiveModule<'a> {
    /// Inspects the PE section table of a loaded module.
    ///
    /// # Safety
    /// `base` must point to a valid, currently mapped PE image.
    pub unsafe fn new(base: crate::nt::ffi::PVOID, name: &'a str, is_main_exe: bool) -> Self {
        let sections = unsafe { crate::nt::pe_sections(base) };
        Self {
            name,
            is_main_exe,
            sections,
        }
    }
}

#[cfg(target_os = "windows")]
impl MemoryTarget for LiveModule<'_> {
    type Error = NtStatusDisplay;

    fn name(&self) -> &str {
        self.name
    }

    fn is_main_exe(&self) -> bool {
        self.is_main_exe
    }

    fn for_each_section(&mut self, mut visitor: impl FnMut(&str, bool, &[u8])) {
        for sec in &self.sections {
            let slice = unsafe { core::slice::from_raw_parts(sec.start as *const u8, sec.len) };
            visitor(sec.name, sec.is_executable, slice);
        }
    }

    fn write_section_bytes(
        &mut self,
        section_index: usize,
        offset_in_section: usize,
        is_executable: bool,
        bytes: &[u8],
    ) -> Result<(), Self::Error> {
        let sec = &self.sections[section_index];
        let dst = unsafe { sec.start.add(offset_in_section) };
        unsafe { crate::nt::write_memory(dst, bytes, is_executable).map_err(NtStatusDisplay) }
    }
}

#[cfg(target_os = "windows")]
pub struct NtStatusDisplay(pub crate::nt::ffi::NTSTATUS);

#[cfg(target_os = "windows")]
impl core::fmt::Display for NtStatusDisplay {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NTSTATUS {:#010X}", self.0 as u32)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use super::*;

    struct FakeSection {
        name: String,
        is_executable: bool,
        data: Vec<u8>,
    }

    struct FakeModule {
        name: String,
        is_main_exe: bool,
        sections: Vec<FakeSection>,
    }

    impl MemoryTarget for FakeModule {
        type Error = &'static str;

        fn name(&self) -> &str {
            &self.name
        }

        fn is_main_exe(&self) -> bool {
            self.is_main_exe
        }

        fn for_each_section(&mut self, mut visitor: impl FnMut(&str, bool, &[u8])) {
            for sec in &self.sections {
                visitor(&sec.name, sec.is_executable, &sec.data);
            }
        }

        fn write_section_bytes(
            &mut self,
            section_index: usize,
            offset_in_section: usize,
            _is_executable: bool,
            bytes: &[u8],
        ) -> Result<(), Self::Error> {
            let dst = &mut self.sections[section_index].data
                [offset_in_section..offset_in_section + bytes.len()];
            dst.copy_from_slice(bytes);
            Ok(())
        }
    }

    #[test]
    fn applies_wildcard_replacement_with_offset_and_section_filter() {
        let cfg = Config::parse_toml(
            r#"
            [[patches]]
            name = "jump-patch"
            modules = ["{exe}"]
            pattern = "48 8B ? 74 05 90"
            replacement = "EB ?"
            offset = 3
            triggers = ["process_init"]
            section = "executable"

            [[patches]]
            name = "data-patch"
            modules = ["app.exe"]
            pattern = "DE AD BE EF"
            replacement = "CA FE ? ?"
            triggers = ["process_init"]
            section = ".rdata"
            "#,
        )
        .unwrap();

        let mut engine = PatchEngine::new(cfg);
        let mut module = FakeModule {
            name: String::from("app.exe"),
            is_main_exe: true,
            sections: vec![
                FakeSection {
                    name: String::from(".text"),
                    is_executable: true,
                    data: vec![0x48, 0x8B, 0xC0, 0x74, 0x05, 0x90],
                },
                FakeSection {
                    name: String::from(".rdata"),
                    is_executable: false,
                    data: vec![0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x00],
                },
            ],
        };

        engine
            .apply_to_module(Trigger::ProcessInit, &mut module)
            .unwrap();

        assert_eq!(module.sections[0].data, vec![0x48, 0x8B, 0xC0, 0xEB, 0x05, 0x90]);
        assert_eq!(module.sections[1].data, vec![0x00, 0xCA, 0xFE, 0xBE, 0xEF, 0x00]);
    }

    #[test]
    fn validates_match_bounds_before_writing_anything() {
        let cfg = Config::parse_toml(
            r#"
            [[patches]]
            name = "strict-once"
            modules = ["{exe}"]
            pattern = "AA BB"
            replacement = "CC DD"
            min_matches = 1
            max_matches = 1
            "#,
        )
        .unwrap();

        let mut engine = PatchEngine::new(cfg);
        let mut module = FakeModule {
            name: String::from("app.exe"),
            is_main_exe: true,
            sections: vec![FakeSection {
                name: String::from(".text"),
                is_executable: true,
                data: vec![0xAA, 0xBB, 0xAA, 0xBB],
            }],
        };

        let err = engine
            .apply_to_module(Trigger::ProcessInit, &mut module)
            .unwrap_err();
        assert!(err.reason.contains("found 2 match(es)"));
        // Memory must remain untouched because count validation failed.
        assert_eq!(module.sections[0].data, vec![0xAA, 0xBB, 0xAA, 0xBB]);
    }

    #[test]
    fn single_shot_patch_runs_once_multishot_runs_again() {
        let cfg = Config::parse_toml(
            r#"
            [[patches]]
            modules = ["a.dll", "b.dll"]
            pattern = "11 22"
            replacement = "33 44"
            triggers = ["dll_load"]
            multishot = false

            [[patches]]
            modules = ["a.dll", "b.dll"]
            pattern = "55 66"
            replacement = "77 88"
            triggers = ["dll_load"]
            multishot = true
            "#,
        )
        .unwrap();

        let mut engine = PatchEngine::new(cfg);
        let make_mod = |name: &str| FakeModule {
            name: String::from(name),
            is_main_exe: false,
            sections: vec![FakeSection {
                name: String::from(".text"),
                is_executable: true,
                data: vec![0x11, 0x22, 0x55, 0x66],
            }],
        };

        let mut mod_a = make_mod("a.dll");
        let mut mod_b = make_mod("b.dll");

        engine.apply_to_module(Trigger::DllLoad, &mut mod_a).unwrap();
        engine.apply_to_module(Trigger::DllLoad, &mut mod_b).unwrap();

        assert_eq!(mod_a.sections[0].data, vec![0x33, 0x44, 0x77, 0x88]);
        assert_eq!(mod_b.sections[0].data, vec![0x11, 0x22, 0x77, 0x88]);
    }

    #[test]
    fn negative_offset_within_section_works_and_underflow_errors() {
        let cfg = Config::parse_toml(
            r#"
            [[patches]]
            modules = ["{exe}"]
            pattern = "CC DD"
            replacement = "90"
            offset = -1
            "#,
        )
        .unwrap();

        let mut engine = PatchEngine::new(cfg);
        let mut ok_mod = FakeModule {
            name: String::from("app.exe"),
            is_main_exe: true,
            sections: vec![FakeSection {
                name: String::from(".text"),
                is_executable: true,
                data: vec![0xAA, 0xCC, 0xDD],
            }],
        };
        engine.apply_to_module(Trigger::ProcessInit, &mut ok_mod).unwrap();
        assert_eq!(ok_mod.sections[0].data, vec![0x90, 0xCC, 0xDD]);

        let cfg2 = Config::parse_toml(
            r#"
            [[patches]]
            modules = ["{exe}"]
            pattern = "CC DD"
            replacement = "90"
            offset = -1
            "#,
        )
        .unwrap();
        let mut engine2 = PatchEngine::new(cfg2);
        let mut bad_mod = FakeModule {
            name: String::from("app.exe"),
            is_main_exe: true,
            sections: vec![FakeSection {
                name: String::from(".text"),
                is_executable: true,
                data: vec![0xCC, 0xDD],
            }],
        };
        assert!(engine2.apply_to_module(Trigger::ProcessInit, &mut bad_mod).is_err());
    }

    #[test]
    fn applies_regex_patch_anchored_on_capture_group_with_offset() {
        let cfg = Config::parse_toml(
            r#"
            [[patches]]
            name = "var-gap-jump"
            modules = ["{exe}"]
            regex = '\x48\x8B.{1,8}?(?P<jcc>\x74|\x75).'
            capture = "jcc"
            replacement = "EB ?"
            min_matches = 2
            max_matches = 2

            [[patches]]
            name = "indexed-capture-offset"
            modules = ["{exe}"]
            regex = '\x55.{0,4}(\x90\x90)\xC3'
            capture = 1
            offset = 1
            replacement = "CC"
            "#,
        )
        .unwrap();

        let mut engine = PatchEngine::new(cfg);
        let mut module = FakeModule {
            name: String::from("app.exe"),
            is_main_exe: true,
            sections: vec![FakeSection {
                name: String::from(".text"),
                is_executable: true,
                data: vec![
                    // Match 1: 1-byte gap before 0x74 0x05
                    0x48, 0x8B, 0xC0, 0x74, 0x05,
                    // Match 2: 3-byte gap (including '\n' and 0xFE) before 0x75 0x10
                    0x48, 0x8B, b'\n', 0xFE, 0x01, 0x75, 0x10,
                    // Second patch: capture group 1 is at 0x90 0x90, offset +1 patches second 0x90
                    0x55, 0xAA, 0xBB, 0x90, 0x90, 0xC3,
                ],
            }],
        };

        engine
            .apply_to_module(Trigger::ProcessInit, &mut module)
            .unwrap();

        assert_eq!(
            module.sections[0].data,
            vec![
                0x48, 0x8B, 0xC0, 0xEB, 0x05,
                0x48, 0x8B, b'\n', 0xFE, 0x01, 0xEB, 0x10,
                0x55, 0xAA, 0xBB, 0x90, 0xCC, 0xC3,
            ]
        );
    }
}
