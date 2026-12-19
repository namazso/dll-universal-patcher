//! TOML patch configuration model and validation.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use serde::Deserialize;

use crate::pattern::{CaptureRef, Pattern, Replacement};

/// Lifecycle moments at which a patch can be attempted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    /// Immediately during this DLL's `DLL_PROCESS_ATTACH`.
    Initialize,
    /// When `PEB::PostProcessInitRoutine` fires (before the application's entry point).
    ProcessInit,
    /// Whenever a new module is loaded (`LdrRegisterDllNotification`, before its `DllMain`).
    DllLoad,
}

/// Which PE sections of a target module should be scanned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SectionFilter {
    /// Sections with `IMAGE_SCN_MEM_EXECUTE`.
    #[default]
    Executable,
    /// Sections without `IMAGE_SCN_MEM_EXECUTE`.
    Data,
    /// All mapped sections.
    Any,
    /// Only sections whose PE section name matches case-insensitively (e.g. `".text"`).
    Named(String),
}

impl SectionFilter {
    pub fn matches(&self, section_name: &str, is_executable: bool) -> bool {
        match self {
            Self::Executable => is_executable,
            Self::Data => !is_executable,
            Self::Any => true,
            Self::Named(target) => section_name.eq_ignore_ascii_case(target),
        }
    }
}

impl<'de> Deserialize<'de> for SectionFilter {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawSection {
            Keyword(String),
            Named { name: String },
        }

        match RawSection::deserialize(deserializer)? {
            RawSection::Named { name } => {
                if name.is_empty() {
                    Err(serde::de::Error::custom("section name must not be empty"))
                } else {
                    Ok(Self::Named(name))
                }
            }
            RawSection::Keyword(s) => match s.as_str() {
                "executable" | "code" => Ok(Self::Executable),
                "data" => Ok(Self::Data),
                "any" => Ok(Self::Any),
                other => {
                    if other.is_empty() {
                        Err(serde::de::Error::custom("section filter must not be empty"))
                    } else {
                        Ok(Self::Named(s))
                    }
                }
            },
        }
    }
}

/// Module matcher entry from config (`"{exe}"` matches the main executable).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModuleTarget {
    MainExecutable,
    Name(String),
}

impl ModuleTarget {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::new("module target must not be empty"));
        }
        if trimmed.eq_ignore_ascii_case("{exe}") {
            Ok(Self::MainExecutable)
        } else {
            Ok(Self::Name(String::from(trimmed)))
        }
    }

    pub fn matches(&self, module_name: &str, is_main_exe: bool) -> bool {
        match self {
            Self::MainExecutable => is_main_exe,
            Self::Name(expected) => module_name.eq_ignore_ascii_case(expected),
        }
    }
}

/// Validated, ready-to-execute patch definition.
#[derive(Clone, Debug)]
pub struct PatchSpec {
    pub name: Option<String>,
    pub modules: Vec<ModuleTarget>,
    pub pattern: Pattern,
    pub replacement: Replacement,
    pub offset: isize,
    pub min_matches: usize,
    pub max_matches: Option<usize>,
    pub triggers: Vec<Trigger>,
    pub section: SectionFilter,
    pub allowed_to_fail: bool,
    pub multishot: bool,
}

impl PatchSpec {
    pub fn display_name(&self, index: usize) -> String {
        match &self.name {
            Some(name) => format!("'{name}'"),
            None => format!("#{index}"),
        }
    }

    pub fn has_trigger(&self, trigger: Trigger) -> bool {
        self.triggers.contains(&trigger)
    }

    pub fn matches_module(&self, module_name: &str, is_main_exe: bool) -> bool {
        self.modules
            .iter()
            .any(|target| target.matches(module_name, is_main_exe))
    }

    pub fn is_match_count_valid(&self, count: usize) -> bool {
        if count < self.min_matches {
            return false;
        }
        if let Some(max) = self.max_matches
            && count > max
        {
            return false;
        }
        true
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub patches: Vec<PatchSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    patches: Vec<RawPatch>,
}

fn default_min_matches() -> usize {
    1
}

fn default_max_matches() -> Option<usize> {
    Some(1)
}

fn default_triggers() -> Vec<Trigger> {
    vec![Trigger::ProcessInit]
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawCaptureRef {
    Index(usize),
    Name(String),
}

impl RawCaptureRef {
    fn into_capture_ref(self) -> Result<CaptureRef, ConfigError> {
        match self {
            Self::Index(idx) => Ok(CaptureRef::Index(idx)),
            Self::Name(name) => {
                if name.is_empty() {
                    Err(ConfigError::new("'capture' group name must not be empty"))
                } else {
                    Ok(CaptureRef::Name(name))
                }
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPatch {
    name: Option<String>,
    modules: Vec<String>,
    pattern: Option<String>,
    regex: Option<String>,
    capture: Option<RawCaptureRef>,
    replacement: String,
    #[serde(default)]
    offset: isize,
    #[serde(default = "default_min_matches")]
    min_matches: usize,
    #[serde(default = "default_max_matches")]
    max_matches: Option<usize>,
    #[serde(default = "default_triggers")]
    triggers: Vec<Trigger>,
    #[serde(default)]
    section: SectionFilter,
    #[serde(default)]
    allowed_to_fail: bool,
    #[serde(default)]
    multishot: bool,
}

impl Config {
    pub fn parse_toml(input: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(input)
            .map_err(|err| ConfigError::new(format!("TOML parse error: {err}")))?;

        let mut patches = Vec::with_capacity(raw.patches.len());
        for (idx, p) in raw.patches.into_iter().enumerate() {
            let label = match &p.name {
                Some(n) => format!("patch '{n}'"),
                None => format!("patch #{idx}"),
            };

            if p.modules.is_empty() {
                return Err(ConfigError::new(format!(
                    "{label}: 'modules' must contain at least one module"
                )));
            }
            let modules = p
                .modules
                .iter()
                .map(|m| ModuleTarget::parse(m).map_err(|e| ConfigError::new(format!("{label}: {e}"))))
                .collect::<Result<Vec<_>, _>>()?;

            if p.triggers.is_empty() {
                return Err(ConfigError::new(format!(
                    "{label}: 'triggers' must contain at least one trigger"
                )));
            }

            if let Some(max) = p.max_matches
                && max < p.min_matches
            {
                return Err(ConfigError::new(format!(
                    "{label}: max_matches ({max}) cannot be less than min_matches ({})",
                    p.min_matches
                )));
            }

            let pattern = match (p.pattern, p.regex) {
                (Some(ida), None) => {
                    if p.capture.is_some() {
                        return Err(ConfigError::new(format!(
                            "{label}: 'capture' is only valid with 'regex', not 'pattern'"
                        )));
                    }
                    Pattern::parse_ida(&ida)
                        .map_err(|e| ConfigError::new(format!("{label}: invalid pattern: {e}")))?
                }
                (None, Some(re)) => {
                    let capture = p
                        .capture
                        .map(RawCaptureRef::into_capture_ref)
                        .transpose()
                        .map_err(|e| ConfigError::new(format!("{label}: {e}")))?;
                    Pattern::parse_regex(&re, capture.as_ref())
                        .map_err(|e| ConfigError::new(format!("{label}: invalid regex: {e}")))?
                }
                (Some(_), Some(_)) => {
                    return Err(ConfigError::new(format!(
                        "{label}: specify either 'pattern' or 'regex', not both"
                    )));
                }
                (None, None) => {
                    return Err(ConfigError::new(format!(
                        "{label}: must specify either 'pattern' or 'regex'"
                    )));
                }
            };

            let replacement = Replacement::parse(&p.replacement)
                .map_err(|e| ConfigError::new(format!("{label}: invalid replacement: {e}")))?;

            patches.push(PatchSpec {
                name: p.name,
                modules,
                pattern,
                replacement,
                offset: p.offset,
                min_matches: p.min_matches,
                max_matches: p.max_matches,
                triggers: p.triggers,
                section: p.section,
                allowed_to_fail: p.allowed_to_fail,
                multishot: p.multishot,
            });
        }

        Ok(Self { patches })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_toml_config() {
        let toml = r#"
            [[patches]]
            name = "Unlock FPS"
            modules = ["{exe}", "engine.dll"]
            pattern = "74 ? 8B 45 08"
            replacement = "EB ?"
            offset = 0
            min_matches = 1
            max_matches = 2
            triggers = ["process_init", "dll_load"]
            section = "executable"
            allowed_to_fail = false
            multishot = true

            [[patches]]
            modules = ["app.dll"]
            pattern = "00 01 02 03"
            replacement = "FF"
            offset = 2
            section = ".rdata"
        "#;

        let cfg = Config::parse_toml(toml).unwrap();
        assert_eq!(cfg.patches.len(), 2);

        let p0 = &cfg.patches[0];
        assert_eq!(p0.name.as_deref(), Some("Unlock FPS"));
        assert!(p0.matches_module("anything.exe", true));
        assert!(p0.matches_module("ENGINE.DLL", false));
        assert!(!p0.matches_module("other.dll", false));
        assert_eq!(p0.triggers, vec![Trigger::ProcessInit, Trigger::DllLoad]);
        assert_eq!(p0.section, SectionFilter::Executable);
        assert!(p0.multishot);

        let p1 = &cfg.patches[1];
        assert_eq!(p1.offset, 2);
        assert_eq!(p1.triggers, vec![Trigger::ProcessInit]);
        assert_eq!(p1.section, SectionFilter::Named(String::from(".rdata")));
        assert!(p1.section.matches(".RDATA", false));
        assert!(!p1.section.matches(".text", true));
    }

    #[test]
    fn supports_named_section_table_syntax() {
        let toml = r#"
            [[patches]]
            modules = ["{exe}"]
            pattern = "AA BB"
            replacement = "CC"
            section = { name = "code" }
        "#;
        let cfg = Config::parse_toml(toml).unwrap();
        assert_eq!(cfg.patches[0].section, SectionFilter::Named(String::from("code")));
    }

    #[test]
    fn rejects_invalid_bounds_and_unknown_fields() {
        let bad_bounds = r#"
            [[patches]]
            modules = ["{exe}"]
            pattern = "90"
            replacement = "CC"
            min_matches = 3
            max_matches = 1
        "#;
        assert!(Config::parse_toml(bad_bounds).is_err());

        let unknown_field = r#"
            [[patches]]
            modules = ["{exe}"]
            pattern = "90"
            replacement = "CC"
            is_code = true
        "#;
        assert!(Config::parse_toml(unknown_field).is_err());
    }

    #[test]
    fn parses_regex_with_named_and_indexed_capture_and_validates_exclusivity() {
        let valid = r#"
            [[patches]]
            name = "named-cap"
            modules = ["{exe}"]
            regex = '\x48\x8B.{1,4}(?P<jmp>\x74|\x75)'
            capture = "jmp"
            replacement = "EB"

            [[patches]]
            name = "indexed-cap"
            modules = ["{exe}"]
            regex = '\x48\x8B(\x74|\x75)'
            capture = 1
            replacement = "EB"
        "#;
        let cfg = Config::parse_toml(valid).unwrap();
        assert_eq!(cfg.patches.len(), 2);

        let both = r#"
            [[patches]]
            modules = ["{exe}"]
            pattern = "90"
            regex = '\x90'
            replacement = "CC"
        "#;
        assert!(Config::parse_toml(both).is_err());

        let neither = r#"
            [[patches]]
            modules = ["{exe}"]
            replacement = "CC"
        "#;
        assert!(Config::parse_toml(neither).is_err());

        let capture_with_ida = r#"
            [[patches]]
            modules = ["{exe}"]
            pattern = "90"
            capture = 0
            replacement = "CC"
        "#;
        assert!(Config::parse_toml(capture_with_ida).is_err());

        let missing_capture = r#"
            [[patches]]
            modules = ["{exe}"]
            regex = '\x90'
            capture = "nope"
            replacement = "CC"
        "#;
        assert!(Config::parse_toml(missing_capture).is_err());
    }
}
