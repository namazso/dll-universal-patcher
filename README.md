# DLL Universal Patcher

A universal binary patching dll. Meant to be used with [DLL Proxy Generator](https://github.com/namazso/dll-proxy-generator).

## What is this for?

DLL Universal Patcher is a flexible way to patch programs without editing files on disk. Patches are applied to the application's code and data in memory, leaving the installation untouched. Because you control when patches run (on DLL attach, right before the application's entry point, or whenever a DLL loads), it can also patch packed executables and dynamically loaded modules.

## Building

Requires the MSVC Rust toolchain:

```sh
cargo build --release
```

Run unit and live-patching integration tests with:

```sh
cargo build && cargo test
```

## How to use

1. Pick a suitable dll to proxy, like `version.dll`
2. Use `dll-proxy-generator.exe --import-dll "dll_universal_patcher.dll" --import "dummy" "C:\Windows\System32\version.dll"` to generate a suitable proxy dll
3. Write your patches into `patches.toml`.
4. Place the generated dll, `dll_universal_patcher.dll`, and `patches.toml` in target directory to perform dll hijacking

### Embedding the config

Instead of shipping a separate `patches.toml`, you can embed the TOML bytes into the DLL itself:

1. Write your `patches.toml`.
2. Use a PE resource editor (such as CFF Explorer) to add it as an `RCDATA` resource with ID `1` and neutral language (`0`).
3. If present, the embedded resource takes precedence over a sibling `patches.toml`.

## `patches.toml`

```toml
[[patches]]
name = "Skip intro check"
modules = ["{exe}", "app.dll"]
pattern = "74 ? 8B 45 08 4? ?A"
replacement = "EB ?"
offset = 0
min_matches = 1
max_matches = 1
triggers = ["process_init"]
section = "executable"
allowed_to_fail = false
multishot = false

[[patches]]
name = "Patch jump across variable prologue"
modules = ["dependency.dll"]
regex = '\x48\x8B.{1,8}(?P<jcc>\x74|\x75).'
capture = "jcc"
replacement = "EB ?"
triggers = ["dll_load"]
section = "executable"
multishot = true
```

### Fields

| Field | Required | Default | Description |
| --- | --- | --- | --- |
| `name` | No | — | Optional label shown in error dialogs. |
| `modules` | Yes | — | Module filenames to target (case-insensitive). Use `"{exe}"` for the process's main executable. |
| `pattern` | One of `pattern`/`regex` | — | IDA-style whitespace-separated byte pattern (`01 ? ?? 4? ?A`), compiled to a `regex-automata` byte matcher. Mutually exclusive with `regex`. |
| `regex` | One of `pattern`/`regex` | — | Byte-mode regular expression (Unicode disabled, raw bytes enabled, `.` matches any byte including `\n`; e.g. `'\x48\x8B.{1,4}(?P<jcc>\x74|\x75)'`). Use TOML single-quoted literal strings (`'...'`) to avoid double-escaping `\x`. Mutually exclusive with `pattern`. |
| `capture` | No | — | Only valid with `regex`. Capture group name (e.g. `"jcc"`) or 0-based index (e.g. `1`) whose start position anchors `offset` + `replacement` instead of the start of the whole match. |
| `replacement` | Yes | — | Whitespace-separated hex bytes to write. `?` / `??` wildcards preserve the existing byte at that position. |
| `offset` | No | `0` | Signed byte offset from the start of each match (or the selected `capture` group) where `replacement` is applied. |
| `min_matches` | No | `1` | Minimum number of matches required in the target module. |
| `max_matches` | No | `1` | Maximum number of matches allowed (`min_matches`..=`max_matches`). Omit or set explicitly as needed. |
| `triggers` | No | `["process_init"]` | Lifecycle hooks when the patch is attempted: `"initialize"` (during this DLL's attach), `"process_init"` (`PEB::PostProcessInitRoutine`, before the application's entry point), and/or `"dll_load"` (`LdrRegisterDllNotification`, before the loaded DLL's `DllMain`). |
| `section` | No | `"executable"` | Which PE sections to scan: `"executable"` (or `"code"`), `"data"`, `"any"`, a section name like `".rdata"`, or `{ name = "code" }` to match a literal section named `"code"`. |
| `allowed_to_fail` | No | `false` | If `false`, match-count mismatches, out-of-bounds offsets, or write failures show an error dialog and terminate the process. |
| `multishot` | No | `false` | If `false`, once a patch succeeds it is not attempted again on subsequent modules or triggers. |
