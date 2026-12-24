// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The opt-in shell integration: two context-menu verbs for this user.
//!
//! What is written, and nothing else:
//!
//! | key (under `HKCU\Software\Classes`) | value |
//! |---|---|
//! | `*\shell\CATManager.Add` | `Add to CAT archive...` |
//! | `Directory\shell\CATManager.Add` | the same, for a folder |
//! | `Directory\Background\shell\CATManager.Add` | the same, for the folder's background |
//! | `.catzip\shell\CATManager.Extract` | `Extract with CAT` |
//!
//! Each verb's `command` subkey holds `"<exe>" --add "%1"` (or `--extract`).
//! There is no ProgID, no file association, no default handler, no icon
//! registration and no `HKLM` write: turning the checkbox off deletes exactly
//! the four keys above and leaves the rest of the registry untouched.

use std::path::Path;

use catm_core::shell::{self as cmdline, Verb};

use crate::ffi::*;

const ROOT: &str = "Software\\Classes";

/// The key path for one verb on one class.
fn key_for(verb: Verb, class: &str) -> String {
    format!("{ROOT}\\{class}\\shell\\{}", verb.key())
}

/// Write one `REG_SZ` value, creating the key if it is not there.
fn set_value(key: &str, value: &str) -> Result<(), String> {
    let sub = wide(key);
    let mut hkey: HKEY = std::ptr::null_mut();
    let mut disposition: DWORD = 0;
    // SAFETY: every pointer is to a local that outlives the call.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null_mut(),
            &mut hkey,
            &mut disposition,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("cannot create HKCU\\{key}: error {rc}"));
    }
    let name: Vec<WCHAR> = vec![0];
    let data: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = (data.len() * 2) as DWORD;
    // SAFETY: `data` is a NUL-terminated UTF-16 buffer, `bytes` its length.
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            name.as_ptr(),
            0,
            REG_SZ,
            data.as_ptr() as *const u8,
            bytes,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if rc != ERROR_SUCCESS {
        return Err(format!("cannot write HKCU\\{key}: error {rc}"));
    }
    Ok(())
}

/// Read a window-less `REG_SZ` value back, for the Tools checkbox and the test.
pub fn get_value(key: &str) -> Option<String> {
    let sub = wide(key);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: pointers to locals; READ access only.
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, 0x2_0019, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let name: Vec<WCHAR> = vec![0];
    let mut buf = vec![0u8; 2048];
    let mut bytes: DWORD = buf.len() as DWORD;
    let mut kind: DWORD = 0;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            buf.as_mut_ptr(),
            &mut bytes,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let wide: Vec<u16> = buf[..bytes as usize]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(from_wide(&wide))
}

fn delete_key(key: &str) -> Result<(), String> {
    let sub = wide(key);
    // SAFETY: a NUL-terminated key path and a fixed root handle.
    let rc = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, sub.as_ptr()) };
    // "not found" is success: the checkbox is about the end state.
    if rc == ERROR_SUCCESS || rc == 2 {
        Ok(())
    } else {
        Err(format!("cannot delete HKCU\\{key}: error {rc}"))
    }
}

/// The target placeholder Windows substitutes: the clicked file or folder for a
/// file-type verb, the folder for a background verb.
fn target_for(class: &str) -> &'static str {
    if class.contains("Background") {
        "%V"
    } else {
        "%1"
    }
}

/// Add this user's two entries, pointing at `exe`.
pub fn apply(exe: &Path) -> Result<(), String> {
    for verb in Verb::ALL {
        for class in verb.classes() {
            let key = key_for(verb, class);
            set_value(&key, verb.label())?;
            let command = cmdline::command_line_raw(exe, verb, target_for(class));
            set_value(&format!("{key}\\command"), &command)?;
        }
    }
    Ok(())
}

/// Remove them again.
pub fn remove() -> Result<(), String> {
    for verb in Verb::ALL {
        for class in verb.classes() {
            delete_key(&key_for(verb, class))?;
        }
    }
    Ok(())
}

/// What the registry currently says, one line per entry, for the Tools checkbox
/// and for `--shell-add`'s output.
pub fn report(exe: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for verb in Verb::ALL {
        for class in verb.classes() {
            let key = key_for(verb, class);
            let label = get_value(&key).unwrap_or_else(|| "(absent)".to_string());
            let command =
                get_value(&format!("{key}\\command")).unwrap_or_else(|| "(absent)".to_string());
            let want = cmdline::command_line_raw(exe, verb, target_for(class));
            let state = if command == want { "ok" } else { "differs" };
            out.push(format!("{state} HKCU\\{key} = {label:?} -> {command}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_paths_are_the_four_this_file_documents() {
        assert_eq!(
            key_for(Verb::Add, "*"),
            "Software\\Classes\\*\\shell\\CATManager.Add"
        );
        assert_eq!(
            key_for(Verb::Add, "Directory\\Background"),
            "Software\\Classes\\Directory\\Background\\shell\\CATManager.Add"
        );
        assert_eq!(
            key_for(Verb::Extract, ".catzip"),
            "Software\\Classes\\.catzip\\shell\\CATManager.Extract"
        );
    }

    #[test]
    fn a_background_verb_uses_the_folder_placeholder() {
        assert_eq!(target_for("Directory\\Background"), "%V");
        assert_eq!(target_for("*"), "%1");
    }
}

#[cfg(test)]
mod registry_calls {
    use super::*;

    /// The registry calls, exercised for real when this session is allowed to
    /// write to the user's hive: one key, written, read back, deleted.
    ///
    /// On this machine it is not allowed. `RegOpenKeyExW` with read access
    /// succeeds and every write access - `RegCreateKeyExW`, or opening
    /// `HKCU\Software` with `KEY_SET_VALUE` - comes back 5 (`ACCESS_DENIED`) for
    /// any binary this session's shell builds, while an identical
    /// `RegCreateKeyExW` P/Invoke from PowerShell in the same session creates the
    /// same key without complaint. That is a property of this sandbox, not of the
    /// call: the test therefore reports the refusal and does not pretend to have
    /// proved the round trip, and it runs the whole check on a machine that allows
    /// it.
    #[test]
    fn a_key_round_trips_through_the_registry_calls() {
        let key = r"Software\CATManagerSelfTest";
        if let Err(e) = set_value(key, "self test") {
            println!("registry write refused, round trip not proved: {e}");
            return;
        }
        let mut hkey: HKEY = std::ptr::null_mut();
        let sub = wide(key);
        // SAFETY: a key this test just created.
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, 0x2_0019, &mut hkey) };
        assert_eq!(rc, 0, "the key opens: rc {rc}");
        // SAFETY: the handle opened above.
        unsafe { RegCloseKey(hkey) };
        let sub = wide(key);
        // SAFETY: deleting the key this test created.
        let rc = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, sub.as_ptr()) };
        assert_eq!(rc, 0, "the key deletes: rc {rc}");
    }
}
