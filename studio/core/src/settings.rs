// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! What the Add dialog remembers.
//!
//! A plain `key=value` file, one key per line, in the user's config directory.
//! No serialization crate, no registry, no database: a person can open it, and a
//! damaged line costs that one line and nothing else.
//!
//! The Advanced switch lives here because the target is specific about it: it is
//! **remembered and off by default**. Everything it reveals is stored too, so a
//! shape switch a person set does not silently reset when they close the window.

use std::path::{Path, PathBuf};

use crate::profile::ProfileChoice;

/// GiB in a byte, for the memory field's units.
pub const GIB: u64 = 1 << 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The Advanced switch. Off on first run, remembered afterwards.
    pub advanced: bool,
    pub profile: ProfileChoice,
    pub threads: usize,
    /// The encoder's budget, in GiB. 4 is the library's default.
    pub memory_gib: u64,
    /// "Memory budgets (auto)": let the pool size itself.
    pub pool_auto: bool,
    pub dedupe: bool,
    pub words: bool,
    /// Blocks per recovery group; `None` writes no parity.
    pub recovery: Option<u32>,
    /// Block size in MiB; `None` keeps the profile's geometry.
    pub block_mib: Option<u32>,
    /// Diagnostics: write the job log beside the archive.
    pub log: bool,
    /// Diagnostics: clock each phase in the log.
    pub timings: bool,
    /// Tools: the context-menu entries exist for this user.
    pub shell_menu: bool,
    /// "system", "light" or "dark": the palette the window draws with.
    pub theme: String,
    /// The last folder a dialog used, so the next one starts where work is.
    pub last_dir: Option<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            advanced: false,
            profile: ProfileChoice::Balanced,
            threads: catformat::archive::default_threads(),
            memory_gib: 4,
            pool_auto: true,
            dedupe: true,
            words: false,
            recovery: None,
            block_mib: None,
            log: false,
            timings: false,
            shell_menu: false,
            theme: String::new(),
            last_dir: None,
        }
    }
}

impl Settings {
    /// The palette this run draws with, as the stored word.
    pub fn theme_word(&self) -> &str {
        &self.theme
    }

    pub fn set_theme_word(&mut self, word: &str) {
        self.theme = word.to_string();
    }

    /// Where this platform keeps it.
    pub fn path() -> PathBuf {
        #[cfg(windows)]
        {
            let base = std::env::var_os("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            base.join("CAT Manager").join("settings.ini")
        }
        #[cfg(not(windows))]
        {
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
                .unwrap_or_else(std::env::temp_dir);
            base.join("cat-manager").join("settings.ini")
        }
    }

    /// Read it, or the defaults when it is not there. A damaged line is
    /// skipped: a settings file never stops the program from starting.
    pub fn load() -> Settings {
        match std::fs::read_to_string(Settings::path()) {
            Ok(text) => Settings::parse(&text),
            Err(_) => Settings::default(),
        }
    }

    /// Write it back, best effort: the window is closing, and a read-only
    /// config directory is not a reason to refuse to close.
    pub fn save(&self) {
        let path = Settings::path();
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(&path, self.render());
    }

    pub fn parse(text: &str) -> Settings {
        let mut s = Settings::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = match line.split_once('=') {
                Some(kv) => kv,
                None => continue,
            };
            let v = v.trim();
            match k.trim() {
                "advanced" => s.advanced = v == "1" || v.eq_ignore_ascii_case("true"),
                "profile" => {
                    if let Some(p) = ProfileChoice::from_key(v) {
                        s.profile = p;
                    }
                }
                "threads" => {
                    if let Ok(n) = v.parse::<usize>() {
                        if n >= 1 {
                            s.threads = n;
                        }
                    }
                }
                "memory_gib" => {
                    if let Ok(n) = v.parse::<u64>() {
                        if n >= 1 {
                            s.memory_gib = n;
                        }
                    }
                }
                "pool_auto" => s.pool_auto = v != "0",
                "dedupe" => s.dedupe = v != "0",
                "words" => s.words = v != "0",
                "recovery" => s.recovery = v.parse::<u32>().ok().filter(|&n| n > 0),
                "block_mib" => s.block_mib = v.parse::<u32>().ok().filter(|&n| n > 0),
                "log" => s.log = v != "0",
                "timings" => s.timings = v != "0",
                "shell_menu" => s.shell_menu = v != "0",
                "theme" => s.theme = v.to_string(),
                "last_dir" => s.last_dir = Some(PathBuf::from(v)),
                _ => {}
            }
        }
        s
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("# CAT Manager settings. Delete a line to take its default.\n");
        out.push_str(&format!("advanced={}\n", self.advanced as u8));
        out.push_str(&format!("profile={}\n", self.profile.key()));
        out.push_str(&format!("threads={}\n", self.threads));
        out.push_str(&format!("memory_gib={}\n", self.memory_gib));
        out.push_str(&format!("pool_auto={}\n", self.pool_auto as u8));
        out.push_str(&format!("dedupe={}\n", self.dedupe as u8));
        out.push_str(&format!("words={}\n", self.words as u8));
        out.push_str(&format!(
            "recovery={}\n",
            self.recovery.map(|n| n.to_string()).unwrap_or_default()
        ));
        out.push_str(&format!(
            "block_mib={}\n",
            self.block_mib.map(|n| n.to_string()).unwrap_or_default()
        ));
        out.push_str(&format!("log={}\n", self.log as u8));
        out.push_str(&format!("timings={}\n", self.timings as u8));
        out.push_str(&format!("shell_menu={}\n", self.shell_menu as u8));
        // Written only when it was chosen: a missing line means "follow the
        // system", which is what an empty value means too.
        if !self.theme.is_empty() {
            out.push_str(&format!("theme={}\n", self.theme));
        }
        if let Some(d) = &self.last_dir {
            out.push_str(&format!("last_dir={}\n", d.display()));
        }
        out
    }

    /// The Add options these settings describe.
    pub fn add_options(&self) -> crate::ops::AddOptions {
        crate::ops::AddOptions {
            profile: self.profile,
            threads: self.threads,
            memory: (self.memory_gib.max(1)) * GIB,
            pool_memory: if self.pool_auto {
                None
            } else {
                Some(self.memory_gib.max(1) * GIB)
            },
            dedupe: self.dedupe,
            words: self.words,
            recovery: self.recovery,
            block_size: self.block_mib.map(|m| (m.max(1) as usize) << 20),
        }
    }

    /// Remember a folder a dialog used.
    pub fn remember_dir(&mut self, p: &Path) {
        self.last_dir = Some(p.to_path_buf());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advanced_is_off_on_first_run() {
        let s = Settings::default();
        assert!(!s.advanced);
        assert_eq!(s.profile, ProfileChoice::Balanced);
        assert!(s.pool_auto);
        assert!(s.dedupe);
        assert!(!s.words);
        assert_eq!(s.recovery, None);
        assert!(!s.shell_menu);
    }

    #[test]
    fn a_full_round_trip_keeps_every_field() {
        let s = Settings {
            advanced: true,
            profile: ProfileChoice::Mid,
            threads: 6,
            memory_gib: 12,
            pool_auto: false,
            dedupe: false,
            words: true,
            recovery: Some(16),
            block_mib: Some(4),
            log: true,
            timings: true,
            shell_menu: true,
            theme: "dark".to_string(),
            last_dir: Some(PathBuf::from("/tmp/somewhere")),
        };
        let back = Settings::parse(&s.render());
        assert_eq!(back, s);
    }

    #[test]
    fn a_damaged_line_costs_only_that_line() {
        let text = "advanced=1\nprofile=nonsense\nthreads=abc\ndedupe=0\ngarbage\n";
        let s = Settings::parse(text);
        assert!(s.advanced);
        assert_eq!(
            s.profile,
            ProfileChoice::Balanced,
            "unknown profile keeps the default"
        );
        assert!(
            s.threads >= 1,
            "an unparsable thread count keeps the default"
        );
        assert!(!s.dedupe);
    }

    #[test]
    fn an_empty_file_is_the_defaults() {
        assert_eq!(Settings::parse(""), Settings::default());
        assert_eq!(Settings::parse("# just a comment\n"), Settings::default());
    }

    #[test]
    fn zero_is_refused_where_it_would_divide_by_nothing() {
        let s = Settings::parse("threads=0\nmemory_gib=0\nrecovery=0\nblock_mib=0\n");
        assert_eq!(s.threads, Settings::default().threads);
        assert_eq!(s.memory_gib, 4);
        assert_eq!(s.recovery, None);
        assert_eq!(s.block_mib, None);
    }

    #[test]
    fn add_options_follow_the_switches() {
        let s = Settings {
            memory_gib: 8,
            block_mib: Some(2),
            recovery: Some(4),
            ..Settings::default()
        };
        let o = s.add_options();
        assert_eq!(o.memory, 8 * GIB);
        assert_eq!(o.block_size, Some(2 << 20));
        assert_eq!(o.recovery, Some(4));
        assert_eq!(o.pool_memory, None, "auto is the default");
    }
}
