// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The command line, and the context-menu entries it serves.
//!
//! The Tools checkbox adds two verbs for the current user and takes them away
//! again; the registry write itself is Win32's business (`studio/win`), because
//! only Windows has a registry. What lives here is the part both front-ends must
//! agree on: the labels, the verb names, the arguments, and how a path with a
//! space survives being put in a command line.

use std::path::{Path, PathBuf};

/// The verb key under a class's `shell` subkey.
pub const VERB_ADD: &str = "CATManager.Add";
/// The second verb.
pub const VERB_EXTRACT: &str = "CATManager.Extract";
/// The menu text: sentence case, three dots where a dialog follows.
pub const LABEL_ADD: &str = "Add to CAT archive...";
pub const LABEL_EXTRACT: &str = "Extract with CAT";

/// `--add`: the named sources go into a new archive.
pub const ARG_ADD: &str = "--add";
/// `--extract`: the named archive is extracted here.
pub const ARG_EXTRACT: &str = "--extract";
/// `--advanced`: start with the Advanced switch on (a debugging aid; the
/// remembered setting is what a person uses).
pub const ARG_ADVANCED: &str = "--advanced";
/// `--shell-add` / `--shell-remove`: write or delete this user's context-menu
/// entries and exit. Used by the Tools checkbox and by a test.
pub const ARG_SHELL_ADD: &str = "--shell-add";
pub const ARG_SHELL_REMOVE: &str = "--shell-remove";

/// What the program was asked to do on this run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Args {
    /// An archive to open on start.
    pub open: Option<PathBuf>,
    /// Sources to add when the window opens (drag and drop, or the verb).
    pub add: Vec<PathBuf>,
    /// An archive to extract here on start.
    pub extract: Option<PathBuf>,
    /// Start with Advanced on.
    pub advanced: bool,
    /// Write (true) or delete (false) the context-menu entries and exit.
    pub shell: Option<bool>,
}

impl Args {
    pub fn parse<I: IntoIterator<Item = String>>(argv: I) -> Args {
        let mut a = Args::default();
        let mut pending_add: Vec<PathBuf> = Vec::new();
        let mut iter = argv.into_iter().skip(1).peekable();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                ARG_ADD => pending_add.push(PathBuf::from(iter.next().unwrap_or_default())),
                ARG_EXTRACT => a.extract = Some(PathBuf::from(iter.next().unwrap_or_default())),
                ARG_ADVANCED => a.advanced = true,
                ARG_SHELL_ADD => a.shell = Some(true),
                ARG_SHELL_REMOVE => a.shell = Some(false),
                other => {
                    if other.starts_with('-') {
                        // An unknown switch is not a path and not an error: a
                        // shell integration that passes one must still open.
                        continue;
                    }
                    if a.open.is_none() && a.extract.is_none() && pending_add.is_empty() {
                        a.open = Some(PathBuf::from(other));
                    } else {
                        pending_add.push(PathBuf::from(other));
                    }
                }
            }
        }
        a.add = pending_add;
        if a.extract.is_some() {
            a.open = None;
        }
        a
    }
}

/// One command line value: `"C:\path with space\a.catzip"`, quoted only when it
/// has to be, which is what every Windows program expects to read back.
pub fn quote(p: &Path) -> String {
    let s = p.display().to_string();
    if !s.contains(' ') && !s.contains('\t') && !s.contains('"') {
        return s;
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// The command a shell verb runs for `target`.
pub fn command_line(exe: &Path, verb: Verb, target: &Path) -> String {
    let flag = match verb {
        Verb::Add => ARG_ADD,
        Verb::Extract => ARG_EXTRACT,
    };
    format!("{} {} {}", quote(exe), flag, quote(target))
}

/// The command a registry verb runs, with the target left as the placeholder
/// Windows substitutes (`%1` for a file, `%V` for a folder).
pub fn command_line_raw(exe: &Path, verb: Verb, target: &str) -> String {
    let flag = match verb {
        Verb::Add => ARG_ADD,
        Verb::Extract => ARG_EXTRACT,
    };
    format!("{} {flag} {target}", quote(exe))
}

/// Which of the two entries a menu item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Add,
    Extract,
}

impl Verb {
    pub fn key(self) -> &'static str {
        match self {
            Verb::Add => VERB_ADD,
            Verb::Extract => VERB_EXTRACT,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Verb::Add => LABEL_ADD,
            Verb::Extract => LABEL_EXTRACT,
        }
    }

    /// The classes the entry is registered for. Files and folders both get
    /// "Add"; only an archive gets "Extract", so the entry does not appear on a
    /// document CAT cannot read.
    pub fn classes(self) -> &'static [&'static str] {
        match self {
            Verb::Add => &["*", "Directory", "Directory\\Background"],
            Verb::Extract => &["CAT.Archive"],
        }
    }

    pub const ALL: [Verb; 2] = [Verb::Add, Verb::Extract];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_quoted_only_when_it_must_be() {
        assert_eq!(quote(Path::new(r"C:\w\a.catzip")), r"C:\w\a.catzip");
        assert_eq!(
            quote(Path::new(r"C:\my work\a.catzip")),
            r#""C:\my work\a.catzip""#
        );
    }

    #[test]
    fn the_verb_runs_this_program_with_a_flag_and_a_path() {
        let cmd = command_line(
            Path::new(r"C:\Program Files\CAT Manager\catm.exe"),
            Verb::Extract,
            Path::new(r"C:\my work\a.catzip"),
        );
        assert_eq!(
            cmd,
            r#""C:\Program Files\CAT Manager\catm.exe" --extract "C:\my work\a.catzip""#
        );
    }

    #[test]
    fn arguments_round_trip_through_the_verbs() {
        let cmd = command_line(Path::new("catm.exe"), Verb::Add, Path::new(r"C:\a b\c.txt"));
        // Split the way a shell would: the parts in quotes stay one argument.
        let mut argv: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut in_quote = false;
        for c in cmd.chars() {
            match c {
                '"' => in_quote = !in_quote,
                ' ' if !in_quote => {
                    if !cur.is_empty() {
                        argv.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(c),
            }
        }
        if !cur.is_empty() {
            argv.push(cur);
        }
        let a = Args::parse(argv);
        assert_eq!(a.add, vec![PathBuf::from(r"C:\a b\c.txt")]);
        assert_eq!(a.open, None);
    }

    #[test]
    fn a_bare_path_opens_and_a_second_path_is_a_source() {
        let a = Args::parse(["catm.exe".to_string(), r"C:\x.catzip".to_string()]);
        assert_eq!(a.open, Some(PathBuf::from(r"C:\x.catzip")));
        assert!(a.add.is_empty());
        let b = Args::parse([
            "catm.exe".to_string(),
            "--add".to_string(),
            r"C:\one".to_string(),
        ]);
        assert_eq!(b.add, vec![PathBuf::from(r"C:\one")]);
        assert_eq!(b.open, None);
    }

    #[test]
    fn the_shell_switches_are_recognised() {
        assert_eq!(
            Args::parse(["catm.exe".into(), ARG_SHELL_ADD.into()]).shell,
            Some(true)
        );
        assert_eq!(
            Args::parse(["catm.exe".into(), ARG_SHELL_REMOVE.into()]).shell,
            Some(false)
        );
        assert_eq!(Args::parse(["catm.exe".into()]).shell, None);
        assert!(Args::parse(["catm.exe".into(), ARG_ADVANCED.into()]).advanced);
    }

    #[test]
    fn an_unknown_switch_is_ignored_not_a_path() {
        let a = Args::parse(["catm.exe".into(), "--verbose".into()]);
        assert_eq!(a.open, None);
    }

    #[test]
    fn only_an_archive_class_gets_the_extract_verb() {
        assert_eq!(Verb::Extract.classes(), ["CAT.Archive"]);
        assert!(Verb::Add.classes().contains(&"*"));
        assert!(Verb::Add.classes().contains(&"Directory"));
        assert!(!Verb::Extract.classes().contains(&"*"));
    }
}
