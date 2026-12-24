// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! `catzip` — compress, extract, list and test CAT archives.
//!
//! Exit codes, one status per meaning:
//!
//! * `0` success;
//! * `1` nothing was done: a bad command line, a value out of range, an input name
//!   the format cannot store, a selector that matched no member, or an I/O error;
//! * `2` the archive is corrupt: a bad header or footer checksum, an index that
//!   disagrees with itself, a payload whose digest does not match, or a decode that
//!   overruns its declared length;
//! * `3` refused: the archive needs a feature this build does not implement, or the
//!   request needs a budget this invocation does not have.
//!
//! The mapping has one owner - [`Error::exit_code`] - and the table above is
//! printed by `--help`. `2` is the line that matters: a damaged archive must never
//! read as a command line the tool disliked, which is why an overrunning payload
//! (what a corrupted block does on the way out of the decoder) is 2 and not 1.

use catformat::archive::{self, Archive, Progress, ProgressCallback};
use catformat::codec::Profile;
use catformat::{EntryKind, Error, IoKind, Options};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// The banner names the build from `Cargo.toml`, so `--version`, `--help` and a
/// command's help cannot disagree about which build this is.
const BANNER: &str = concat!(
    "catzip ",
    env!("CARGO_PKG_VERSION"),
    " — a block-based archive format\n\n"
);

/// Everything after the banner. `help_for` slices this text, so every option block
/// exists once: a command's help cannot describe a flag the whole help does not, and
/// a flag cannot be added to one without the other (a test checks it line by line).
const USAGE_BODY: &str = "\
USAGE
  catzip compress ARCHIVE PATH... [options]
  catzip extract  ARCHIVE [MEMBER...] [-C DIR] [--stdout MEMBER] [--verify-only]
  catzip list     ARCHIVE [--long]
  catzip test     ARCHIVE [--fast]
  catzip info     ARCHIVE
  catzip repair   ARCHIVE [-o OUT]

HELP
  catzip <command> --help  every option that command takes, and the exit statuses
  catzip --help            all of them, with every option block
  -h, --help               the same, wherever it appears
  -V, --version            print the version and exit 0
  --                    end of options, for every command: the arguments after it
                        are paths even when they start with a dash, so
                        `catzip compress out.catzip -- -notes.txt` archives a file whose
                        name begins with `-`

OPTIONS (compress)
  -l, --level N       0-3 = extra fast lane (1 MiB blocks, 0 takes 4 MiB),
                      4-7 = balanced (default), 8 = extra high (8 MiB blocks),
                      9 = max.
                      A level also fixes the block geometry, which turns off the
                      automatic one - and with it, for 8 and below, the version-series
                      probe, per-member blocks and `max`'s second geometry pass.
                      Level 9 is the exception: it names `max` and leaves those
                      passes alone, which is what makes it the smallest archive (the
                      top of the scale used to land on `extra high`, i.e. larger than the
                      profile below it). Level 0 does NOT force store: no store-only
                      mode is implemented, it is the fast lane like 1-3.
                      Inside the ratio lanes a level now also picks how many CM
                      model candidates are worth a pass: <=4 runs the primary lane
                      alone, 5-7 adds the one alternative, 8-9 (or no level) runs
                      the whole set. Measured at `-p high -T 24` on json+csv+
                      canterbury: 41.2 s -> 26.4 s (1.56x) for -8.1 % of ratio.
      --profile P     fastest | \"extra fast\" | fast | balanced | medium | high |
                      \"extra high\" | max
                      (overrides the level's profile; a name containing a space
                      needs quotes). `fastest` is the throughput lane: the token
                      stream with one hash probe per position, no entropy stage, no
                      filter, no word transform and no history, so it packs and
                      extracts faster than `extra fast` at the cost of ratio.
                      `fast` is the speed band between `extra fast` and `balanced`:
                      `balanced`'s LZ lane, coder, filters and geometry with a cheap
                      hash-chain parse, measured at ratio 4.563 and 42.5 MB/s
                      (pooled, nine corpora) against `extra fast`'s 4.212 at 138 and
                      `balanced`'s 5.253 at 13.4. `medium` is the band between
                      `balanced` and `high`: `high`'s model and history with a 24-bit
                      table cap and the one-candidate pool charge `high` does not
                      collect, measured at ratio 6.207 and 4.3 MB/s (pooled, nine
                      corpora) against `high`'s 6.335 at 2.69 -- it is the lane that
                      beats `7z -mx9`, `7z -mx5` and `zstd -19`, which no other
                      preset does. Both are codec-2 payloads every build since 1.0
                      reads; the table size is declared per block, so an archive
                      written at one cap reads at any. No `-l` names either
  -b, --block-size S  e.g. 1M, 4M, 16M      (default: profile)
      --blocks N      aim for N blocks       (overrides the profile geometry)
  -T, --threads N     worker threads        (default: all cores; never changes the archive)
      --progress      show a live status line on stderr while compressing; automatic
                      on a terminal, silent when stderr is piped or redirected
      --no-progress   hide the live status line
      --memory S      encoder budget        (default: 4G)
      --pool-memory S block pool budget     (default: a quarter of RAM, clamped 4G..16G).
                      How many blocks may be in flight; never changes the archive. Raise it
                      on a big box so `extra high` is not held to 4 blocks by a 4G charge
      --no-dedupe     do not collapse identical files
      --dedupe-chunks find repeated stretches inside files (content-defined chunks,
                      ~8 KiB), so a version series or a log set stores each stretch
                      once; costs a map record of a few bytes per chunk (the writer
                      keeps it only when the map is smaller than what it saves).
                      On by default at `balanced` and at `max`, off in the extra fast
                      and high lanes, and this flag turns it on everywhere. It is worth
                      having for one input class - a
                      version series whose bytes the coder cannot compress itself: an
                      eight-version series of 8,405,553 B packs to 4,121,492 B (-50.96 %)
                      at `balanced` and 4,121,440 B (-50.97 %) at `max`. On the bench
                      corpora it declines and costs nothing (0.00 % of the stream removed
                      on versioned, media and random; 0.71 % on tree and 1.10 % on
                      smallfiles, both under the 5 % floor), and on a *compressible*
                      version series it loses - 34.4 % removed still grew the `balanced`
                      archive by 165 B, because the LZ lane was already coding the
                      repeats for less than the map costs.
                      The stage holds the unique stream plus a table entry per chunk
                      while it runs, so it only runs when the input fits a quarter of
                      the --memory budget: over that line the pack says which stage it
                      declined and continues without it, and this flag refuses (exit
                      3) instead of asking for more memory than the budget allows
      --no-dedupe-chunks
                      turn it off, for a pack that would rather spend the read
      --group-by-type lay the payload out grouped by member type instead of in path
                      order, so a mixed tree puts its source with its source and its
                      images with its images inside a block; measured -1.0 % on
                      Canterbury and -0.3 % on a 1,554-file tree at balanced, but
                      +2.2 % on binaries at extra high and +5.2 % on Canterbury at max, so
                      it is off by default
      --no-words      do not try the word transform, which is now on by default: on every
                      block at extra fast (-3.6 % enwik8, -4.6 % smallfiles, -7.6 % json) and at
                      balanced on the blocks it collapses (-8.3 % json, -8.4 % csv, -13.2 %
                      versioned), where it costs 56-108 % of pack time
      --words         force the word transform in front of the extra fast and balanced lanes:
                      each repeated word becomes a one- or two-byte code. Measured on
                      whole corpora at extra fast: -12.0 % logs, -10.8 % csv, -7.6 % json,
                      -4.6 % many-file tree, -3.6 % enwik8, -2.1 % canterbury; at
                      balanced: -13.5 % csv, -10.9 % logs, -8.5 % json, -2.3 % enwik8.
                      Both alphabets are tried and the shorter stream coded, so it costs
                      time, not ratio: +80 to +180 % pack on text, and nothing on data it
                      cannot shrink
      --huff          put the fast lane's token stream through a canonical Huffman
                      stage: +11.7 % pooled ratio (3.088 -> 3.450) for 10-20 % of
                      decode, so it is off by default
      --wide          let the fast lane name distances past 64 KiB through a three-byte
                      offset escape: +0.3 % of ratio on top of --huff on the tuning
                      corpora, so it is off by default too
      --rans          put the token stream through the order-1 rANS stage. On by
                      default for `extra fast` (+12.5 % pooled ratio, 3.088 -> 3.475, for
                      21-31 % of decode); this flag turns it on for the other
                      profiles too, for measurement
      --meta-copy     write a second, unpacked copy of the directory, so a damaged
                      metadata region does not lose the listing; costs ~8 bytes per
                      file (off by default: it makes the archive larger)
      --recovery N    one XOR parity record per N blocks, so one damaged 16 KiB
                      shard per group can be rebuilt; costs 16 KiB per group

TEST OPTIONS
  --fast, -f          hash the stored payloads instead of decoding them; catches
                      every storage fault, but does not prove the content decodes
      --progress      show a live status line on stderr while testing; automatic
                      on a terminal, silent when stderr is piped or redirected
      --no-progress   hide the live status line

EXTRACT OPTIONS
  -C, --directory D   destination (default: .)
  -T, --threads N     decode threads
      --memory S      decoder memory in flight (default 8G). The pool is this
                      figure divided by the biggest block's declared tables - a
                      PAQ (max) block declares ~1.04G, a CM block ~384M - so
                      lowering it decodes fewer blocks at once
      --stdout MEMBER write one member to standard output
      --verify-only   decode and verify, write nothing
      --progress      show a live status line on stderr while extracting; automatic
                      on a terminal, silent when stderr is piped or redirected
      --no-progress   hide the live status line

REPAIR
  Without -o the archive is only checked and the damaged blocks are listed. With
  -o the archive is copied, the repairable payloads are rebuilt from parity, and
  the copy is reopened and every stored digest checked before the command exits 0.
  One damaged shard per group is repairable; two are reported and left alone.

EXIT STATUS
  0  success
  1  nothing was done: bad command line, bad value, a path that is not there, an
     I/O error, or a selector that matched no member
  2  the archive is corrupt (header, footer, index, digest, or a decode that
     overruns its declared length)
  3  refused: a feature this build does not implement, or a budget this invocation
     does not have

  The kind of an I/O error is printed in English after the OS message, which is
  localized: `catzip: no such file` and `catzip: permission denied` are the same on every
  system.

The archive never needs a second copy of itself: extraction streams block by
block to the destination, and integrity is checked before any byte is decoded.
";

/// The command an invocation names, when it names one this build has.
fn command_of(args: &[String]) -> Option<&'static str> {
    let first = args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .find(|a| !a.starts_with('-'))?;
    match first.as_str() {
        "compress" | "create" | "c" => Some("compress"),
        "extract" | "x" => Some("extract"),
        "list" | "l" => Some("list"),
        "test" | "t" => Some("test"),
        "info" => Some("info"),
        "repair" => Some("repair"),
        _ => None,
    }
}

/// The whole help, banner included: what `catzip --help` prints.
fn usage_full() -> String {
    format!("{BANNER}{USAGE_BODY}")
}

/// The help for one command: the banner, the synopsis, the option block that applies
/// to it, and the exit statuses.
///
/// `catzip extract --help` used to answer `unknown option --help` and exit 1; the whole
/// 91-line screen is the wrong answer to "what does this command take?" once a tool
/// has six commands and forty options.
fn help_for(cmd: &str) -> String {
    // The synopsis runs from the start of the body to the first option heading.
    let synopsis = USAGE_BODY
        .split("OPTIONS (compress)")
        .next()
        .unwrap_or(USAGE_BODY);
    let block = match cmd {
        "compress" | "create" | "c" => Some(("OPTIONS (compress)", "TEST OPTIONS")),
        "test" | "t" => Some(("TEST OPTIONS", "EXTRACT OPTIONS")),
        "extract" | "x" => Some(("EXTRACT OPTIONS", "REPAIR")),
        "repair" => Some(("REPAIR", "EXIT STATUS")),
        // `list` and `info` take one archive and one flag between them; the synopsis
        // and the exit statuses are the whole story.
        _ => None,
    };
    let mut out = format!("{BANNER}{synopsis}");
    if let Some((from, to)) = block {
        let start = USAGE_BODY.find(from).unwrap_or(0);
        let stop = USAGE_BODY[start..]
            .find(to)
            .map(|k| start + k)
            .unwrap_or(USAGE_BODY.len());
        out.push_str(&USAGE_BODY[start..stop]);
    }
    let exits = USAGE_BODY.find("EXIT STATUS").unwrap_or(USAGE_BODY.len());
    out.push_str(&USAGE_BODY[exits..]);
    out
}

/// What `-l N` means: the profile it names, and the level it pins the geometry to.
///
/// `Some(level)` fixes the block geometry and, with it, seven automatic decisions in
/// the writer - the version-series probe, per-member blocks, `large_align`, two series
/// block sizes and `ultra`'s second geometry pass. That is the documented meaning of a
/// level for 0-8. `9` names `ultra` and pins nothing, because those passes are exactly
/// what makes `ultra` the smallest profile; pinning them would make the top of the
/// advertised scale produce something worse than the profile below it.
fn level_target(n: u32) -> (Profile, Option<u32>) {
    match n {
        9 => (Profile::Ultra, None),
        8 => (Profile::Max, Some(8)),
        4..=7 => (Profile::Balanced, Some(n)),
        _ => (Profile::Fast, Some(n)),
    }
}

/// The nearest command name, so `catzip extrct` says what it probably meant instead of
/// making the reader diff its word against six others.
fn suggest(word: &str) -> Option<&'static str> {
    const NAMES: [&str; 6] = ["compress", "extract", "list", "test", "info", "repair"];
    if NAMES.contains(&word) {
        return None;
    }
    let mut best: Option<(usize, &'static str)> = None;
    for name in NAMES {
        let d = edit_distance(word, name);
        if d <= 2 && best.map(|(bd, _)| d < bd).unwrap_or(true) {
            best = Some((d, name));
        }
    }
    best.map(|(_, n)| n)
}

/// Levenshtein distance, two rows. Only used on a word a user typed at a prompt.
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last()? {
        'k' | 'K' => (&s[..s.len() - 1], 1u64 << 10),
        'm' | 'M' => (&s[..s.len() - 1], 1u64 << 20),
        'g' | 'G' => (&s[..s.len() - 1], 1u64 << 30),
        _ => (s, 1),
    };
    num.parse::<u64>().ok().map(|v| v.saturating_mul(mult))
}

/// Resolve a command's `--progress` / `--no-progress` choice: explicit flags win, and
/// otherwise a person at a terminal gets the live line while a pipe or a log file does not.
fn progress_wanted(choice: Option<bool>) -> bool {
    choice.unwrap_or_else(|| std::io::stderr().is_terminal())
}

/// Record one progress flag, refusing the contradictory pair instead of letting the last
/// one silently win.
fn choose_progress(choice: &mut Option<bool>, on: bool) -> Result<(), String> {
    if matches!(*choice, Some(previous) if previous != on) {
        return Err("--progress and --no-progress are mutually exclusive".into());
    }
    *choice = Some(on);
    Ok(())
}

/// Human-readable decimal bytes for the live line (`catzip`'s summary also uses decimal MB).
fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0usize;
    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn clock(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 3600 {
        format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
    } else {
        format!("{:02}:{:02}", s / 60, s % 60)
    }
}

/// One status line. Every character is ASCII so it reads the same in a legacy Windows
/// console code page as it does in a modern terminal.
fn progress_line(label: &str, p: Progress, elapsed: Duration, spin: u64) -> String {
    let secs = elapsed.as_secs_f64().max(1e-6);
    let rate = p.bytes_done as f64 / secs;
    let mut line = String::new();
    let percent = p
        .bytes_total
        .filter(|&total| total > 0)
        .map(|total| (p.bytes_done as f64 * 100.0 / total as f64).min(100.0))
        .or_else(|| {
            p.blocks_total
                .filter(|&total| total > 0)
                .map(|total| (p.blocks_done as f64 * 100.0 / total as f64).min(100.0))
        });
    // Nothing has finished yet (the first block is still encoding, or the scan is still
    // running): a 0% bar that sits still for minutes reads as a hang. Show moving work
    // and elapsed time instead; the bar appears as soon as the first block is done.
    let percent = if p.bytes_done == 0 && p.blocks_done == 0 {
        None
    } else {
        percent
    };
    match percent {
        Some(percent) => {
            let filled = ((percent / 100.0) * 20.0).round() as usize;
            let filled = filled.min(20);
            line.push_str(&format!(
                "{label} {percent:>3.0}% [{}{}]",
                "#".repeat(filled),
                "-".repeat(20 - filled)
            ));
            if let Some(total) = p.bytes_total.filter(|&t| t > 0) {
                line.push_str(&format!(
                    "  {} / {}",
                    human_bytes(p.bytes_done.min(total)),
                    human_bytes(total)
                ));
            }
        }
        None => {
            // Scanning or the dual-layout `max` pass: no honest denominator yet, so show
            // work done and a steady tick rather than inventing a percentage.
            const FRAMES: [char; 4] = ['|', '/', '-', '\\'];
            line.push_str(&format!(
                "{label} {} {}",
                FRAMES[(spin % FRAMES.len() as u64) as usize],
                human_bytes(p.bytes_done)
            ));
            if let Some(total) = p.bytes_total.filter(|&t| t > 0) {
                line.push_str(&format!(" / {}", human_bytes(total)));
            }
        }
    }
    line.push_str(&format!("  {}/s", human_bytes(rate as u64)));
    line.push_str(&format!("  elapsed {}", clock(elapsed)));
    if let (Some(total), Some(percent)) = (p.bytes_total, percent) {
        if percent < 100.0 && rate > 0.0 {
            let eta = total.saturating_sub(p.bytes_done) as f64 / rate;
            if eta.is_finite() && eta < 359_999.0 {
                line.push_str(&format!(
                    "  ETA {}",
                    clock(Duration::from_secs(eta.ceil() as u64))
                ));
            }
        }
    }
    line
}

/// The live status line: a single updating line on a terminal, or periodic plain lines
/// when `--progress` is forced into a pipe. It writes only to stderr, and stops before
/// the command prints its final summary or error.
struct LiveProgress {
    label: &'static str,
    started: Instant,
    state: Arc<Mutex<Progress>>,
    stop: Option<mpsc::Sender<()>>,
    handle: Option<std::thread::JoinHandle<usize>>,
    tty: bool,
}

impl LiveProgress {
    fn start(label: &'static str) -> Self {
        let tty = std::io::stderr().is_terminal();
        let state = Arc::new(Mutex::new(Progress::default()));
        let (tx, rx) = mpsc::channel::<()>();
        let started = Instant::now();
        let shared = Arc::clone(&state);
        let handle = std::thread::spawn(move || {
            let mut last_len = 0usize;
            let mut last_line: Option<Instant> = None;
            let mut spin = 0u64;
            loop {
                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
                let elapsed = started.elapsed();
                // Do not flash a line for a tiny archive that finishes in a few ms.
                if elapsed < Duration::from_millis(150) {
                    continue;
                }
                let p = *shared.lock().unwrap();
                spin = spin.wrapping_add(1);
                let line = progress_line(label, p, elapsed, spin);
                if tty {
                    let width = line.chars().count();
                    let mut err = std::io::stderr().lock();
                    let _ = write!(err, "\r{line}");
                    if last_len > width {
                        let _ = write!(err, "{:width$}", "", width = last_len - width);
                    }
                    let _ = err.flush();
                    last_len = last_len.max(width);
                } else if last_line.map_or(true, |t| t.elapsed() >= Duration::from_millis(900)) {
                    let mut err = std::io::stderr().lock();
                    let _ = writeln!(err, "{line}");
                    let _ = err.flush();
                    last_line = Some(Instant::now());
                }
            }
            last_len
        });
        LiveProgress {
            label,
            started,
            state,
            stop: Some(tx),
            handle: Some(handle),
            tty,
        }
    }

    /// Handler to put in `Options::progress` or pass to the reader.
    fn callback(&self) -> ProgressCallback {
        let state = Arc::clone(&self.state);
        ProgressCallback::new(move |p| {
            let mut cur = state.lock().unwrap();
            // Worker threads may deliver snapshots slightly out of order; never let the
            // displayed total go backwards.
            if p.bytes_total.is_some() {
                cur.bytes_total = p.bytes_total;
            }
            if p.blocks_total.is_some() {
                cur.blocks_total = p.blocks_total;
            }
            cur.bytes_done = cur.bytes_done.max(p.bytes_done);
            cur.blocks_done = cur.blocks_done.max(p.blocks_done);
        })
    }

    /// Stop the ticker and clean up. On a terminal the transient line is erased before
    /// the summary; in forced pipe mode one final line records what was done.
    fn finish(mut self, ok: bool) {
        self.stop.take();
        let last_len = match self.handle.take() {
            Some(h) => h.join().unwrap_or(0),
            None => 0,
        };
        if self.tty {
            if last_len > 0 {
                let mut err = std::io::stderr().lock();
                let _ = write!(err, "\r{}\r", " ".repeat(last_len));
                let _ = err.flush();
            }
        } else if ok {
            let p = *self.state.lock().unwrap();
            let line = progress_line(self.label, p, self.started.elapsed(), 0);
            let mut err = std::io::stderr().lock();
            let _ = writeln!(err, "{line}");
            let _ = err.flush();
        }
    }
}

impl Drop for LiveProgress {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn fail(code: u8, msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("catzip: {msg}");
    ExitCode::from(code)
}

/// Write a whole stdout payload, turning a failed write into an I/O error.
///
/// `print!`/`println!` panic when the write fails, and a panic exits 101 — a code
/// this tool's contract (0 success, 1 usage or I/O, 2 corrupt, 3 unsupported) does
/// not contain. A reader that goes away (`catzip list a.catzip | head -1`) or a full disk
/// has to be a 1 with one line on stderr, like every other I/O error here.
fn write_out(s: &str) -> Result<(), Error> {
    let mut out = std::io::stdout().lock();
    out.write_all(s.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| Error::io(format!("write stdout: {e}"), &e))
}

/// Print the help for `cmd`, or all of it when no command was named.
fn help(cmd: Option<&str>) -> ExitCode {
    let text = match cmd {
        Some(c) => help_for(c),
        None => usage_full(),
    };
    match write_out(&text) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail_err(&e),
    }
}

fn version() -> ExitCode {
    match write_out(&format!("catzip {}\n", env!("CARGO_PKG_VERSION"))) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail_err(&e),
    }
}

/// Print an error, then the *stable* English name of its I/O kind when it has one.
///
/// The OS text in the line above is localized - "Das System kann die angegebene
/// Datei nicht finden" on a German Windows - so a missing path, the first thing a
/// user meets, used to be unmistakable only to someone who read the language. The
/// kind is the same in every locale, and `Error::is_not_found` is the same fact for
/// a caller.
fn fail_err(e: &Error) -> ExitCode {
    eprintln!("catzip: {e}");
    if let Error::Io { kind, .. } = e {
        if *kind != IoKind::Other {
            eprintln!("catzip: {}", kind.as_str());
        }
    }
    ExitCode::from(e.exit_code())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // `--help`/`-V` count wherever they appear ahead of a `--`, so every command
    // answers `catzip COMMAND --help` with the usage screen instead of
    // `unknown option --help` and exit 1.
    let head: Vec<&String> = args.iter().take_while(|a| a.as_str() != "--").collect();
    if head.iter().any(|a| *a == "-h" || *a == "--help") {
        // A command's own help when one was named: `catzip extract --help` answers with
        // extract's options, not with forty lines about `--recovery` and `--huff`.
        return help(command_of(&args));
    }
    if head.iter().any(|a| *a == "-V" || *a == "--version") {
        return version();
    }
    if args.is_empty() {
        // A bare `catzip` is a person at a terminal, not a script: the whole screen on
        // stdout, exit 0, and nothing to report.
        return help(None);
    }
    let cmd = args[0].as_str();
    match cmd {
        "compress" | "create" | "c" => cmd_compress(&args[1..]),
        "extract" | "x" => cmd_extract(&args[1..]),
        "list" | "l" => cmd_list(&args[1..]),
        "test" | "t" => cmd_test(&args[1..]),
        "info" => cmd_info(&args[1..]),
        "repair" => cmd_repair(&args[1..]),
        // `catzip extrct` used to answer with 91 lines of help and no clue which word
        // was wrong. Name the nearest command and the screen that lists them all.
        other => {
            let hint = match suggest(other) {
                Some(near) => format!("\n  did you mean {near:?}?"),
                None => String::new(),
            };
            fail(
                1,
                format!("unknown command {other:?}{hint}\n  catzip --help lists every command"),
            )
        }
    }
}

/// Parse the argument list of a command that takes exactly one archive path and
/// an optional fixed set of flags, returning the path and which flags were seen.
///
/// An unknown option and a second path are both usage errors. Ignoring them (which
/// `list`/`test`/`info` used to do) is how `catzip list a.catzip b.catzip` lists the wrong
/// archive and still exits 0, and how `catzip test a.catzip --bogus` passes a typo off as
/// a successful run.
fn parse_single(
    args: &[String],
    cmd: &str,
    flags: &[&str],
) -> Result<(PathBuf, Vec<usize>), String> {
    let mut archive: Option<PathBuf> = None;
    let mut seen: Vec<usize> = Vec::new();
    let mut paths_only = false;
    for a in args {
        if !paths_only {
            if a == "--" {
                paths_only = true;
                continue;
            }
            if let Some(pos) = flags.iter().position(|f| f == a) {
                seen.push(pos);
                continue;
            }
            if a.starts_with('-') && a != "-" {
                return Err(format!("{cmd}: unknown option {a}\n\ntry `catzip --help`"));
            }
        }
        if archive.is_some() {
            return Err(format!(
                "{cmd} reads one archive; got a second path {a:?} (one command per archive)"
            ));
        }
        archive = Some(PathBuf::from(a));
    }
    match archive {
        Some(a) => Ok((a, seen)),
        None => Err(format!("{cmd} needs an ARCHIVE path")),
    }
}

fn take_value(args: &[String], i: &mut usize, name: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("{name} needs a value"))
}

fn cmd_compress(args: &[String]) -> ExitCode {
    let mut archive: Option<PathBuf> = None;
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut opts = Options::default();
    let mut profile_set = false;
    let mut progress_choice: Option<bool> = None;
    // What the summary reports. `opts.level` is the writer's geometry input and a
    // level may leave it unset on purpose (level 9 keeps the automatic passes), so the
    // number the user typed is remembered separately from the thing it sets.
    let mut asked_level: Option<u32> = None;
    let mut paths_only = false;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        let r: Result<(), String> = (|| {
            // Everything after `--` is a path, including `-notes.txt`.
            if paths_only {
                if archive.is_none() {
                    archive = Some(PathBuf::from(a.as_str()));
                } else {
                    inputs.push(PathBuf::from(a.as_str()));
                }
                return Ok(());
            }
            match a.as_str() {
                "--" => paths_only = true,
                "-l" | "--level" => {
                    let v = take_value(args, &mut i, "-l")?;
                    let n: u32 = v.parse().map_err(|_| "level must be 0..9".to_string())?;
                    if n > 9 {
                        return Err("level must be 0..9".into());
                    }
                    let (profile, level) = level_target(n);
                    opts.level = level;
                    asked_level = Some(n);
                    if !profile_set {
                        opts.profile = profile;
                    }
                }
                "--profile" | "-p" => {
                    let v = take_value(args, &mut i, "--profile")?;
                    opts.profile = Profile::from_name(&v).ok_or_else(|| {
                        "profile must be fastest, \"extra fast\", fast, balanced, medium, \
                         high, \"extra high\" or max"
                            .to_string()
                    })?;
                    profile_set = true;
                }
                "-b" | "--block-size" => {
                    let v = take_value(args, &mut i, "-b")?;
                    let n = parse_size(&v).ok_or("bad block size")?;
                    // `-b 0` used to be accepted and clamped to 64 KiB while the
                    // summary reported "block size: 0 MiB at most".
                    if n == 0 {
                        return Err("block size must be at least 1 byte".into());
                    }
                    if opts.blocks.is_some() {
                        return Err(
                            "-b/--block-size and --blocks both fix the block geometry; pick one"
                                .into(),
                        );
                    }
                    opts.block_size = Some(n as usize);
                }
                "--blocks" => {
                    let v = take_value(args, &mut i, "--blocks")?;
                    let n: usize = v.parse().map_err(|_| "blocks must be a number")?;
                    if n == 0 {
                        return Err("blocks must be at least 1".into());
                    }
                    if opts.block_size.is_some() {
                        return Err(
                            "-b/--block-size and --blocks both fix the block geometry; pick one"
                                .into(),
                        );
                    }
                    opts.blocks = Some(n);
                }
                "-T" | "--threads" => {
                    let v = take_value(args, &mut i, "-T")?;
                    opts.threads = v.parse().map_err(|_| "threads must be a number")?;
                    if opts.threads == 0 {
                        return Err("threads must be at least 1".into());
                    }
                }
                "--memory" => {
                    let v = take_value(args, &mut i, "--memory")?;
                    let n = parse_size(&v).ok_or("bad memory size")?;
                    if n == 0 {
                        return Err("memory must be at least 1 byte".into());
                    }
                    opts.memory = n;
                }
                // The *scheduling* budget, deliberately not `--memory`: the pool charge
                // decides only how many blocks are in flight, so this cannot change an
                // archive byte (`Options::pool_memory`, `writer::pool_budget`).
                "--pool-memory" => {
                    let v = take_value(args, &mut i, "--pool-memory")?;
                    let n = parse_size(&v).ok_or("bad pool memory size")?;
                    if n == 0 {
                        return Err("pool memory must be at least 1 byte".into());
                    }
                    opts.pool_memory = Some(n);
                }
                "--no-dedupe" => opts.dedupe = false,
                "--progress" => choose_progress(&mut progress_choice, true)?,
                "--no-progress" => choose_progress(&mut progress_choice, false)?,
                // Each of these pairs is one setting; accepting both silently meant
                // the later flag won and the caller could not tell which archive it got.
                "--dedupe-chunks" => {
                    if opts.no_dedupe_chunks {
                        return Err(
                            "--dedupe-chunks and --no-dedupe-chunks are mutually exclusive".into(),
                        );
                    }
                    opts.dedupe_chunks = true;
                }
                "--huff" => opts.huff = true,
                "--wide" => opts.wide = true,
                "--rans" => opts.rans = true,
                "--depth" => {
                    let v = take_value(args, &mut i, "--depth")?;
                    let n: u32 = v.parse().map_err(|_| "depth must be 1..4096".to_string())?;
                    if !(1..=4096).contains(&n) {
                        return Err("depth must be 1..4096".into());
                    }
                    opts.depth = Some(n);
                }
                "--hash-bits" => {
                    let v = take_value(args, &mut i, "--hash-bits")?;
                    let n: u32 = v
                        .parse()
                        .map_err(|_| "hash bits must be 12..24".to_string())?;
                    if !(12..=24).contains(&n) {
                        return Err("hash bits must be 12..24".into());
                    }
                    opts.hash_bits = Some(n);
                }
                "--no-dedupe-chunks" => {
                    if opts.dedupe_chunks {
                        return Err(
                            "--dedupe-chunks and --no-dedupe-chunks are mutually exclusive".into(),
                        );
                    }
                    opts.no_dedupe_chunks = true;
                }
                // `--recovery N` writes one XOR parity record per N blocks, so a
                // single damaged block per group can be rebuilt by `catzip repair`.
                "--meta-copy" => {
                    opts.meta_copy = true;
                }
                "--group-by-type" => {
                    opts.group_by_type = true;
                }
                "--words" => {
                    if opts.no_words {
                        return Err("--words and --no-words are mutually exclusive".into());
                    }
                    opts.words = true;
                }
                "--no-words" => {
                    if opts.words {
                        return Err("--words and --no-words are mutually exclusive".into());
                    }
                    opts.no_words = true;
                }
                "--recovery" => {
                    let v = take_value(args, &mut i, "--recovery")?;
                    let n: u32 = v.parse().map_err(|_| "recovery must be a number")?;
                    if n < 2 {
                        return Err("recovery must be at least 2 blocks per group".into());
                    }
                    opts.recovery = Some(n);
                }
                // A lone dash is the archive destination, not an option: it means
                // write the archive to stdout.
                "-" if archive.is_none() => archive = Some(PathBuf::from("-")),
                _ if a.starts_with('-') => return Err(format!("unknown option {a}")),
                _ => {
                    if archive.is_none() {
                        archive = Some(PathBuf::from(a));
                    } else {
                        inputs.push(PathBuf::from(a));
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = r {
            return fail(1, e);
        }
        i += 1;
    }
    let archive = match archive {
        Some(a) => a,
        None => return fail(1, "compress needs an ARCHIVE path"),
    };
    if inputs.is_empty() {
        return fail(1, "compress needs at least one input path");
    }
    // `catzip compress - PATH` writes the archive to stdout, for a pipe. The status
    // line goes to stderr in that case, so the stream stays clean.
    let streamed = archive.as_os_str() == "-";
    if streamed && opts.dedupe_chunks {
        // A stream cannot seek back to write the map, so the writer declines it there.
        eprintln!("note: --dedupe-chunks needs a seekable archive; ignored for stdout");
    }
    let live = progress_wanted(progress_choice).then(|| LiveProgress::start("Compressing"));
    if let Some(live) = &live {
        opts.progress = live.callback();
    }
    let result = if streamed {
        let out = std::io::stdout().lock();
        let mut w = std::io::BufWriter::with_capacity(1 << 20, out);
        let r = archive::create_stream(&mut w, &inputs, &opts);
        match r {
            // The final flush is a write like any other: an archive under the 1 MiB
            // buffer reaches the pipe here, so a broken pipe or a full disk lands on
            // this line. It used to be `let _ = w.flush()`, which reported exit 0
            // with an empty (or truncated) stream on the other end.
            Ok(s) => match w.flush() {
                Ok(()) => Ok(s),
                Err(e) => Err(Error::io(format!("write stdout: {e}"), &e)),
            },
            Err(e) => Err(e),
        }
    } else {
        archive::create(&archive, &inputs, &opts)
    };
    let succeeded = result.is_ok();
    if let Some(live) = live {
        live.finish(succeeded);
    }
    match result {
        Ok(s) => {
            let ratio = if s.archive_bytes > 0 {
                s.input_bytes as f64 / s.archive_bytes as f64
            } else {
                0.0
            };
            let mut text = format!(
                "{} entries ({} files, {} dirs), {} blocks, {:.2} MB -> {:.2} MB ({:.3}:1) in {:.2}s ({:.1} MB/s)\n",
                s.entries,
                s.files,
                s.dirs,
                s.blocks,
                s.input_bytes as f64 / 1e6,
                s.archive_bytes as f64 / 1e6,
                ratio,
                s.pack_seconds,
                s.input_bytes as f64 / 1e6 / s.pack_seconds.max(1e-9)
            );
            // Which lane the run actually took. Nothing in the summary said so, and
            // the profile is chosen three ways (a default, `-l`, `--profile`): a pack
            // that came out larger than last week's is usually a different lane.
            let origin = match (asked_level, profile_set) {
                (Some(n), true) => format!("-l {n}, with --profile overriding its lane"),
                (Some(n), false) => format!("-l {n}"),
                (None, true) => "--profile".to_string(),
                (None, false) => "default".to_string(),
            };
            text.push_str(&format!("  profile: {} ({origin})\n", opts.profile.name()));
            if s.dedup_saved_bytes > 0 {
                text.push_str(&format!(
                    "  dedupe: {} bytes of exact duplicates reused\n",
                    s.dedup_saved_bytes
                ));
            }
            text.push_str(&format!(
                "  blocks by codec: store {}, fast {}, lz {}, cm {}, pq {}\n",
                s.per_codec[0], s.per_codec[1], s.per_codec[2], s.per_codec[3], s.per_codec[4]
            ));
            // KiB below a mebibyte, because the `fast` lane plans 512 KiB blocks and a
            // `{} MiB` divisor printed that as "block size: 0 MiB at most".
            let bs = s.block_size;
            if bs < (1 << 20) {
                text.push_str(&format!("  block size: {} KiB at most\n", bs >> 10));
            } else {
                text.push_str(&format!("  block size: {} MiB at most\n", bs >> 20));
            }
            // A stage the writer declined is part of the result: chunk dedupe is on by
            // default at `balanced` and quietly does nothing when the input does not
            // fit the memory budget, which used to be visible only in writer.rs.
            for (stage, why) in &s.declined {
                text.push_str(&format!("  declined: {stage} - {why}\n"));
            }
            if streamed {
                // The archive owns stdout; the status line goes to stderr so the
                // stream stays clean.
                let _ = std::io::stderr().write_all(text.as_bytes());
                ExitCode::SUCCESS
            } else {
                match write_out(&text) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => fail_err(&e),
                }
            }
        }
        Err(e) => fail_err(&e),
    }
}

fn cmd_extract(args: &[String]) -> ExitCode {
    let mut archive: Option<PathBuf> = None;
    let mut selectors: Vec<String> = Vec::new();
    let mut outdir = PathBuf::from(".");
    let mut dir_given = false;
    let mut threads = catformat::archive::default_threads();
    let mut to_stdout: Option<String> = None;
    let mut verify_only = false;
    let mut decode_memory: Option<u64> = None;
    let mut paths_only = false;
    let mut progress_choice: Option<bool> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        let r: Result<(), String> = (|| {
            if paths_only {
                if archive.is_none() {
                    archive = Some(PathBuf::from(a.as_str()));
                } else {
                    selectors.push(a.clone());
                }
                return Ok(());
            }
            match a.as_str() {
                "--" => paths_only = true,
                "-C" | "--directory" => {
                    outdir = PathBuf::from(take_value(args, &mut i, "-C")?);
                    dir_given = true;
                }
                "-T" | "--threads" => {
                    threads = take_value(args, &mut i, "-T")?
                        .parse()
                        .map_err(|_| "threads must be a number")?;
                    // `compress -T 0` has always been refused; extract accepted it
                    // and then ran on the default pool anyway.
                    if threads == 0 {
                        return Err("threads must be at least 1".into());
                    }
                }
                "--stdout" => to_stdout = Some(take_value(args, &mut i, "--stdout")?),
                "--verify-only" => verify_only = true,
                "--progress" => choose_progress(&mut progress_choice, true)?,
                "--no-progress" => choose_progress(&mut progress_choice, false)?,
                "--memory" => {
                    let v = take_value(args, &mut i, "--memory")?;
                    let n = parse_size(&v).ok_or("bad memory size")?;
                    if n == 0 {
                        return Err("memory must be at least 1 byte".into());
                    }
                    decode_memory = Some(n);
                }
                _ if a.starts_with('-') => {
                    return Err(format!(
                        "unknown option {a}

try `catzip --help`"
                    ))
                }
                _ => {
                    if archive.is_none() {
                        archive = Some(PathBuf::from(a));
                    } else {
                        selectors.push(a.clone());
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = r {
            return fail(1, e);
        }
        i += 1;
    }
    let archive = match archive {
        Some(a) => a,
        None => return fail(1, "extract needs an ARCHIVE path"),
    };
    let t0 = Instant::now();
    let mut ar = match Archive::open(&archive) {
        Ok(a) => a,
        Err(e) => return fail_err(&e),
    };
    if let Some(bytes) = decode_memory {
        ar.set_decode_budget(bytes);
    }
    // `--stdout MEMBER` writes exactly one member to standard output. A destination
    // directory, `--verify-only` and extra selectors all contradict that, and taking
    // them silently means the run the user asked for is not the run that happened.
    if to_stdout.is_some() {
        if dir_given {
            return fail(1, "--stdout writes to standard output; drop -C/--directory");
        }
        if verify_only {
            return fail(1, "--stdout and --verify-only are mutually exclusive");
        }
        if !selectors.is_empty() {
            return fail(
                1,
                format!(
                    "--stdout names the member itself; drop the extra selector {:?}",
                    selectors[0]
                ),
            );
        }
    }
    // A selector that matches no member extracts nothing, and used to exit 0 with
    // "0 entries", so a script could not tell a bad path from an empty selection.
    if to_stdout.is_none() && !selectors.is_empty() {
        let unmatched: Vec<&str> = selectors
            .iter()
            .filter(|s| ar.select(std::slice::from_ref(*s)).is_empty())
            .map(String::as_str)
            .collect();
        if !unmatched.is_empty() {
            return fail(1, format!("no such member: {}", unmatched.join(", ")));
        }
    }
    if let Some(member) = to_stdout {
        let mut out = std::io::stdout().lock();
        return match ar.extract_to(&member, &mut out) {
            Ok(n) => {
                eprintln!("{n} bytes to stdout in {:.2}s", t0.elapsed().as_secs_f64());
                ExitCode::SUCCESS
            }
            Err(e) => fail_err(&e),
        };
    }
    let label = if verify_only {
        "Verifying"
    } else {
        "Extracting"
    };
    let live = progress_wanted(progress_choice).then(|| LiveProgress::start(label));
    let callback = live
        .as_ref()
        .map(LiveProgress::callback)
        .unwrap_or_default();
    let result = ar.extract_with_progress(&outdir, &selectors, threads, verify_only, callback);
    let succeeded = result.is_ok();
    if let Some(live) = live {
        live.finish(succeeded);
    }
    match result {
        Ok(r) => {
            let line = format!(
                "{} entries ({} files, {} dirs, {} symlinks), {:.2} MB, {} blocks, {:.2}s ({:.1} MB/s){}
",
                r.entries,
                r.files,
                r.dirs,
                r.symlinks,
                r.bytes as f64 / 1e6,
                r.blocks_decoded,
                r.seconds,
                r.bytes as f64 / 1e6 / r.seconds.max(1e-9),
                if verify_only { ", verified" } else { "" }
            );
            match write_out(&line) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail_err(&e),
            }
        }
        Err(e) => fail_err(&e),
    }
}

fn cmd_list(args: &[String]) -> ExitCode {
    let (archive, flags) = match parse_single(args, "list", &["--long", "-l"]) {
        Ok(v) => v,
        Err(e) => return fail(1, e),
    };
    let long = !flags.is_empty();
    let ar = match Archive::open(&archive) {
        Ok(a) => a,
        Err(e) => return fail_err(&e),
    };
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    if let Err(e) = list_into(&mut out, &ar, long) {
        return fail_err(&e);
    }
    ExitCode::SUCCESS
}

/// The listing, written through a `Write` so a failed write (a reader that walked
/// away, a full disk) comes back as an I/O error and exit 1 instead of the panic
/// `println!` raises, which exited 101.
fn list_into(w: &mut impl Write, ar: &Archive, long: bool) -> Result<(), Error> {
    // A 1.9 archive proves content per block, so there is no per-member digest to print:
    // a column of zeroes would read as "the digest is zero" rather than "not carried".
    let member_digests = !ar.block_digests();
    for e in ar.entries() {
        let digest = if member_digests {
            format!("{}", e.digest)
        } else {
            String::from("-")
        };
        let r = if long {
            writeln!(
                w,
                "{:>12}  {}  {:<7} {}",
                e.size,
                digest,
                e.kind.as_str(),
                e.path
            )
        } else {
            writeln!(w, "{}", e.path)
        };
        r.map_err(|e| Error::io(format!("write stdout: {e}"), &e))?;
    }
    w.flush()
        .map_err(|e| Error::io(format!("write stdout: {e}"), &e))
}

/// Write a command's stdout text; `code` is the exit code when the write lands.
fn finish(text: String, code: u8) -> ExitCode {
    match write_out(&text) {
        Ok(()) => ExitCode::from(code),
        Err(e) => fail_err(&e),
    }
}

fn cmd_test(args: &[String]) -> ExitCode {
    // Options are parsed, not searched for: `catzip test a.catzip --bogus` used to pass as
    // a successful run, and `catzip test a.catzip b.catzip` tested only the first archive.
    let (archive, flags) = match parse_single(
        args,
        "test",
        &["--fast", "-f", "--progress", "--no-progress"],
    ) {
        Ok(v) => v,
        Err(e) => return fail(1, e),
    };
    let fast = flags.contains(&0) || flags.contains(&1);
    let mut progress_choice: Option<bool> = None;
    if flags.contains(&2) {
        if let Err(e) = choose_progress(&mut progress_choice, true) {
            return fail(1, e);
        }
    }
    if flags.contains(&3) {
        if let Err(e) = choose_progress(&mut progress_choice, false) {
            return fail(1, e);
        }
    }
    let t0 = Instant::now();
    let ar = match Archive::open(&archive) {
        Ok(a) => a,
        Err(e) => return fail_err(&e),
    };
    let threads = catformat::archive::default_threads();
    let live = progress_wanted(progress_choice).then(|| LiveProgress::start("Testing"));
    let callback = live
        .as_ref()
        .map(LiveProgress::callback)
        .unwrap_or_default();
    // `--fast` hashes the stored payloads instead of decoding them. It catches every
    // transportation or storage fault, because those are what the stored digest
    // covers, and it runs at disk speed instead of codec speed.
    let text = if fast {
        match ar.verify_stored_with_progress(threads, callback) {
            Ok(r) => {
                if let Some(live) = live {
                    live.finish(true);
                }
                format!(
                    "ok: {} blocks, {:.2} MB of stored payload verified in {:.2}s (storage only, not decoded)\n",
                    r.blocks,
                    r.payload_bytes as f64 / 1e6,
                    r.seconds
                )
            }
            Err(e) => {
                if let Some(live) = live {
                    live.finish(false);
                }
                return fail_err(&e);
            }
        }
    } else {
        match ar.extract_with_progress(std::path::Path::new("."), &[], threads, true, callback) {
            Ok(r) => {
                if let Some(live) = live {
                    live.finish(true);
                }
                format!(
                    "ok: {} entries, {} blocks, {:.2} MB verified in {:.2}s\n",
                    r.entries,
                    r.blocks_decoded,
                    r.bytes as f64 / 1e6,
                    t0.elapsed().as_secs_f64()
                )
            }
            Err(e) => {
                if let Some(live) = live {
                    live.finish(false);
                }
                return fail_err(&e);
            }
        }
    };
    finish(text, 0)
}

fn cmd_repair(args: &[String]) -> ExitCode {
    let mut archive: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut paths_only = false;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if !paths_only && (a == "-o" || a == "--output") {
            match take_value(args, &mut i, "-o") {
                Ok(v) => out = Some(PathBuf::from(v)),
                Err(e) => return fail(1, e),
            }
        } else if !paths_only && a == "--" {
            paths_only = true;
        } else if !paths_only && a.starts_with('-') && a != "-" {
            return fail(1, format!("unknown option {a}\n\ntry `catzip --help`"));
        } else if archive.is_none() {
            archive = Some(PathBuf::from(a));
        } else {
            return fail(1, "repair takes one ARCHIVE path");
        }
        i += 1;
    }
    let archive = match archive {
        Some(a) => a,
        None => return fail(1, "repair needs an ARCHIVE path"),
    };
    let ar = match Archive::open(&archive) {
        Ok(a) => a,
        Err(e) => return fail_err(&e),
    };
    let mut text = String::new();
    let groups = match ar.recovery_map() {
        Ok(g) => g,
        Err(e) => return fail_err(&e),
    };
    if groups.is_empty() {
        // Most likely the archive was built without `--recovery`.
        text.push_str("no recovery record in this archive\n");
    } else {
        let blocks: u32 = groups.iter().map(|g| g.count).sum();
        let parity: u64 = groups.iter().map(|g| g.parity.len() as u64).sum();
        text.push_str(&format!(
            "{} recovery groups covering {} blocks, {} KiB of parity\n",
            groups.len(),
            blocks,
            parity / 1024
        ));
    }
    // Health first: a sound archive needs no repair, so nothing is copied.
    let damaged = match ar.check_blocks() {
        Ok(d) => d,
        Err(e) => return fail_err(&e),
    };
    let out = match out {
        Some(o) => o,
        None => {
            if damaged.is_empty() {
                text.push_str("all blocks intact; nothing to repair\n");
                return finish(text, 0);
            }
            text.push_str(&format!(
                "damaged blocks: {damaged:?} (pass -o OUT to rebuild)\n"
            ));
            return finish(text, 1);
        }
    };
    match ar.repair(&out) {
        Ok(r) => {
            if r.damaged.is_empty() {
                text.push_str("all blocks intact; nothing written\n");
                return finish(text, 0);
            }
            if r.fixed.is_empty() {
                text.push_str(&format!(
                    "damaged {}, rebuilt 0, unfixable {} in {:.2}s; nothing written\n",
                    r.damaged.len(),
                    r.unfixable.len(),
                    r.seconds
                ));
            } else {
                text.push_str(&format!(
                    "damaged {}, rebuilt {}, unfixable {} in {:.2}s -> {}\n",
                    r.damaged.len(),
                    r.fixed.len(),
                    r.unfixable.len(),
                    r.seconds,
                    out.display()
                ));
            }
            if !r.fixed.is_empty() && r.verified {
                text.push_str(
                    "verified: every stored payload in the repaired archive matches its digest\n",
                );
            }
            if !r.unfixable.is_empty() {
                text.push_str(&format!("unfixable: {:?}\n", r.unfixable));
                return finish(text, 1);
            }
            finish(text, 0)
        }
        Err(e) => fail_err(&e),
    }
}

fn cmd_info(args: &[String]) -> ExitCode {
    let (archive, _) = match parse_single(args, "info", &[]) {
        Ok(v) => v,
        Err(e) => return fail(1, e),
    };
    let ar = match Archive::open(&archive) {
        Ok(a) => a,
        Err(e) => return fail_err(&e),
    };
    finish(info_text(&ar, &archive), 0)
}

fn info_text(ar: &Archive, archive: &std::path::Path) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let (maj, min) = ar.version();
    let f = ar.footer();
    let _ = writeln!(s, "archive   {}", archive.display());
    let _ = writeln!(s, "format    {maj}.{min}");
    // Every bit `format::features` defines gets a name here. This used to name only
    // history and cdc, so every archive this build writes printed a `features` line
    // with nothing after it (SPARSE_DIGESTS is always set).
    let feats = ar.features();
    let known: [(u32, &str); 15] = [
        (catformat::archive::format::features::CDC, "cdc"),
        (catformat::archive::format::features::HISTORY, "history"),
        (catformat::archive::format::features::PQ, "pq"),
        (
            catformat::archive::format::features::EXOTIC_PATHS,
            "exotic-paths",
        ),
        (
            catformat::archive::format::features::SPARSE_DIGESTS,
            "sparse-digests",
        ),
        (
            catformat::archive::format::features::FAST_SPLIT_CODED,
            "fast-split-coded",
        ),
        (
            catformat::archive::format::features::BLOCK_DIGESTS,
            "block-digests",
        ),
        (catformat::archive::format::features::FAST_LZ4, "fast-lz4"),
        (catformat::archive::format::features::BCJ2, "bcj2"),
        (catformat::archive::format::features::BCJ3, "bcj3"),
        (
            catformat::archive::format::features::DEDUP_BY_INDEX,
            "dedup-by-index",
        ),
        (
            catformat::archive::format::features::LEAN_BLOCKS,
            "lean-blocks",
        ),
        (
            catformat::archive::format::features::SPAN_CONTINUATION,
            "span-continuation",
        ),
        // The capability bits a *filter* is declared under. They were missing from this
        // list, so `info` on an archive that carries one printed a feature word that did not
        // mention the id the block actually uses - the one thing this line is read for.
        (catformat::archive::format::features::DEFLATE, "deflate"),
        (catformat::archive::format::features::TEXT, "text"),
    ];
    let mut names: Vec<String> = known
        .iter()
        .filter(|(bit, _)| feats & bit != 0)
        .map(|(_, name)| (*name).to_string())
        .collect();
    let unknown = feats & !catformat::archive::format::features::KNOWN;
    if unknown != 0 {
        names.push(format!("unknown(0x{unknown:x})"));
    }
    if feats != 0 || !names.is_empty() {
        if names.is_empty() {
            names.push(String::from("none"));
        }
        let _ = writeln!(s, "features  {}", names.join(","));
    }
    let _ = writeln!(s, "entries   {}", f.entry_count);
    let _ = writeln!(s, "blocks    {}", f.block_count);
    let _ = writeln!(
        s,
        "layout    meta {}..{}, index {}..{}, total {}",
        f.meta_off,
        f.meta_off + f.meta_len,
        f.index_off,
        f.index_off + f.index_len,
        f.total_len
    );
    let mut per_codec = [0usize; 5];
    // One slot per named filter the line below prints, plus `replay` (id 11) at 10: an id
    // with no slot would fall into an existing bucket and be reported as a filter the archive
    // does not carry.
    let mut per_filter = [0usize; 11];
    let mut raw = 0u64;
    let mut stored = 0u64;
    for b in ar.index().blocks.iter() {
        if let Some(slot) = per_codec.get_mut(b.codec as usize) {
            *slot += 1;
        }
        // Bucket by name: 2 RECORDS, 3/4 the fixed deltas, 5 UP, 6 DELTA_PREV,
        // 7 COLUMN.
        per_filter[match b.filter {
            0 | 1 | 2 | 7 => b.filter as usize,
            6 => 4,
            // 9 (`BCJ2`) is a branch converter, not a delta: counting it in the `delta`
            // bucket (where an id that was simply unknown used to land) would report an
            // x86-64 block as a delta one, which is the one thing this line is read for.
            9 => 5,
            // 10 (`BCJ3`) is the same converter one class wider and is counted on its
            // own: a reader that asks "did this archive take the `0F` class" must not be
            // answered with id 9's count.
            10 => 8,
            // 12 (`TEXT`) is not a delta and must not be reported as one: it is the
            // reversible text transform, and a reader asking this line what a block carries
            // has to get the right name or the line is worse than absent.
            12 => 9,
            // 11 (`REPLAY`) is the container replay, counted on its own for the same reason:
            // it is not a delta, and a reader asking what a media block carries has to get
            // the answer rather than `delta`'s.
            11 => 10,
            _ => 3,
        }] += 1;
        raw += b.raw_len as u64;
        stored += b.stored_len as u64;
    }
    let _ = writeln!(
        s,
        "payload   {:.2} MB raw -> {:.2} MB stored; blocks: store {}, fast {}, lz {}, cm {}, pq {}",
        raw as f64 / 1e6,
        stored as f64 / 1e6,
        per_codec[0],
        per_codec[1],
        per_codec[2],
        per_codec[3],
        per_codec[4]
    );
    let mut kinds = [0usize; 3];
    for e in ar.entries() {
        kinds[e.kind.index()] += 1;
    }
    let _ = writeln!(
        s,
        "filters   none {}, bcj {}, records {}, delta {}, prev {}, column {}, bcj2 {}, bcj3 {}, text {}, replay {}",
        per_filter[0],
        per_filter[1],
        per_filter[2],
        per_filter[3],
        per_filter[4],
        per_filter[7],
        per_filter[5],
        per_filter[8],
        per_filter[9],
        per_filter[10]
    );
    let _ = writeln!(
        s,
        "members   {} files, {} dirs, {} symlinks",
        kinds[EntryKind::File.index()],
        kinds[EntryKind::Dir.index()],
        kinds[EntryKind::Symlink.index()]
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_command_help_is_sliced_out_of_the_whole_help() {
        let all = usage_full();
        for cmd in ["compress", "extract", "test", "repair", "list", "info"] {
            let one = help_for(cmd);
            assert!(one.starts_with("catzip "), "{cmd}'s help has the banner");
            assert!(one.contains("USAGE"), "{cmd}'s help has the synopsis");
            assert!(
                one.contains("EXIT STATUS"),
                "{cmd}'s help carries the exit table"
            );
            // Every line of a command's help is a line of the whole help: the text
            // exists once, so the two cannot describe different flags.
            for line in one.lines().filter(|l| !l.trim().is_empty()) {
                assert!(
                    all.lines().any(|a| a == line),
                    "{cmd}'s help has a line the whole help does not: {line:?}"
                );
            }
        }
        // The block that matters is in its command's help, and a block that does not
        // apply is not. The synopsis lists every command, so the probe has to be text
        // only one option block carries.
        assert!(help_for("compress").contains("--dedupe-chunks"));
        assert!(!help_for("compress").contains("decode and verify, write nothing"));
        assert!(!help_for("compress").contains("hash the stored payloads"));
        assert!(help_for("extract").contains("decode and verify, write nothing"));
        assert!(help_for("test").contains("hash the stored payloads"));
        assert!(help_for("repair").contains("One damaged shard per group"));
        assert!(!help_for("list").contains("OPTIONS (compress)"));
    }

    #[test]
    fn the_synopsis_names_every_command_and_the_version_flag() {
        for cmd in [
            "compress",
            "extract",
            "list",
            "test",
            "info",
            "repair",
            "--version",
            "--help",
        ] {
            assert!(USAGE_BODY.contains(cmd), "the synopsis is missing {cmd}");
        }
        // `--` is the escape for a path that starts with a dash; every command has it.
        assert!(USAGE_BODY.contains("catzip compress out.catzip -- -notes.txt"));
    }

    #[test]
    fn a_mistyped_command_gets_the_nearest_one() {
        assert_eq!(suggest("extrct"), Some("extract"));
        assert_eq!(suggest("comress"), Some("compress"));
        assert_eq!(suggest("lst"), Some("list"));
        assert_eq!(suggest("--nonsense"), None);
        assert_eq!(suggest("frobnicate"), None);
        // A name that exists is not a typo of another one.
        assert_eq!(suggest("list"), None);
        assert_eq!(suggest("info"), None);
    }

    #[test]
    fn the_command_of_an_invocation_is_what_help_answers_for() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(command_of(&args(&["extract", "a.catzip"])), Some("extract"));
        assert_eq!(command_of(&args(&["x", "a.catzip"])), Some("extract"));
        assert_eq!(command_of(&args(&["--help"])), None);
        assert_eq!(command_of(&args(&["--version"])), None);
        // After `--` there are only paths, so nothing there names a command.
        assert_eq!(command_of(&args(&["--", "list"])), None);
    }
}

#[cfg(test)]
mod level_tests {
    use super::*;

    #[test]
    fn the_top_of_the_level_scale_is_the_ratio_extreme() {
        // 9 used to land on `max`: the highest number on the scale produced a bigger
        // archive than the profile above it (2,143 against 2,139 bytes on 16 KiB of
        // prose in a regression test, and 453,759 against 451,953 on 2 MB of enwik8).
        assert_eq!(level_target(9), (Profile::Ultra, None));
        // 8 keeps `max` and its 8 MiB geometry.
        assert_eq!(level_target(8), (Profile::Max, Some(8)));
        assert_eq!(level_target(7), (Profile::Balanced, Some(7)));
        assert_eq!(level_target(4), (Profile::Balanced, Some(4)));
        assert_eq!(level_target(3), (Profile::Fast, Some(3)));
        assert_eq!(level_target(0), (Profile::Fast, Some(0)));
        // Every level but 9 still pins a geometry, which is the documented meaning:
        // `None` is what leaves `ultra`'s automatic passes on, and it is why 9 is the
        // smallest one.
        for n in 0..9 {
            assert!(
                level_target(n).1.is_some(),
                "level {n} must pin its geometry"
            );
        }
    }
}
