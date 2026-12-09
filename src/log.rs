//! What the daemon says about itself, and how much of it: five levels, `error` (what has gone
//! wrong with the daemon itself), `notice` (as well, how it started: what it was told and what it
//! makes of that, so that a few lines say what it is running as), `warn` (what the network will
//! not carry), `info` (as well, what it does: how it
//! was set up, and the devices that come and go) and `debug`, set once at startup, by the config
//! (`LogLevel=`) or the command line, each `-v` a level more and each `-q` a level less.
//!
//! Under systemd, whose journal takes a line's priority from a `<3>`-style prefix (see
//! `sd-daemon(3)`), each line has one; anywhere else it would only be noise.

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use alloc::string::String;

/// How much a line matters, the least first: a log at a level has what is at it and above it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Notice,
    Warn,
    Info,
    Debug,
}

impl Level {
    /// Every level, the least said first. That is how much is said, not how bad: `warn` is worse than
    /// `notice`, and is said after it, as it is the more that there may be.
    pub const ALL: [Level; 5] = [Level::Error, Level::Notice, Level::Warn, Level::Info, Level::Debug];

    /// The level a name is for, in any case.
    pub fn parse(name: &str) -> Option<Level> {
        Level::ALL.into_iter().find(|level| level.name().eq_ignore_ascii_case(name))
    }

    /// The level `by` steps more said, or less if it is negative, as far as there are levels.
    pub fn shifted(self, by: i8) -> Level {
        let at = (self as i16 + i16::from(by)).clamp(Level::Error as i16, Level::Debug as i16);
        Level::from_u8(at as u8)
    }

    pub fn name(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Notice => "notice",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }

    /// Its syslog priority: err, notice, warning, info, debug.
    fn priority(self) -> u8 {
        match self {
            Level::Error => 3,
            Level::Notice => 5,
            Level::Warn => 4,
            Level::Info => 6,
            Level::Debug => 7,
        }
    }

    fn from_u8(value: u8) -> Level {
        Level::ALL.into_iter().find(|level| *level as u8 == value).unwrap_or(Level::Debug)
    }
}

// Everything is said until the level is set, from the config and the command line.
static LEVEL: AtomicU8 = AtomicU8::new(Level::Debug as u8);
static PRIORITIES: AtomicBool = AtomicBool::new(false);

/// Say no more than `level` of what there is to say.
pub fn set_level(level: Level) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

pub fn level() -> Level {
    Level::from_u8(LEVEL.load(Ordering::Relaxed))
}

/// Whether a line of `level` is said.
pub fn enabled(level: Level) -> bool {
    level <= self::level()
}

/// Begin each line with its priority, as the journal reads it.
pub fn set_priorities(on: bool) {
    PRIORITIES.store(on, Ordering::Relaxed);
}

/// Whether stderr is the journal's: systemd says so in `JOURNAL_STREAM`.
#[cfg_attr(test, allow(dead_code))]
pub fn on_journal() -> bool {
    // SAFETY: a NUL-terminated name; getenv's answer is only compared with null.
    !unsafe { libc::getenv(c"JOURNAL_STREAM".as_ptr()) }.is_null()
}

/// The lines of what is said at `level`, as they are written: each with its priority, if they have
/// one, as the journal makes of each line an entry of its own.
fn lines(level: Level, text: &str, priorities: bool) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if priorities {
            out.push_str(&alloc::format!("<{}>", level.priority()));
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Say `message` at `level`, if that is said.
pub fn emit(level: Level, message: fmt::Arguments) {
    if !enabled(level) {
        return;
    }
    let text = lines(level, &alloc::format!("{message}"), PRIORITIES.load(Ordering::Relaxed));
    #[cfg(not(test))]
    crate::runtime::write_out(2, &text);
    #[cfg(test)]
    std::eprint!("{text}");
}

/// Say `message` at `level`, or, if what failed is only that the network will not carry it
/// (`down`), at warn: that is outside the daemon's control, not something gone wrong with it.
pub fn emit_failure(level: Level, down: bool, message: fmt::Arguments) {
    emit(if down { Level::Warn } else { level }, message);
}

/// Say what failed at the level that is `$level`, unless the cause (`$down`, a bool) is the network
/// not carrying it, which is said at warn.
macro_rules! failed {
    ($level:ident, $down:expr, $($arg:tt)*) => {
        $crate::log::emit_failure($crate::log::Level::$level, $down, format_args!($($arg)*))
    };
}

macro_rules! error {
    ($($arg:tt)*) => { $crate::log::emit($crate::log::Level::Error, format_args!($($arg)*)) };
}
macro_rules! notice {
    ($($arg:tt)*) => { $crate::log::emit($crate::log::Level::Notice, format_args!($($arg)*)) };
}
#[allow(unused_macros)]
macro_rules! warn {
    ($($arg:tt)*) => { $crate::log::emit($crate::log::Level::Warn, format_args!($($arg)*)) };
}
macro_rules! info {
    ($($arg:tt)*) => { $crate::log::emit($crate::log::Level::Info, format_args!($($arg)*)) };
}
macro_rules! debug {
    ($($arg:tt)*) => { $crate::log::emit($crate::log::Level::Debug, format_args!($($arg)*)) };
}

#[cfg(test)]
#[path = "../tests/unit/log.rs"]
mod tests;
