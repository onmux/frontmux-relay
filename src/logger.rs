use std::sync::atomic::{AtomicU8, Ordering};

/// Log verbosity levels (`Info` is the default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

impl LogLevel {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_lowercase().as_str() {
            "error" | "err" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" | "dbg" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            other => Err(format!(
                "Invalid log_level '{other}'. Use: error, warn, info, debug, or trace"
            )),
        }
    }

    #[allow(dead_code)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

static GLOBAL_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

pub fn set_level(level: LogLevel) {
    GLOBAL_LEVEL.store(level as u8, Ordering::Relaxed);
}

pub fn enabled(level: LogLevel) -> bool {
    GLOBAL_LEVEL.load(Ordering::Relaxed) >= (level as u8)
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {{
        if $crate::logger::enabled($crate::logger::LogLevel::Error) {
            let msg = format!($($arg)*);
            eprintln!("[ERROR] {msg}");
        }
    }};
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {{
        if $crate::logger::enabled($crate::logger::LogLevel::Warn) {
            let msg = format!($($arg)*);
            eprintln!("[WARN] {msg}");
        }
    }};
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {{
        if $crate::logger::enabled($crate::logger::LogLevel::Info) {
            eprintln!("[INFO] {}", format_args!($($arg)*));
        }
    }};
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {{
        if $crate::logger::enabled($crate::logger::LogLevel::Debug) {
            eprintln!("[DEBUG] {}", format_args!($($arg)*));
        }
    }};
}

#[macro_export]
macro_rules! log_trace {
    ($($arg:tt)*) => {{
        if $crate::logger::enabled($crate::logger::LogLevel::Trace) {
            eprintln!("[TRACE] {}", format_args!($($arg)*));
        }
    }};
}
