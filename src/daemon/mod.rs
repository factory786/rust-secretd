pub mod idle;
pub mod server;
pub mod session;
pub mod state;

pub use server::run_server;

/// Best-effort process hardening: disable core dumps and non-dumpable memory.
/// Failures are ignored because the protections are not available everywhere.
pub fn harden_process() {
    #[cfg(target_os = "linux")]
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &limit);
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}
