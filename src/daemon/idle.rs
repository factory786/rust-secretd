use std::time::Duration;

/// Return the operating system's current screen idle time, if available.
///
/// X11 exposes this through the XScreenSaver extension. Wayland and headless
/// sessions currently return `None`; callers must treat unknown idle time as
/// "do not restrict MASTERKEY".
#[cfg(target_os = "linux")]
pub fn screen_idle() -> Option<Duration> {
    use x11rb::connection::Connection;
    use x11rb::protocol::screensaver::ConnectionExt;

    // A Wayland session may expose XWayland, but its idle counter does not
    // represent global user activity. Report unknown instead of guessing.
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var("XDG_SESSION_TYPE").is_ok_and(|kind| kind == "wayland")
    {
        return None;
    }
    let (connection, screen) = x11rb::connect(None).ok()?;
    let root = connection.setup().roots.get(screen)?.root;
    let reply = connection.screensaver_query_info(root).ok()?.reply().ok()?;
    Some(Duration::from_millis(u64::from(reply.ms_since_user_input)))
}

#[cfg(not(target_os = "linux"))]
pub fn screen_idle() -> Option<Duration> {
    None
}
