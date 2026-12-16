pub use crate::session::{Network, Session, SocksAddr, Type};
use std::{io, sync::RwLock};
pub type Protect = extern "C" fn(i32) -> bool;
static PROTECT: RwLock<Option<Protect>> = RwLock::new(None);
pub static TUN_READY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
pub fn set_protect(callback: Option<Protect>) {
    *PROTECT.write().expect("protect lock poisoned") = callback;
}
pub fn apply_socket_mark(
    mark: Option<crate::app::net::SocketMark>,
    socket: &socket2::Socket,
) -> io::Result<()> {
    match mark {
        Some(mark) => mark.apply_to(socket),
        None => Ok(()),
    }
}
pub fn protect(socket: &socket2::Socket) -> io::Result<()> {
    #[cfg(target_os = "android")]
    {
        use std::os::fd::AsRawFd;
        let callback = *PROTECT
            .read()
            .map_err(|_| io::Error::other("protect lock poisoned"))?;
        let callback = callback.ok_or_else(|| {
            io::Error::other("Android socket protector is missing")
        })?;
        if !callback(socket.as_raw_fd()) {
            return Err(io::Error::other("Android socket protection failed"));
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = socket;
    Ok(())
}
