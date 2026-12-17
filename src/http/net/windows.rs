//! Go net/fd_windows.go disables SYN retransmission on loopback. Without
//! this a refused connection takes ~2s, longer than the health probe.
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::os::windows::io::{FromRawSocket, RawSocket};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::Duration;

#[repr(C)]
struct PollFd {
    socket: usize,
    events: i16,
    returned: i16,
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAStartup(version: u16, data: *mut u8) -> i32;
    fn WSAGetLastError() -> i32;
    fn WSASocketW(
        family: i32,
        kind: i32,
        protocol: i32,
        info: *const u8,
        group: u32,
        flags: u32,
    ) -> usize;
    fn WSAIoctl(
        s: usize,
        code: u32,
        input: *const u8,
        size: u32,
        output: *mut u8,
        len: u32,
        used: *mut u32,
        overlapped: *mut u8,
        completion: *mut u8,
    ) -> i32;
    fn connect(s: usize, addr: *const u8, len: i32) -> i32;
    fn WSAPoll(fds: *mut PollFd, count: u32, timeout: i32) -> i32;
}

fn last_error() -> io::Error {
    // SAFETY: returns the calling thread's Winsock error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

pub(super) fn loopback(addr: &SocketAddr, timeout: Option<Duration>) -> io::Result<TcpStream> {
    // A numeric address need not have caused std to initialize Winsock.
    static START: OnceLock<i32> = OnceLock::new();
    let status = *START.get_or_init(|| {
        let mut data = [0u64; 64];
        // SAFETY: 512 aligned bytes cover WSADATA on both architectures.
        unsafe { WSAStartup(0x202, data.as_mut_ptr().cast()) }
    });
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }

    // sockaddr_in and sockaddr_in6 share the family and network-order port.
    let mut bytes = [0u8; 28];
    let (family, len): (u16, i32) = match addr {
        SocketAddr::V4(v4) => {
            bytes[4..8].copy_from_slice(&v4.ip().octets());
            (2, 16)
        }
        SocketAddr::V6(v6) => {
            bytes[8..24].copy_from_slice(&v6.ip().octets());
            bytes[24..].copy_from_slice(&v6.scope_id().to_ne_bytes());
            (23, 28)
        }
    };
    bytes[..2].copy_from_slice(&family.to_ne_bytes());
    bytes[2..4].copy_from_slice(&addr.port().to_be_bytes());
    // SAFETY: TCP socket with WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT.
    let raw = unsafe { WSASocketW(family.into(), 1, 6, null(), 0, 0x81) };
    if raw == usize::MAX {
        return Err(last_error());
    }
    // SAFETY: transfer sole ownership immediately, including on error paths.
    let socket = unsafe { TcpStream::from_raw_socket(raw as RawSocket) };
    const SIO_TCP_INITIAL_RTO: u32 = 0x98000011;
    // TCP_INITIAL_RTO_PARAMETERS: default RTT, no SYN retries, padding.
    let params = [0xff, 0xff, 0xfe, 0];
    let mut used = 0;
    // SAFETY: synchronous call with live input and byte count. As in Go,
    // older Windows may reject this optional optimization.
    unsafe {
        WSAIoctl(
            raw,
            SIO_TCP_INITIAL_RTO,
            params.as_ptr(),
            4,
            null_mut(),
            0,
            &mut used,
            null_mut(),
            null_mut(),
        );
    }
    socket.set_nonblocking(true)?;
    // SAFETY: bytes contains the family's sockaddr for the duration of connect.
    if unsafe { connect(raw, bytes.as_ptr(), len) } != 0 {
        let error = last_error();
        if error.kind() != io::ErrorKind::WouldBlock {
            return Err(error);
        }
        let mut fd = PollFd {
            socket: raw,
            events: 0x10,
            returned: 0,
        }; // POLLWRNORM
        let ms = timeout.map_or(-1, |d| {
            d.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32
        });
        // SAFETY: one live descriptor. A failed connect also wakes WSAPoll.
        match unsafe { WSAPoll(&mut fd, 1, ms) } {
            -1 => return Err(last_error()),
            0 => return Err(io::ErrorKind::TimedOut.into()),
            _ => {
                if let Some(error) = socket.take_error()? {
                    return Err(error);
                }
            }
        }
    }
    socket.set_nonblocking(false)?;
    Ok(socket)
}
