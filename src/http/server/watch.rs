//! One blocking poll per server for client disconnects. Keep the same
//! single-byte handoff as a dedicated background reader for pipelined data.
use super::{Watch, lock};
use std::{
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    sync::{Arc, Mutex},
    thread,
};

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

impl PollFd {
    fn read(socket: &impl AsRawFd) -> Self {
        Self {
            fd: socket.as_raw_fd(),
            events: 1, // POLLIN
            revents: 0,
        }
    }
}

#[cfg(target_os = "macos")]
type Count = u32;
#[cfg(target_os = "linux")]
type Count = std::ffi::c_ulong;
#[cfg(target_os = "macos")]
const DONTWAIT: i32 = 0x80;
#[cfg(target_os = "linux")]
const DONTWAIT: i32 = 0x40;
unsafe extern "C" {
    fn poll(fds: *mut PollFd, count: Count, timeout: i32) -> i32;
    fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
}

type Pending = Arc<Mutex<Vec<Watch>>>;
pub(super) struct Monitor {
    wake: UnixStream,
    pending: Pending,
    worker: Option<thread::JoinHandle<()>>,
}

impl Monitor {
    pub(super) fn start() -> io::Result<Arc<Self>> {
        let (reader, wake) = UnixStream::pair()?;
        let pending = Pending::default();
        let queue = pending.clone();
        let worker = thread::Builder::new()
            .name("http-disconnect".into())
            .spawn(move || run(reader, queue))?;
        Ok(Arc::new(Self {
            wake,
            pending,
            worker: Some(worker),
        }))
    }

    pub(super) fn add(&self, watch: Watch) {
        let mut pending = lock(&self.pending);
        // At most one wake byte outstanding. The monitor drains the queue
        // only after consuming it. A failed monitor falls back to threads.
        if pending.is_empty() && (&self.wake).write_all(&[1]).is_err() {
            drop(pending);
            watch.spawn();
        } else {
            pending.push(watch);
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.wake.shutdown(std::net::Shutdown::Write);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn run(mut reader: UnixStream, pending: Pending) {
    let mut active: Vec<Watch> = Vec::new();
    let mut fds = Vec::new();
    loop {
        fds.clear();
        fds.push(PollFd::read(&reader));
        fds.extend(active.iter().map(|watch| PollFd::read(&*watch.stream)));
        // SAFETY: the array contains exactly one entry per live socket
        // including the wake pipe. All owners remain alive during poll.
        if unsafe { poll(fds.as_mut_ptr(), fds.len() as Count, -1) } < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        for i in (0..active.len()).rev() {
            let fd = &fds[i + 1];
            if fd.revents == 0 {
                continue;
            }
            let mut byte = 0;
            // SAFETY: one writable byte and a live socket. MSG_DONTWAIT
            // handles spurious readiness without changing concurrent writes.
            let n = unsafe { recv(fd.fd, &mut byte, 1, DONTWAIT) };
            let result = if n < 0 {
                let e = io::Error::last_os_error();
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    continue;
                }
                Err(e)
            } else {
                Ok(n as usize)
            };
            active.swap_remove(i).finish(byte, result);
        }
        if fds[0].revents != 0 {
            if reader.read_exact(&mut [0]).is_err() {
                break;
            }
            active.append(&mut lock(&pending));
        }
    }
    drop(reader);
    active.append(&mut lock(&pending));
    for watch in active {
        watch.spawn();
    }
}
