//! The end of a connection that an app has, or somebody who is reached without a server.

use std::io;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::thread;
use std::time::Duration;

use socket2::SockRef;

use crate::sys::{self, Epoll};
use crate::tcp::Handle;

pub enum Side {
    /// The kernel carries it.
    Socket(OwnedFd),
    /// It comes in packets, and we do.
    Stream(Handle),
}

impl Side {
    /// Has epoll tell what happens here, and also what is there already.
    pub fn watch(&self, epoll: &Epoll, events: u32, data: u64) -> io::Result<()> {
        match self {
            Self::Socket(socket) => epoll.change(socket, events, data),
            Self::Stream(stream) => {
                stream.watch(data);
                Ok(())
            }
        }
    }

    /// Looks at what has come in, and leaves it there. `Some(0)` is the end.
    pub fn peek(&self, room: &mut [u8]) -> io::Result<Option<usize>> {
        match self {
            Self::Socket(socket) => sys::peek(socket, room),
            Self::Stream(stream) => stream.peek(room),
        }
    }

    /// Leaves out what was [seen](Self::peek).
    pub fn skip(&self, count: usize) -> io::Result<()> {
        match self {
            Self::Socket(socket) => sys::skip(socket, count),
            Self::Stream(stream) => {
                stream.skip(count);
                Ok(())
            }
        }
    }

    /// Reads into several places. `Some(0)` is the end.
    ///
    /// # Safety
    /// The parts must be writable.
    pub unsafe fn read(&self, parts: &[libc::iovec]) -> io::Result<Option<usize>> {
        match self {
            Self::Socket(socket) => unsafe { sys::read(socket, parts) },
            Self::Stream(stream) => unsafe { stream.read(parts) },
        }
    }

    pub fn receive(&self, room: &mut [u8]) -> io::Result<Option<usize>> {
        unsafe { self.read(&[sys::room(room)]) }
    }

    /// # Safety
    /// The parts must be readable.
    pub unsafe fn send(&self, parts: &[libc::iovec]) -> io::Result<Option<usize>> {
        match self {
            Self::Socket(socket) => unsafe { sys::send(socket, parts, 0) },
            Self::Stream(stream) => unsafe { stream.send(parts) },
        }
    }

    /// How much has come in that nobody has read yet.
    pub fn available(&self) -> usize {
        match self {
            Self::Socket(socket) => sys::available(socket),
            Self::Stream(stream) => stream.available(),
        }
    }

    /// Says that nothing more comes from us.
    pub fn end(&self) {
        match self {
            Self::Socket(socket) => drop(SockRef::from(socket).shutdown(Shutdown::Write)),
            Self::Stream(stream) => stream.end(),
        }
    }

    /// Has the other end see that something was missing when this one is gone.
    pub fn cut(&self) {
        match self {
            Self::Socket(socket) => drop(SockRef::from(socket).set_linger(Some(Duration::ZERO))),
            Self::Stream(stream) => stream.cut(),
        }
    }
}

impl Drop for Side {
    fn drop(&mut self) {
        // After a mistake nobody knows whether that was everything.
        if let Self::Socket(_) = self
            && thread::panicking()
        {
            self.cut();
        }
    }
}
