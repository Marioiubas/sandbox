//! A directory of a tree somebody else may be changing (ADR-092). Every step
//! is taken from the descriptor of the directory it is in and follows no
//! symlink, so a name swapped for a link meanwhile leads nowhere: neither a
//! permission nor a name outside the tree is ever changed.

use super::locks::{self, Entry, Locks};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io::{Error, Result};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::ptr::NonNull;
use std::time::{Duration, SystemTime};

const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
/// Open an entry of any kind for its dates only.
#[cfg(target_os = "linux")]
const LOOK_FLAGS: i32 = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
#[cfg(not(target_os = "linux"))]
const LOOK_FLAGS: i32 = libc::O_RDONLY | libc::O_SYMLINK | libc::O_NONBLOCK | libc::O_CLOEXEC;

pub(super) struct Dir {
    name: OsString,
    list: NonNull<libc::DIR>,
    /// The mode it had, to be put back.
    mode: Option<libc::mode_t>,
    /// The flags and the access list it had, likewise.
    locks: Option<Locks>,
}

fn c(name: &OsStr) -> Result<CString> {
    CString::new(name.as_bytes()).map_err(Error::other)
}

fn cvt(r: i32) -> Result<i32> {
    if r < 0 { Err(Error::last_os_error()) } else { Ok(r) }
}

fn open_at(at: RawFd, name: &CStr, flags: i32) -> Result<OwnedFd> {
    // SAFETY: a NUL-terminated name; the new descriptor is owned here.
    unsafe { cvt(libc::openat(at, name.as_ptr(), flags)).map(|fd| OwnedFd::from_raw_fd(fd)) }
}

fn stat_at(at: RawFd, name: &CStr) -> Result<libc::stat> {
    // SAFETY: stat is plain data, filled in by the call when it succeeds.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        cvt(libc::fstatat(at, name.as_ptr(), &raw mut st, libc::AT_SYMLINK_NOFOLLOW))?;
        Ok(st)
    }
}

fn stat_fd(fd: RawFd) -> Result<libc::stat> {
    // SAFETY: as above.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        cvt(libc::fstat(fd, &raw mut st))?;
        Ok(st)
    }
}

impl Dir {
    pub(super) fn root(p: &Path) -> Result<Self> {
        Self::open(libc::AT_FDCWD, p.as_os_str())
    }

    pub(super) fn enter(&self, name: &OsStr) -> Result<Self> {
        Self::open(self.fd(), name)
    }

    /// Whoever made it so that its owner cannot read it does not keep us out.
    fn open(at: RawFd, name: &OsStr) -> Result<Self> {
        let n = c(name)?;
        let (mut had, mut locks) = (None, None);
        let fd = match open_at(at, &n, DIR_FLAGS) {
            Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
                locks = locks::undo(Entry::In(at, &n));
                let st = stat_at(at, &n)?;
                let wider = (st.st_mode & 0o7777) | 0o700;
                if st.st_mode & libc::S_IFMT != libc::S_IFDIR || (wider == st.st_mode & 0o7777 && locks.is_none()) {
                    return Err(e);
                }
                if wider != st.st_mode & 0o7777 {
                    // SAFETY: a NUL-terminated name.
                    cvt(unsafe { libc::fchmodat(at, n.as_ptr(), wider, libc::AT_SYMLINK_NOFOLLOW) })?;
                }
                had = Some(st);
                open_at(at, &n, DIR_FLAGS)?
            }
            r => r?,
        };
        let st = stat_fd(fd.as_raw_fd())?;
        // The one that was opened up, and not another put in its place.
        let same = had.filter(|h| (h.st_dev, h.st_ino) == (st.st_dev, st.st_ino));
        let (mode, locks) = (same.map(|h| h.st_mode & 0o7777), locks.filter(|_| same.is_some()));
        // SAFETY: the stream takes the descriptor over if it succeeds.
        let list = NonNull::new(unsafe { libc::fdopendir(fd.as_raw_fd()) }).ok_or_else(Error::last_os_error)?;
        let _ = fd.into_raw_fd();
        let mut d = Dir { name: name.to_owned(), list, mode, locks };
        // One may be able to list it and yet not to enter what is in it.
        if stat_at(d.fd(), c".").is_err() {
            d.open_up();
        }
        Ok(d)
    }

    fn fd(&self) -> RawFd {
        // SAFETY: an open stream has a descriptor.
        unsafe { libc::dirfd(self.list.as_ptr()) }
    }

    pub(super) fn name(&self) -> &OsStr {
        &self.name
    }

    /// Let its owner change it, until it is dropped. False if that would
    /// change nothing or may not be done.
    pub(super) fn open_up(&mut self) -> bool {
        let undone = locks::undo(Entry::Open(self.fd()));
        let locked = undone.is_some();
        self.locks = self.locks.take().or(undone);
        let Ok(st) = stat_fd(self.fd()) else { return locked };
        let mode = st.st_mode & 0o7777;
        // SAFETY: our own descriptor.
        if mode & 0o700 == 0o700 || unsafe { libc::fchmod(self.fd(), mode | 0o700) } < 0 {
            return locked;
        }
        self.mode.get_or_insert(mode);
        true
    }

    /// The next entry, and whether it is a directory.
    pub(super) fn next(&mut self) -> Option<(OsString, bool)> {
        loop {
            // SAFETY: the stream is ours alone; the entry is read before the
            // next call.
            let (name, kind) = unsafe {
                let e = libc::readdir(self.list.as_ptr());
                if e.is_null() {
                    return None;
                }
                (CStr::from_ptr((*e).d_name.as_ptr()).to_bytes().to_vec(), (*e).d_type)
            };
            if name == b"." || name == b".." {
                continue;
            }
            let name = OsString::from_vec(name);
            let is_dir = match kind {
                libc::DT_UNKNOWN => c(&name)
                    .and_then(|n| stat_at(self.fd(), &n))
                    .is_ok_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR),
                k => k == libc::DT_DIR,
            };
            return Some((name, is_dir));
        }
    }

    pub(super) fn has(&self, name: &OsStr) -> bool {
        !c(name).and_then(|n| stat_at(self.fd(), &n)).is_err_and(|e| e.raw_os_error() == Some(libc::ENOENT))
    }

    /// When `name` was made, where the file system knows, and when it was
    /// last changed. Its owner can set the first to any time on macOS; the
    /// second is the kernel's own.
    pub(super) fn dates(&self, name: &OsStr) -> Option<(SystemTime, SystemTime)> {
        use std::os::unix::fs::MetadataExt;
        let fd = open_at(self.fd(), &c(name).ok()?, LOOK_FLAGS).ok()?;
        let m = std::fs::File::from(fd).metadata().ok()?;
        let since = Duration::new(m.ctime().try_into().ok()?, m.ctime_nsec().try_into().ok()?);
        Some((m.created().ok()?, SystemTime::UNIX_EPOCH + since))
    }

    /// Give `from` another name here, whatever its owner put in the way.
    pub(super) fn rename(&mut self, from: &OsStr, to: &OsStr) -> Result<()> {
        let (a, b) = (c(from)?, c(to)?);
        // SAFETY: two NUL-terminated names in the same directory.
        let go = |d: &Self| cvt(unsafe { libc::renameat(d.fd(), a.as_ptr(), d.fd(), b.as_ptr()) }).map(|_| ());
        let Err(e) = go(self) else { return Ok(()) };
        let opened = self.open_up();
        let its = locks::undo(Entry::In(self.fd(), &a));
        if !opened && its.is_none() {
            return Err(e);
        }
        let r = go(self);
        if let Some(l) = its {
            l.put_back(Entry::In(self.fd(), if r.is_ok() { &b } else { &a }));
        }
        r
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        // SAFETY: the stream and its descriptor are ours, and closed once.
        unsafe {
            if let Some(m) = self.mode {
                libc::fchmod(self.fd(), m);
            }
            if let Some(l) = &self.locks {
                l.put_back(Entry::Open(self.fd()));
            }
            libc::closedir(self.list.as_ptr());
        }
    }
}
