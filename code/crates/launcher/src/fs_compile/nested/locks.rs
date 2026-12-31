//! What keeps an owner from changing an entry besides its mode, on macOS:
//! the flags that make it immutable or append-only, and an access list. The
//! owner may set both without asking, so a session could with them keep its
//! repository from being renamed (ADR-093). Linux lets only root do so.

use std::ffi::CStr;
use std::os::fd::RawFd;

/// The entry: a name in a directory, or what a descriptor is open on.
#[derive(Clone, Copy)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) enum Entry<'a> {
    In(RawFd, &'a CStr),
    Open(RawFd),
}

#[cfg(not(target_os = "macos"))]
pub(super) use none::{Locks, undo};
#[cfg(target_os = "macos")]
pub(super) use of_macos::{Locks, undo};

#[cfg(not(target_os = "macos"))]
mod none {
    pub(in super::super) struct Locks;

    pub(in super::super) fn undo(_: super::Entry<'_>) -> Option<Locks> {
        None
    }

    impl Locks {
        pub(in super::super) fn put_back(&self, _: super::Entry<'_>) {}
    }
}

#[cfg(target_os = "macos")]
mod of_macos {
    use super::Entry;
    use std::ffi::c_void;

    const HOLDING: u32 = libc::UF_IMMUTABLE | libc::UF_APPEND;
    /// From <sys/kauth.h>: the head of an access list as the kernel takes
    /// it, and the number of entries that stands for no list at all.
    const MAGIC: u32 = 0x012c_c16d;
    const NO_LIST: u32 = u32::MAX;
    const HEAD: usize = 44;
    /// A list has at most 128 entries of 24 bytes.
    const MOST: usize = 4096;

    /// What was undone, as the call that sets it takes it.
    pub(in super::super) struct Locks {
        attrs: u32,
        value: Vec<u8>,
    }

    fn list_of(attrs: u32) -> libc::attrlist {
        libc::attrlist {
            bitmapcount: libc::ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: attrs,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: 0,
        }
    }

    fn set(e: Entry<'_>, attrs: u32, value: &[u8]) -> bool {
        let mut l = list_of(attrs);
        let (l, v) = ((&raw mut l).cast::<c_void>(), value.as_ptr().cast_mut().cast::<c_void>());
        // SAFETY: both are only read, and as long as said; no link is followed.
        unsafe {
            match e {
                Entry::In(at, name) => {
                    libc::setattrlistat(at, name.as_ptr(), l, v, value.len(), libc::FSOPT_NOFOLLOW) == 0
                }
                Entry::Open(fd) => libc::fsetattrlist(fd, l, v, value.len(), 0) == 0,
            }
        }
    }

    /// The flags, and the access list (empty if there is none). `None` if the
    /// list itself forbids to read them.
    fn get(e: Entry<'_>) -> Option<(u32, Vec<u8>)> {
        let mut l = list_of(libc::ATTR_CMN_FLAGS | libc::ATTR_CMN_EXTENDED_SECURITY);
        let mut b = vec![0u8; MOST];
        let (l, v) = ((&raw mut l).cast::<c_void>(), b.as_mut_ptr().cast::<c_void>());
        // SAFETY: the list is only read, and the buffer is as long as said.
        let r = unsafe {
            match e {
                Entry::In(at, name) => {
                    libc::getattrlistat(at, name.as_ptr(), l, v, b.len(), libc::FSOPT_NOFOLLOW.into())
                }
                Entry::Open(fd) => libc::fgetattrlist(fd, l, v, b.len(), 0),
            }
        };
        if r != 0 {
            return None;
        }
        // The length of all, the flags, then where the list is from here on
        // and how long it is.
        let word = |at: usize| b.get(at..at + 4).and_then(|w| w.try_into().ok()).map(u32::from_ne_bytes);
        let (flags, from, long) = (word(4)?, word(8)? as usize, word(12)? as usize);
        let acl = b.get((8 + from)..(8 + from + long))?.to_vec();
        Some((flags, acl))
    }

    fn list(acl: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(8 + acl.len());
        v.extend(8u32.to_ne_bytes());
        v.extend((acl.len() as u32).to_ne_bytes());
        v.extend(acl);
        v
    }

    /// Take them off. `None` if there were none, or that is not allowed. A
    /// list that forbids to be read is taken off and cannot be put back.
    pub(in super::super) fn undo(e: Entry<'_>) -> Option<Locks> {
        let had = get(e);
        if had.as_ref().is_some_and(|(f, acl)| f & HOLDING == 0 && acl.is_empty()) {
            return None;
        }
        let (flags, acl) = had.unwrap_or_default();
        let mut none = MAGIC.to_ne_bytes().to_vec();
        none.resize(HEAD - 8, 0);
        none.extend(NO_LIST.to_ne_bytes());
        none.extend(0u32.to_ne_bytes());
        // In this order: nothing about an immutable entry can be changed but
        // its flags, and a list cannot keep the owner from changing those.
        let freed = set(e, libc::ATTR_CMN_FLAGS, &(flags & !HOLDING).to_ne_bytes());
        let opened = set(e, libc::ATTR_CMN_EXTENDED_SECURITY, &list(&none));
        if !freed && !opened {
            return None;
        }
        let mut l = Locks { attrs: libc::ATTR_CMN_FLAGS, value: flags.to_ne_bytes().to_vec() };
        if !acl.is_empty() {
            l.attrs |= libc::ATTR_CMN_EXTENDED_SECURITY;
            l.value.extend(list(&acl));
        }
        Some(l)
    }

    impl Locks {
        pub(in super::super) fn put_back(&self, e: Entry<'_>) {
            set(e, self.attrs, &self.value);
        }
    }
}
