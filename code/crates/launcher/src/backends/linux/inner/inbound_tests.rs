use super::*;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// A way in to `port`, in this process.
fn way_in(dir: &Path, port: u16, most: usize) -> PathBuf {
    let sock = dir.join("s");
    let l = UnixListener::bind(&sock).unwrap();
    // As a scheduler with an event loop would leave it.
    l.set_nonblocking(true).unwrap();
    std::thread::spawn(move || serve(l, port, most));
    sock
}

fn first(c: &mut UnixStream) -> u8 {
    let mut b = [0];
    c.read_exact(&mut b).unwrap();
    b[0]
}

/// Before anything listens a caller is told so, and the same way in works
/// once something does. Each side may finish speaking before the other.
#[test]
fn a_connection_learns_whether_anyone_takes_it() {
    let d = tempfile::tempdir().unwrap();
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let sock = way_in(d.path(), port, MOST);
    let mut c = UnixStream::connect(&sock).unwrap();
    let mut all = Vec::new();
    c.read_to_end(&mut all).unwrap();
    assert_eq!(all, [NOBODY], "one byte, then the end");

    let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let workload = std::thread::spawn(move || {
        let (mut t, _) = l.accept().unwrap();
        let mut said = Vec::new();
        t.read_to_end(&mut said).unwrap();
        t.write_all(&said).unwrap();
        said.len()
    });
    let mut c = UnixStream::connect(&sock).unwrap();
    assert_eq!(first(&mut c), TAKEN);
    let big: Vec<u8> = (0..3_000_000u32).map(|i| i as u8).collect();
    let (mut w, sent) = (c.try_clone().unwrap(), big.clone());
    let up = std::thread::spawn(move || {
        w.write_all(&sent).unwrap();
        w.shutdown(Shutdown::Write).unwrap();
    });
    let mut back = Vec::new();
    c.read_to_end(&mut back).unwrap();
    up.join().unwrap();
    assert!(back == big, "{} of {} bytes came back as sent", back.len(), big.len());
    assert_eq!(workload.join().unwrap(), big.len());
}

/// A caller that leaves ends the workload's side too.
#[test]
fn a_caller_that_leaves_is_seen_to_leave() {
    let d = tempfile::tempdir().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let sock = way_in(d.path(), l.local_addr().unwrap().port(), MOST);
    let mut c = UnixStream::connect(&sock).unwrap();
    assert_eq!(first(&mut c), TAKEN);
    let (mut t, _) = l.accept().unwrap();
    drop(c);
    t.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    assert_eq!(t.read(&mut [0]).unwrap(), 0);
    // It may still be speaking, to nobody: that ends with an error, not by
    // waiting for good.
    t.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let began = Instant::now();
    while t.write_all(&[0; 4096]).is_ok() {
        assert!(began.elapsed() < Duration::from_secs(20), "still taking what nobody reads");
    }
}

/// A caller that has closed gives its turn back, although the workload says
/// nothing and keeps its side open. One that has only said everything does
/// not: it waits for its answer.
#[test]
fn a_caller_that_closed_is_not_taken_for_one_that_listens() {
    let d = tempfile::tempdir().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let sock = way_in(d.path(), l.local_addr().unwrap().port(), 1);
    let mut c = UnixStream::connect(&sock).unwrap();
    assert_eq!(first(&mut c), TAKEN);
    let (mut silent, _) = l.accept().unwrap();
    c.write_all(b"last words").unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut said = Vec::new();
    silent.read_to_end(&mut said).unwrap();
    assert_eq!(said, b"last words");

    // More callers than are passed on at once wait for their turn.
    let mut next = UnixStream::connect(&sock).unwrap();
    next.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    assert!(next.read(&mut [0]).is_err(), "a second got in");
    silent.write_all(b"answer").unwrap();
    let mut answer = [0; 6];
    c.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"answer");

    drop(c);
    next.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    assert_eq!(first(&mut next), TAKEN, "its turn never came");
    // Sent and closed at once: it still arrives.
    next.write_all(b"and gone").unwrap();
    drop(next);
    let (mut t, _) = l.accept().unwrap();
    let mut said = Vec::new();
    t.read_to_end(&mut said).unwrap();
    assert_eq!(said, b"and gone");
}

/// Where nothing listens no connection is taken, whatever port the kernel
/// gives it: from 127.0.0.1 one in some thousands would reach itself.
#[test]
fn nobody_stays_nobody() {
    let d = tempfile::tempdir().unwrap();
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let sock = way_in(d.path(), port, MOST);
    for _ in 0..40_000 {
        assert_eq!(first(&mut UnixStream::connect(&sock).unwrap()), NOBODY);
    }
    assert!((1..=MOST).contains(&most()));
}
