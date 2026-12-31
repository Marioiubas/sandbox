//! Git smart-HTTP adapter (Git Smart-HTTP Adapter note): turns the three
//! smart-HTTP routes into `git.fetch`, `git.push-advertise` and one
//! `git.push` per ref update, with `force` derived from the pushed pack.
//!
//! Wire formats follow `gitprotocol-http` and `gitprotocol-pack`.

pub mod pack;
pub mod pktline;
pub mod receive_pack;

use audit::Reason;
use netguard::CanonicalHost;
use policy::{Action, RepoId};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    UploadPack,
    ReceivePack,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// `GET /owner/repo(.git)/info/refs?service=...`
    InfoRefs { repo: RepoId, service: Service },
    /// `POST /owner/repo(.git)/git-upload-pack|git-receive-pack`
    Rpc { repo: RepoId, service: Service },
}

/// Recognise a smart-HTTP route on a canonical path. Anything else is not
/// git (and a git-only grant then denies it).
pub fn route(host: &CanonicalHost, port: u16, method: &str, path: &str, query: Option<&str>) -> Option<Route> {
    let rest = path.strip_prefix('/')?;
    let mut segs = rest.split('/');
    let (owner, name) = (segs.next()?, segs.next()?);
    let tail: Vec<&str> = segs.collect();
    let repo = RepoId::new(host, port, owner, name)?;
    match (method, tail.as_slice(), query) {
        ("GET", ["info", "refs"], Some("service=git-upload-pack")) => {
            Some(Route::InfoRefs { repo, service: Service::UploadPack })
        }
        ("GET", ["info", "refs"], Some("service=git-receive-pack")) => {
            Some(Route::InfoRefs { repo, service: Service::ReceivePack })
        }
        ("POST", ["git-upload-pack"], None) => Some(Route::Rpc { repo, service: Service::UploadPack }),
        ("POST", ["git-receive-pack"], None) => Some(Route::Rpc { repo, service: Service::ReceivePack }),
        _ => None,
    }
}

/// A git request that [`route`] cannot place, because of its query or because
/// its repository is not `owner/name`: a server may take it all the same, and
/// as a plain POST nothing would ask which refs it updates.
pub fn misplaced(method: &str, path: &str) -> bool {
    let last = path.rsplit('/').find(|s| !s.is_empty());
    method != "GET" && matches!(last, Some("git-upload-pack" | "git-receive-pack"))
}

impl Route {
    /// Receive-pack bodies carry the pushed refs and pack; upload-pack
    /// bodies say which refs a fetch asks for (`refs/pull/*`).
    pub fn needs_body(&self) -> bool {
        matches!(self, Route::Rpc { .. })
    }
}

/// Whether an upload-pack request may read a pull request's head. Protocol
/// v2 names refs: `want-ref refs/pull/…` (fetch), and a `ref-prefix`
/// (ls-refs) aimed at them, which git matches as text (`refs/pull`, `refs/p`).
/// A general listing (`refs/`, or none, as `git ls-remote` sends) returns
/// names and object IDs, no pull request's text, and is not counted; a later
/// fetch by object ID is the residual ADR-040 records. A v0 request wants
/// bare object IDs the broker cannot place, so it counts as possibly reading
/// one (fail closed). Unreadable bodies count too.
pub fn upload_pack_reads_pull_refs(body: &[u8]) -> bool {
    let mut rest = body;
    let mut first = true;
    loop {
        match pktline::read(rest) {
            Ok((pktline::Pkt::Data(d), n)) => {
                let line = d.strip_suffix(b"\n").unwrap_or(d);
                if first && !line.starts_with(b"command=") {
                    return true;
                }
                first = false;
                if let Some(p) = line.strip_prefix(b"ref-prefix ") {
                    // git matches the prefix as text: `refs/pull`, `refs/p`
                    // aim at pull requests' refs as `refs/pull/` does.
                    if (p.len() > b"refs/".len() && b"refs/pull/".starts_with(p)) || p.starts_with(b"refs/pull/") {
                        return true;
                    }
                }
                if line.starts_with(b"want-ref refs/pull/") {
                    return true;
                }
                rest = &rest[n..];
            }
            Ok((_, n)) if n > 0 && n <= rest.len() => {
                first = false;
                rest = &rest[n..];
            }
            // The end of the body, or an unreadable rest (which counts).
            _ => return first || !rest.is_empty(),
        }
    }
}

/// What a push carried, for the audit row and a git-native rejection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PushInfo {
    pub capabilities: Vec<String>,
    pub refs: Vec<String>,
    /// Why the pack could not be read (every update then counts as force).
    pub pack_note: Option<String>,
}

/// Classify a smart-HTTP request. `body` is the decoded request body and is
/// required for receive-pack.
pub fn actions(route: &Route, body: Option<&[u8]>) -> Result<(Vec<Action>, Option<PushInfo>), Reason> {
    match route {
        Route::InfoRefs { repo, service: Service::UploadPack } => {
            Ok((vec![Action::GitFetch { repo: repo.clone(), pull_refs: false }], None))
        }
        Route::Rpc { repo, service: Service::UploadPack } => {
            let pull_refs = body.is_none_or(upload_pack_reads_pull_refs);
            Ok((vec![Action::GitFetch { repo: repo.clone(), pull_refs }], None))
        }
        Route::InfoRefs { repo, service: Service::ReceivePack } => {
            Ok((vec![Action::GitPushAdvertise { repo: repo.clone() }], None))
        }
        Route::Rpc { repo, service: Service::ReceivePack } => {
            let body = body.ok_or(Reason::GitParseError)?;
            let rp = receive_pack::parse(body).map_err(|_| Reason::GitParseError)?;
            // Push options (`git push -o`) ask the server for more than the
            // ref updates (GitLab: open and merge a merge request); nothing
            // in the policy judges them, so a push carrying them is refused,
            // like a signed push. git sends the capability, bare or as
            // `push-options=<value>`, only with options.
            if rp.capabilities.iter().any(|c| c == "push-options" || c.starts_with("push-options=")) {
                return Err(Reason::GitParseError);
            }
            let needs_graph = rp.commands.iter().any(|c| !c.is_create() && !c.is_delete());
            let (graph, pack_note) = if !needs_graph {
                (None, None)
            } else if rp.oid_len() != 40 {
                (None, Some("sha256 object format: ancestry not checked".to_string()))
            } else {
                match pack::commit_graph(rp.pack, &pack::Limits::default()) {
                    Ok(g) => (Some(g), None),
                    Err(e) => (None, Some(format!("pack not readable: {e:?}"))),
                }
            };
            let mut acts = Vec::new();
            for c in &rp.commands {
                let kind = pack::classify(&c.old, &c.new, graph.as_ref());
                acts.push(Action::GitPush {
                    repo: repo.clone(),
                    refname: c.refname.clone(),
                    force: kind.is_force(),
                    update: kind.as_str(),
                    to: c.new.clone(),
                });
            }
            let info = PushInfo {
                capabilities: rp.capabilities.clone(),
                refs: rp.commands.iter().map(|c| c.refname.clone()).collect(),
                pack_note,
            };
            Ok((acts, Some(info)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netguard::canon_host;

    fn h() -> CanonicalHost {
        canon_host(b"github.com").unwrap()
    }

    #[test]
    fn routes() {
        let r = route(&h(), 443, "GET", "/Acme/Web.git/info/refs", Some("service=git-receive-pack")).unwrap();
        assert_eq!(
            r,
            Route::InfoRefs { repo: RepoId::parse("github.com/acme/web").unwrap(), service: Service::ReceivePack }
        );
        assert!(route(&h(), 443, "POST", "/acme/web/git-upload-pack", None).is_some());
        assert!(route(&h(), 443, "POST", "/acme/web.git/git-receive-pack", None).unwrap().needs_body());
        for (m, p, q) in [
            ("GET", "/acme/web/info/refs", None),
            ("GET", "/acme/web/info/refs", Some("service=git-upload-pack&x=1")),
            ("POST", "/acme/web/info/refs", Some("service=git-upload-pack")),
            ("GET", "/acme/web/git-receive-pack", None),
            ("POST", "/acme/web/git-receive-pack", Some("x")),
            ("POST", "/acme/git-receive-pack", None),
            ("POST", "/a/b/c/git-receive-pack", None),
            ("GET", "/acme/web/info/lfs/objects", None),
        ] {
            assert!(route(&h(), 443, m, p, q).is_none(), "{m} {p} {q:?}");
        }
        let r = route(&canon_host(b"git.test").unwrap(), 8443, "POST", "/a/b/git-upload-pack", None).unwrap();
        assert_eq!(r, Route::Rpc { repo: RepoId::parse("git.test:8443/a/b").unwrap(), service: Service::UploadPack });
    }

    /// ADR-093: what looks like a push and names no repository is not taken
    /// for some other POST.
    #[test]
    fn a_push_that_cannot_be_placed_is_refused() {
        use policy::l7::Protocol;
        let plan = |ps: &[Protocol], m: &str, p: &str, q: Option<&str>| {
            crate::classify::plan(&ps.iter().copied().collect(), &h(), 443, m, p, q)
        };
        let both = [Protocol::Http, Protocol::Git];
        for (p, q) in [
            ("/acme/web.git/git-receive-pack", Some("x")),
            ("/group/sub/web.git/git-receive-pack", None),
            ("/web/git-receive-pack", None),
            ("/a/b/c/git-upload-pack", None),
            ("/a/b/c/git-receive-pack/", None),
        ] {
            let got = plan(&both, "POST", p, q);
            assert!(matches!(got, crate::classify::Plan::Misplaced(_)), "{p} {q:?}: {got:?}");
            let r = crate::classify::actions(&got, None);
            assert_eq!(r.unwrap_err(), Reason::GitParseError, "{p}");
        }
        use crate::classify::Plan;
        assert!(matches!(plan(&both, "POST", "/acme/web/git-receive-pack", None), Plan::Git(_)));
        assert!(matches!(plan(&both, "POST", "/acme/web/issues", None), Plan::Http(_)));
        assert!(matches!(plan(&[Protocol::Http], "POST", "/a/b/c/git-receive-pack", None), Plan::Http(_)));
    }

    #[test]
    fn push_actions() {
        let repo = RepoId::parse("github.com/acme/web").unwrap();
        let r = Route::Rpc { repo: repo.clone(), service: Service::ReceivePack };
        let a = "1".repeat(40);
        let z = "0".repeat(40);
        let mut body = Vec::new();
        pktline::write(&mut body, format!("{z} {a} refs/heads/agent/x\0report-status").as_bytes());
        pktline::write(&mut body, format!("{a} {z} refs/heads/old").as_bytes());
        pktline::flush(&mut body);
        let (acts, info) = actions(&r, Some(&body)).unwrap();
        assert_eq!(
            acts,
            vec![
                Action::GitPush {
                    repo: repo.clone(),
                    refname: "refs/heads/agent/x".into(),
                    force: false,
                    update: "create",
                    to: a.clone()
                },
                Action::GitPush {
                    repo: repo.clone(),
                    refname: "refs/heads/old".into(),
                    force: true,
                    update: "delete",
                    to: z.clone()
                },
            ]
        );
        assert_eq!(info.unwrap().refs.len(), 2);
        // An update with an unreadable pack is a force push.
        let b = "2".repeat(40);
        let mut body = Vec::new();
        pktline::write(&mut body, format!("{a} {b} refs/heads/agent/x\0report-status").as_bytes());
        pktline::flush(&mut body);
        body.extend_from_slice(b"garbage");
        let (acts, info) = actions(&r, Some(&body)).unwrap();
        assert!(matches!(&acts[0], Action::GitPush { force: true, .. }));
        assert!(info.unwrap().pack_note.is_some());
        assert_eq!(actions(&r, Some(b"0000")).unwrap_err(), Reason::GitParseError);
        assert_eq!(actions(&r, None).unwrap_err(), Reason::GitParseError);
    }

    fn pkts(lines: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for l in lines {
            match *l {
                "0000" => pktline::flush(&mut out),
                "0001" => out.extend_from_slice(b"0001"),
                l => pktline::write(&mut out, format!("{l}\n").as_bytes()),
            }
        }
        out
    }

    #[test]
    fn pull_request_refs_are_recognised_in_upload_pack_requests() {
        // Protocol v2 (git's HTTP default): refs are named.
        let heads =
            pkts(&["command=ls-refs", "0001", "peel", "ref-prefix refs/heads/", "ref-prefix refs/tags/", "0000"]);
        assert!(!upload_pack_reads_pull_refs(&heads));
        let pr = pkts(&["command=ls-refs", "0001", "ref-prefix refs/pull/1/head", "0000"]);
        assert!(upload_pack_reads_pull_refs(&pr), "gh pr checkout lists refs/pull/N/head");
        let want_ref = pkts(&["command=fetch", "0001", "want-ref refs/pull/7/merge", "done", "0000"]);
        assert!(upload_pack_reads_pull_refs(&want_ref));
        let fetch = pkts(&["command=fetch", "0001", "want 4f2c1a9e4f2c1a9e4f2c1a9e4f2c1a9e4f2c1a9e", "done", "0000"]);
        assert!(!upload_pack_reads_pull_refs(&fetch));
        // Protocol v0 wants bare object IDs: not placeable, so possibly a PR head.
        let v0 = pkts(&["want 4f2c1a9e4f2c1a9e4f2c1a9e4f2c1a9e4f2c1a9e multi_ack side-band-64k", "0000", "done"]);
        assert!(upload_pack_reads_pull_refs(&v0));
        // Unreadable or empty: fail closed.
        assert!(upload_pack_reads_pull_refs(b""));
        assert!(upload_pack_reads_pull_refs(b"zzzz"));
        let mut trailing = heads.clone();
        trailing.extend_from_slice(b"00");
        assert!(upload_pack_reads_pull_refs(&trailing));
        let r = Route::Rpc { repo: RepoId::parse("github.com/acme/web").unwrap(), service: Service::UploadPack };
        assert!(matches!(actions(&r, Some(&pr)).unwrap().0[..], [Action::GitFetch { pull_refs: true, .. }]));
        assert!(matches!(actions(&r, Some(&heads)).unwrap().0[..], [Action::GitFetch { pull_refs: false, .. }]));
    }

    /// An `ls-refs` whose prefixes make the server return `refs/pull/*`
    /// must mark the fetch `pull_refs`, as `ref-prefix refs/pull/` already
    /// does. Invariant: labels come from what was forwarded (ADR-040; the
    /// `untrusted_input` label and the audit row's `pull_refs`).
    ///
    /// Attacker input: protocol v2 `command=ls-refs` with `ref-prefix
    /// refs/pull` (no trailing slash), `ref-prefix refs/`, or no
    /// `ref-prefix` at all. git's `ls-refs` matches each prefix as a plain
    /// string prefix (and lists every ref when none is given), so each of
    /// these returns the pull request heads; the broker only recognises the
    /// literal `ref-prefix refs/pull/`. A later v2 `fetch` of those heads
    /// names them by object ID only (`want <oid>`), which the broker does
    /// not flag either, so a pull request's head is read with no
    /// `untrusted_input` label.
    #[test]
    fn review_ls_refs_listing_pull_requests_is_pull_refs() {
        // Decided 2026-12-14 (ADR-040 build log): a prefix aimed at pull
        // requests' refs counts; a general listing (`refs/`, or none, as
        // `git ls-remote` sends) returns names and object IDs only and does
        // not, or every ls-remote would raise `untrusted_input`.
        let cases: [&[&str]; 3] = [
            &["command=ls-refs", "0001", "ref-prefix refs/pull", "0000"],
            &["command=ls-refs", "0001", "ref-prefix refs/p", "0000"],
            &["command=ls-refs", "0001", "ref-prefix refs/heads/", "ref-prefix refs/pull/7/head", "0000"],
        ];
        let missed: Vec<String> =
            cases.iter().filter(|c| !upload_pack_reads_pull_refs(&pkts(c))).map(|c| c.join(" | ")).collect();
        assert!(missed.is_empty(), "ls-refs requests aimed at refs/pull/* but not marked pull_refs: {missed:#?}");
        for general in [
            &["command=ls-refs", "0001", "peel", "ref-prefix refs/", "0000"][..],
            &["command=ls-refs", "0001", "peel", "symrefs", "0000"][..],
            &["command=ls-refs", "0001", "ref-prefix HEAD", "ref-prefix refs/heads/", "ref-prefix refs/tags/", "0000"]
                [..],
        ] {
            assert!(!upload_pack_reads_pull_refs(&pkts(general)), "{general:?}");
        }
    }

    /// Push options must be refused or carried into the decision and audit
    /// row. Invariant: I9 (the record describes what was forwarded) and
    /// fail closed on what is not understood.
    ///
    /// Attacker input: a push to an allowed ref with the `push-options`
    /// capability and options after the command list (for example GitLab's
    /// `merge_request.create`, `merge_request.target=main`,
    /// `merge_request.merge_when_pipeline_succeeds`, `ci.variable=...`).
    /// The parser reads them, but `actions` returns only `git.push` per ref
    /// and `PushInfo` has no field for them: the decision is made, and the
    /// row written, without them, and the original bytes (options
    /// included) are forwarded.
    #[test]
    fn review_push_options_are_refused_or_recorded() {
        let r = Route::Rpc { repo: RepoId::parse("github.com/acme/web").unwrap(), service: Service::ReceivePack };
        let a = "1".repeat(40);
        let z = "0".repeat(40);
        let mut body = Vec::new();
        pktline::write(&mut body, format!("{z} {a} refs/heads/agent/x\0report-status push-options").as_bytes());
        pktline::flush(&mut body);
        pktline::write(&mut body, b"merge_request.create");
        pktline::write(&mut body, b"merge_request.merge_when_pipeline_succeeds");
        pktline::flush(&mut body);
        let parsed = receive_pack::parse(&body).unwrap();
        assert_eq!(parsed.push_options.len(), 2, "fixture: the parser sees both options");
        match actions(&r, Some(&body)) {
            Err(_) => {}
            Ok(described) => {
                let d = format!("{described:?}");
                assert!(
                    d.contains("merge_when_pipeline_succeeds"),
                    "push options were forwarded but appear nowhere in the actions or PushInfo: {d}"
                );
            }
        }
    }

    proptest::proptest! {
        /// Any body: no panic.
        #[test]
        fn upload_pack_reader_is_total(b in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..200)) {
            let _ = upload_pack_reads_pull_refs(&b);
        }
    }
}
