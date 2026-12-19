//! Path building: from a target certificate towards a trust anchor, through the
//! intermediates the sources offer. Building only proposes paths; validation
//! decides whether any of them is good.
//!
//! Issuers are linked by name only (RFC 5280 §7.1, through
//! [`CertSource::issuers_of`]). Key identifiers and validity just order the
//! candidates. Duplicates and loops are detected by SHA-256 fingerprint, since
//! distinct certificates often share a key.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::cert::Certificate;
use crate::name::{Name, NameKey};
use crate::store::{CertSource, TrustAnchors};

/// The longest path built, counted in certificates below the anchor.
pub const DEFAULT_MAX_DEPTH: usize = 10;
/// The most complete paths returned.
pub const DEFAULT_MAX_PATHS: usize = 64;
/// The step budget of one build. Each issuer a lookup returns costs one step,
/// and so does each candidate tried. A lookup only starts while budget is
/// left. So the builder's own work stays within a few touches per step plus
/// the size of the largest single lookup, whatever the input: many
/// certificates sharing one name, cross-signing loops, or the same name in
/// many encodings. (Lookups are shared by every certificate whose issuer
/// names match, and a source finds issuers through a name index.)
pub const DEFAULT_MAX_STEPS: usize = 10_000;

/// Limits that keep path building bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildOptions {
    pub max_depth: usize,
    pub max_paths: usize,
    pub max_steps: usize,
}

impl Default for BuildOptions {
    fn default() -> Self {
        BuildOptions {
            max_depth: DEFAULT_MAX_DEPTH,
            max_paths: DEFAULT_MAX_PATHS,
            max_steps: DEFAULT_MAX_STEPS,
        }
    }
}

/// One path proposed for validation.
#[derive(Debug, Clone)]
pub struct CandidatePath {
    /// From the target towards the anchor, without the anchor.
    pub certs: Vec<Arc<Certificate>>,
    /// The label of the source each certificate came from; `"target"` for the target.
    pub sources: Vec<String>,
    /// `None` for a partial path that reaches no anchor.
    pub anchor: Option<Arc<Certificate>>,
}

/// Builds candidate paths from `target` to `anchors`, depth first.
///
/// Complete paths come back in the order found, at most `opts.max_paths` of
/// them. With none, the result is the single longest partial path explored.
///
/// `time` is the validation time. It only ranks candidates (those valid at
/// `time` are tried first); it never excludes one.
pub fn build_paths(
    target: &Arc<Certificate>,
    anchors: &TrustAnchors,
    sources: &[&dyn CertSource],
    time: DateTime<Utc>,
    opts: &BuildOptions,
) -> Vec<CandidatePath> {
    build(target, anchors, sources, time, opts).0
}

/// `build_paths`, plus how much work the builder did, for tests.
fn build(
    target: &Arc<Certificate>,
    anchors: &TrustAnchors,
    sources: &[&dyn CertSource],
    time: DateTime<Utc>,
    opts: &BuildOptions,
) -> (Vec<CandidatePath>, usize) {
    let target_fp = target.fingerprint_sha256();
    if let Some(anchor) = anchors.get(&target_fp) {
        let only = CandidatePath {
            certs: Vec::new(),
            sources: Vec::new(),
            anchor: Some(anchor.clone()),
        };
        return (vec![only], 0);
    }
    let start = Link {
        cert: target.clone(),
        fingerprint: target_fp,
        source: None,
    };
    let mut b = Builder {
        anchors,
        sources,
        time,
        opts,
        anchor_lookups: LookupCache::default(),
        source_lookups: LookupCache::default(),
        path: vec![start.clone()],
        in_path: HashSet::from([target_fp]),
        steps: 0,
        work: Rc::new(Cell::new(0)),
        found: Vec::new(),
        longest: vec![start],
    };
    b.search();
    let work = b.work.get();
    if b.found.is_empty() {
        return (vec![b.candidate(&b.longest, None)], work);
    }
    (b.found, work)
}

/// One certificate of a path being built.
#[derive(Clone)]
struct Link {
    cert: Arc<Certificate>,
    fingerprint: [u8; 32],
    /// Index into the sources; `None` for the target and for anchors.
    source: Option<usize>,
}

struct Candidate {
    link: Link,
    /// Candidates with the same subject key id share a group.
    key_group: Option<usize>,
}

/// Every candidate offered for one issuer name, in rank order for any
/// authority key id without materialising one list per key id: `list` is in
/// (valid at the build time first, then discovery) order, and `groups` holds,
/// per subject key id, its members' positions in `list`, ascending. Ranking
/// for a key id is then that group's members, then the rest of `list`.
struct Lookup {
    /// The issuer name this lookup answered, checked on every reuse.
    issuer: Name,
    list: Vec<Candidate>,
    group_ids: HashMap<Vec<u8>, usize>,
    groups: Vec<Vec<usize>>,
}

impl Lookup {
    fn new(issuer: &Name, described: Vec<(Link, Option<Vec<u8>>, bool)>) -> Lookup {
        let mut described = described;
        // Stable: discovery order breaks ties.
        described.sort_by_key(|(_, _, valid)| !valid);
        let mut group_ids: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut groups: Vec<Vec<usize>> = Vec::new();
        let mut list = Vec::with_capacity(described.len());
        for (pos, (link, ski, _)) in described.into_iter().enumerate() {
            let key_group = ski.map(|ski| {
                let next = groups.len();
                let id = *group_ids.entry(ski).or_insert(next);
                if id == next {
                    groups.push(Vec::new());
                }
                groups[id].push(pos);
                id
            });
            list.push(Candidate { link, key_group });
        }
        Lookup {
            issuer: issuer.clone(),
            list,
            group_ids,
            groups,
        }
    }

    /// The candidates in rank order for a certificate with this authority key
    /// id. A missing or unreadable key id only ranks; it never links.
    /// Every candidate looked at, skipped ones included, counts as work.
    fn ranked<'a>(
        &'a self,
        aki: Option<&[u8]>,
        work: &Rc<Cell<usize>>,
    ) -> impl Iterator<Item = &'a Link> + 'a {
        let group = aki.and_then(|k| self.group_ids.get(k)).copied();
        let first = group
            .map(|g| self.groups[g].as_slice())
            .unwrap_or_default()
            .iter()
            .map(|&i| &self.list[i]);
        let (w1, w2) = (work.clone(), work.clone());
        let rest = self
            .list
            .iter()
            .inspect(move |_| w2.set(w2.get() + 1))
            .filter(move |c| group.is_none() || c.key_group != group);
        first
            .inspect(move |_| w1.set(w1.get() + 1))
            .chain(rest)
            .map(|c| &c.link)
    }
}

/// Lookups shared by every certificate whose issuer names match. The exact
/// issuer encoding is tried first (no allocation on a hit), then the name's
/// match key (equal exactly when names match), which every reuse re-checks.
#[derive(Default)]
struct LookupCache {
    by_der: HashMap<Vec<u8>, Rc<Lookup>>,
    by_name: HashMap<NameKey, Rc<Lookup>>,
}

impl LookupCache {
    fn get(&mut self, issuer: &Name) -> Result<Rc<Lookup>, NameKey> {
        if let Some(l) = self.by_der.get(issuer.der.as_slice()) {
            return Ok(l.clone());
        }
        let key = issuer.match_key();
        match self.by_name.get(&key) {
            Some(l) if l.issuer.matches(issuer) => {
                let l = l.clone();
                self.by_der.insert(issuer.der.clone(), l.clone());
                Ok(l)
            }
            _ => Err(key),
        }
    }

    fn insert(&mut self, issuer: &Name, key: NameKey, lookup: Rc<Lookup>) {
        self.by_der.insert(issuer.der.clone(), lookup.clone());
        self.by_name.insert(key, lookup);
    }
}

struct Builder<'a> {
    anchors: &'a TrustAnchors,
    sources: &'a [&'a dyn CertSource],
    time: DateTime<Utc>,
    opts: &'a BuildOptions,
    anchor_lookups: LookupCache,
    source_lookups: LookupCache,
    path: Vec<Link>,
    in_path: HashSet<[u8; 32]>,
    /// Budget spent so far, against `max_steps`.
    steps: usize,
    /// Candidates the builder touched: described by a lookup, or looked at
    /// while ranking. Tests hold it to the bound documented on
    /// `DEFAULT_MAX_STEPS`.
    work: Rc<Cell<usize>>,
    found: Vec<CandidatePath>,
    /// The longest path explored; the first one found wins ties.
    longest: Vec<Link>,
}

impl Builder<'_> {
    fn done(&self) -> bool {
        self.found.len() >= self.opts.max_paths || self.steps >= self.opts.max_steps
    }

    fn search(&mut self) {
        if self.done() {
            return;
        }
        self.work.set(self.work.get() + 1);
        let cert = self
            .path
            .last()
            .expect("the path starts with the target")
            .cert
            .clone();
        let aki = cert.authority_key_id();
        // The certificate being expanded is never an anchor (the target is
        // checked up front, intermediates exclude anchors), so no anchor
        // candidate is that certificate itself.
        let anchors = self.lookup(&cert, true);
        for anchor in anchors.ranked(aki.as_deref(), &self.work) {
            if self.done() {
                return;
            }
            self.steps += 1;
            let complete = self.candidate(&self.path, Some(anchor.cert.clone()));
            self.found.push(complete);
        }
        // Nothing is looked up for a certificate whose issuers can't be added.
        if self.path.len() >= self.opts.max_depth || self.done() {
            return;
        }
        let intermediates = self.lookup(&cert, false);
        for link in intermediates.ranked(aki.as_deref(), &self.work) {
            if self.done() {
                return;
            }
            self.steps += 1;
            if !self.in_path.insert(link.fingerprint) {
                continue;
            }
            self.path.push(link.clone());
            if self.path.len() > self.longest.len() {
                self.longest = self.path.clone();
            }
            self.search();
            self.path.pop();
            self.in_path.remove(&link.fingerprint);
        }
    }

    /// The anchors, or the intermediates from the sources, whose subject
    /// matches `cert`'s issuer. Intermediates never include an anchor and
    /// have no duplicates (the first source wins the label). They may include
    /// `cert` itself; the in-path check skips it.
    fn lookup(&mut self, cert: &Certificate, anchors: bool) -> Rc<Lookup> {
        let cache = if anchors {
            &mut self.anchor_lookups
        } else {
            &mut self.source_lookups
        };
        let key = match cache.get(&cert.issuer) {
            Ok(l) => return l,
            Err(key) => key,
        };
        let mut offered: Vec<(Arc<Certificate>, Option<usize>)> = Vec::new();
        if anchors {
            offered.extend(self.anchors.issuers_of(cert).into_iter().map(|a| (a, None)));
        } else {
            for (i, source) in self.sources.iter().enumerate() {
                offered.extend(source.issuers_of(cert).into_iter().map(|c| (c, Some(i))));
            }
        }
        self.steps = self.steps.saturating_add(offered.len());
        self.work.set(self.work.get() + offered.len());
        let mut seen = HashSet::new();
        let mut described = Vec::new();
        for (c, source) in offered {
            let fingerprint = c.fingerprint_sha256();
            let keep =
                anchors || (self.anchors.get(&fingerprint).is_none() && seen.insert(fingerprint));
            if keep {
                let ski = c.subject_key_id();
                let valid = c.not_before <= self.time && self.time <= c.not_after;
                let link = Link {
                    cert: c,
                    fingerprint,
                    source,
                };
                described.push((link, ski, valid));
            }
        }
        let l = Rc::new(Lookup::new(&cert.issuer, described));
        let cache = if anchors {
            &mut self.anchor_lookups
        } else {
            &mut self.source_lookups
        };
        cache.insert(&cert.issuer, key, l.clone());
        l
    }

    fn candidate(&self, path: &[Link], anchor: Option<Arc<Certificate>>) -> CandidatePath {
        CandidatePath {
            certs: path.iter().map(|l| l.cert.clone()).collect(),
            sources: path
                .iter()
                .map(|l| match l.source {
                    Some(i) => self.sources[i].label().to_string(),
                    None => "target".to_string(),
                })
                .collect(),
            anchor,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::CertPool;
    use crate::test_util::{fixture, fixture_dir};
    use chrono::TimeZone;
    use std::time::{Duration, Instant};

    fn c(f: &str) -> Arc<Certificate> {
        Arc::new(Certificate::from_der(&fixture(f)).unwrap())
    }

    /// The validation time used throughout: every fixture is valid then.
    fn at() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, 0).unwrap()
    }

    fn names(certs: &[Arc<Certificate>]) -> Vec<String> {
        certs.iter().map(|c| c.display_name()).collect()
    }

    /// A copy of `base` changed by `edit`, with bytes appended to its DER so its
    /// fingerprint differs from every other variant.
    fn variant(
        base: &Certificate,
        n: u16,
        edit: impl FnOnce(&mut Certificate),
    ) -> Arc<Certificate> {
        let mut cert = base.clone();
        cert.der.extend([0x04, 0x02]);
        cert.der.extend(n.to_be_bytes());
        edit(&mut cert);
        Arc::new(cert)
    }

    fn build(
        target: &Arc<Certificate>,
        anchors: &TrustAnchors,
        sources: &[&dyn CertSource],
    ) -> Vec<CandidatePath> {
        build_paths(target, anchors, sources, at(), &BuildOptions::default())
    }

    #[test]
    fn default_options_are_the_documented_caps() {
        let d = BuildOptions::default();
        assert_eq!((d.max_depth, d.max_paths, d.max_steps), (10, 64, 10_000));
    }

    #[test]
    fn builds_leaf_int_root() {
        let anchors = TrustAnchors::new("test", vec![c("root.pem")]);
        let pool = CertPool::new("bundle.pem", vec![c("int.pem")]);
        let paths = build(&c("leaf.pem"), &anchors, &[&pool]);
        assert_eq!(paths.len(), 1);
        assert_eq!(
            names(&paths[0].certs),
            ["api.example.test", "Rusty Test Issuing CA"]
        );
        assert_eq!(paths[0].sources, ["target", "bundle.pem"]);
        assert_eq!(
            paths[0].anchor.as_ref().unwrap().display_name(),
            "Rusty Test Root CA"
        );
    }

    #[test]
    fn builds_path_from_shuffled_pool_with_duplicates() {
        let pool = CertPool::new(
            "bundle",
            vec![
                c("root.pem"),
                c("leaf.pem"),
                c("int.pem"),
                c("leaf.pem"),
                c("leaf2.pem"),
            ],
        );
        let anchors = TrustAnchors::new("t", vec![c("root.pem")]);
        let paths = build(&c("leaf.pem"), &anchors, &[&pool]);
        assert_eq!(paths.len(), 1);
        assert_eq!(
            names(&paths[0].certs),
            ["api.example.test", "Rusty Test Issuing CA"]
        );
        assert!(Arc::ptr_eq(
            paths[0].anchor.as_ref().unwrap(),
            &anchors.certs()[0]
        ));
    }

    #[test]
    fn builds_a_deeper_chain() {
        let pool = CertPool::new("bundle", vec![c("int.pem"), c("int2.pem")]);
        let anchors = TrustAnchors::new("t", vec![c("root.pem")]);
        let paths = build(&c("leaf2.pem"), &anchors, &[&pool]);
        assert_eq!(paths.len(), 1);
        assert_eq!(
            names(&paths[0].certs),
            [
                "deep.example.test",
                "Rusty Test Sub CA",
                "Rusty Test Issuing CA"
            ]
        );
        assert_eq!(paths[0].sources, ["target", "bundle", "bundle"]);
    }

    #[test]
    fn unanchored_returns_longest_partial() {
        let pool = CertPool::new("bundle", vec![c("int.pem"), c("root.pem")]);
        let paths = build(&c("leaf.pem"), &TrustAnchors::new("none", vec![]), &[&pool]);
        assert_eq!(paths.len(), 1);
        assert!(paths[0].anchor.is_none());
        assert_eq!(
            names(&paths[0].certs),
            [
                "api.example.test",
                "Rusty Test Issuing CA",
                "Rusty Test Root CA"
            ]
        );
        assert_eq!(paths[0].sources, ["target", "bundle", "bundle"]);
    }

    #[test]
    fn no_issuer_at_all_returns_the_target_alone() {
        let paths = build(&c("leaf.pem"), &TrustAnchors::new("none", vec![]), &[]);
        assert_eq!(paths.len(), 1);
        assert!(paths[0].anchor.is_none());
        assert_eq!(names(&paths[0].certs), ["api.example.test"]);
        assert_eq!(paths[0].sources, ["target"]);
    }

    #[test]
    fn target_that_is_an_anchor() {
        let anchors = TrustAnchors::new("t", vec![c("root.pem")]);
        let pool = CertPool::new("p", vec![c("root.pem"), c("int.pem")]);
        let paths = build(&c("root.pem"), &anchors, &[&pool]);
        assert_eq!(paths.len(), 1);
        assert!(paths[0].certs.is_empty());
        assert!(paths[0].sources.is_empty());
        assert!(Arc::ptr_eq(
            paths[0].anchor.as_ref().unwrap(),
            &anchors.certs()[0]
        ));
    }

    #[test]
    fn anchor_offered_by_a_source_is_used_as_anchor_not_intermediate() {
        // The pool also holds the root; it must end the path as the anchor.
        let anchors = TrustAnchors::new("t", vec![c("root.pem")]);
        let pool = CertPool::new("p", vec![c("root.pem"), c("int.pem")]);
        let paths = build(&c("leaf.pem"), &anchors, &[&pool]);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].certs.len(), 2);
        assert!(paths[0].anchor.is_some());
    }

    #[test]
    fn first_source_wins_the_label() {
        let anchors = TrustAnchors::new("t", vec![c("root.pem")]);
        let first = CertPool::new("leaf file", vec![c("int.pem")]);
        let second = CertPool::new("open documents", vec![c("int.pem")]);
        let paths = build(&c("leaf.pem"), &anchors, &[&first, &second]);
        assert_eq!(paths.len(), 1, "the duplicate must not make a second path");
        assert_eq!(paths[0].sources, ["target", "leaf file"]);
        let paths = build(&c("leaf.pem"), &anchors, &[&second, &first]);
        assert_eq!(paths[0].sources, ["target", "open documents"]);
    }

    #[test]
    fn matching_key_id_without_matching_name_is_never_linked() {
        // Same key and subject key id as int.pem, but a different subject name.
        let int = c("int.pem");
        let nc = c("int-nc.pem");
        let renamed = variant(&int, 1, |x| x.subject = nc.subject.clone());
        assert_eq!(renamed.subject_key_id(), c("leaf.pem").authority_key_id());
        let anchors = TrustAnchors::new("t", vec![c("root.pem")]);
        let pool = CertPool::new("p", vec![renamed]);
        let paths = build(&c("leaf.pem"), &anchors, &[&pool]);
        assert_eq!(paths.len(), 1);
        assert!(paths[0].anchor.is_none());
        assert_eq!(names(&paths[0].certs), ["api.example.test"]);
    }

    #[test]
    fn key_id_match_ranks_first() {
        // An impostor named like the issuing CA, with another key id, found first.
        let int = c("int.pem");
        let impostor = variant(&c("int2.pem"), 1, |x| x.subject = int.subject.clone());
        assert_ne!(impostor.subject_key_id(), c("leaf.pem").authority_key_id());
        let anchors = TrustAnchors::new("t", vec![c("root.pem")]);
        let pool = CertPool::new("p", vec![impostor.clone(), int.clone()]);
        let paths = build(&c("leaf.pem"), &anchors, &[&pool]);
        // Both are offered: directly through int, and through the impostor
        // (whose issuer is int's name).
        assert_eq!(paths.len(), 2);
        assert!(Arc::ptr_eq(&paths[0].certs[1], &int));
        assert_eq!(paths[0].certs.len(), 2);
        assert!(Arc::ptr_eq(&paths[1].certs[1], &impostor));
        assert!(Arc::ptr_eq(&paths[1].certs[2], &int));
    }

    #[test]
    fn candidate_valid_at_the_validation_time_ranks_first() {
        let int = c("int.pem");
        let expired = variant(&int, 1, |x| {
            x.not_after = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        });
        let anchors = TrustAnchors::new("t", vec![c("root.pem")]);
        let pool = CertPool::new("p", vec![expired.clone(), int.clone()]);
        let paths = build(&c("leaf.pem"), &anchors, &[&pool]);
        assert_eq!(paths.len(), 2);
        assert!(Arc::ptr_eq(&paths[0].certs[1], &int));
        assert!(Arc::ptr_eq(&paths[1].certs[1], &expired));
        // At a time when only the "expired" copy is valid, it comes first.
        let early = Utc.with_ymd_and_hms(2025, 6, 1, 0, 0, 0).unwrap();
        let int_late = variant(&int, 2, |x| {
            x.not_before = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
        });
        let pool = CertPool::new("p", vec![int_late.clone(), expired.clone()]);
        let paths = build_paths(
            &c("leaf.pem"),
            &anchors,
            &[&pool],
            early,
            &BuildOptions::default(),
        );
        assert!(Arc::ptr_eq(&paths[0].certs[1], &expired));
        assert!(Arc::ptr_eq(&paths[1].certs[1], &int_late));
    }

    #[test]
    fn max_depth_limits_the_path() {
        let pool = CertPool::new("p", vec![c("int.pem"), c("int2.pem")]);
        let anchors = TrustAnchors::new("t", vec![c("root.pem")]);
        let opts = BuildOptions {
            max_depth: 2,
            ..BuildOptions::default()
        };
        let paths = build_paths(&c("leaf2.pem"), &anchors, &[&pool], at(), &opts);
        assert_eq!(paths.len(), 1);
        assert!(paths[0].anchor.is_none());
        assert_eq!(
            names(&paths[0].certs),
            ["deep.example.test", "Rusty Test Sub CA"]
        );
        let opts = BuildOptions {
            max_depth: 3,
            ..BuildOptions::default()
        };
        let paths = build_paths(&c("leaf2.pem"), &anchors, &[&pool], at(), &opts);
        assert!(paths[0].anchor.is_some());
    }

    #[test]
    fn max_steps_stops_the_search() {
        let pool = CertPool::new("p", vec![c("int.pem"), c("int2.pem")]);
        let anchors = TrustAnchors::new("t", vec![c("root.pem")]);
        // Steps: lookup for leaf2's issuer (1: int2), try int2 (2), lookup for
        // int2's issuer (3: int), try int (4), lookup for int's issuer (5: the
        // root), take the root as anchor (6).
        let opts = BuildOptions {
            max_steps: 5,
            ..BuildOptions::default()
        };
        let paths = build_paths(&c("leaf2.pem"), &anchors, &[&pool], at(), &opts);
        assert_eq!(paths.len(), 1);
        assert!(paths[0].anchor.is_none());
        assert_eq!(paths[0].certs.len(), 3);
        let opts = BuildOptions {
            max_steps: 6,
            ..BuildOptions::default()
        };
        let paths = build_paths(&c("leaf2.pem"), &anchors, &[&pool], at(), &opts);
        assert!(paths[0].anchor.is_some());
    }

    /// Every `.pem` fixture.
    fn all_fixture_certs() -> Vec<Arc<Certificate>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(fixture_dir()).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().is_some_and(|e| e == "pem") {
                let raw = std::fs::read(&p).unwrap();
                let der = asn1_core::input::decode_input(&raw).unwrap().bytes;
                out.extend(crate::source::extract(&der).certificates().cloned());
            }
        }
        out
    }

    #[test]
    fn builder_terminates_on_name_loops() {
        // Every fixture certificate, twice over, as the pool; no anchors.
        let mut certs = all_fixture_certs();
        assert!(certs.len() > 20);
        certs.extend(certs.clone());
        let pool = CertPool::new("all", certs);
        let start = Instant::now();
        let paths = build(
            &c("leaf2.pem"),
            &TrustAnchors::new("none", vec![]),
            &[&pool],
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(paths.len(), 1);
        assert!(paths[0].anchor.is_none());
        assert_eq!(
            names(&paths[0].certs),
            [
                "deep.example.test",
                "Rusty Test Sub CA",
                "Rusty Test Issuing CA",
                "Rusty Test Root CA"
            ]
        );
    }

    /// `n` distinct certificates that all share one name as subject and issuer,
    /// so each one is an issuer of every other.
    fn same_name_loop(n: u16) -> Vec<Arc<Certificate>> {
        let base = c("int2.pem");
        (0..n)
            .map(|i| variant(&base, i, |x| x.issuer = x.subject.clone()))
            .collect()
    }

    #[test]
    fn same_name_loop_without_anchor_is_bounded() {
        let looped = same_name_loop(30);
        let pool = CertPool::new("loop", looped);
        assert_eq!(pool.certs().len(), 30);
        let start = Instant::now();
        let paths = build(
            &c("leaf2.pem"),
            &TrustAnchors::new("none", vec![]),
            &[&pool],
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(paths.len() <= DEFAULT_MAX_PATHS);
        assert_eq!(paths.len(), 1);
        assert!(paths[0].anchor.is_none());
        assert_eq!(paths[0].certs.len(), DEFAULT_MAX_DEPTH);
        // No certificate appears twice in the path.
        let mut seen: Vec<_> = paths[0]
            .certs
            .iter()
            .map(|x| x.fingerprint_sha256())
            .collect();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), DEFAULT_MAX_DEPTH);
    }

    #[test]
    fn same_name_loop_with_anchor_stops_at_the_path_cap() {
        let mut looped = same_name_loop(31);
        let anchor = looped.pop().unwrap();
        let pool = CertPool::new("loop", looped);
        let anchors = TrustAnchors::new("t", vec![anchor]);
        let start = Instant::now();
        let paths = build(&c("leaf2.pem"), &anchors, &[&pool]);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(paths.len(), DEFAULT_MAX_PATHS);
        assert!(paths.iter().all(|p| p.anchor.is_some()));
    }

    /// Like `same_name_loop`, but each certificate also carries its own
    /// authority key id, so no two share an expansion.
    fn same_name_distinct_aki(n: u16) -> Vec<Arc<Certificate>> {
        let base = c("int2.pem");
        let aki_at = base
            .extensions
            .iter()
            .position(|e| e.oid == crate::oids::AUTHORITY_KEY_IDENTIFIER)
            .unwrap();
        (0..n)
            .map(|i| {
                variant(&base, i, |x| {
                    x.issuer = x.subject.clone();
                    // SEQUENCE { [0] keyIdentifier } with a per-certificate id.
                    let id = i.to_be_bytes();
                    x.extensions[aki_at].value = vec![0x30, 0x04, 0x80, 0x02, id[0], id[1]];
                })
            })
            .collect()
    }

    #[test]
    fn same_name_with_distinct_key_ids_is_bounded() {
        let certs = same_name_distinct_aki(1000);
        assert_ne!(certs[0].authority_key_id(), certs[1].authority_key_id());
        assert!(certs[0].authority_key_id().is_some());
        let pool = CertPool::new("loop", certs);
        let opts = BuildOptions::default();
        let start = Instant::now();
        let (paths, work) = super::build(
            &c("leaf2.pem"),
            &TrustAnchors::new("none", vec![]),
            &[&pool],
            at(),
            &opts,
        );
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        assert!(work <= work_bound(&opts, 1000), "{work}");
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].certs.len(), DEFAULT_MAX_DEPTH);
    }

    #[test]
    fn same_name_with_distinct_issuer_encodings_is_bounded() {
        // The issuer names all match, but no two are encoded alike. Lookups
        // are shared by name, not encoding, so this costs exactly what the
        // same flood with one encoding costs, and reaches the same depth.
        let base = c("int2.pem");
        let certs: Vec<_> = (0..1000u16)
            .map(|i| {
                variant(&base, i, |x| {
                    x.issuer = x.subject.clone();
                    x.issuer.der.extend(i.to_be_bytes());
                })
            })
            .collect();
        assert!(certs[0].issuer.matches(&certs[1].issuer));
        assert_ne!(certs[0].issuer.der, certs[1].issuer.der);
        let pool = CertPool::new("loop", certs);
        let none = TrustAnchors::new("none", vec![]);
        let opts = BuildOptions::default();
        let start = Instant::now();
        let (paths, work) = super::build(&c("leaf2.pem"), &none, &[&pool], at(), &opts);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(paths.len(), 1);
        assert!(paths[0].anchor.is_none());
        assert_eq!(paths[0].certs.len(), DEFAULT_MAX_DEPTH);
        let one_encoding = CertPool::new("loop", same_name_loop(1000));
        let (same, same_work) = super::build(&c("leaf2.pem"), &none, &[&one_encoding], at(), &opts);
        assert_eq!(work, same_work);
        assert_eq!(same[0].certs.len(), DEFAULT_MAX_DEPTH);
        assert!(work <= work_bound(&opts, 1000), "{work}");
    }

    /// The documented bound on the builder's own work (see `DEFAULT_MAX_STEPS`).
    /// Every lookup starts with budget left, so lookups describe at most
    /// `max_steps + largest_lookup` candidates. Each candidate tried costs a
    /// step; each loop may look at one more after the budget runs out; a
    /// key-id group's members, skipped in the second pass, were all tried in
    /// the first; there is one `search` call per candidate tried, plus one.
    fn work_bound(opts: &BuildOptions, largest_lookup: usize) -> usize {
        6 * opts.max_steps + largest_lookup + 3
    }

    #[test]
    fn many_same_name_distinct_key_ids_do_bounded_work() {
        let n = 5000;
        let pool = CertPool::new("flood", same_name_distinct_aki(n));
        let opts = BuildOptions::default();
        let start = Instant::now();
        let (paths, work) = super::build(
            &c("leaf2.pem"),
            &TrustAnchors::new("none", vec![]),
            &[&pool],
            at(),
            &opts,
        );
        let elapsed = start.elapsed();
        assert!(
            work <= work_bound(&opts, n.into()),
            "work {work} over the bound {}",
            work_bound(&opts, n.into())
        );
        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
        assert_eq!(paths.len(), 1);
        assert!(paths[0].anchor.is_none());
        assert_eq!(paths[0].certs.len(), DEFAULT_MAX_DEPTH);
    }

    #[test]
    fn unrelated_fillers_do_not_slow_issuer_lookups() {
        // leaf2's issuer name is offered by 3000 certificates, each issued by
        // its own name that nothing else has: 3000 dead ends, each needing a
        // lookup. 10 000 certificates with other names share the pool.
        let name = |cn: &str| {
            crate::name::Name::from_der(&crate::name::encode_for_test(&[
                &[("2.5.4.6", 19, "US")],
                &[("2.5.4.10", 19, "Rusty ASN.1 Tests")],
                &[("2.5.4.3", 12, cn)],
            ]))
            .unwrap()
        };
        let base = c("int2.pem");
        let mut certs: Vec<_> = (0..3000u16)
            .map(|i| variant(&base, i, |x| x.issuer = name(&format!("dead end {i}"))))
            .collect();
        certs.extend((0..10_000u16).map(|i| {
            variant(&base, 3000 + i, |x| {
                x.subject = name(&format!("filler {i}"));
                x.issuer = x.subject.clone();
            })
        }));
        let pool = CertPool::new("crowd", certs);
        let start = Instant::now();
        let paths = build(
            &c("leaf2.pem"),
            &TrustAnchors::new("none", vec![]),
            &[&pool],
        );
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].certs.len(), 2);
    }

    #[test]
    fn large_same_name_pool_is_bounded() {
        let pool = CertPool::new("loop", same_name_loop(1000));
        let opts = BuildOptions::default();
        let start = Instant::now();
        let (paths, work) = super::build(
            &c("leaf2.pem"),
            &TrustAnchors::new("none", vec![]),
            &[&pool],
            at(),
            &opts,
        );
        assert!(work <= work_bound(&opts, 1000), "{work}");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].certs.len(), DEFAULT_MAX_DEPTH);
    }
}
