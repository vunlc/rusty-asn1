//! Certificate policies (RFC 5280 §6.1.3 d–f and §6.1.5 g), without policy
//! mapping.
//!
//! Without policy mapping the valid_policy_tree reduces to the set of its
//! leaves' policies: policyMappings make the path Unsupported before this
//! runs, and neither the inhibitAnyPolicy extension nor
//! initial-inhibit-any-policy is offered, so `inhibit_anyPolicy > 0` always
//! holds.

use std::collections::BTreeSet;

use const_oid::ObjectIdentifier;

use crate::ext::Policy;
use crate::oids::ANY_POLICY;

use super::{Check, CheckKind, PolicyInput, Status};

/// Policy processing state for one path.
#[derive(Debug)]
pub struct PolicyState {
    /// The policies of the valid_policy_tree's leaves; `None` is a NULL tree.
    set: Option<BTreeSet<ObjectIdentifier>>,
    /// The user-initial-policy-set; `None` is any policy.
    initial: Option<BTreeSet<ObjectIdentifier>>,
    explicit: bool,
}

impl PolicyState {
    pub fn new(input: &PolicyInput) -> Self {
        // A set that holds anyPolicy accepts any policy.
        let initial = input
            .initial_policy_set
            .as_ref()
            .filter(|set| !set.contains(&ANY_POLICY))
            .map(|set| set.iter().copied().collect());
        PolicyState {
            set: Some(BTreeSet::from([ANY_POLICY])),
            initial,
            explicit: input.initial_explicit_policy,
        }
    }

    /// Processes one certificate's policies; `None` when the extension is absent.
    pub fn apply(&mut self, policies: Option<&[Policy]>) {
        let (Some(current), Some(policies)) = (&self.set, policies) else {
            self.set = None;
            return;
        };
        let asserted: BTreeSet<ObjectIdentifier> = policies.iter().map(|p| p.oid).collect();
        let any_before = current.contains(&ANY_POLICY);
        let mut next: BTreeSet<ObjectIdentifier> = asserted
            .iter()
            .filter(|p| **p != ANY_POLICY && (any_before || current.contains(*p)))
            .copied()
            .collect();
        if asserted.contains(&ANY_POLICY) {
            next.extend(current.iter().copied());
        }
        self.set = (!next.is_empty()).then_some(next);
    }

    /// The Policies check for the target: recorded only when an explicit
    /// policy is required.
    pub fn finish(&self) -> Option<Check> {
        if !self.explicit {
            return None;
        }
        let user: BTreeSet<ObjectIdentifier> = match (&self.set, &self.initial) {
            (None, _) => BTreeSet::new(),
            (Some(authorities), None) => authorities.clone(),
            (Some(authorities), Some(initial)) => {
                // anyPolicy is never in `initial`, so the intersection drops it.
                let mut user: BTreeSet<ObjectIdentifier> =
                    authorities.intersection(initial).copied().collect();
                if authorities.contains(&ANY_POLICY) {
                    user.extend(initial.iter().copied());
                }
                user
            }
        };
        Some(if user.is_empty() {
            Check::new(
                CheckKind::Policies,
                Status::Fail,
                "No certificate policy is accepted by the whole path.",
            )
        } else {
            let names: Vec<String> = user
                .iter()
                .map(|p| {
                    if *p == ANY_POLICY {
                        "any policy".to_string()
                    } else {
                        p.to_string()
                    }
                })
                .collect();
            Check::new(
                CheckKind::Policies,
                Status::Pass,
                format!("Valid for policies: {}.", names.join(", ")),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid(s: &str) -> ObjectIdentifier {
        ObjectIdentifier::new_unwrap(s)
    }

    fn pol(oid: &ObjectIdentifier) -> Policy {
        Policy {
            oid: *oid,
            qualifiers: Vec::new(),
        }
    }

    #[test]
    fn policy_set_model() {
        let (p1, p2) = (
            oid("2.16.840.1.101.3.2.1.48.1"),
            oid("2.16.840.1.101.3.2.1.48.2"),
        );
        let mut s = PolicyState::new(&PolicyInput {
            initial_policy_set: Some(vec![p2]),
            initial_explicit_policy: true,
        });
        s.apply(Some(&[pol(&p1)]));
        s.apply(Some(&[pol(&ANY_POLICY)]));
        assert_eq!(s.finish().unwrap().status, Status::Fail);
        let mut s = PolicyState::new(&PolicyInput {
            initial_policy_set: None,
            initial_explicit_policy: true,
        });
        s.apply(Some(&[pol(&p1)]));
        s.apply(None);
        assert_eq!(
            s.finish().unwrap().explanation,
            "No certificate policy is accepted by the whole path."
        );
    }

    fn run(initial: Option<&[ObjectIdentifier]>, path: &[Option<&[Policy]>]) -> Option<Check> {
        let mut s = PolicyState::new(&PolicyInput {
            initial_policy_set: initial.map(<[ObjectIdentifier]>::to_vec),
            initial_explicit_policy: true,
        });
        for p in path {
            s.apply(*p);
        }
        s.finish()
    }

    fn outcome(check: Option<Check>) -> (Status, String) {
        let c = check.expect("a Policies check");
        assert_eq!(c.kind, CheckKind::Policies);
        (c.status, c.explanation)
    }

    const P1: &str = "2.16.840.1.101.3.2.1.48.1";
    const P2: &str = "2.16.840.1.101.3.2.1.48.2";
    const P3: &str = "2.16.840.1.101.3.2.1.48.3";

    #[test]
    fn no_check_without_explicit_policy() {
        let mut s = PolicyState::new(&PolicyInput::default());
        s.apply(None);
        assert!(s.finish().is_none());
        let mut s = PolicyState::new(&PolicyInput {
            initial_policy_set: Some(vec![oid(P1)]),
            initial_explicit_policy: false,
        });
        s.apply(Some(&[pol(&oid(P2))]));
        assert!(s.finish().is_none());
    }

    #[test]
    fn explicit_policy_passes_with_the_accepted_policies() {
        let (p1, p2, p3) = (oid(P1), oid(P2), oid(P3));
        assert_eq!(
            outcome(run(None, &[Some(&[pol(&p1), pol(&p3)]), Some(&[pol(&p1)])])),
            (Status::Pass, format!("Valid for policies: {P1}."))
        );
        assert_eq!(
            outcome(run(None, &[Some(&[pol(&ANY_POLICY)])])),
            (Status::Pass, "Valid for policies: any policy.".to_string())
        );
        // anyPolicy below a specific policy keeps it.
        assert_eq!(
            outcome(run(None, &[Some(&[pol(&p1)]), Some(&[pol(&ANY_POLICY)])])),
            (Status::Pass, format!("Valid for policies: {P1}."))
        );
        // The user set is intersected with what the path accepts.
        assert_eq!(
            outcome(run(Some(&[p1, p2]), &[Some(&[pol(&p1), pol(&p3)])])),
            (Status::Pass, format!("Valid for policies: {P1}."))
        );
        // An anyPolicy path accepts exactly the user's set, not other policies.
        assert_eq!(
            outcome(run(
                Some(&[p2]),
                &[
                    Some(&[pol(&ANY_POLICY), pol(&p3)]),
                    Some(&[pol(&ANY_POLICY)])
                ]
            )),
            (Status::Pass, format!("Valid for policies: {P2}."))
        );
        // A user set holding anyPolicy means any policy.
        assert_eq!(
            outcome(run(Some(&[ANY_POLICY]), &[Some(&[pol(&p3)])])),
            (Status::Pass, format!("Valid for policies: {P3}."))
        );
    }

    #[test]
    fn explicit_policy_fails_when_the_tree_empties() {
        let (p1, p2) = (oid(P1), oid(P2));
        let fail = (
            Status::Fail,
            "No certificate policy is accepted by the whole path.".to_string(),
        );
        // Disjoint policies leave nothing.
        assert_eq!(
            outcome(run(None, &[Some(&[pol(&p1)]), Some(&[pol(&p2)])])),
            fail
        );
        // A NULL tree stays NULL even if a later certificate asserts anyPolicy.
        assert_eq!(outcome(run(None, &[None, Some(&[pol(&ANY_POLICY)])])), fail);
        // An empty user set accepts nothing.
        assert_eq!(outcome(run(Some(&[]), &[Some(&[pol(&ANY_POLICY)])])), fail);
    }
}
