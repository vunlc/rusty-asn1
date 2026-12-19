//! Certificate policies (RFC 5280 §6.1.3 d–f), without policy mapping.

use crate::ext::Policy;

use super::{Check, CheckKind, PolicyInput, Status};

/// Policy processing state for one path.
///
/// Until the policy set model is implemented, a request for an explicit
/// policy is `Unsupported`, never a silent pass. Without one, policies never
/// change the outcome (RFC 5280 §6.1.5 g with initial-explicit-policy unset).
#[derive(Debug)]
pub struct PolicyState {
    explicit: bool,
}

impl PolicyState {
    pub fn new(input: &PolicyInput) -> Self {
        PolicyState {
            explicit: input.initial_explicit_policy,
        }
    }

    /// Processes one certificate's policies; `None` when the extension is absent.
    pub fn apply(&mut self, _policies: Option<&[Policy]>) {}

    /// The Policies check for the target, if one is recorded.
    pub fn finish(&self) -> Option<Check> {
        self.explicit.then(|| {
            Check::new(
                CheckKind::Policies,
                Status::Unsupported,
                "Rusty ASN.1 can't check for an explicit certificate policy yet.",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_policy_is_unsupported_until_checked() {
        let s = PolicyState::new(&PolicyInput::default());
        assert!(s.finish().is_none());
        let mut s = PolicyState::new(&PolicyInput {
            initial_policy_set: None,
            initial_explicit_policy: true,
        });
        s.apply(None);
        assert_eq!(s.finish().unwrap().status, Status::Unsupported);
    }
}
