use crate::{
    simplex::{
        metrics::TimeoutReason,
        types::{Certificate, Proposal},
    },
    types::View,
};
use commonware_cryptography::{certificate::Scheme, Digest};
use commonware_utils::channel::{fallible::FallibleExt, mpsc};

/// Messages sent to the [super::actor::Actor].
pub enum Message<S: Scheme, D: Digest> {
    /// Leader's proposal from batcher.
    Proposal(Proposal<D>),
    /// Signal that the current view should timeout (if not already).
    Timeout(View, TimeoutReason),
    /// Certificate from batcher or resolver.
    ///
    /// The boolean indicates if the certificate came from the resolver.
    /// When true, the voter will not send it back to the resolver (to avoid "boomerang").
    Verified(Certificate<S, D>, bool),
}

/// The voter's mailbox.
///
/// JunoClaw patch (2026-12-20, g1 freezes): this mailbox is unbounded, so a
/// send into it never waits. In 2026.3.0 it was bounded, and the voter waits
/// for the batcher's answer to `update` inside its main loop without reading
/// this mailbox. When the batcher (or resolver) blocked forwarding into a
/// full mailbox, neither side could move again: voter, batcher and resolver
/// all stopped at once, while everything outside consensus kept running.
/// Upstream removed the same wait-for-each-other cycle in 2026.10.0
/// (non-blocking mailboxes, `update` without a reply). Senders into this
/// mailbox are the batcher (at most one forward per certificate kind per
/// view, deduplicated) and the resolver (certificates it fetched), so its
/// size is bounded by how many views are in flight, not by network volume.
/// Regression: `batcher::tests::test_update_is_answered_while_voter_mailbox_is_not_drained`.
#[derive(Clone)]
pub struct Mailbox<S: Scheme, D: Digest> {
    sender: mpsc::UnboundedSender<Message<S, D>>,
}

impl<S: Scheme, D: Digest> Mailbox<S, D> {
    /// Create a new mailbox.
    pub const fn new(sender: mpsc::UnboundedSender<Message<S, D>>) -> Self {
        Self { sender }
    }

    /// Send a leader's proposal.
    pub async fn proposal(&mut self, proposal: Proposal<D>) {
        self.sender.send_lossy(Message::Proposal(proposal));
    }

    /// Signal that the current view should timeout (if not already).
    pub async fn timeout(&mut self, view: View, reason: TimeoutReason) {
        self.sender.send_lossy(Message::Timeout(view, reason));
    }

    /// Send a recovered certificate.
    pub async fn recovered(&mut self, certificate: Certificate<S, D>) {
        self.sender.send_lossy(Message::Verified(certificate, false));
    }

    /// Send a resolved certificate.
    pub async fn resolved(&mut self, certificate: Certificate<S, D>) {
        self.sender.send_lossy(Message::Verified(certificate, true));
    }
}
