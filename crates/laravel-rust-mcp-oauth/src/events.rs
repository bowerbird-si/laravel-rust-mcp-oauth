//! ID-only events published after the corresponding database transaction commits.

use laravel::event::Event;

/// A new grant was persisted.
#[derive(Clone, Debug, Event)]
pub struct GrantCreated {
    /// ID of the new grant.
    pub grant_id: String,
}

/// A grant and its tokens were revoked.
#[derive(Clone, Debug, Event)]
pub struct GrantRevoked {
    /// ID of the revoked grant.
    pub grant_id: String,
    /// Why the grant was revoked.
    pub reason: RevocationReason,
}

/// Why a grant was revoked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevocationReason {
    /// A user disconnected the application.
    User,
    /// A refresh token was replayed.
    Replay,
    /// The revoked grant was removed by retention pruning.
    Prune,
    /// The host application requested revocation.
    Application,
}

/// A refresh token replay resulted in the revocation of its grant.
#[derive(Clone, Debug, Event)]
pub struct RefreshTokenReplayed {
    /// ID of the affected grant.
    pub grant_id: String,
    /// ID of the replayed token row.
    pub token_id: i64,
}
