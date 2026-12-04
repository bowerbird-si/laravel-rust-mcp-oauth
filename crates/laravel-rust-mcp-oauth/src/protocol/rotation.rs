//! Decide how to handle a presented refresh token using locked token state.

use jiff::{SignedDuration, Timestamp};

/// State of the refresh token presented by the client.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RefreshState {
    /// When the token was revoked, if it was revoked.
    pub revoked_at: Option<Timestamp>,
    /// When the token was first rotated, if it was rotated.
    pub rotated_at: Option<Timestamp>,
    /// When the refresh token expires. Absence means there is no usable refresh token.
    pub refresh_expires_at: Option<Timestamp>,
    /// Whether the grant can no longer issue tokens.
    pub grant_revoked: bool,
}

/// State of the presented refresh token's current successor.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SuccessorState {
    /// When the successor was rotated, if it was used to refresh.
    pub rotated_at: Option<Timestamp>,
    /// When the successor was revoked, if already revoked.
    pub revoked_at: Option<Timestamp>,
}

/// How to handle the refresh attempt within its transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Issue a new pair and mark the presented token as rotated and revoked.
    Rotate,
    /// Replace the unused successor while keeping the original rotation timestamp.
    RetryWithinGrace {
        /// Whether the successor still needs to be revoked.
        revoke_successor: bool,
    },
    /// Revoke the grant, commit, and report a replay.
    Replay,
    /// Reject the token without revoking the grant.
    Dead,
}

/// Decide from a consistent view of the token, grant, and successor.
///
/// The grace window is inclusive at both ends and is measured from the first rotation.
/// The caller applies the decision and checks client ownership and grant eligibility.
///
/// ```
/// use jiff::{SignedDuration, Timestamp};
/// use laravel_rust_mcp_oauth::protocol::rotation::{Decision, RefreshState, decide};
/// let now = Timestamp::UNIX_EPOCH;
/// let token = RefreshState { refresh_expires_at: Some(Timestamp::MAX), ..Default::default() };
/// assert_eq!(decide(token, None, now, SignedDuration::from_secs(120)), Decision::Rotate);
/// ```
pub fn decide(
    token: RefreshState,
    successor: Option<SuccessorState>,
    now: Timestamp,
    grace: SignedDuration,
) -> Decision {
    if token.grant_revoked {
        return Decision::Dead;
    }
    if token.revoked_at.is_some() && token.rotated_at.is_none() {
        return Decision::Replay;
    }
    if token.refresh_expires_at.is_none_or(|expires| expires < now) {
        return Decision::Dead;
    }

    let Some(rotated_at) = token.rotated_at else {
        return Decision::Rotate;
    };
    let elapsed = now.duration_since(rotated_at);
    if elapsed < SignedDuration::ZERO || elapsed > grace {
        return Decision::Replay;
    }

    match successor {
        Some(successor) if successor.rotated_at.is_none() => Decision::RetryWithinGrace {
            revoke_successor: successor.revoked_at.is_none(),
        },
        _ => Decision::Replay,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const GRACE: SignedDuration = SignedDuration::from_secs(120);

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_second(seconds).unwrap()
    }

    #[test]
    fn refresh_decision_covers_token_grant_and_successor_state() {
        let now = at(600);
        let fresh = RefreshState {
            refresh_expires_at: Some(at(601)),
            ..RefreshState::default()
        };
        let rotated = RefreshState {
            rotated_at: Some(at(481)),
            revoked_at: Some(at(481)),
            ..fresh
        };
        let revoked = RefreshState {
            revoked_at: Some(at(481)),
            ..fresh
        };
        let unused = SuccessorState::default();
        let used = SuccessorState {
            rotated_at: Some(at(599)),
            revoked_at: Some(at(599)),
        };
        let already_revoked = SuccessorState {
            revoked_at: Some(at(599)),
            ..unused
        };
        let retry = Decision::RetryWithinGrace {
            revoke_successor: true,
        };
        let replay = Decision::Replay;
        let dead = Decision::Dead;

        for (case, token, successor, expected) in [
            ("active", fresh, None, Decision::Rotate),
            (
                "expires at now",
                RefreshState {
                    refresh_expires_at: Some(now),
                    ..fresh
                },
                None,
                Decision::Rotate,
            ),
            (
                "revoked grant",
                RefreshState {
                    grant_revoked: true,
                    ..revoked
                },
                None,
                dead,
            ),
            ("missing expiry", RefreshState::default(), None, dead),
            (
                "expired active",
                RefreshState {
                    refresh_expires_at: Some(at(599)),
                    ..fresh
                },
                None,
                dead,
            ),
            ("replaced unused token", revoked, None, replay),
            (
                "expired replaced token",
                RefreshState {
                    refresh_expires_at: Some(at(599)),
                    ..revoked
                },
                None,
                replay,
            ),
            (
                "replaced token without expiry",
                RefreshState {
                    refresh_expires_at: None,
                    ..revoked
                },
                None,
                replay,
            ),
            (
                "expired rotated token",
                RefreshState {
                    refresh_expires_at: Some(at(599)),
                    ..rotated
                },
                Some(unused),
                dead,
            ),
            (
                "rotated token without expiry",
                RefreshState {
                    refresh_expires_at: None,
                    ..rotated
                },
                Some(unused),
                dead,
            ),
            (
                "rotated token with revoked grant",
                RefreshState {
                    grant_revoked: true,
                    ..rotated
                },
                Some(unused),
                dead,
            ),
            ("lost response", rotated, Some(unused), retry),
            (
                "rotation timestamp persists without revocation timestamp",
                RefreshState {
                    revoked_at: None,
                    ..rotated
                },
                Some(unused),
                retry,
            ),
            (
                "same instant",
                RefreshState {
                    rotated_at: Some(now),
                    ..rotated
                },
                Some(unused),
                retry,
            ),
            (
                "grace boundary",
                RefreshState {
                    rotated_at: Some(at(480)),
                    ..rotated
                },
                Some(unused),
                retry,
            ),
            (
                "past grace",
                RefreshState {
                    rotated_at: Some(at(479)),
                    ..rotated
                },
                Some(unused),
                replay,
            ),
            (
                "clock moved backward",
                RefreshState {
                    rotated_at: Some(at(601)),
                    ..rotated
                },
                Some(unused),
                replay,
            ),
            ("successor missing", rotated, None, replay),
            ("successor used", rotated, Some(used), replay),
            (
                "successor used without revocation timestamp",
                rotated,
                Some(SuccessorState {
                    revoked_at: None,
                    ..used
                }),
                replay,
            ),
            (
                "successor already revoked",
                rotated,
                Some(already_revoked),
                Decision::RetryWithinGrace {
                    revoke_successor: false,
                },
            ),
        ] {
            assert_eq!(decide(token, successor, now, GRACE), expected, "{case}");
        }
    }

    #[test]
    fn handles_timestamp_extremes_and_subsecond_boundaries() {
        let token = RefreshState {
            rotated_at: Some(Timestamp::MIN),
            refresh_expires_at: Some(Timestamp::MAX),
            ..RefreshState::default()
        };
        let successor = Some(SuccessorState::default());
        assert_eq!(decide(token, successor, Timestamp::MAX, GRACE), Decision::Replay);

        let now = Timestamp::new(120, 1).unwrap();
        let token = RefreshState {
            rotated_at: Some(Timestamp::UNIX_EPOCH),
            ..token
        };
        assert_eq!(decide(token, successor, now, GRACE), Decision::Replay);
    }

    proptest! {
        #[test]
        fn nothing_outside_the_grace_window_can_retry(
            rotated_at in -1_000_000_000i64..1_000_000_000,
            grace_seconds in 0i64..1_000_000,
            over_by in 1i64..1_000_000,
            successor_revoked in any::<bool>(),
        ) {
            let token = RefreshState {
                rotated_at: Some(at(rotated_at)),
                revoked_at: Some(at(rotated_at)),
                refresh_expires_at: Some(Timestamp::MAX),
                grant_revoked: false,
            };
            let successor = Some(SuccessorState {
                rotated_at: None,
                revoked_at: successor_revoked.then(|| at(rotated_at)),
            });
            let grace = SignedDuration::from_secs(grace_seconds);
            for now in [at(rotated_at - over_by), at(rotated_at + grace_seconds + over_by)] {
                prop_assert_eq!(decide(token, successor, now, grace), Decision::Replay);
            }
        }
    }
}
