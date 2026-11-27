//! Admission of a player to a match: the token check, and what to do while the gateway
//! cannot be reached.
//!
//! A token is verified offline, so a game server can go on admitting players when its
//! channel to the gateway is down. During that time it receives no kick and no trust
//! change, and a session the gateway ended keeps a token that still verifies until it
//! expires. Whether that is acceptable is the studio's choice: [`Admission`] admits on
//! the token alone by default, and with [`Admission::fail_closed_after`] refuses new
//! players once the channel has been down for longer than a grace period. Players already
//! in the match are not touched either way; kicks that were decided meanwhile arrive when
//! the channel is back and the sessions are watched again.

use std::time::Duration;

use carthago_crypto::token::Claims;

use crate::kick::KickListener;
use crate::verify::{Verifier, VerifyError};

#[derive(Debug, thiserror::Error)]
pub enum AdmitError {
    #[error(transparent)]
    Verify(#[from] VerifyError),
    #[error("the gateway has been unreachable for {down_secs} s, more than the {grace_secs} s this server allows")]
    GatewayUnreachable { down_secs: u64, grace_secs: u64 },
}

impl AdmitError {
    /// Stable reason string for logs and the player-facing reject.
    pub fn class(&self) -> &'static str {
        match self {
            Self::Verify(e) => e.class(),
            Self::GatewayUnreachable { .. } => "gateway_unreachable",
        }
    }
}

pub struct Admission {
    verifier: Verifier,
    fail_closed_after: Option<Duration>,
}

impl Admission {
    /// Admits on a verified token whatever the state of the channel to the gateway.
    pub fn new(verifier: Verifier) -> Self {
        Self {
            verifier,
            fail_closed_after: None,
        }
    }

    /// Refuses new players once the channel to the gateway has been down for longer than
    /// `grace`. A short grace period rides out a gateway restart; zero refuses as soon as
    /// the channel is down.
    pub fn fail_closed_after(mut self, grace: Duration) -> Self {
        self.fail_closed_after = Some(grace);
        self
    }

    pub fn verifier(&self) -> &Verifier {
        &self.verifier
    }

    /// The rule of [`Admission::fail_closed_after`] for a channel that has been down for
    /// `down_for` (`None`: it is up).
    pub fn check_link(&self, down_for: Option<Duration>) -> Result<(), AdmitError> {
        match (self.fail_closed_after, down_for) {
            (Some(grace), Some(down)) if down > grace => Err(AdmitError::GatewayUnreachable {
                down_secs: down.as_secs(),
                grace_secs: grace.as_secs(),
            }),
            _ => Ok(()),
        }
    }

    /// Verifies `token` for the account `player_hash` (see
    /// [`Verifier::verify_for_player`]), applies the fail-closed rule and has the session
    /// watched for kicks. The token is checked first, so a bad token is refused as such
    /// whatever the state of the channel.
    pub fn admit(
        &self,
        kick: &KickListener,
        token: &str,
        player_hash: &str,
    ) -> Result<Claims, AdmitError> {
        let claims = self.verifier.verify_for_player(token, player_hash)?;
        self.check_link(kick.down_for())?;
        kick.watch(&claims.session_id);
        Ok(claims)
    }
}
