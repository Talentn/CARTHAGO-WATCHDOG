use carthago_crypto::ticket::{
    issue_ticket, new_ticket, ticket_key, TicketError, DEFAULT_TICKET_TTL_SECS, MAX_TICKET_TTL_SECS,
};
use carthago_crypto::time::now_unix;

/// Issues short-lived, single-use player tickets for one studio.
///
/// The studio's login backend or game server constructs this with the studio's server key
/// (or the derived 32-byte ticket key so a login service never holds the server key),
/// issues a ticket after authenticating a player, and hands the text to the client to
/// pass to `Runtime::begin_session_with_ticket` / `carthago_begin_session_with_ticket`.
#[derive(Clone)]
pub struct TicketIssuer {
    tenant: String,
    key: [u8; 32],
}

impl TicketIssuer {
    /// Derives the ticket key from the studio's server key.
    pub fn from_server_key(tenant: impl Into<String>, server_key: &str) -> Self {
        Self {
            tenant: tenant.into(),
            key: ticket_key(server_key),
        }
    }

    /// Uses a pre-derived 32-byte ticket key (`carthago_crypto::ticket_key`).
    pub fn from_ticket_key(tenant: impl Into<String>, key: [u8; 32]) -> Self {
        Self {
            tenant: tenant.into(),
            key,
        }
    }

    /// Issues a ticket valid for `ttl_secs` (`0` uses [`DEFAULT_TICKET_TTL_SECS`], 5 min;
    /// max [`MAX_TICKET_TTL_SECS`], 15 min). Pass `device_id` when the client reported
    /// `Runtime::device_id` / `carthago_get_device_id` before login.
    pub fn issue(
        &self,
        player_hash: &str,
        device_id: Option<&str>,
        ttl_secs: i64,
    ) -> Result<String, TicketError> {
        self.issue_at(player_hash, device_id, now_unix(), ttl_secs)
    }

    pub fn issue_at(
        &self,
        player_hash: &str,
        device_id: Option<&str>,
        now_unix: i64,
        ttl_secs: i64,
    ) -> Result<String, TicketError> {
        let ttl = if ttl_secs == 0 {
            DEFAULT_TICKET_TTL_SECS
        } else {
            ttl_secs
        };
        if ttl <= 0 || ttl > MAX_TICKET_TTL_SECS {
            return Err(TicketError::Lifetime("ttl out of bounds"));
        }
        let t = new_ticket(
            self.tenant.clone(),
            player_hash,
            device_id.unwrap_or(""),
            now_unix,
            ttl,
        )?;
        issue_ticket(&self.key, &t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carthago_crypto::{verify_ticket, DEFAULT_LEEWAY_SECS};

    #[test]
    fn issue_and_verify() {
        let issuer = TicketIssuer::from_server_key("demo", "test-server-key");
        let now = 1_800_000_000;
        let text = issuer
            .issue_at("alice", Some("dev-123"), now, 0)
            .expect("issue");
        let got = verify_ticket(
            &[ticket_key("test-server-key")],
            &text,
            now + 10,
            DEFAULT_LEEWAY_SECS,
        )
        .expect("verify");
        assert_eq!(got.tenant, "demo");
        assert_eq!(got.player_hash, "alice");
        assert_eq!(got.device_id, "dev-123");
        assert_eq!(got.exp - got.iat, DEFAULT_TICKET_TTL_SECS);
        assert!(issuer.issue_at("unbound:abc", None, now, 60).is_err());
        assert!(issuer
            .issue_at("alice", None, now, MAX_TICKET_TTL_SECS + 1)
            .is_err());
    }
}
