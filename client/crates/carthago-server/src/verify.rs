use std::path::Path;

use carthago_crypto::time::now_unix;
use carthago_crypto::token::{
    key_id, Claims, TokenError, TokenKeys, DEFAULT_LEEWAY_SECS, TOKEN_ISSUER,
};
use carthago_crypto::VerifyingKey;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct PublishedKey {
    kid: String,
    public_key: String,
}

/// The gateway's `public-keys.json` (served at `/v1/keys`).
#[derive(Debug, Deserialize)]
pub struct PublicKeysJson {
    server_identity: PublishedKey,
    #[serde(default)]
    server_identity_backup: Option<PublishedKey>,
    token_keys: Vec<PublishedKey>,
}

pub struct PublicKeys {
    pub server_identity: VerifyingKey,
    pub server_identity_backup: Option<VerifyingKey>,
    pub token_keys: TokenKeys,
}

impl PublicKeys {
    pub fn parse(json: &str) -> Result<Self, String> {
        let j: PublicKeysJson =
            serde_json::from_str(json).map_err(|e| format!("public keys json: {e}"))?;
        let server_identity = parse_key(&j.server_identity)?;
        let server_identity_backup = j
            .server_identity_backup
            .as_ref()
            .map(parse_key)
            .transpose()?;
        let mut token_keys = TokenKeys::new();
        for k in &j.token_keys {
            token_keys.insert(parse_key(k)?);
        }
        if token_keys.is_empty() {
            return Err("public keys json: no token keys".into());
        }
        Ok(Self {
            server_identity,
            server_identity_backup,
            token_keys,
        })
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let p = path.as_ref();
        Self::parse(&std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?)
    }
}

fn parse_key(k: &PublishedKey) -> Result<VerifyingKey, String> {
    let b: [u8; 32] = hex::decode(&k.public_key)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("key {}: not 32 hex bytes", k.kid))?;
    let key = VerifyingKey::from_bytes(&b)
        .map_err(|_| format!("key {}: invalid Ed25519 point", k.kid))?;
    if key_id(&key) != k.kid {
        return Err(format!("key {}: kid does not match the key", k.kid));
    }
    Ok(key)
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error("issuer {0:?} is not the Carthago Gateway")]
    WrongIssuer(String),
    #[error("token is for tenant {got:?}, this server is {want:?}")]
    WrongTenant { got: String, want: String },
    #[error("trust level {got} below the required {need}")]
    TrustTooLow { got: u32, need: u32 },
    #[error("token was issued to another player")]
    WrongPlayer,
    #[error("the device key last answered the gateway {age_secs} s ago, more than the {max_secs} s allowed")]
    AttestationTooOld { age_secs: i64, max_secs: i64 },
    #[error("token does not say when the device key last answered the gateway")]
    AttestationUndated,
}

impl VerifyError {
    /// Stable reason string for logs and the player-facing reject.
    pub fn class(&self) -> &'static str {
        match self {
            Self::Token(t) => t.class(),
            Self::WrongIssuer(_) => "wrong_issuer",
            Self::WrongTenant { .. } => "wrong_tenant",
            Self::TrustTooLow { .. } => "trust_too_low",
            Self::WrongPlayer => "wrong_player",
            Self::AttestationTooOld { .. } => "attestation_too_old",
            Self::AttestationUndated => "attestation_undated",
        }
    }
}

/// Offline verifier for one tenant's game servers.
pub struct Verifier {
    keys: TokenKeys,
    tenant: String,
    min_trust: u32,
    leeway_secs: i64,
    max_attestation_age_secs: Option<i64>,
}

impl Verifier {
    pub fn new(keys: TokenKeys, tenant: impl Into<String>) -> Self {
        Self {
            keys,
            tenant: tenant.into(),
            min_trust: 0,
            leeway_secs: DEFAULT_LEEWAY_SECS,
            max_attestation_age_secs: None,
        }
    }

    /// Ranked queues can require e.g. trust level 2 (attested TPM device key).
    pub fn with_min_trust(mut self, level: u32) -> Self {
        self.min_trust = level;
        self
    }

    /// Refuses a token whose `attested_at` is older than `secs` (plus the leeway), or that
    /// has none. The gateway lowers a session by itself once its own limit has passed
    /// (`-attest-max-age`); this is for a server that wants a tighter one at the door.
    /// A software device key never has `attested_at`, so use it together with
    /// [`Verifier::with_min_trust`] of 1 or more.
    pub fn with_max_attestation_age(mut self, secs: i64) -> Self {
        self.max_attestation_age_secs = Some(secs);
        self
    }

    pub fn with_leeway(mut self, secs: i64) -> Self {
        self.leeway_secs = secs;
        self
    }

    /// Verifies a token without saying whose it should be. A valid token says that the
    /// gateway opened a session for the player named in it, not that the connection
    /// presenting it is that player: a token handed to somebody else passes here. A game
    /// server knows which account is connecting and should use
    /// [`Verifier::verify_for_player`].
    pub fn verify(&self, token: &str) -> Result<Claims, VerifyError> {
        self.verify_at(token, now_unix())
    }

    /// Verifies a token and that it was issued to `player_hash`: the same value the game
    /// client gave the SDK when it asked for the session (the studio's hash of the account
    /// the game server has authenticated on this connection). A token another account
    /// obtained is refused as `wrong_player`.
    pub fn verify_for_player(&self, token: &str, player_hash: &str) -> Result<Claims, VerifyError> {
        self.verify_for_player_at(token, player_hash, now_unix())
    }

    pub fn verify_for_player_at(
        &self,
        token: &str,
        player_hash: &str,
        now_unix: i64,
    ) -> Result<Claims, VerifyError> {
        let c = self.verify_at(token, now_unix)?;
        // An empty name binds nothing, and the reserved unbound: prefix belongs to
        // sessions with no account; both are refused so a caller can never admit an
        // unbound session as a player.
        if player_hash.is_empty()
            || player_hash.starts_with(carthago_crypto::UNBOUND_PLAYER_PREFIX)
            || c.player_hash != player_hash
        {
            return Err(VerifyError::WrongPlayer);
        }
        Ok(c)
    }

    pub fn verify_at(&self, token: &str, now_unix: i64) -> Result<Claims, VerifyError> {
        let c = self.keys.verify(token.trim(), now_unix, self.leeway_secs)?;
        if c.iss != TOKEN_ISSUER {
            return Err(VerifyError::WrongIssuer(c.iss));
        }
        if c.tenant != self.tenant {
            return Err(VerifyError::WrongTenant {
                got: c.tenant,
                want: self.tenant.clone(),
            });
        }
        if c.trust_level < self.min_trust {
            return Err(VerifyError::TrustTooLow {
                got: c.trust_level,
                need: self.min_trust,
            });
        }
        if let Some(max_secs) = self.max_attestation_age_secs {
            let at = c
                .attested_at_unix()
                .ok_or(VerifyError::AttestationUndated)?;
            let age_secs = now_unix - at;
            if age_secs > max_secs + self.leeway_secs {
                return Err(VerifyError::AttestationTooOld { age_secs, max_secs });
            }
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carthago_crypto::time::format_rfc3339;
    use carthago_crypto::token::sign_token;
    use carthago_crypto::SigningKey;

    const NOW: i64 = 1_800_000_000;

    fn claims(tenant: &str, trust: u32) -> Claims {
        Claims {
            iss: TOKEN_ISSUER.into(),
            tenant: tenant.into(),
            player_hash: "p".into(),
            device_id: "d".into(),
            session_id: "00112233445566778899aabbccddeeff".into(),
            iat: format_rfc3339(NOW),
            exp: format_rfc3339(NOW + 900),
            trust_level: trust,
            attest_flags: 0,
            attested_at: String::new(),
            player_bound: true,
        }
    }

    fn setup() -> (SigningKey, Verifier) {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let mut keys = TokenKeys::new();
        keys.insert(sk.verifying_key());
        (sk, Verifier::new(keys, "demo"))
    }

    #[test]
    fn accepts_valid_and_rejects_tamper_expiry_tenant_trust() {
        let (sk, v) = setup();
        let tok = sign_token(&sk, &claims("demo", 2));
        assert_eq!(v.verify_at(&tok, NOW + 10).unwrap().trust_level, 2);

        assert_eq!(
            v.verify_at(&tok, NOW + 900 + 31).unwrap_err().class(),
            "expired"
        );
        assert!(v.verify_at(&tok, NOW + 900 + 29).is_ok(), "within leeway");
        assert_eq!(
            v.verify_at(&tok, NOW - 31).unwrap_err().class(),
            "not_yet_valid"
        );

        // Flip one bit in each part of the payload (claims, then signature).
        let prefix = "v4.public.".len();
        for pos in [prefix + 5, prefix + 120] {
            let mut b = tok.clone().into_bytes();
            b[pos] = if b[pos] == b'A' { b'B' } else { b'A' };
            let t = String::from_utf8(b).unwrap();
            assert!(v.verify_at(&t, NOW).is_err(), "tamper at {pos} accepted");
        }

        assert_eq!(
            v.verify_at(&sign_token(&sk, &claims("other", 2)), NOW)
                .unwrap_err()
                .class(),
            "wrong_tenant"
        );
        let strict = setup().1.with_min_trust(3);
        assert_eq!(
            strict.verify_at(&tok, NOW).unwrap_err().class(),
            "trust_too_low"
        );

        let other = SigningKey::from_bytes(&[8; 32]);
        assert_eq!(
            v.verify_at(&sign_token(&other, &claims("demo", 2)), NOW)
                .unwrap_err()
                .class(),
            "unknown_key"
        );
    }

    /// A token is good for the player it was issued to and for nobody else, however valid
    /// it is otherwise.
    #[test]
    fn binds_the_token_to_the_player() {
        let (sk, v) = setup();
        let tok = sign_token(&sk, &claims("demo", 2));
        assert_eq!(
            v.verify_for_player_at(&tok, "p", NOW).unwrap().player_hash,
            "p"
        );
        for other in ["q", "P", "p ", ""] {
            assert_eq!(
                v.verify_for_player_at(&tok, other, NOW)
                    .unwrap_err()
                    .class(),
                "wrong_player",
                "accepted for {other:?}"
            );
        }
        // The other checks come first and still apply.
        assert_eq!(
            v.verify_for_player_at(&tok, "p", NOW + 900 + 31)
                .unwrap_err()
                .class(),
            "expired"
        );
        assert_eq!(
            v.verify_for_player_at(&sign_token(&sk, &claims("other", 2)), "p", NOW)
                .unwrap_err()
                .class(),
            "wrong_tenant"
        );
        // A token issued without a player name cannot be bound to one.
        let mut anon = claims("demo", 2);
        anon.player_hash = String::new();
        assert_eq!(
            v.verify_for_player_at(&sign_token(&sk, &anon), "", NOW)
                .unwrap_err()
                .class(),
            "wrong_player"
        );
        // An unbound session's reserved prefix is always refused, even if a caller
        // passes the same string.
        let mut unbound = claims("demo", 2);
        unbound.player_hash = "unbound:0123456789abcdef0123456789abcdef".into();
        unbound.player_bound = false;
        assert_eq!(
            v.verify_for_player_at(&sign_token(&sk, &unbound), &unbound.player_hash, NOW)
                .unwrap_err()
                .class(),
            "wrong_player"
        );
    }

    /// A server can ask for a recent answer from the device key: an old one, a missing
    /// one and a level the gateway lowered are all refused.
    #[test]
    fn attestation_age_and_expiry() {
        let (sk, v) = setup();
        let v = v.with_min_trust(2).with_max_attestation_age(600);
        let mut c = claims("demo", 2);
        c.attested_at = format_rfc3339(NOW - 300);
        let fresh = sign_token(&sk, &c);
        assert_eq!(v.verify_at(&fresh, NOW).unwrap().attested_at, c.attested_at);
        assert!(v.verify_at(&fresh, NOW + 300 + 29).is_ok(), "within leeway");
        assert_eq!(
            v.verify_at(&fresh, NOW + 300 + 31).unwrap_err().class(),
            "attestation_too_old"
        );
        assert_eq!(
            v.verify_at(&sign_token(&sk, &claims("demo", 2)), NOW)
                .unwrap_err()
                .class(),
            "attestation_undated"
        );
        // What the gateway issues once the attestation ran out: level 1 with the flag.
        let mut lowered = c.clone();
        lowered.trust_level = 1;
        lowered.attest_flags = carthago_crypto::trust::ATTESTATION_EXPIRED | 0xfff;
        assert_eq!(
            v.verify_at(&sign_token(&sk, &lowered), NOW)
                .unwrap_err()
                .class(),
            "trust_too_low"
        );
        // Without the option nothing about the age is asked.
        let plain = setup().1;
        assert!(plain
            .verify_at(&sign_token(&sk, &claims("demo", 2)), NOW)
            .is_ok());
    }

    #[test]
    fn parses_gateway_public_keys() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let pk = sk.verifying_key();
        let j = format!(
            r#"{{"server_identity":{{"kid":"{k}","public_key":"{h}"}},"token_keys":[{{"kid":"{k}","public_key":"{h}"}}]}}"#,
            k = key_id(&pk),
            h = hex::encode(pk.as_bytes())
        );
        let keys = PublicKeys::parse(&j).unwrap();
        assert_eq!(keys.token_keys.len(), 1);
        assert!(PublicKeys::parse(&j.replace(&key_id(&pk), "0000000000000000")).is_err());
    }
}
