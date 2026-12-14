use std::time::Duration;

use openidconnect::{Nonce, PkceCodeVerifier};

use crate::Error;

pub const TRANSACTION_TTL: Duration = Duration::from_secs(300);

/// The one-time secrets a login needs at its callback. The caller stores them, so the callback
/// may reach any node.
pub struct PendingLogin {
    pub(crate) nonce: Nonce,
    pub(crate) pkce: PkceCodeVerifier,
}

impl PendingLogin {
    /// Text to keep server-side until the callback; the caller's key binds it to the browser.
    pub fn to_stored(&self) -> String {
        format!("{}.{}", self.nonce.secret(), self.pkce.secret())
    }

    pub fn from_stored(stored: &str) -> Result<Self, Error> {
        match stored.split_once('.') {
            Some((nonce, pkce)) if !nonce.is_empty() && !pkce.is_empty() => Ok(Self {
                nonce: Nonce::new(nonce.to_owned()),
                pkce: PkceCodeVerifier::new(pkce.to_owned()),
            }),
            _ => Err(Error::TransactionRejected),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_form_round_trips() {
        let pending = PendingLogin {
            nonce: Nonce::new_random(),
            pkce: PkceCodeVerifier::new("verifier.value".into()),
        };
        let restored = PendingLogin::from_stored(&pending.to_stored()).unwrap();
        assert_eq!(restored.nonce.secret(), pending.nonce.secret());
        assert_eq!(restored.pkce.secret(), "verifier.value");
        for broken in ["", "nonce", ".verifier", "nonce."] {
            assert!(PendingLogin::from_stored(broken).is_err(), "{broken}");
        }
    }
}
