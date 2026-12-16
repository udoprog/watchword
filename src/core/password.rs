use std::boxed::Box;
use std::string::String;
use std::sync::LazyLock;

use because::Context;

/// Hashing a password failed.
#[derive(because::Error)]
pub struct PasswordError {
    message: Message,
    source: Option<Box<Source>>,
}

#[derive(because::Message)]
#[message("failed to hash password")]
struct Message;

#[derive(Debug, because::Source)]
enum Source {
    Bcrypt(bcrypt::BcryptError),
}

/// Hashes with bcrypt at its default cost, which keeps hashes interchangeable
/// with other bcrypt implementations.
pub fn hash_password(password: &str) -> Result<String, PasswordError> {
    bcrypt::hash(password, bcrypt::DEFAULT_COST).context(Message)
}

/// Hashes at bcrypt's lowest cost, which is quick to hash and to check, for
/// test users.
#[cfg(any(test, feature = "test-util"))]
pub(crate) fn hash_password_cheaply(password: &str) -> Result<String, PasswordError> {
    bcrypt::hash(password, 4).context(Message)
}

/// A malformed hash verifies as false.
pub fn verify_password(password: &str, hash: &str) -> bool {
    bcrypt::verify(password, hash).unwrap_or(false)
}

/// Stands in for [`dummy_hash`] if hashing fails. It is well formed and at
/// the default cost, so checking against it takes as long as a real check.
const FALLBACK_HASH: &str = "$2b$12$.....................................................";

/// A hash of a random password, to verify against when there is no real hash
/// so that a missing account takes as long as a wrong password.
pub fn dummy_hash() -> &'static str {
    static HASH: LazyLock<String> = LazyLock::new(|| {
        let password: [u8; 16] = rand::random();

        bcrypt::hash(password, bcrypt::DEFAULT_COST).unwrap_or_else(|error| {
            tracing::error!("failed to hash the dummy password: {error}");
            String::from(FALLBACK_HASH)
        })
    });

    &HASH
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_round_trip() {
        let hash = hash_password("correct horse").unwrap();
        assert!(verify_password("correct horse", &hash));
        assert!(!verify_password("wrong horse", &hash));
        assert!(!verify_password("correct horse", "not a hash"));
        assert!(!verify_password("", dummy_hash()));
    }

    #[test]
    fn fallback_hash_costs_as_much_as_a_real_one() {
        // `Ok` means the whole hash was computed rather than refused early.
        assert!(matches!(bcrypt::verify("", FALLBACK_HASH), Ok(false)));

        let parts: bcrypt::HashParts = FALLBACK_HASH.parse().unwrap();
        assert_eq!(parts.get_cost(), bcrypt::DEFAULT_COST);
    }
}
