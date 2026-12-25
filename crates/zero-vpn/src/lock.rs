//! The local lock PIN, hashed with a memory-hard KDF.
//!
//! The lock hides sensitive screens after idle time; it is a shoulder-surfing
//! guard, not disk encryption (the database itself is protected by file
//! permissions and, on a normal machine, full-disk encryption). A four-digit
//! PIN has only ten thousand values, so it is hashed with Argon2id and a
//! random salt: a fast hash would make the stored value a lookup table away
//! from the PIN.
//!
//! `pin_hash` returns a PHC string (`$argon2id$v=19$...`) that carries its own
//! salt and parameters; `pin_matches` re-derives and compares in constant
//! time. Nothing here ever stores the PIN itself.

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;

use crate::error::VpnError;

/// The shortest PIN the interface accepts.
pub const MIN_PIN: usize = 4;

/// Hash a PIN for storage. Refuses a PIN shorter than [`MIN_PIN`].
pub fn pin_hash(pin: &str) -> Result<String, VpnError> {
    if pin.chars().count() < MIN_PIN {
        return Err(VpnError::Failed {
            kind: crate::error::FailureKind::Config,
            reason: format!("the PIN needs at least {MIN_PIN} characters"),
        });
    }
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(pin.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| VpnError::Storage(error.to_string()))
}

/// Whether `pin` matches a stored hash. A malformed stored value is a no.
pub fn pin_matches(pin: &str, stored: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored) else {
        return false;
    };
    Argon2::default()
        .verify_password(pin.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_round_trips_and_a_wrong_one_fails() {
        let stored = pin_hash("4821").unwrap();
        assert!(pin_matches("4821", &stored));
        assert!(!pin_matches("4822", &stored));
        assert!(!pin_matches("", &stored));
    }

    #[test]
    fn the_hash_does_not_contain_the_pin() {
        let stored = pin_hash("4821").unwrap();
        assert!(!stored.contains("4821"));
        assert!(stored.starts_with("$argon2id$"));
    }

    #[test]
    fn the_same_pin_hashes_differently_each_time() {
        let a = pin_hash("4821").unwrap();
        let b = pin_hash("4821").unwrap();
        assert_ne!(a, b, "a random salt per hash");
        assert!(pin_matches("4821", &a) && pin_matches("4821", &b));
    }

    #[test]
    fn short_pins_and_garbage_hashes_are_refused() {
        assert!(pin_hash("123").is_err());
        assert!(!pin_matches("4821", "not-a-hash"));
        assert!(!pin_matches("4821", ""));
    }
}
