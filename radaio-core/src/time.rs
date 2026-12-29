//! Time claims. Every comparison uses checked arithmetic; overflow is a rejection, never a wrap.

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the Unix epoch, from the OS clock. Callers that need testability pass `now` explicitly instead.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Allowed clock skew between parties, in seconds.
pub const SKEW_S: u64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Why a token's time claims were refused.
pub enum TimeError {
    /// `iat >= exp`, or arithmetic overflow.
    Malformed,
    /// `iat` is further in the future than the allowed skew.
    IssuedInFuture,
    /// `now >= exp`.
    Expired,
    /// `exp - iat` exceeds the maximum lifetime for this claim type.
    LifetimeTooLong,
}

/// Validate an `(iat, exp)` pair against `now` and a maximum lifetime.
pub fn check_window(iat: u64, exp: u64, now: u64, max_lifetime_s: u64) -> Result<(), TimeError> {
    if iat >= exp {
        return Err(TimeError::Malformed);
    }
    let latest_iat = now.checked_add(SKEW_S).ok_or(TimeError::Malformed)?;
    if iat > latest_iat {
        return Err(TimeError::IssuedInFuture);
    }
    if now >= exp {
        return Err(TimeError::Expired);
    }
    let life = exp.checked_sub(iat).ok_or(TimeError::Malformed)?;
    if life > max_lifetime_s {
        return Err(TimeError::LifetimeTooLong);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_rules() {
        assert_eq!(check_window(100, 200, 150, 1000), Ok(()));
        assert_eq!(check_window(200, 200, 150, 1000), Err(TimeError::Malformed));
        assert_eq!(check_window(100, 200, 200, 1000), Err(TimeError::Expired));
        assert_eq!(
            check_window(100, 200, 150, 50),
            Err(TimeError::LifetimeTooLong)
        );
        assert_eq!(
            check_window(150 + SKEW_S + 1, 10_000, 150, 100_000),
            Err(TimeError::IssuedInFuture)
        );
        assert_eq!(check_window(150 + SKEW_S, 10_000, 150, 100_000), Ok(()));
        assert_eq!(
            check_window(0, u64::MAX, u64::MAX - 1, u64::MAX),
            Err(TimeError::Malformed)
        );
    }
}
