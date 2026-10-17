//! An optional TLS session ticketer, for server-side resumption.
//!
//! Tickets are sealed with AES-256-GCM under a key that only ever exists in
//! memory.  With the `std` feature, `Ticketer::new` has it rotated by rustls'
//! `TicketRotator`, so a recovered ticket cannot be decrypted once its key has
//! been retired.  Without it, rustls has no rotator to offer that works
//! everywhere (its `TicketSwitcher` wants a lock and a clock from the caller),
//! so [`Ticketer::single_key`] is the building block instead.

use alloc::boxed::Box;
#[cfg(feature = "std")]
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use cryptoxide::aes_gcm::{AesGcm256, DecryptionResult, Tag};
use rustls::crypto::GetRandomFailed;
use rustls::server::ProducesTickets;
#[cfg(feature = "std")]
use rustls::{ticketer, Error};

use crate::random;

/// How long a ticket is advertised as useful for.
const LIFETIME_SECONDS: u32 = 12 * 60 * 60;
/// How often the underlying key is replaced.  A ticket stays decryptable for
/// between one and two rotation periods.
#[cfg(feature = "std")]
const ROTATION_SECONDS: u32 = 6 * 60 * 60;

const KEY_NAME_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const OVERHEAD: usize = KEY_NAME_LEN + NONCE_LEN + TAG_LEN;

/// A ticket producer suitable for [`rustls::ServerConfig::ticketer`].
pub struct Ticketer;

impl Ticketer {
    /// Make a ticketer with a fresh, randomly generated key.
    ///
    /// The returned value is a trait object rather than a `Self`, because
    /// what it actually holds is a [`rustls::ticketer::TicketRotator`]
    /// wrapping the AES-256-GCM ticketer; `Ticketer` is just the constructor's
    /// home.
    #[cfg(feature = "std")]
    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> Result<Arc<dyn ProducesTickets>, Error> {
        Ok(Arc::new(ticketer::TicketRotator::new(
            ROTATION_SECONDS,
            Self::single_key,
        )?))
    }

    /// Make a ticketer with one fresh, randomly generated key that is never
    /// replaced.
    ///
    /// Every ticket it issues stays decryptable for as long as the process
    /// keeps it, so on its own this gives up the forward secrecy that
    /// rotation provides; prefer `Ticketer::new` where `std` is available.
    /// The signature is the one rustls' `TicketSwitcher` and `TicketRotator`
    /// take as a key generator, so without `std` it can be handed to
    /// `TicketSwitcher` along with a lock and a clock for the target.  It can
    /// also be used as it is, through `Arc::from`, where tickets need only
    /// outlive a short-lived process.
    pub fn single_key() -> Result<Box<dyn ProducesTickets>, GetRandomFailed> {
        Ok(Box::new(AeadTicketer::new()?))
    }
}

struct AeadTicketer {
    key: AesGcm256,
    /// Prefixed to every ticket, so a ticket sealed under a retired key is
    /// rejected without wasting a decryption.
    key_name: [u8; KEY_NAME_LEN],
    /// The largest ticket this instance has ever produced, used to reject
    /// oversized input cheaply.
    max_ciphertext_len: AtomicUsize,
}

impl AeadTicketer {
    fn new() -> Result<Self, GetRandomFailed> {
        let mut key = [0u8; 32];
        random::fill(&mut key)?;
        let mut key_name = [0u8; KEY_NAME_LEN];
        random::fill(&mut key_name)?;

        Ok(Self {
            key: AesGcm256::new(&key),
            key_name,
            max_ciphertext_len: AtomicUsize::new(0),
        })
    }
}

impl ProducesTickets for AeadTicketer {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        LIFETIME_SECONDS
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        // A fresh nonce per ticket: reusing one under the same key would be
        // fatal for AES-GCM.
        let mut nonce = [0u8; NONCE_LEN];
        random::fill(&mut nonce).ok()?;

        let mut out = Vec::with_capacity(plain.len() + OVERHEAD);
        out.extend_from_slice(&self.key_name);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(plain);

        let mut tag = Tag([0u8; TAG_LEN]);
        self.key.encrypt_mut(
            &nonce,
            // Bind the key name so it cannot be swapped for another.
            &self.key_name,
            &mut out[KEY_NAME_LEN + NONCE_LEN..],
            &mut tag,
        );
        out.extend_from_slice(&tag.0);

        self.max_ciphertext_len
            .fetch_max(out.len(), Ordering::Relaxed);
        Some(out)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        // `cipher` is entirely attacker-controlled.
        if cipher.len() > self.max_ciphertext_len.load(Ordering::Relaxed) {
            return None;
        }

        let body_len = cipher.len().checked_sub(OVERHEAD)?;
        let (key_name, rest) = cipher.split_at(KEY_NAME_LEN);
        let (nonce, rest) = rest.split_at(NONCE_LEN);
        let (body, tag) = rest.split_at(body_len);

        if key_name != self.key_name {
            return None;
        }

        let mut out = body.to_vec();
        let mut tag_buf = [0u8; TAG_LEN];
        tag_buf.copy_from_slice(tag);

        match self
            .key
            .decrypt_mut(nonce.try_into().ok()?, key_name, &mut out, &Tag(tag_buf))
        {
            DecryptionResult::Match => Some(out),
            DecryptionResult::MisMatch => None,
        }
    }
}

impl core::fmt::Debug for AeadTicketer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Deliberately opaque: this holds a key.
        f.debug_struct("AeadTicketer").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let t = AeadTicketer::new().unwrap();
        let ticket = t.encrypt(b"some session state").unwrap();
        assert_eq!(t.decrypt(&ticket).unwrap(), b"some session state");
    }

    #[test]
    fn rejects_tampering() {
        let t = AeadTicketer::new().unwrap();
        let ticket = t.encrypt(b"some session state").unwrap();

        for i in 0..ticket.len() {
            let mut bad = ticket.clone();
            bad[i] ^= 0x01;
            assert!(t.decrypt(&bad).is_none(), "byte {i} was not authenticated");
        }

        assert!(t.decrypt(&[]).is_none());
        assert!(t.decrypt(&ticket[..ticket.len() - 1]).is_none());
    }

    #[test]
    fn rejects_another_ticketers_tickets() {
        let a = AeadTicketer::new().unwrap();
        let b = AeadTicketer::new().unwrap();
        let ticket = a.encrypt(b"state").unwrap();
        assert!(b.decrypt(&ticket).is_none());
    }
}
