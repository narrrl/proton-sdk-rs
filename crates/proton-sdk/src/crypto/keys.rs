//! PGP secret-key parsing and the layered Proton decryption chain.
//!
//! rPGP decrypts with a `(key, password)` pair rather than a distinct pre-unlock
//! step, so a [`PrivateKey`] pairs a parsed [`SignedSecretKey`] with the
//! passphrase that unlocks it. The secret material is decrypted at most once (see
//! [`PrivateKey::from_armored`]) so that each later operation does not re-run the
//! key's S2K derivation.

use std::sync::{Arc, OnceLock};

use pgp::composed::{Deserializable, DetachedSignature, SignedSecretKey};
use pgp::packet::SecretKey;
use pgp::types::{KeyDetails, Password, SecretParams};

use super::errors::CryptoError;
use super::messages;

/// A Proton private key: a parsed secret key plus the passphrase that unlocks it.
///
/// `Password` is not `Clone`, so we retain the raw passphrase bytes and build a
/// `Password` on demand for each operation. The passphrase is still needed after
/// construction only for key material that could not be decrypted up front (see
/// [`PrivateKey::from_armored`]); decrypted material ignores the password.
#[derive(Clone)]
pub struct PrivateKey {
    key: SignedSecretKey,
    /// The primary key, unlocked by the first signature. Shared by the clones.
    signing: Arc<OnceLock<SecretKey>>,
    passphrase: Vec<u8>,
}

impl PrivateKey {
    /// Parse an armored secret key and validate that `passphrase` unlocks it.
    ///
    /// The secret material is decrypted in place and kept that way. rPGP derives
    /// the key's S2K on *every* operation that takes a locked key plus a
    /// password, and Proton's S2K is deliberately expensive — so leaving the key
    /// locked here costs one full derivation per decrypt/sign, which dominates
    /// any walk over many nodes (each node key is unlocked to read its children).
    /// Decrypting once turns that into a one-off cost per key.
    ///
    /// The primary key and the subkey each have a derivation of their own. Proton
    /// keys decrypt with the subkey and sign with the primary, and most node keys
    /// are only ever read with, so the primary waits for the first signature (see
    /// [`signing_key`](Self::signing_key)).
    ///
    /// This keeps the plaintext secret material resident for the key's lifetime,
    /// which is no weaker than the alternative: we hold `passphrase` alongside
    /// the locked key regardless, so the material is recoverable from memory
    /// either way. Only the in-memory form changes — the armored key uploaded to
    /// the server is built separately and stays locked.
    pub fn from_armored(armored: &str, passphrase: &[u8]) -> Result<Self, CryptoError> {
        let (mut key, _headers) = SignedSecretKey::from_string(armored)
            .map_err(|e| CryptoError::Parse(format!("secret key: {e}")))?;

        // Subkeys are locked with the same passphrase, so this normally succeeds
        // for all of them. A subkey that resists is left locked rather than
        // failing the whole key: it still works via `password()` (just at full
        // S2K cost per use), and the primary may be all the caller needs.
        let password = password_from_bytes(passphrase);
        let mut passphrase_fits = false;
        for subkey in &mut key.secret_subkeys {
            let was_locked = matches!(subkey.key.secret_params(), SecretParams::Encrypted(_));
            passphrase_fits |= subkey.key.remove_password(&password).is_ok() && was_locked;
        }

        // Decrypting secret params doubles as the passphrase check the C#
        // `Unlock` does: a wrong passphrase cannot do it. Without a subkey that
        // answered, the primary has to. (A key whose material is already plain is
        // left alone and accepted, as an `unlock` check would have been.)
        if !passphrase_fits {
            key.primary_key
                .remove_password(&password)
                .map_err(|e| CryptoError::Unlock(e.to_string()))?;
        }

        Ok(Self {
            key,
            signing: Arc::default(),
            passphrase: passphrase.to_vec(),
        })
    }

    /// Decrypt an armored PGP message addressed to this key.
    pub fn decrypt_armored_message(&self, armored: &str) -> Result<Vec<u8>, CryptoError> {
        messages::decrypt_armored(armored, &self.key, &self.password())
    }

    /// Decrypt a binary (de-armored) PGP message addressed to this key.
    pub fn decrypt_binary_message(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        messages::decrypt_binary(ciphertext, &self.key, &self.password())
    }

    /// Decrypt an armored message addressed to this key and verify its inline
    /// signature (if any) against `ring`. The plaintext is always returned; the
    /// [`VerificationStatus`] is non-fatal metadata (C# `NodeCrypto.DecryptMessage`).
    pub fn decrypt_armored_verify(
        &self,
        armored: &str,
        ring: &super::VerificationKeyRing,
    ) -> Result<(Vec<u8>, super::VerificationStatus), CryptoError> {
        super::verify::decrypt_and_verify(armored, &self.key, &self.password(), ring)
    }

    /// The public half of this key, for use as an anonymous-fallback verifier.
    pub(crate) fn signed_public_key(&self) -> pgp::composed::SignedPublicKey {
        self.key.to_public_key()
    }

    /// Verify an armored detached signature over `data` against this key's
    /// public key. Returns `Ok(())` only on a good signature.
    pub fn verify_detached_signature(
        &self,
        armored_sig: &str,
        data: &[u8],
    ) -> Result<(), CryptoError> {
        let (sig, _headers) = DetachedSignature::from_string(armored_sig)
            .map_err(|e| CryptoError::Parse(format!("detached signature: {e}")))?;
        sig.verify(&self.key.to_public_key(), data)
            .map_err(|e| CryptoError::Verification(e.to_string()))
    }

    /// Encrypt `data` to this key and inline-sign it with `signer`, returning
    /// the armored PGP message. Used for node names and extended attributes.
    pub fn encrypt_and_sign(
        &self,
        signer: &PrivateKey,
        data: &[u8],
        text: bool,
        compress: bool,
    ) -> Result<String, CryptoError> {
        super::encrypt::encrypt_and_sign(&self.key, Some(signer), data, text, compress)
    }

    /// Encrypt `data` to this key without signing, returning the armored PGP
    /// message. Used for node passphrases and encrypted block signatures.
    pub fn encrypt(&self, data: &[u8]) -> Result<String, CryptoError> {
        super::encrypt::encrypt_and_sign(&self.key, None, data, false, false)
    }

    /// Produce an armored detached signature over `data` with this key's
    /// primary (signing) key.
    pub fn sign_detached(&self, data: &[u8]) -> Result<String, CryptoError> {
        super::encrypt::sign_detached(self, data)
    }

    /// The whole key. Its primary may still be locked: sign with
    /// [`signing_key`](Self::signing_key).
    pub(crate) fn key(&self) -> &SignedSecretKey {
        &self.key
    }

    /// The primary key, which signs. Unlocked by the first call.
    ///
    /// One that resists the passphrase is returned locked, and the signature
    /// that asked for it reports why.
    pub(crate) fn signing_key(&self) -> &SecretKey {
        self.signing.get_or_init(|| {
            let mut key = self.key.primary_key.clone();
            let _ = key.remove_password(&self.password());
            key
        })
    }

    pub(crate) fn password(&self) -> Password {
        password_from_bytes(&self.passphrase)
    }
}

/// Every identifier a message's recipient can name this armored key by, as
/// lowercase hex: the key ID and the fingerprint of the primary key and of
/// each subkey. Reads only the public parts, so no passphrase is needed.
pub fn key_ids(armored: &str) -> Result<Vec<String>, CryptoError> {
    let (key, _headers) = SignedSecretKey::from_string(armored)
        .map_err(|e| CryptoError::Parse(format!("secret key: {e}")))?;
    let mut ids = vec![
        key.primary_key.legacy_key_id().to_string(),
        format!("{:x}", key.primary_key.fingerprint()),
    ];
    for subkey in &key.secret_subkeys {
        ids.push(subkey.key.legacy_key_id().to_string());
        ids.push(format!("{:x}", subkey.key.fingerprint()));
    }
    Ok(ids)
}

/// Decrypt an armored message, trying each key in `keys` until one succeeds.
pub fn decrypt_armored_with_keys(
    armored: &str,
    keys: &[PrivateKey],
) -> Result<Vec<u8>, CryptoError> {
    let owned: Vec<(&SignedSecretKey, Password)> =
        keys.iter().map(|k| (k.key(), k.password())).collect();
    let refs: Vec<(&SignedSecretKey, &Password)> = owned.iter().map(|(k, p)| (*k, p)).collect();
    messages::decrypt_armored_any(armored, &refs)
}

pub(crate) fn password_from_bytes(bytes: &[u8]) -> Password {
    Password::from(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::encrypt::generate_node_key;

    #[test]
    fn a_message_names_the_key_it_is_encrypted_to() {
        let node = generate_node_key().expect("generate node key");
        let other = generate_node_key().expect("generate node key");
        let key = PrivateKey::from_armored(&node.locked_armored, &node.passphrase).unwrap();
        let message = key.encrypt(b"token").unwrap();

        let recipients = super::super::recipients(&message).unwrap();
        assert_eq!(recipients.len(), 1);
        let recipient = recipients[0].as_deref().expect("a named recipient");
        // Read from the locked key: no passphrase is needed to name it.
        assert!(
            key_ids(&node.locked_armored)
                .unwrap()
                .iter()
                .any(|id| id == recipient)
        );
        assert!(
            !key_ids(&other.locked_armored)
                .unwrap()
                .iter()
                .any(|id| id == recipient)
        );
    }

    #[test]
    fn from_armored_rejects_a_wrong_passphrase() {
        // `from_armored` doubles as the passphrase check, so a key that does not
        // belong to the passphrase must not parse.
        let node = generate_node_key().expect("generate node key");
        // Not `expect_err`: `PrivateKey` deliberately has no `Debug` (it holds
        // decrypted secret material), so match the result instead.
        match PrivateKey::from_armored(&node.locked_armored, b"not the passphrase") {
            Err(CryptoError::Unlock(_)) => {}
            Err(e) => panic!("expected an unlock error, got {e:?}"),
            Ok(_) => panic!("wrong passphrase must not unlock the key"),
        }
    }

    #[test]
    fn only_a_signature_unlocks_the_primary_key() {
        let node = generate_node_key().expect("generate node key");
        let key = PrivateKey::from_armored(&node.locked_armored, &node.passphrase).unwrap();
        let message = key.encrypt(b"name").unwrap();

        assert_eq!(key.decrypt_armored_message(&message).unwrap(), b"name");
        let primary = key.key.primary_key.secret_params();
        assert!(matches!(primary, SecretParams::Encrypted(_)));
        assert!(key.signing.get().is_none(), "reading needs the subkey only");

        // A clone made before the first signature shares what it unlocks.
        let clone = key.clone();
        clone.sign_detached(b"manifest").unwrap();
        let signing = key.signing.get().expect("unlocked by the clone");
        assert!(matches!(signing.secret_params(), SecretParams::Plain(_)));
    }

    #[test]
    fn a_key_without_a_locked_subkey_still_checks_its_passphrase() {
        let node = generate_node_key().expect("generate node key");
        let (mut key, _) = SignedSecretKey::from_string(&node.locked_armored).unwrap();
        for subkeys in [1, 0] {
            key.secret_subkeys.truncate(subkeys);
            for subkey in &mut key.secret_subkeys {
                let password = password_from_bytes(&node.passphrase);
                subkey.key.remove_password(&password).unwrap();
            }
            let armored = key.to_armored_string(None.into()).unwrap();
            assert!(PrivateKey::from_armored(&armored, &node.passphrase).is_ok());
            assert!(matches!(
                PrivateKey::from_armored(&armored, b"not the passphrase"),
                Err(CryptoError::Unlock(_))
            ));
        }
    }

    #[test]
    fn key_decrypted_at_parse_time_still_decrypts_and_signs() {
        // The secret material is decrypted in place at parse time; every
        // operation must keep working against a key re-parsed from its armored
        // (locked) form.
        let node = generate_node_key().expect("generate node key");
        let reparsed = PrivateKey::from_armored(&node.locked_armored, &node.passphrase)
            .expect("correct passphrase unlocks the key");

        // Decrypt (exercises the X25519 subkey) — the message is encrypted to the
        // original handle and must open with the re-parsed one.
        let plaintext = b"node passphrase".to_vec();
        let armored = node.key.encrypt(&plaintext).expect("encrypt");
        assert_eq!(
            reparsed.decrypt_armored_message(&armored).expect("decrypt"),
            plaintext
        );

        // Sign (exercises the Ed25519 primary).
        let data = b"manifest bytes";
        let sig = reparsed.sign_detached(data).expect("detached sign");
        reparsed
            .verify_detached_signature(&sig, data)
            .expect("verify detached signature");
    }

    /// A post-quantum key as Proton issues it when the account turns on
    /// post-quantum encryption: v6, ML-DSA-65+Ed25519 primary, ML-KEM-768+X25519
    /// encryption subkey, locked with a passphrase.
    fn post_quantum_key(primary: pgp::composed::KeyType) -> (String, Vec<u8>) {
        use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
        use pgp::types::KeyVersion;

        let passphrase = b"address key passphrase".to_vec();
        let pw = String::from_utf8(passphrase.clone()).unwrap();
        let subkey = SubkeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(KeyType::MlKem768X25519)
            .can_encrypt(EncryptionCaps::All)
            .passphrase(Some(pw.clone()))
            .build()
            .unwrap();
        let params = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(primary)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id("pq <pq@proton.me>".into())
            .passphrase(Some(pw))
            .subkey(subkey)
            .build()
            .unwrap();
        let key = params.generate(rand_08::thread_rng()).unwrap();
        (key.to_armored_string(None.into()).unwrap(), passphrase)
    }

    #[test]
    fn a_post_quantum_address_key_unlocks_decrypts_and_signs() {
        for primary in [
            pgp::composed::KeyType::MlDsa65Ed25519,
            pgp::composed::KeyType::Ed25519,
        ] {
            let (armored, passphrase) = post_quantum_key(primary.clone());
            let key = PrivateKey::from_armored(&armored, &passphrase)
                .unwrap_or_else(|e| panic!("{primary:?}: unlock: {e}"));
            assert!(!key_ids(&armored).unwrap().is_empty());

            // A share or address-key token sealed to the ML-KEM subkey.
            let sealed = key.encrypt(b"share passphrase").expect("encrypt");
            assert_eq!(
                decrypt_armored_with_keys(&sealed, std::slice::from_ref(&key)).expect("decrypt"),
                b"share passphrase"
            );

            // Names and xattrs: encrypted and inline-signed by the same key.
            let signed = key
                .encrypt_and_sign(&key, b"name.txt", true, false)
                .expect("encrypt and sign");
            let ring = crate::crypto::VerificationKeyRing::from_private(&key);
            let (plain, status) = key.decrypt_armored_verify(&signed, &ring).expect("decrypt");
            assert!(
                matches!(status, crate::crypto::VerificationStatus::Ok),
                "{primary:?}"
            );
            assert_eq!(plain, b"name.txt");

            let sig = key.sign_detached(b"manifest").expect("sign");
            key.verify_detached_signature(&sig, b"manifest")
                .unwrap_or_else(|e| panic!("{primary:?}: verify: {e}"));
        }
    }
}
