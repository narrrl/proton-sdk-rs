//! File content-key decryption and block (session-key) decryption.
//!
//! Proton Drive encrypts every block of a file with a single symmetric *content
//! key*. The content key itself is delivered as a PGP public-key-encrypted
//! session-key (PKESK) packet addressed to the node key. Mirrors the C#
//! `NodeCrypto.DecryptContentKey` (`nodeKey.DecryptSessionKey(contentKeyPacket)`)
//! followed by `PgpSessionKey.OpenDecryptingStream` for each block.

use std::io::Cursor;

use bytes::Bytes;
use pgp::armor::Dearmor;
use pgp::composed::{MessageBuilder, PlainSessionKey, RawSessionKey};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{
    LiteralData, Packet, PacketParser, PacketTrait, PublicKeyEncryptedSessionKey,
    SymEncryptedProtectedData, SymKeyEncryptedSessionKey,
};
use pgp::types::{
    DecryptionKey, EncryptionKey, EskType, Password, PkeskVersion, Seipdv1ReadMode, StringToKey,
    Timestamp,
};

use super::encrypt::{RecipientOp, recipient_encryption_key, recipient_encryption_key_public};
use super::errors::CryptoError;
use super::in_place::{self, Opened};
use super::keys::PrivateKey;
use super::verify::PublicKey;

/// The AEAD algorithm Proton uses for SEIPDv2 content blocks: AES-256-GCM.
/// Encrypted v6 session keys carry no algorithm info, so it is fixed here (the
/// official clients hardcode `aes256` + `gcm` likewise).
const AEAD_ALGO: AeadAlgorithm = AeadAlgorithm::Gcm;
/// AEAD streaming chunk size: 128 KiB (C# `PgpAeadStreamingChunkLength`).
const AEAD_CHUNK_SIZE: ChunkSize = ChunkSize::C128KiB;

/// A decrypted file content key (a symmetric PGP session key).
///
/// Decrypts the file's data blocks; each block is a PGP message encrypted to
/// this session key, carrying no ESK of its own (the session key is supplied
/// externally, here). A key may be *legacy* (a V3/V4 session key sealing SEIPDv1
/// blocks) or *AEAD* (a V6 session key sealing SEIPDv2 / AES-256-GCM blocks); the
/// underlying [`PlainSessionKey`] variant records which.
#[derive(Clone)]
pub struct ContentKey {
    session_key: PlainSessionKey,
}

/// Room for the header of a literal data packet: tag, length, mode, an empty
/// file name and the date.
const LITERAL_HEADER_ROOM: usize = 16;

impl ContentKey {
    /// Generate a fresh AES-256 content key for a new file (legacy SEIPDv1 path).
    ///
    /// Mirrors C# `PgpSessionKey.Generate()`.
    pub fn generate() -> Self {
        let mut rng = rand::rng();
        let sym_alg = SymmetricKeyAlgorithm::AES256;
        let key = sym_alg.new_session_key(&mut rng);
        ContentKey {
            session_key: PlainSessionKey::V3_4 { sym_alg, key },
        }
    }

    /// Generate a fresh AES-256 content key for the AEAD path (SEIPDv2 blocks).
    ///
    /// The key is held as a V6 session key, which is delivered in the file's
    /// content key packet as a v6 PKESK. Mirrors C#
    /// `PgpSessionKey.GenerateForAead()`.
    pub fn generate_aead() -> Self {
        let mut rng = rand::rng();
        let key = SymmetricKeyAlgorithm::AES256.new_session_key(&mut rng);
        ContentKey {
            session_key: PlainSessionKey::V6 { key },
        }
    }

    /// Whether this content key seals blocks with AEAD (SEIPDv2) rather than the
    /// legacy SEIPDv1 path. Determined by the session-key version (a V6 session
    /// key is the AEAD case). Mirrors C# `PgpSessionKey.IsAead()`.
    pub fn is_aead(&self) -> bool {
        matches!(self.session_key, PlainSessionKey::V6 { .. })
    }

    /// Encrypt one file block: wrap `plaintext` in a literal-data packet and seal
    /// it under this content key — as a SEIPDv1 (AES-256-CFB + MDC) packet for a
    /// legacy key, or a SEIPDv2 (AES-256-GCM, 128 KiB chunks) packet for an AEAD
    /// key. The result is a bare data packet with no ESK, matching Proton's block
    /// format (the session key travels in the file's content key packet).
    pub fn encrypt_block(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if !self.is_aead() {
            let (sym_alg, key) = self.session_parts()?;
            let now = Timestamp::now().as_secs();
            if let Some(block) = in_place::seal(&mut rand::rng(), sym_alg, key, now, plaintext) {
                return Ok(block);
            }
        }
        let literal = LiteralData::from_bytes(bytes::Bytes::new(), plaintext.to_vec().into())
            .map_err(|e| CryptoError::Encrypt(format!("literal packet: {e}")))?;
        // Sized up front: growing to a 4 MiB block copies it several times over.
        let mut inner = Vec::with_capacity(plaintext.len() + LITERAL_HEADER_ROOM);
        literal
            .to_writer_with_header(&mut inner)
            .map_err(|e| CryptoError::Encrypt(format!("serialize literal: {e}")))?;

        self.seal_seipd(&inner)
    }

    /// Encrypt and inline-sign a thumbnail block under this content key.
    ///
    /// Unlike a content block (which carries a *detached* signature uploaded
    /// separately), a thumbnail block is encrypt-and-signed in one pass: the
    /// signature is embedded in the SEIPD payload. Mirrors C#
    /// `BlockUploader.UploadThumbnailAsync`
    /// (`ContentKey.OpenEncryptingAndSigningReadStream` with no detached
    /// signature stream). Like [`encrypt_block`](Self::encrypt_block) the result
    /// is a bare SEIPDv1 packet with no ESK — the session key travels in the
    /// file's content key packet.
    pub fn encrypt_thumbnail(
        &self,
        signer: &PrivateKey,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut rng = rand::rng();

        // Build a signed (but unencrypted) message: one-pass signature, literal
        // data, then the signature packet. `seipd_*` would generate its own
        // session key, so we leave the builder unencrypted and seal the bytes
        // ourselves with our content key below.
        let mut builder = MessageBuilder::from_bytes(bytes::Bytes::new(), plaintext.to_vec());
        builder.sign(
            signer.signing_key(),
            signer.password(),
            HashAlgorithm::Sha256,
        );
        let inner = builder
            .to_vec(&mut rng)
            .map_err(|e| CryptoError::Encrypt(format!("sign thumbnail: {e}")))?;

        self.seal_seipd(&inner)
    }

    /// Seal an already-serialized inner payload as a bare SEIPD packet under this
    /// content key: SEIPDv1 for a legacy key, SEIPDv2 (AES-256-GCM) for an AEAD
    /// key. Shared by [`encrypt_block`](Self::encrypt_block) and
    /// [`encrypt_thumbnail`](Self::encrypt_thumbnail).
    pub(super) fn seal_seipd(&self, inner: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (sym_alg, key) = self.session_parts()?;
        let mut rng = rand::rng();

        let seipd = if self.is_aead() {
            SymEncryptedProtectedData::encrypt_seipdv2(
                &mut rng,
                sym_alg,
                AEAD_ALGO,
                AEAD_CHUNK_SIZE,
                key,
                inner,
            )
            .map_err(|e| CryptoError::Encrypt(format!("encrypt seipdv2: {e}")))?
        } else {
            SymEncryptedProtectedData::encrypt_seipdv1(&mut rng, sym_alg, key, inner)
                .map_err(|e| CryptoError::Encrypt(format!("encrypt seipdv1: {e}")))?
        };

        let mut out = Vec::new();
        seipd
            .to_writer_with_header(&mut out)
            .map_err(|e| CryptoError::Encrypt(format!("serialize seipd: {e}")))?;
        Ok(out)
    }

    /// Encrypt this content key to `node_key` as a v3 PKESK packet — the file's
    /// `ContentKeyPacket`. Mirrors C# `nodeKey.EncryptSessionKey(contentKey)`.
    pub fn to_packet(&self, node_key: &PrivateKey) -> Result<Vec<u8>, CryptoError> {
        let (sym_alg, key) = self.session_parts()?;

        // An AEAD content key is a v6 session key (no algorithm byte); a legacy
        // key is a v3 PKESK carrying the symmetric algorithm.
        let packet = if self.is_aead() {
            recipient_encryption_key(node_key.key(), ContentKeyPacketV6Op { key })?
        } else {
            recipient_encryption_key(node_key.key(), ContentKeyPacketOp { sym_alg, key })?
        };

        let mut out = Vec::new();
        packet
            .to_writer_with_header(&mut out)
            .map_err(|e| CryptoError::Encrypt(format!("serialize content key packet: {e}")))?;
        Ok(out)
    }

    /// Encrypt this session key to a recipient **public** key as a PKESK.
    ///
    /// Used for the sharing invitation `KeyPacket`: the share's passphrase
    /// session key delivered to an invitee whose public key we resolved via
    /// `core/v4/keys/all`. Mirrors JS `encryptSessionKey(shareSessionKey,
    /// inviteePublicKey)`.
    pub fn to_packet_for_public(&self, pubkey: &PublicKey) -> Result<Vec<u8>, CryptoError> {
        let (sym_alg, key) = self.session_parts()?;

        let packet = if self.is_aead() {
            recipient_encryption_key_public(pubkey.signed(), ContentKeyPacketV6Op { key })?
        } else {
            recipient_encryption_key_public(pubkey.signed(), ContentKeyPacketOp { sym_alg, key })?
        };

        let mut out = Vec::new();
        packet
            .to_writer_with_header(&mut out)
            .map_err(|e| CryptoError::Encrypt(format!("serialize session key packet: {e}")))?;
        Ok(out)
    }

    /// Encrypt `data` to one or more recipient keys under this session key,
    /// returning an armored PGP message: a PKESK per recipient followed by the
    /// SEIPD body. No inline signature — Proton signs share/node passphrases with
    /// a *detached* signature carried separately.
    ///
    /// Used to build a standard share's `SharePassphrase`, which must be
    /// decryptable by both the node key and the owning address key (JS
    /// `generateKey([nodeKey, addressKey], addressKey)`), while keeping this
    /// session key so it can later be handed to invitees.
    pub fn encrypt_message_to(
        &self,
        recipients: &[&PrivateKey],
        data: &[u8],
    ) -> Result<String, CryptoError> {
        if recipients.is_empty() {
            return Err(CryptoError::Encrypt(
                "encrypt_message_to needs at least one recipient".into(),
            ));
        }

        let mut message = Vec::new();
        for recipient in recipients {
            message.extend_from_slice(&self.to_packet(recipient)?);
        }
        message.extend_from_slice(&self.encrypt_block(data)?);

        let mut out = Vec::new();
        pgp::armor::write(
            &RawPackets(&message),
            pgp::armor::BlockType::Message,
            &mut out,
            None,
            true,
        )
        .map_err(|e| CryptoError::Encrypt(format!("armor message: {e}")))?;
        String::from_utf8(out)
            .map_err(|e| CryptoError::Encrypt(format!("armored message is not utf8: {e}")))
    }

    /// Encrypt and inline-sign `data` as **text** under *this* session key,
    /// wrapped to `recipient`, returning an armored PGP message (PKESK + SEIPD).
    ///
    /// Unlike [`PrivateKey::encrypt_and_sign`](crate::crypto::PrivateKey::encrypt_and_sign),
    /// which mints a fresh session key, this reuses the session key already held
    /// here. Renaming a device's root folder needs exactly this: Proton's rename
    /// endpoint keeps the link's existing name *key packet* and replaces only the
    /// *data packet*, so the new name text must be encrypted under the **same**
    /// session key as the current name — otherwise the retained key packet can no
    /// longer decrypt the data packet (MDC failure). Mirrors C#
    /// `DeviceCrypto.GetRenameRequest` /
    /// `PgpEncrypter.EncryptAndSignText(name, EncryptionSecrets(shareKey, nameSessionKey), signingKey)`,
    /// where `nameSessionKey` is recovered from the current name via
    /// [`PrivateKey::recover_message_session_key`](crate::crypto::PrivateKey::recover_message_session_key).
    pub fn encrypt_and_sign_text_to(
        &self,
        recipient: &PrivateKey,
        signer: &PrivateKey,
        data: &[u8],
    ) -> Result<String, CryptoError> {
        let mut rng = rand::rng();

        // Build a signed (but unencrypted) *text* message — one-pass signature,
        // text literal, then the signature packet — then seal it under this
        // session key (as [`encrypt_thumbnail`](Self::encrypt_thumbnail) does).
        let mut builder = MessageBuilder::from_bytes(bytes::Bytes::new(), data.to_vec());
        builder.sign_text();
        builder.sign(
            signer.signing_key(),
            signer.password(),
            HashAlgorithm::Sha256,
        );
        let inner = builder
            .to_vec(&mut rng)
            .map_err(|e| CryptoError::Encrypt(format!("sign name: {e}")))?;

        let mut message = self.to_packet(recipient)?;
        message.extend_from_slice(&self.seal_seipd(&inner)?);

        let mut out = Vec::new();
        pgp::armor::write(
            &RawPackets(&message),
            pgp::armor::BlockType::Message,
            &mut out,
            None,
            true,
        )
        .map_err(|e| CryptoError::Encrypt(format!("armor message: {e}")))?;
        String::from_utf8(out)
            .map_err(|e| CryptoError::Encrypt(format!("armored message is not utf8: {e}")))
    }

    /// Encrypt this session key **symmetrically** under a password as a v4 SKESK
    /// packet, returning the raw packet bytes.
    ///
    /// Used for a public share link's `SharePassphraseKeyPacket`: the share
    /// session key wrapped with the SRP-salted passphrase so anyone with the link
    /// password can open it. The S2K (salt + iteration count) travels inside the
    /// packet, so the recipient re-derives the key from the same password. Mirrors
    /// JS `encryptSessionKeyWithPassword`.
    pub fn encrypt_with_password(&self, password: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (sym_alg, key) = self.session_parts()?;
        let mut rng = rand::rng();
        let s2k = StringToKey::new_default(&mut rng);
        let skesk = SymKeyEncryptedSessionKey::encrypt_v4(
            &Password::from(password),
            &RawSessionKey::from(key),
            s2k,
            sym_alg,
        )
        .map_err(|e| CryptoError::Encrypt(format!("skesk encrypt: {e}")))?;

        let mut out = Vec::new();
        skesk
            .to_writer_with_header(&mut out)
            .map_err(|e| CryptoError::Encrypt(format!("serialize skesk: {e}")))?;
        Ok(out)
    }

    /// The raw symmetric key bytes of this content key.
    ///
    /// Mirrors C# `PgpSessionKey.Export()`; used to produce the file's
    /// `ContentKeyPacketSignature` (the node key signs these bytes).
    pub fn export(&self) -> Result<Vec<u8>, CryptoError> {
        let (_sym_alg, key) = self.session_parts()?;
        Ok(key.to_vec())
    }

    /// Symmetric algorithm and raw key material for this content key. A V6 (AEAD)
    /// session key carries no algorithm, so AES-256 is assumed — matching the
    /// official clients, which hardcode it for v6 session keys.
    fn session_parts(&self) -> Result<(SymmetricKeyAlgorithm, &[u8]), CryptoError> {
        match &self.session_key {
            PlainSessionKey::V3_4 { sym_alg, key } => Ok((*sym_alg, key.as_ref())),
            PlainSessionKey::V6 { key } => Ok((SymmetricKeyAlgorithm::AES256, key.as_ref())),
            _ => Err(CryptoError::Encrypt(
                "content key is not a V3/V4 or V6 session key".into(),
            )),
        }
    }

    /// Decrypt a single file block with this content key.
    ///
    /// A block body is a bare SEIPD packet with no ESK of its own (the session
    /// key arrives via the file's content key packet). rPGP's `Message` parser
    /// rejects a message that *starts* with a SEIPD packet, so we parse packets
    /// directly, locate the SEIPD (tolerating a leading PKESK, e.g. a full
    /// round-trip message), and decrypt it with the supplied session key.
    ///
    /// A caller that owns the ciphertext and is done with it saves a copy with
    /// [`decrypt_block_owned`](Self::decrypt_block_owned).
    pub fn decrypt_block(&self, ciphertext: &[u8]) -> Result<Bytes, CryptoError> {
        if self.is_aead() {
            return self.decrypt_block_rpgp(ciphertext);
        }
        self.decrypt_legacy_block(ciphertext.to_vec())
    }

    /// As [`decrypt_block`](Self::decrypt_block), decrypting in the buffer that
    /// `ciphertext` came in if nothing else holds it. The result then keeps that
    /// buffer, a few bytes larger than the content.
    pub fn decrypt_block_owned(&self, ciphertext: Bytes) -> Result<Bytes, CryptoError> {
        if self.is_aead() {
            return self.decrypt_block_rpgp(&ciphertext);
        }
        self.decrypt_legacy_block(ciphertext.into())
    }

    fn decrypt_legacy_block(&self, block: Vec<u8>) -> Result<Bytes, CryptoError> {
        let (sym_alg, key) = self.session_parts()?;
        match in_place::open(sym_alg, key, block)? {
            Opened::Content(content) => Ok(content),
            Opened::Payload(payload) => literal_content(&payload),
            Opened::Untouched(block) => self.decrypt_block_rpgp(&block),
        }
    }

    /// Decrypt a block of any kind through rPGP.
    pub(super) fn decrypt_block_rpgp(&self, ciphertext: &[u8]) -> Result<Bytes, CryptoError> {
        literal_content(&self.decrypt_seipd(ciphertext)?)
    }

    /// Decrypt an inline-signed thumbnail block under this content key.
    ///
    /// Unlike a content block, a thumbnail payload is encrypt-**and-inline-sign**
    /// (`encrypt_thumbnail`): the SEIPD payload is a signed message
    /// (`OnePassSignature`, `LiteralData`, `Signature`), so the literal data is
    /// not the first packet. The signature is metadata; we scan past the
    /// one-pass-signature / signature packets and return the literal bytes.
    /// Mirrors C# `FileOperations` reading the thumbnail through a decrypt+verify
    /// stream and keeping the plaintext regardless of verification outcome.
    pub fn decrypt_thumbnail(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let inner = self.decrypt_seipd(ciphertext)?;

        let parser = PacketParser::new(Cursor::new(&inner));
        for packet in parser {
            let packet =
                packet.map_err(|e| CryptoError::Parse(format!("thumbnail payload packet: {e}")))?;
            match packet {
                Packet::LiteralData(data) => return Ok(data.data().to_vec()),
                // Inline-signature framing around the literal data.
                Packet::OnePassSignature(_) | Packet::Signature(_) => continue,
                other => {
                    return Err(CryptoError::Parse(format!(
                        "unexpected thumbnail payload packet: {:?}",
                        other.tag()
                    )));
                }
            }
        }
        Err(CryptoError::Parse(
            "thumbnail payload had no literal data".into(),
        ))
    }

    /// Locate the SEIPD packet (tolerating a leading content-key PKESK) and
    /// decrypt it under this content key, returning the serialized inner payload.
    /// rPGP's `Message` parser rejects a message that *starts* with a SEIPD
    /// packet, so we parse packets directly.
    pub(super) fn decrypt_seipd(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (sym_alg, key) = self.session_parts()?;

        let mut parser = PacketParser::new(Cursor::new(ciphertext));
        let seipd = loop {
            let packet = parser
                .next()
                .ok_or_else(|| CryptoError::Parse("block has no SEIPD packet".into()))?
                .map_err(|e| CryptoError::Parse(format!("block packet: {e}")))?;
            match packet {
                Packet::SymEncryptedProtectedData(data) => break data,
                // Skip a content-key PKESK if the caller passed a full message.
                Packet::PublicKeyEncryptedSessionKey(_) => continue,
                other => {
                    return Err(CryptoError::Parse(format!(
                        "unexpected block packet: {:?}",
                        other.tag()
                    )));
                }
            }
        };

        seipd
            .decrypt(key, Some(sym_alg), Seipdv1ReadMode::default())
            .map_err(|e| CryptoError::Decrypt(format!("block: {e}")))
    }
}

/// The content of a decrypted block: its payload is a single literal-data packet.
fn literal_content(payload: &[u8]) -> Result<Bytes, CryptoError> {
    let mut parser = PacketParser::new(Cursor::new(payload));
    let literal = parser
        .next()
        .ok_or_else(|| CryptoError::Parse("block payload is empty".into()))?
        .map_err(|e| CryptoError::Parse(format!("block payload packet: {e}")))?;
    match literal {
        // `into_bytes`, not `data().to_vec()`: the literal packet already
        // owns its payload as `Bytes`, and a block is 4 MiB — copying it out
        // doubled the peak footprint of every block delivered, times the ten
        // a download has in flight.
        Packet::LiteralData(data) => Ok(data.into_bytes()),
        other => Err(CryptoError::Parse(format!(
            "block payload is not literal data: {:?}",
            other.tag()
        ))),
    }
}

impl PrivateKey {
    /// Decrypt a content-key packet — a bare PKESK addressed to this node key.
    ///
    /// Mirrors C# `nodeKey.DecryptSessionKey(contentKeyPacket.Span)`. The PKESK
    /// may target either the node's primary key or an encryption subkey, so both
    /// are tried (the underlying NativeAOT lib does this matching for us).
    ///
    /// There may be more PKESKs behind the first, each for another key: a photo
    /// in an album has one for the timeline and one for the album.
    pub fn decrypt_content_key(&self, packet_bytes: &[u8]) -> Result<ContentKey, CryptoError> {
        let mut parser = PacketParser::new(Cursor::new(packet_bytes));
        let packet = parser
            .next()
            .ok_or_else(|| CryptoError::Parse("empty content key packet".into()))?
            .map_err(|e| CryptoError::Parse(format!("content key packet: {e}")))?;
        let Packet::PublicKeyEncryptedSessionKey(first) = packet else {
            return Err(CryptoError::Parse(
                "content key packet is not a PKESK".into(),
            ));
        };
        let mut pkesks = vec![first];
        while let Some(Ok(Packet::PublicKeyEncryptedSessionKey(next))) = parser.next() {
            pkesks.push(next);
        }
        // A failed attempt may cost an S2K derivation, so ours goes first.
        pkesks.sort_by_key(|pkesk| !self.is_recipient(pkesk));

        let mut first_error = None;
        for pkesk in &pkesks {
            match self.decrypt_pkesk(pkesk) {
                Ok(key) => return Ok(key),
                Err(error) => first_error = first_error.or(Some(error)),
            }
        }
        Err(first_error.expect("there is at least one PKESK"))
    }

    fn is_recipient(&self, pkesk: &PublicKeyEncryptedSessionKey) -> bool {
        let key = self.key();
        let mut subkeys = key.secret_subkeys.iter();
        subkeys.any(|subkey| pkesk.match_identity(&subkey.key))
            || pkesk.match_identity(&key.primary_key)
    }

    fn decrypt_pkesk(
        &self,
        pkesk: &PublicKeyEncryptedSessionKey,
    ) -> Result<ContentKey, CryptoError> {
        let values = pkesk
            .values()
            .map_err(|e| CryptoError::Parse(format!("content key PKESK values: {e}")))?;
        let esk_type = match pkesk.version() {
            PkeskVersion::V6 => EskType::V6,
            _ => EskType::V3_4,
        };

        // `decrypt_session_key` returns `Result<Result<_>>`: outer = passphrase
        // fit, inner = the decryption result. Try the encryption subkeys, then
        // the primary key: Proton node keys decrypt with a subkey, and asking a
        // primary that is still locked costs an S2K derivation.
        let pw = self.password();
        let key = self.key();

        // pgp 0.20: `DecryptionKey::decrypt` is implemented on the packet secret
        // (sub)keys (`SecretKey` / `SecretSubkey`), not on `SignedSecretKey`, so
        // reach through `primary_key` and each subkey's `.key`.
        let mut subkey_err = None;
        for subkey in &key.secret_subkeys {
            match subkey.key.decrypt(&pw, values, esk_type) {
                Ok(Ok(session_key)) => return Ok(ContentKey { session_key }),
                Ok(Err(e)) | Err(e) => {
                    subkey_err = Some(CryptoError::Decrypt(format!("content key (subkey): {e}")))
                }
            }
        }
        match key.primary_key.decrypt(&pw, values, esk_type) {
            Ok(Ok(session_key)) => Ok(ContentKey { session_key }),
            Ok(Err(e)) | Err(e) => {
                Err(subkey_err.unwrap_or_else(|| CryptoError::Decrypt(format!("content key: {e}"))))
            }
        }
    }
}

impl PrivateKey {
    /// Recover the session key of an armored PGP message addressed to this key.
    ///
    /// De-armors the message and decrypts its PKESK for this key to recover the
    /// symmetric session key (the trailing SEIPD is ignored). Used when creating
    /// a share to lift a node's passphrase/name session keys so they can be
    /// re-encrypted to the share key (JS `getNodePrivateAndSessionKeys`).
    pub fn recover_message_session_key(
        &self,
        armored_message: &str,
    ) -> Result<ContentKey, CryptoError> {
        let mut raw = Vec::new();
        let mut dearmor = Dearmor::new(Cursor::new(armored_message.as_bytes()));
        std::io::Read::read_to_end(&mut dearmor, &mut raw)
            .map_err(|e| CryptoError::Parse(format!("de-armor message: {e}")))?;
        self.decrypt_content_key(&raw)
    }

    /// Re-encrypt the key packet of `armored_message` — a PGP message currently
    /// addressed to this key — to `destination`, preserving the encrypted data
    /// packet (and thus the plaintext and any *detached* signature over it).
    ///
    /// This is the session-key rewrap a node **move** performs on a node
    /// passphrase: the secret stays identical, only its recipient changes (old
    /// parent → new parent), so the locked node key still unlocks and the node's
    /// `NodePassphraseSignature` need not be reissued. Mirrors C# move's
    /// `destinationKey.EncryptSessionKey(currentKey.DecryptSessionKey(passphrase))`.
    pub fn rewrap_message_to(
        &self,
        armored_message: &str,
        destination: &PrivateKey,
    ) -> Result<String, CryptoError> {
        // De-armor the message to raw packet bytes (PKESK followed by SEIPD).
        let mut raw = Vec::new();
        let mut dearmor = Dearmor::new(Cursor::new(armored_message.as_bytes()));
        std::io::Read::read_to_end(&mut dearmor, &mut raw)
            .map_err(|e| CryptoError::Parse(format!("de-armor message: {e}")))?;

        // Recover the session key from the PKESK for this key (decrypt_content_key
        // reads only those packets) and serialize the original SEIPD body to
        // preserve the ciphertext — and thus the plaintext and its signature.
        let session = self.decrypt_content_key(&raw)?;
        let body = serialize_seipd(&raw)?;

        // Re-encrypt the session key to the destination and reattach the body.
        let mut message = session.to_packet(destination)?;
        message.extend_from_slice(&body);

        // Re-armor as a PGP MESSAGE block.
        let mut out = Vec::new();
        pgp::armor::write(
            &RawPackets(&message),
            pgp::armor::BlockType::Message,
            &mut out,
            None,
            true,
        )
        .map_err(|e| CryptoError::Encrypt(format!("armor message: {e}")))?;
        String::from_utf8(out)
            .map_err(|e| CryptoError::Encrypt(format!("armored message is not utf8: {e}")))
    }
}

/// Serialize the SEIPD (data) packet of a de-armored message, header included.
/// Used by [`PrivateKey::rewrap_message_to`] to carry the original ciphertext
/// over to the re-encrypted message unchanged.
fn serialize_seipd(raw: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut parser = PacketParser::new(Cursor::new(raw));
    loop {
        let packet = parser
            .next()
            .ok_or_else(|| CryptoError::Parse("message has no SEIPD packet".into()))?
            .map_err(|e| CryptoError::Parse(format!("message packet: {e}")))?;
        if let Packet::SymEncryptedProtectedData(data) = packet {
            let mut out = Vec::new();
            data.to_writer_with_header(&mut out)
                .map_err(|e| CryptoError::Encrypt(format!("serialize seipd: {e}")))?;
            return Ok(out);
        }
    }
}

/// A `Serialize` wrapper over already-serialized PGP packet bytes, so they can
/// be re-armored via [`pgp::armor::write`] without rebuilding a `Message`.
struct RawPackets<'a>(&'a [u8]);

impl pgp::ser::Serialize for RawPackets<'_> {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> pgp::errors::Result<()> {
        writer.write_all(self.0)?;
        Ok(())
    }

    fn write_len(&self) -> usize {
        self.0.len()
    }
}

/// Encrypt a content key to a recipient as a v3 PKESK (`from_session_key_v3`).
struct ContentKeyPacketOp<'a> {
    sym_alg: SymmetricKeyAlgorithm,
    key: &'a [u8],
}

impl RecipientOp for ContentKeyPacketOp<'_> {
    type Out = PublicKeyEncryptedSessionKey;

    fn run(self, pubkey: &impl EncryptionKey) -> pgp::errors::Result<Self::Out> {
        let mut rng = rand::rng();
        let session_key = RawSessionKey::from(self.key);
        PublicKeyEncryptedSessionKey::from_session_key_v3(
            &mut rng,
            &session_key,
            self.sym_alg,
            pubkey,
            false,
        )
    }
}

/// Encrypt an AEAD content key to a recipient as a v6 PKESK
/// (`from_session_key_v6`). A v6 session key carries no algorithm byte.
struct ContentKeyPacketV6Op<'a> {
    key: &'a [u8],
}

impl RecipientOp for ContentKeyPacketV6Op<'_> {
    type Out = PublicKeyEncryptedSessionKey;

    fn run(self, pubkey: &impl EncryptionKey) -> pgp::errors::Result<Self::Out> {
        let mut rng = rand::rng();
        let session_key = RawSessionKey::from(self.key);
        PublicKeyEncryptedSessionKey::from_session_key_v6(&mut rng, &session_key, pubkey, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::composed::{
        EncryptionCaps, KeyType, MessageBuilder, SecretKeyParamsBuilder, SignedSecretKey,
    };
    use pgp::crypto::sym::SymmetricKeyAlgorithm;

    /// Generate a passphrase-locked RSA key able to both sign and encrypt — a
    /// stand-in for a Proton node key (single primary, no subkey).
    fn generate_node_key(passphrase: &str) -> SignedSecretKey {
        let mut rng = rand::rng();
        let params = SecretKeyParamsBuilder::default()
            .key_type(KeyType::Rsa(2048))
            .can_sign(true)
            .can_certify(true)
            .can_encrypt(EncryptionCaps::All)
            .primary_user_id("node <node@proton.test>".into())
            .passphrase(Some(passphrase.to_owned()))
            .build()
            .expect("key params");
        params.generate(&mut rng).expect("generate")
    }

    #[test]
    fn content_key_packet_and_block_round_trip() {
        let mut rng = rand::rng();
        let signed = generate_node_key("pw");
        let armored = signed
            .to_armored_string(None.into())
            .expect("armor secret key");

        // Encrypt a "block" to the node key: the resulting message carries a
        // PKESK (the content key packet) followed by the SEIPD (the block body).
        let plaintext = b"the quick brown fox jumps over 13 lazy dogs".to_vec();
        let mut builder = MessageBuilder::from_bytes(String::new(), plaintext.clone())
            .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        builder
            .encrypt_to_key(&mut rng, &signed.primary_key.public_key())
            .expect("encrypt to key");
        let message_bytes = builder.to_vec(&mut rng).expect("serialize message");

        let key = PrivateKey::from_armored(&armored, b"pw").expect("parse node key");

        // `decrypt_content_key` consumes only the leading PKESK packet; the same
        // bytes then decrypt as a block once the content key is recovered.
        let content_key = key
            .decrypt_content_key(&message_bytes)
            .expect("decrypt content key");
        let decrypted = content_key
            .decrypt_block(&message_bytes)
            .expect("decrypt block");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn content_key_password_skesk_round_trip() {
        // Public-link path: wrap the share session key under a password as a
        // SKESK, then re-derive the key from the same password (via the packet's
        // own S2K) and recover the session key.
        let content_key = ContentKey::generate();
        let password = b"the-link-password";

        let skesk_bytes = content_key
            .encrypt_with_password(password)
            .expect("skesk encrypt");

        // The bytes are a bare SKESK (no data packet); parse the packet directly.
        let mut parser = PacketParser::new(Cursor::new(&skesk_bytes));
        let packet = parser.next().expect("a packet").expect("valid packet");
        let Packet::SymKeyEncryptedSessionKey(skesk) = packet else {
            panic!("expected a SKESK packet");
        };

        // Re-derive the symmetric key from the password using the packet's S2K,
        // then decrypt the wrapped session key.
        let s2k = skesk.s2k().expect("skesk has s2k");
        let alg = SymmetricKeyAlgorithm::AES256;
        let derived = s2k
            .derive_key(&password[..], alg.key_size())
            .expect("derive key");
        let recovered = skesk.decrypt(derived).expect("decrypt skesk");

        match &recovered {
            PlainSessionKey::V3_4 { key, .. } => {
                assert_eq!(key.as_ref(), content_key.export().unwrap());
            }
            other => panic!("unexpected session key variant: {other:?}"),
        }
    }

    #[test]
    fn generated_content_key_round_trip() {
        // Upload path: generate a content key, seal it to the node key as a
        // content-key packet, then recover it and round-trip a block.
        let signed = generate_node_key("pw");
        let armored = signed.to_armored_string(None.into()).expect("armor");
        let node_key = PrivateKey::from_armored(&armored, b"pw").expect("parse node key");

        let content_key = ContentKey::generate();
        let packet = content_key
            .to_packet(&node_key)
            .expect("content key packet");

        let recovered = node_key
            .decrypt_content_key(&packet)
            .expect("decrypt content key");

        let plaintext = b"upload round trip block".to_vec();
        let block = content_key
            .encrypt_block(&plaintext)
            .expect("encrypt block");
        let decrypted = recovered.decrypt_block(&block).expect("decrypt block");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn content_key_round_trip_through_x25519_node_key() {
        // The real Proton case: an Ed25519 signing primary with an X25519
        // encryption subkey. `to_packet` must target the subkey and
        // `decrypt_content_key` must recover it.
        let node = super::super::encrypt::generate_node_key().expect("generate node key");
        let content_key = ContentKey::generate();

        let packet = content_key
            .to_packet(&node.key)
            .expect("content key packet");
        let recovered = node.key.decrypt_content_key(&packet).expect("decrypt");

        let plaintext = b"x25519 block".to_vec();
        let block = content_key
            .encrypt_block(&plaintext)
            .expect("encrypt block");
        assert_eq!(recovered.decrypt_block(&block).expect("decrypt"), plaintext);
    }

    #[test]
    fn rename_reusing_session_key_survives_key_packet_retention() {
        // Device rename: Proton keeps the link's existing name *key packet* (PKESK)
        // and swaps only its *data packet* (SEIPD). Reproduce that here — encrypt a
        // fresh name to the share key, recover its session key, encrypt a new name
        // under that same session key, then reassemble the message as the server
        // would (original key packet + new data packet) and confirm it decrypts.
        let share = super::super::encrypt::generate_node_key().expect("generate share key");
        let signer = super::super::encrypt::generate_node_key().expect("generate signer");

        // The original name, encrypted to the share key with a fresh session key.
        let original = share
            .key
            .encrypt_and_sign(&signer.key, b"my-device", true, false)
            .expect("encrypt original name");
        assert_eq!(
            share
                .key
                .decrypt_armored_message(&original)
                .expect("decrypt original"),
            b"my-device"
        );

        // Recover that session key and re-encrypt the new name under it.
        let name_session_key = share
            .key
            .recover_message_session_key(&original)
            .expect("recover name session key");
        let renamed = name_session_key
            .encrypt_and_sign_text_to(&share.key, &signer.key, b"my-device-renamed")
            .expect("encrypt renamed");

        // A naive re-encrypt would round-trip on its own, but the server discards
        // our key packet. Reassemble original-PKESK + renamed-SEIPD and decrypt.
        let original_pkesk = {
            let mut raw = Vec::new();
            let mut dearmor = Dearmor::new(Cursor::new(original.as_bytes()));
            std::io::Read::read_to_end(&mut dearmor, &mut raw).expect("de-armor original");
            let mut parser = PacketParser::new(Cursor::new(&raw));
            let packet = parser.next().expect("a packet").expect("valid packet");
            let Packet::PublicKeyEncryptedSessionKey(pkesk) = packet else {
                panic!("expected a leading PKESK");
            };
            let mut out = Vec::new();
            pkesk
                .to_writer_with_header(&mut out)
                .expect("serialize pkesk");
            out
        };
        let renamed_seipd = {
            let mut raw = Vec::new();
            let mut dearmor = Dearmor::new(Cursor::new(renamed.as_bytes()));
            std::io::Read::read_to_end(&mut dearmor, &mut raw).expect("de-armor renamed");
            serialize_seipd(&raw).expect("serialize renamed seipd")
        };

        let mut server_stored = original_pkesk;
        server_stored.extend_from_slice(&renamed_seipd);
        let mut armored = Vec::new();
        pgp::armor::write(
            &RawPackets(&server_stored),
            pgp::armor::BlockType::Message,
            &mut armored,
            None,
            true,
        )
        .expect("armor server-stored message");
        let armored = String::from_utf8(armored).expect("utf8");

        assert_eq!(
            share
                .key
                .decrypt_armored_message(&armored)
                .expect("decrypt server-reassembled renamed name"),
            b"my-device-renamed",
            "reusing the recovered session key must keep the retained key packet valid"
        );
    }

    #[test]
    fn thumbnail_encrypt_inline_signed_round_trip() {
        // A thumbnail block is encrypt-and-inline-signed under the content key.
        // It must decrypt back to the plaintext via the same session key, and —
        // unlike a content block — carry its signature inside the SEIPD payload.
        let signer = super::super::encrypt::generate_node_key().expect("generate signer");
        let content_key = ContentKey::generate();

        let plaintext = b"thumbnail image bytes".to_vec();
        let block = content_key
            .encrypt_thumbnail(&signer.key, &plaintext)
            .expect("encrypt thumbnail");

        // The bare SEIPD decrypts under the content key; its payload begins with
        // a one-pass signature packet (not bare literal data), so `decrypt_block`
        // would reject it — confirm the inline-signed structure directly.
        let (sym_alg, key) = content_key.session_parts().expect("session parts");
        let mut parser = PacketParser::new(Cursor::new(&block));
        let seipd = match parser.next().expect("packet").expect("seipd") {
            Packet::SymEncryptedProtectedData(d) => d,
            other => panic!("expected SEIPD, got {:?}", other.tag()),
        };
        let inner = seipd
            .decrypt(key, Some(sym_alg), Seipdv1ReadMode::default())
            .expect("decrypt thumbnail");

        let mut inner_parser = PacketParser::new(Cursor::new(&inner));
        let first = inner_parser.next().expect("inner packet").expect("inner");
        assert!(
            matches!(first, Packet::OnePassSignature(_)),
            "thumbnail payload should be inline-signed, got {:?}",
            first.tag()
        );
        // The literal data follows the one-pass signature.
        let literal = inner_parser
            .next()
            .expect("literal packet")
            .expect("literal");
        match literal {
            Packet::LiteralData(data) => assert_eq!(data.data(), plaintext.as_slice()),
            other => panic!("expected literal data, got {:?}", other.tag()),
        }
    }

    #[test]
    fn decrypt_thumbnail_reads_inline_signed_payload() {
        // The download path must read an inline-signed thumbnail back to its
        // plaintext: `decrypt_block` rejects the leading one-pass-signature, so
        // `decrypt_thumbnail` scans past the signature framing. Covers both
        // content-key modes (legacy SEIPDv1 + AEAD SEIPDv2).
        for content_key in [ContentKey::generate(), ContentKey::generate_aead()] {
            let signer = super::super::encrypt::generate_node_key().expect("generate signer");
            let plaintext = b"thumbnail image bytes for download".to_vec();
            let block = content_key
                .encrypt_thumbnail(&signer.key, &plaintext)
                .expect("encrypt thumbnail");
            assert_eq!(
                content_key.decrypt_thumbnail(&block).expect("decrypt"),
                plaintext
            );
            // A content block reader must still reject the signed payload.
            assert!(content_key.decrypt_block(&block).is_err());
        }
    }

    #[test]
    fn aead_content_key_round_trip_through_x25519_node_key() {
        // AEAD upload path: generate an AEAD content key (V6 session key), seal
        // it to the node key as a v6 PKESK, recover it, and round-trip a SEIPDv2
        // block. The recovered key must still report as AEAD.
        //
        // The node key must be **v6** here (C# `PgpProfile.ProtonAead`): a v6
        // PKESK addressed to a v4 key round-trips in rPGP but the Proton server
        // rejects the draft (the recipient fingerprint can't match a v4 key), so
        // use `generate_node_key_aead` to mirror the real upload path.
        let node = super::super::encrypt::generate_node_key_aead().expect("generate node key");
        let content_key = ContentKey::generate_aead();
        assert!(content_key.is_aead());

        let packet = content_key
            .to_packet(&node.key)
            .expect("content key packet");
        let recovered = node.key.decrypt_content_key(&packet).expect("decrypt");
        assert!(recovered.is_aead(), "recovered key should be AEAD");

        // A block larger than one AEAD chunk (128 KiB) exercises chunked GCM.
        let plaintext = vec![0xABu8; (1 << 17) + 1234];
        let block = content_key
            .encrypt_block(&plaintext)
            .expect("encrypt block");
        assert_eq!(
            recovered.decrypt_block(&block).expect("decrypt block"),
            plaintext
        );
    }

    #[test]
    fn rewrap_message_to_moves_passphrase_between_parents() {
        // Move: a node passphrase encrypted (+signed) to the old parent must be
        // rewrapped to the new parent without changing the plaintext, so the new
        // parent recovers the exact same secret and the detached signature over
        // it still verifies.
        let old_parent = super::super::encrypt::generate_node_key().expect("old parent");
        let new_parent = super::super::encrypt::generate_node_key().expect("new parent");
        let signer = super::super::encrypt::generate_node_key().expect("signer");

        let passphrase = b"node-key locking passphrase bytes".to_vec();
        let armored = old_parent
            .key
            .encrypt_and_sign(&signer.key, &passphrase, false, false)
            .expect("encrypt passphrase to old parent");
        // The move keeps the detached NodePassphraseSignature, so sign separately.
        let signature = signer
            .key
            .sign_detached(&passphrase)
            .expect("sign passphrase");

        // The new parent cannot read the old-parent message yet.
        assert!(new_parent.key.decrypt_armored_message(&armored).is_err());

        let rewrapped = old_parent
            .key
            .rewrap_message_to(&armored, &new_parent.key)
            .expect("rewrap to new parent");

        // New parent recovers the identical plaintext; old signature still holds.
        let recovered = new_parent
            .key
            .decrypt_armored_message(&rewrapped)
            .expect("new parent decrypt");
        assert_eq!(recovered, passphrase);
        signer
            .key
            .verify_detached_signature(&signature, &recovered)
            .expect("passphrase signature still verifies");
    }

    #[test]
    fn rewrap_message_to_finds_the_key_packet_of_the_current_parent() {
        // A photo in an album: one data packet, and a key packet each for the
        // timeline and the album. Either parent has to find its own.
        let timeline = super::super::encrypt::generate_node_key().expect("timeline");
        let album = super::super::encrypt::generate_node_key().expect("album");
        let target = super::super::encrypt::generate_node_key().expect("target");
        let secret = b"node-key locking passphrase bytes";
        let dearmor = |armored: &str| {
            let mut raw = Vec::new();
            std::io::Read::read_to_end(&mut Dearmor::new(armored.as_bytes()), &mut raw).unwrap();
            raw
        };

        let armored = timeline.key.encrypt(secret).expect("encrypt");
        let session = timeline.key.recover_message_session_key(&armored).unwrap();
        let mut raw = session.to_packet(&timeline.key).unwrap();
        raw.extend(session.to_packet(&album.key).unwrap());
        raw.extend(serialize_seipd(&dearmor(&armored)).unwrap());
        let mut both = Vec::new();
        let block = pgp::armor::BlockType::Message;
        pgp::armor::write(&RawPackets(&raw), block, &mut both, None, true).unwrap();
        let both = String::from_utf8(both).unwrap();

        for parent in [&timeline.key, &album.key] {
            let rewrapped = parent.rewrap_message_to(&both, &target.key).unwrap();
            let read = target.key.decrypt_armored_message(&rewrapped).unwrap();
            assert_eq!(read, secret);
        }
        assert!(target.key.recover_message_session_key(&both).is_err());
    }

    #[test]
    fn rejects_non_pkesk_content_key_packet() {
        let mut rng = rand::rng();
        let key = PrivateKey::from_armored(
            &generate_node_key("pw")
                .to_armored_string(None.into())
                .unwrap(),
            b"pw",
        )
        .unwrap();

        // An unencrypted message begins with a literal-data packet, not a PKESK.
        let bytes = MessageBuilder::from_bytes(String::new(), b"hi".to_vec())
            .to_vec(&mut rng)
            .unwrap();

        assert!(key.decrypt_content_key(&bytes).is_err());
    }
}
