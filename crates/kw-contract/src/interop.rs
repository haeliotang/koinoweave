// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Interop key binding 0.2.0: ties the classical Ed25519 key of `weave-record/1` to a Koinoweave
//! identity. It does not make weave records quantum-resistant.
//! See `docs/protocols/interop-key-binding-0.2.md`.

use crate::canonical::canonicalize_bytes;
use crate::checkpoint::check_owner;
use crate::error::{ContractError, ErrorCode};
use crate::identity::{IDENTITY_PROTOCOL, IdentityRecord};
use crate::keys::{IdentityId, KeyRef, RegisteredKey, SignatureBlock, VerifyContext, sign_as};
use crate::strict;
use crate::time::Timestamp;
use crate::util::{
    MAX_ARTIFACT_BYTES, MAX_LARGE_FILE_BYTES, PROTOCOL_VERSION, canonical_text, canonical_without,
    check_header, check_typed_header, decode_base64_array, encode_base64, is_prefixed_hex, require,
    to_json_value, typed,
};
use kw_crypto::weave::{WrPublicKey, WrSecretKey};
use kw_crypto::{Policy, Purpose, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const BINDING_PROTOCOL: &str = "kw-interop-key-binding";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BindingRole {
    Device,
    Issuer,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteropKeyBinding {
    pub protocol: String,
    pub version: String,
    /// Must equal `signature.identity_id` (`KW-1211`).
    pub identity_id: IdentityId,
    pub role: BindingRole,
    /// `ed25519:` + 32 hex digits, as `weave-record/1` defines it.
    pub wr_key_id: String,
    pub wr_public_key: String,
    /// Information only.
    pub issued_at: Timestamp,
    /// Signature by the WR key over the statement without `wr_proof` and `signature`.
    pub wr_proof: String,
    /// Composite signature over everything but its own value, so also over `wr_proof`.
    pub signature: SignatureBlock,
}

impl InteropKeyBinding {
    /// Make a binding: first the proof by the WR key, then the signature by the identity's key.
    pub fn create(
        signer: KeyRef,
        role: BindingRole,
        issued_at: Timestamp,
        wr_key: &WrSecretKey,
        key: &SecretKey,
        policy: &Policy,
    ) -> Result<Self, ContractError> {
        let mut binding = Self {
            protocol: BINDING_PROTOCOL.to_owned(),
            version: PROTOCOL_VERSION.to_owned(),
            identity_id: signer.identity_id.clone(),
            role,
            wr_key_id: wr_key.public_key().key_id().as_str().to_owned(),
            wr_public_key: encode_base64(wr_key.public_key().as_bytes()),
            issued_at,
            wr_proof: String::new(),
            signature: SignatureBlock::unsigned(signer),
        };
        binding.wr_proof = encode_base64(&wr_key.sign_binding(&binding.statement()?)?);
        binding.signature.value = sign_as(
            &binding.signature.signer,
            key,
            Purpose::InteropKeyBinding,
            &binding.signing_bytes()?,
            policy,
        )?;
        binding.check()?;
        Ok(binding)
    }

    /// Pipeline steps P1 to P7.
    pub fn parse(bytes: &[u8]) -> Result<Self, ContractError> {
        let document = strict::parse_object(bytes, MAX_ARTIFACT_BYTES)?;
        check_header(&document, BINDING_PROTOCOL)?;
        let binding: Self = typed(&document)?;
        binding.check()?;
        Ok(binding)
    }

    /// Steps P2 to P7 on the typed value.
    fn check(&self) -> Result<(), ContractError> {
        check_typed_header(&self.protocol, &self.version, BINDING_PROTOCOL)?;
        require(
            is_prefixed_hex(&self.wr_key_id, "ed25519:", 32),
            "wr_key_id",
        )?;
        decode_base64_array::<32>(&self.wr_public_key)?;
        decode_base64_array::<64>(&self.wr_proof)?;
        self.signature.check_structure()?;
        self.signature.signer.suite()?;
        check_owner(&self.identity_id, &self.signature)
    }

    /// What the WR key signs, before the domain prefix.
    fn statement(&self) -> Result<Vec<u8>, ContractError> {
        canonical_without(self, &[&["wr_proof"], &["signature"]])
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, ContractError> {
        canonical_without(self, &[&["signature", "value"]])
    }

    /// Complete KW-CJ text, the form to store and to reuse byte for byte.
    pub fn to_canonical(&self) -> Result<String, ContractError> {
        canonical_text(self)
    }

    /// Steps P8 and P9, then the three checks of the WR key. Whether the WR key is already bound
    /// to another identity, and whether the binding is current, are local decisions. P2 to P7 run
    /// again, because a value need not come from [`Self::parse`].
    pub fn verify(&self, context: &VerifyContext) -> Result<VerifiedBinding, ContractError> {
        self.check()?;
        let signer = context.verify(
            &self.signature.signer,
            &self.signature.value,
            Purpose::InteropKeyBinding,
            &self.signing_bytes()?,
        )?;
        let wr_key = WrPublicKey::from_bytes(&decode_base64_array::<32>(&self.wr_public_key)?)?;
        if wr_key.key_id().as_str() != self.wr_key_id {
            return Err(ContractError::new(
                ErrorCode::KeyMismatch,
                "wr_key_id is not the id of wr_public_key",
            ));
        }
        wr_key.verify_binding(
            &self.statement()?,
            &decode_base64_array::<64>(&self.wr_proof)?,
        )?;
        Ok(VerifiedBinding { signer, wr_key })
    }
}

#[derive(Clone, Debug)]
pub struct VerifiedBinding {
    /// The registered key that verified `signature`.
    pub signer: RegisteredKey,
    pub wr_key: WrPublicKey,
}

/// The file beside an exported container part: bindings and the identity records to verify them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BindingSidecar {
    /// Not validated yet: give the KW-CJ bytes of each to [`InteropKeyBinding::parse`].
    pub bindings: Vec<Value>,
    /// Not validated yet: import them into a throw-away registry, which pins nothing.
    pub records: Vec<Value>,
}

impl BindingSidecar {
    /// The KW-CJ array in its prescribed order, without a trailing newline.
    pub fn encode(
        bindings: &[InteropKeyBinding],
        records: &[IdentityRecord],
    ) -> Result<Vec<u8>, ContractError> {
        let mut bindings: Vec<_> = bindings.iter().collect();
        bindings.sort_by_key(|b| (b.role, &b.wr_key_id, b.signature.signer.key_epoch));
        let mut items = Vec::new();
        for binding in bindings {
            items.push(to_json_value(binding)?);
        }
        items.extend(crate::carrier::sorted_records(records)?);
        let bytes = canonicalize_bytes(&Value::Array(items))?;
        require(bytes.len() <= MAX_LARGE_FILE_BYTES, "sidecar size")?;
        Ok(bytes)
    }

    /// Split the array by `protocol`; `KW-1002` for anything that is neither a binding nor an
    /// identity record.
    pub fn parse(bytes: &[u8]) -> Result<Self, ContractError> {
        let mut sidecar = Self::default();
        for item in strict::parse_array(bytes, MAX_LARGE_FILE_BYTES)? {
            match item.get("protocol").and_then(Value::as_str) {
                Some(BINDING_PROTOCOL) => sidecar.bindings.push(item),
                Some(IDENTITY_PROTOCOL) => sidecar.records.push(item),
                Some(_) => {
                    return Err(ContractError::new(
                        ErrorCode::UnsupportedProtocol,
                        "sidecar element of an unknown protocol",
                    ));
                }
                None => return Err(ContractError::schema("sidecar element without `protocol`")),
            }
        }
        Ok(sidecar)
    }
}
