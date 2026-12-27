// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Offline transport framing: fragmentation, reassembly, integrity, dedupe and TTL (KW-003).
//!
//! This crate implements the KW-003 replication framing layer for opaque, already-signed payloads
//! (KW-001 envelopes, KW-002 receipts, audit bundles). It moves bytes; it never interprets,
//! authenticates or re-signs them.
//!
//! The protocol is transport-independent: it specifies bytes, not radios. It provides:
//!
//! - fragmentation of a message into MTU-sized [`Frame`]s;
//! - reassembly with metadata consistency and content integrity checks ([`Reassembler`]);
//! - content-addressed message ids for duplicate suppression ([`message_id`], [`DedupeCache`]);
//! - hop-budget (TTL) semantics for epidemic flooding ([`RelayQueue`]);
//! - a text encoding for physical channels such as QR, NFC or USB paste
//!   ([`encode_text_bundle`], [`decode_text_bundle`]).
//!
//! # Sizes with protocol 0.2
//!
//! Post-quantum signatures make receipts several times longer than in 0.1. With the preferred
//! suite a typical receipt (executor and one witness) has about 14 kB: 24 QR lines at the
//! recommended 600 bytes per line, or 64 default frames. Without a witness it is 13 lines, with
//! two witnesses 32. There is no fountain coding, so every line must arrive. All limits still fit:
//! the largest artifact is 256 KiB and the largest bundle 1 MiB.
//!
//! # Non-claims
//!
//! - **Frame headers are unauthenticated.** Nobody should make a security decision from a frame
//!   header: magic, kind, message id, chunk indices and TTL are all forgeable by anyone who can
//!   send bytes. Authentication of contents comes from the signed KW-001/KW-002 object inside the
//!   message, never from this layer.
//! - **No confidentiality.** Messages and frames are plaintext. Encryption is out of scope for
//!   KW-003; a bundle is readable by anyone who holds it.
//! - **TTL does not guarantee loop-free flooding.** TTL is a best-effort hop budget. Adversarial
//!   or misconfigured peers can still cause waste; dedupe limits damage but is not a correctness
//!   proof.
//! - **Frame boundaries are not message identity.** Fragmentation size is policy, not part of
//!   message identity: `message_id` is the SHA-256 prefix of the body, so the same body may be
//!   fragmented differently by different peers and still be the same message. Two logically
//!   distinct transmissions of identical bytes are indistinguishable by design; callers that
//!   need semantic re-issuance must change the signed object.
//!
//! # Error codes
//!
//! Every [`TransportError`] carries a stable `KW-5xxx` code (see [`TransportError::code`]) from
//! `docs/protocols/error-codes.md`. The spec uses `KW-5003` for oversize/budget failures and for
//! invalid configuration; [`TransportError::InvalidConfiguration`] therefore maps to `KW-5003`.
//! The malformed-header error is [`TransportError::FrameMalformed`].
//!
//! # Example
//!
//! ```
//! use kw_transport::{
//!     fragment, Frame, Reassembler, DEFAULT_FRAME_PAYLOAD, DEFAULT_MAX_MESSAGE_BYTES,
//! };
//!
//! let body = b"opaque signed payload".to_vec();
//! let frames = fragment(&body, DEFAULT_FRAME_PAYLOAD, DEFAULT_MAX_MESSAGE_BYTES)?;
//!
//! let mut reassembler = Reassembler::default();
//! let mut completed = None;
//! for frame in frames {
//!     if let Some(message) = reassembler.push(frame)? {
//!         completed = Some(message);
//!     }
//! }
//! assert_eq!(completed.as_deref(), Some(body.as_slice()));
//! # Ok::<(), kw_transport::TransportError>(())
//! ```

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sha2::{Digest as _, Sha256};

/// Frame magic bytes (`KW`), big-endian on the wire.
pub const FRAME_MAGIC: u16 = 0x4B57;

/// Supported frame version.
pub const FRAME_VERSION: u8 = 0x01;

/// Encoded frame header length in bytes; a frame is exactly `FRAME_HEADER_LEN + payload_len`.
pub const FRAME_HEADER_LEN: usize = 36;

/// Default frame payload budget in bytes (policy, sized for BLE ATT; not a protocol constant).
pub const DEFAULT_FRAME_PAYLOAD: usize = 220;

/// Maximum payload representable in the header's `u16` payload length field.
pub const MAX_FRAME_PAYLOAD: usize = 65535;

/// Default maximum message size in bytes (policy configuration, not a protocol constant).
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Default hop budget for store-and-forward relaying (risk-policy configuration).
pub const DEFAULT_TTL: u8 = 7;

/// Default bound on concurrently pending messages in a [`Reassembler`] (policy, per KW-003).
const DEFAULT_MAX_PENDING_MESSAGES: usize = 16;

/// Wire value of [`FrameKind::Data`].
const KIND_DATA: u8 = 0x01;
/// Wire value of [`FrameKind::Control`].
const KIND_CONTROL: u8 = 0x02;
/// v0.1 requires the flags byte to be zero.
const FLAGS_V01: u8 = 0x00;
/// v0.1 requires the reserved byte to be zero.
const RESERVED_V01: u8 = 0x00;
/// Prefix for offline text bundle lines.
const TEXT_BUNDLE_PREFIX: &str = "KWQ1";
/// Number of `:`-separated fields in a text bundle line.
const TEXT_BUNDLE_FIELDS: usize = 4;

/// Protocol error for KW-003 framing, reassembly, relay and text-bundle operations.
///
/// Each variant maps to a stable code from `docs/protocols/error-codes.md`; see
/// [`TransportError::code`].
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// A frame header is inconsistent: bad magic, unsupported flags/reserved bytes, an unknown
    /// kind byte, a length that does not match `payload_len`, or chunk bounds that cannot
    /// describe a non-empty message. Maps to `KW-5001`.
    #[error("malformed frame: {detail}")]
    FrameMalformed {
        /// Human-readable cause; not part of the protocol surface.
        detail: String,
    },

    /// The per-frame CRC-32 of the payload does not match the header. Maps to `KW-5002`.
    #[error(
        "frame CRC-32 mismatch: header declares {declared:#010x}, payload computes {computed:#010x}"
    )]
    FrameCrcMismatch {
        /// CRC-32 field read from the header.
        declared: u32,
        /// CRC-32 computed over the received payload.
        computed: u32,
    },

    /// A frame, message or configured budget is exceeded (including a message that cannot be
    /// encoded within the frame format limits). Maps to `KW-5003`.
    #[error("frame or message size {size} exceeds limit {limit}")]
    FrameOversize {
        /// Observed or requested size.
        size: usize,
        /// Configured or format limit.
        limit: usize,
    },

    /// Reassembly is not complete.
    ///
    /// [`Reassembler::push`] does not return this variant (it returns `Ok(None)` while a message
    /// is still partial); it is exposed so callers can report missing chunks with the stable
    /// `KW-5004` code. Maps to `KW-5004`.
    #[error("reassembly of {message_id:02x?} incomplete: {received} of {expected} chunks")]
    ReassemblyIncomplete {
        /// Message being reassembled.
        message_id: [u8; 16],
        /// Chunks received so far.
        received: usize,
        /// Chunks the message declares.
        expected: usize,
    },

    /// A store-and-forward entry reached TTL zero and must not be forwarded. Maps to `KW-5005`.
    #[error("message TTL is zero")]
    MessageExpired,

    /// The frame version byte is not [`FRAME_VERSION`]. Maps to `KW-5006`.
    #[error("unsupported frame version {version}")]
    UnsupportedFrameVersion {
        /// Version byte found on the wire.
        version: u8,
    },

    /// An offline text/QR bundle is malformed (bad line shape, index, count, digest or base64,
    /// or a decoded size beyond the configured budget). Maps to `KW-5007`.
    #[error("malformed text bundle: {detail}")]
    BundleMalformed {
        /// Human-readable cause; not part of the protocol surface.
        detail: String,
    },

    /// A message body is zero bytes long. Maps to `KW-5008`.
    #[error("empty message")]
    EmptyMessage,

    /// Chunks disagree about `chunk_count`/`total_len`, a chunk index was repeated with different
    /// bytes, or the concatenated chunk bytes disagree with `total_len`. Maps to `KW-5009`.
    #[error("frame metadata mismatch: {detail}")]
    FrameMetadataMismatch {
        /// Human-readable cause; not part of the protocol surface.
        detail: String,
    },

    /// A fully reassembled body does not hash to the advertised message id. Maps to `KW-5010`.
    #[error("message id mismatch: advertised {advertised:02x?}, computed {computed:02x?}")]
    MessageIdMismatch {
        /// Id advertised by every frame of the message.
        advertised: [u8; 16],
        /// Id computed from the reassembled body.
        computed: [u8; 16],
    },

    /// The store-and-forward queue cannot accept another entry. Maps to `KW-5011`.
    #[error("relay queue capacity {capacity} exceeded")]
    QueueCapacityExceeded {
        /// Configured queue capacity.
        capacity: usize,
    },

    /// A caller-supplied transport configuration is unusable (zero chunk size, zero pending
    /// capacity, unencodable frame payload size). Reported as `KW-5003`, the reserved
    /// oversize/budget code, because no `KW-500x` configuration code exists in v0.1.
    #[error("invalid transport configuration: {detail}")]
    InvalidConfiguration {
        /// Human-readable cause; not part of the protocol surface.
        detail: String,
    },
}

impl TransportError {
    /// Stable protocol error code (`KW-5xxx`) for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::FrameMalformed { .. } => "KW-5001",
            Self::FrameCrcMismatch { .. } => "KW-5002",
            Self::FrameOversize { .. } => "KW-5003",
            Self::ReassemblyIncomplete { .. } => "KW-5004",
            Self::MessageExpired => "KW-5005",
            Self::UnsupportedFrameVersion { .. } => "KW-5006",
            Self::BundleMalformed { .. } => "KW-5007",
            Self::EmptyMessage => "KW-5008",
            Self::FrameMetadataMismatch { .. } => "KW-5009",
            Self::MessageIdMismatch { .. } => "KW-5010",
            Self::QueueCapacityExceeded { .. } => "KW-5011",
            // No KW-500x code is reserved for configuration; the closest stable fail-closed code
            // for an unrepresentable transport budget is the oversize code.
            Self::InvalidConfiguration { .. } => "KW-5003",
        }
    }
}

fn frame_malformed(detail: impl Into<String>) -> TransportError {
    TransportError::FrameMalformed {
        detail: detail.into(),
    }
}

fn metadata_mismatch(detail: impl Into<String>) -> TransportError {
    TransportError::FrameMetadataMismatch {
        detail: detail.into(),
    }
}

fn bundle_malformed(detail: impl Into<String>) -> TransportError {
    TransportError::BundleMalformed {
        detail: detail.into(),
    }
}

fn invalid_configuration(detail: impl Into<String>) -> TransportError {
    TransportError::InvalidConfiguration {
        detail: detail.into(),
    }
}

fn oversize(size: usize, limit: usize) -> TransportError {
    TransportError::FrameOversize { size, limit }
}

fn sha256(body: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(body);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn sha256_prefix8(body: &[u8]) -> [u8; 8] {
    let digest = sha256(body);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// Content-addressed message id: the first 16 bytes of `SHA-256(body)`.
///
/// Identity is a function of content alone; fragmentation size, TTL and carrier are not part of
/// the id.
pub fn message_id(body: &[u8]) -> [u8; 16] {
    let digest = sha256(body);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

/// The frame kind byte: `0x01` DATA, `0x02` CONTROL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    /// A data frame carrying one chunk of a message.
    Data,
    /// A control frame. v0.1 defines no control-frame payload semantics; receivers treat data
    /// frames as message chunks.
    Control,
}

impl FrameKind {
    /// Wire byte for this kind.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Data => KIND_DATA,
            Self::Control => KIND_CONTROL,
        }
    }

    /// Parse a wire kind byte, returning `None` for unknown values.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            KIND_DATA => Some(Self::Data),
            KIND_CONTROL => Some(Self::Control),
            _ => None,
        }
    }
}

/// One KW-003 frame: a 36-byte header plus an opaque payload chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Frame kind byte.
    pub kind: FrameKind,
    /// Advertised message id (`SHA-256(body)[0..16]`).
    pub message_id: [u8; 16],
    /// Zero-based chunk index.
    pub chunk_index: u16,
    /// Total number of chunks in the message (at least 1).
    pub chunk_count: u16,
    /// Total message length in bytes.
    pub total_len: u32,
    /// Chunk payload bytes, at most [`MAX_FRAME_PAYLOAD`] once encoded.
    pub payload: Vec<u8>,
}

/// Validate the chunk geometry shared by encoding and decoding.
///
/// Only structural coherence is checked; it does not know the sender's frame payload size, so
/// it cannot verify that non-final chunks are all equally sized.
fn validate_chunk_geometry(
    chunk_index: u16,
    chunk_count: u16,
    total_len: u32,
    payload_len: usize,
) -> Result<(), TransportError> {
    if chunk_count == 0 {
        return Err(frame_malformed("chunk_count must be at least 1"));
    }
    if chunk_index >= chunk_count {
        return Err(frame_malformed(format!(
            "chunk_index {chunk_index} must be smaller than chunk_count {chunk_count}"
        )));
    }
    if total_len == 0 {
        return Err(frame_malformed(
            "total_len must be at least 1; empty messages are not framable",
        ));
    }
    let total_len = u64::from(total_len);
    let payload_len_u64 = payload_len as u64;
    if payload_len_u64 > total_len {
        return Err(frame_malformed(format!(
            "payload length {payload_len} exceeds total_len {total_len}"
        )));
    }
    if u64::from(chunk_count) > total_len {
        return Err(frame_malformed(format!(
            "chunk_count {chunk_count} exceeds total_len {total_len}"
        )));
    }
    if chunk_count == 1 && payload_len_u64 != total_len {
        return Err(frame_malformed(format!(
            "single-chunk frame payload length {payload_len} does not equal total_len {total_len}"
        )));
    }
    Ok(())
}

/// Validate a [`Frame`]'s internal coherence and frame-size limits.
fn validate_frame_coherence(frame: &Frame) -> Result<(), TransportError> {
    if frame.payload.len() > MAX_FRAME_PAYLOAD {
        return Err(oversize(frame.payload.len(), MAX_FRAME_PAYLOAD));
    }
    validate_chunk_geometry(
        frame.chunk_index,
        frame.chunk_count,
        frame.total_len,
        frame.payload.len(),
    )
}

/// Fragment a message body into frames with payloads of at most `frame_payload_bytes`.
///
/// - Empty bodies are rejected with [`TransportError::EmptyMessage`].
/// - `frame_payload_bytes` must be in `1..=`[`MAX_FRAME_PAYLOAD`] (otherwise
///   [`TransportError::InvalidConfiguration`]); it must be at least 1 or no chunk can carry data,
///   and a chunk larger than the header's `u16` length field cannot be encoded.
/// - Bodies larger than `max_message_bytes` are rejected with [`TransportError::FrameOversize`],
///   as are bodies whose chunk count would not fit in the header's `u16` chunk-count field.
///
/// Fragmentation size is not part of the message identity: peers may fragment the same body
/// differently and still agree on [`message_id`].
pub fn fragment(
    body: &[u8],
    frame_payload_bytes: usize,
    max_message_bytes: usize,
) -> Result<Vec<Frame>, TransportError> {
    if body.is_empty() {
        return Err(TransportError::EmptyMessage);
    }
    if frame_payload_bytes == 0 || frame_payload_bytes > MAX_FRAME_PAYLOAD {
        return Err(invalid_configuration(format!(
            "frame_payload_bytes must be in 1..={MAX_FRAME_PAYLOAD}, got {frame_payload_bytes}"
        )));
    }
    if body.len() as u64 > max_message_bytes as u64 {
        return Err(oversize(body.len(), max_message_bytes));
    }
    if body.len() as u64 > u64::from(u32::MAX) {
        return Err(oversize(body.len(), u32::MAX as usize));
    }
    let chunk_count = body.len().div_ceil(frame_payload_bytes);
    if chunk_count > usize::from(u16::MAX) {
        return Err(oversize(chunk_count, usize::from(u16::MAX)));
    }
    let total_len = body.len() as u32;
    let id = message_id(body);
    let mut frames = Vec::with_capacity(chunk_count);
    for index in 0..chunk_count {
        // `index * frame_payload_bytes < body.len()` by construction of `div_ceil`, so this
        // cannot overflow an address-space-sized `usize`.
        let start = index * frame_payload_bytes;
        let end = (start + frame_payload_bytes).min(body.len());
        frames.push(Frame {
            kind: FrameKind::Data,
            message_id: id,
            chunk_index: index as u16,
            chunk_count: chunk_count as u16,
            total_len,
            payload: body[start..end].to_vec(),
        });
    }
    Ok(frames)
}

/// Encode a frame to wire bytes: a 36-byte header followed by the payload.
///
/// The CRC-32/ISO-HDLC (IEEE) covers the payload only. Headers are not integrity- or
/// authenticity-protected (see the crate-level non-claims).
pub fn encode_frame(frame: &Frame) -> Result<Vec<u8>, TransportError> {
    validate_frame_coherence(frame)?;
    // Bounded by `MAX_FRAME_PAYLOAD`, which equals `u16::MAX`.
    let payload_len = frame.payload.len() as u16;
    let mut bytes = Vec::with_capacity(FRAME_HEADER_LEN + frame.payload.len());
    bytes.extend_from_slice(&FRAME_MAGIC.to_be_bytes());
    bytes.push(FRAME_VERSION);
    bytes.push(frame.kind.as_u8());
    bytes.push(FLAGS_V01);
    bytes.push(RESERVED_V01);
    bytes.extend_from_slice(&frame.message_id);
    bytes.extend_from_slice(&frame.chunk_index.to_be_bytes());
    bytes.extend_from_slice(&frame.chunk_count.to_be_bytes());
    bytes.extend_from_slice(&frame.total_len.to_be_bytes());
    bytes.extend_from_slice(&crc32fast::hash(&frame.payload).to_be_bytes());
    bytes.extend_from_slice(&payload_len.to_be_bytes());
    bytes.extend_from_slice(&frame.payload);
    debug_assert_eq!(bytes.len(), FRAME_HEADER_LEN + frame.payload.len());
    Ok(bytes)
}

/// Decode one wire frame.
///
/// Validation order follows KW-003: minimum length, magic/version/flags/reserved, payload-length
/// consistency, chunk bounds, message-size budget ([`TransportError::FrameOversize`] using
/// `max_message_bytes`), then CRC.
///
/// The input must be exactly one frame (`FRAME_HEADER_LEN + payload_len` bytes); truncated or
/// concatenated inputs are malformed.
pub fn decode_frame(bytes: &[u8], max_message_bytes: usize) -> Result<Frame, TransportError> {
    if bytes.len() < FRAME_HEADER_LEN {
        return Err(frame_malformed(format!(
            "frame is shorter than the {FRAME_HEADER_LEN}-byte header: {} bytes",
            bytes.len()
        )));
    }
    let magic = u16::from_be_bytes([bytes[0], bytes[1]]);
    if magic != FRAME_MAGIC {
        return Err(frame_malformed(format!(
            "bad frame magic {magic:#06x}, expected {FRAME_MAGIC:#06x}"
        )));
    }
    let version = bytes[2];
    if version != FRAME_VERSION {
        return Err(TransportError::UnsupportedFrameVersion { version });
    }
    let kind = FrameKind::from_u8(bytes[3])
        .ok_or_else(|| frame_malformed(format!("unknown frame kind byte {:#04x}", bytes[3])))?;
    if bytes[4] != FLAGS_V01 {
        return Err(frame_malformed(format!(
            "flags byte must be zero in v0.1, got {:#04x}",
            bytes[4]
        )));
    }
    if bytes[5] != RESERVED_V01 {
        return Err(frame_malformed(format!(
            "reserved byte must be zero in v0.1, got {:#04x}",
            bytes[5]
        )));
    }
    let mut message_id = [0u8; 16];
    message_id.copy_from_slice(&bytes[6..22]);
    let chunk_index = u16::from_be_bytes([bytes[22], bytes[23]]);
    let chunk_count = u16::from_be_bytes([bytes[24], bytes[25]]);
    let total_len = u32::from_be_bytes([bytes[26], bytes[27], bytes[28], bytes[29]]);
    let declared_crc = u32::from_be_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);
    let payload_len = usize::from(u16::from_be_bytes([bytes[34], bytes[35]]));
    let expected_len = FRAME_HEADER_LEN + payload_len;
    if bytes.len() != expected_len {
        return Err(frame_malformed(format!(
            "frame length {} does not equal header payload_len {payload_len} plus header {FRAME_HEADER_LEN}",
            bytes.len()
        )));
    }
    let payload = bytes[FRAME_HEADER_LEN..].to_vec();
    validate_chunk_geometry(chunk_index, chunk_count, total_len, payload.len())?;
    if u64::from(total_len) > max_message_bytes as u64 {
        return Err(oversize(total_len as usize, max_message_bytes));
    }
    let computed_crc = crc32fast::hash(&payload);
    if computed_crc != declared_crc {
        return Err(TransportError::FrameCrcMismatch {
            declared: declared_crc,
            computed: computed_crc,
        });
    }
    Ok(Frame {
        kind,
        message_id,
        chunk_index,
        chunk_count,
        total_len,
        payload,
    })
}

/// Reassembles message bodies from out-of-order, possibly duplicated frames.
///
/// The reassembler is keyed by advertised message id. It accepts frames in any order; duplicate
/// chunks with identical bytes are idempotent no-ops. A frame whose `chunk_count` or `total_len`
/// disagrees with previously seen frames for the same id, that repeats a chunk index with
/// different bytes, or that brings the chunks beyond `total_len`, fails with
/// [`TransportError::FrameMetadataMismatch`] and leaves existing state unchanged. So the buffers
/// hold at most `max_pending_messages` times `max_message_bytes`. On completion the body is concatenated, its `total_len` and
/// [`message_id`] are verified, and the pending state is removed.
///
/// The number of concurrently pending incomplete messages is bounded; adding a new message when
/// full evicts the least-recently-touched incomplete message (policy, not security). Recency is
/// refreshed by every accepted push, including idempotent duplicates.
///
/// Completed messages are not remembered: a duplicate frame arriving after completion starts new
/// pending state. Use [`DedupeCache`] to suppress messages already delivered.
#[derive(Clone, Debug)]
pub struct Reassembler {
    max_message_bytes: usize,
    max_pending_messages: usize,
    pending: HashMap<[u8; 16], PendingMessage>,
    tick: u64,
}

#[derive(Clone, Debug)]
struct PendingMessage {
    chunk_count: u16,
    total_len: u32,
    chunks: BTreeMap<u16, Vec<u8>>,
    /// Bytes in `chunks`, never more than `total_len`.
    received: usize,
    last_touched: u64,
}

impl Default for Reassembler {
    /// A reassembler configured with [`DEFAULT_MAX_MESSAGE_BYTES`] and 16 pending messages.
    ///
    /// This is deliberately not the all-zero derived default: a zero-budget reassembler could
    /// not accept any frame.
    fn default() -> Self {
        Self::new(DEFAULT_MAX_MESSAGE_BYTES, DEFAULT_MAX_PENDING_MESSAGES)
    }
}

impl Reassembler {
    /// Create a reassembler with an explicit message-size budget and pending-message bound.
    pub fn new(max_message_bytes: usize, max_pending_messages: usize) -> Self {
        Self {
            max_message_bytes,
            max_pending_messages,
            pending: HashMap::new(),
            tick: 0,
        }
    }

    /// Feed one frame.
    ///
    /// Returns `Ok(Some(body))` exactly when this frame completes a message, `Ok(None)` while a
    /// message remains incomplete, and an error if the frame is malformed, oversized for this
    /// reassembler's budget, or inconsistent with pending state.
    pub fn push(&mut self, frame: Frame) -> Result<Option<Vec<u8>>, TransportError> {
        validate_frame_coherence(&frame)?;
        if u64::from(frame.total_len) > self.max_message_bytes as u64 {
            return Err(oversize(frame.total_len as usize, self.max_message_bytes));
        }
        if self.max_pending_messages == 0 {
            return Err(invalid_configuration(
                "reassembler max_pending_messages is zero, so no message can be tracked",
            ));
        }
        let id = frame.message_id;
        let now = self.next_tick();
        if self.pending.contains_key(&id) {
            let state = self.pending.get_mut(&id).expect("pending state exists");
            if state.chunk_count != frame.chunk_count || state.total_len != frame.total_len {
                return Err(metadata_mismatch(format!(
                    "message {id:02x?} already announced chunk_count {} and total_len {}, but a frame announced chunk_count {} and total_len {}",
                    state.chunk_count, state.total_len, frame.chunk_count, frame.total_len
                )));
            }
            if let Some(existing) = state.chunks.get(&frame.chunk_index) {
                if existing != &frame.payload {
                    return Err(metadata_mismatch(format!(
                        "message {id:02x?} chunk {} repeated with different payload bytes",
                        frame.chunk_index
                    )));
                }
                state.last_touched = now;
                return Ok(None);
            }
            // Without this a peer could have each of 65,535 chunks be as long as the message and
            // fill the memory long before the length is checked at the end.
            let received = state.received + frame.payload.len();
            if received > state.total_len as usize {
                return Err(metadata_mismatch(format!(
                    "message {id:02x?} chunks exceed its total_len {}",
                    state.total_len
                )));
            }
            state.received = received;
            state.chunks.insert(frame.chunk_index, frame.payload);
            state.last_touched = now;
            if state.chunks.len() != usize::from(state.chunk_count) {
                return Ok(None);
            }
            let state = self.pending.remove(&id).expect("pending state exists");
            return self.finish(id, &state).map(Some);
        }
        if frame.chunk_count == 1 {
            // A single-chunk message completes on arrival; coherence guarantees
            // `payload.len() == total_len`.
            let state = PendingMessage {
                chunk_count: 1,
                total_len: frame.total_len,
                received: frame.payload.len(),
                chunks: BTreeMap::from([(0, frame.payload)]),
                last_touched: now,
            };
            return self.finish(id, &state).map(Some);
        }
        if self.pending.len() >= self.max_pending_messages {
            self.evict_least_recently_touched();
        }
        let mut chunks = BTreeMap::new();
        chunks.insert(frame.chunk_index, frame.payload);
        self.pending.insert(
            id,
            PendingMessage {
                chunk_count: frame.chunk_count,
                total_len: frame.total_len,
                received: chunks.values().map(Vec::len).sum(),
                chunks,
                last_touched: now,
            },
        );
        Ok(None)
    }

    /// Number of incomplete messages currently buffered.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Drop any buffered state for `message_id`.
    pub fn discard(&mut self, message_id: &[u8; 16]) {
        self.pending.remove(message_id);
    }

    fn next_tick(&mut self) -> u64 {
        let tick = self.tick;
        self.tick = self.tick.wrapping_add(1);
        tick
    }

    fn evict_least_recently_touched(&mut self) {
        let victim = self
            .pending
            .iter()
            .min_by_key(|&(id, state)| (state.last_touched, *id))
            .map(|(id, _)| *id);
        if let Some(victim) = victim {
            self.pending.remove(&victim);
        }
    }

    fn finish(
        &self,
        advertised_id: [u8; 16],
        state: &PendingMessage,
    ) -> Result<Vec<u8>, TransportError> {
        let mut body = Vec::with_capacity(state.total_len as usize);
        for chunk in state.chunks.values() {
            body.extend_from_slice(chunk);
        }
        if body.len() as u64 != u64::from(state.total_len) {
            return Err(metadata_mismatch(format!(
                "message {advertised_id:02x?} chunks total {} bytes but total_len is {}",
                body.len(),
                state.total_len
            )));
        }
        let computed_id = message_id(&body);
        if computed_id != advertised_id {
            return Err(TransportError::MessageIdMismatch {
                advertised: advertised_id,
                computed: computed_id,
            });
        }
        Ok(body)
    }
}

/// Bounded LRU cache of observed message ids for duplicate suppression.
///
/// The cache keeps at most `capacity` ids in access order and evicts the least-recently-observed
/// id when full. A hit refreshes recency. Capacity zero is allowed but degenerate: [`observe`]
/// always reports the id as newly observed and [`contains`] always returns false, because nothing
/// is stored.
///
/// [`observe`]: DedupeCache::observe
/// [`contains`]: DedupeCache::contains
#[derive(Clone, Debug)]
pub struct DedupeCache {
    capacity: usize,
    seen: HashSet<[u8; 16]>,
    order: VecDeque<[u8; 16]>,
}

impl DedupeCache {
    /// Create a cache bounding `capacity` remembered ids.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            seen: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    /// Record that `id` was observed.
    ///
    /// Returns `true` when the id was not already remembered (newly observed) and `false` when it
    /// was already present (a duplicate). Either way a hit refreshes the id's recency.
    pub fn observe(&mut self, id: &[u8; 16]) -> bool {
        if self.capacity == 0 {
            return true;
        }
        if self.seen.contains(id) {
            self.touch(id);
            return false;
        }
        self.seen.insert(*id);
        self.order.push_back(*id);
        if self.order.len() > self.capacity
            && let Some(evicted) = self.order.pop_front()
        {
            self.seen.remove(&evicted);
        }
        true
    }

    /// Whether the cache currently remembers `id`.
    pub fn contains(&self, id: &[u8; 16]) -> bool {
        self.seen.contains(id)
    }

    /// Number of remembered ids.
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Whether the cache remembers no ids.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Configured capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    fn touch(&mut self, id: &[u8; 16]) {
        if let Some(position) = self.order.iter().position(|candidate| candidate == id)
            && let Some(entry) = self.order.remove(position)
        {
            self.order.push_back(entry);
        }
    }
}

/// One store-and-forward queue entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayEntry {
    /// Content-addressed id of the message body.
    pub message_id: [u8; 16],
    /// Opaque message body to rebroadcast.
    pub body: Vec<u8>,
    /// Remaining hop budget at the time the entry was queued.
    pub ttl: u8,
    /// Caller-supplied receive timestamp (Unix seconds); interpreted by the caller.
    pub received_at_unix: u64,
}

/// Outcome of [`RelayQueue::admit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayDecision {
    /// The body was accepted into the queue.
    Admitted,
    /// The body was already observed; it was not queued again.
    Duplicate,
}

/// Bounded FIFO store-and-forward buffer with duplicate suppression and TTL accounting.
///
/// `admit` refuses empty bodies, bodies beyond the configured message budget, TTL zero and
/// duplicates; a full queue refuses new entries. `take_forwardable` pops entries in FIFO order
/// with the TTL already decremented; entries reaching TTL zero are returned once and never
/// re-queued by this type.
#[derive(Clone, Debug)]
pub struct RelayQueue {
    capacity: usize,
    max_message_bytes: usize,
    entries: VecDeque<RelayEntry>,
    dedupe: DedupeCache,
}

impl RelayQueue {
    /// Create a queue with an entry capacity, a dedupe-cache capacity and a message-size budget.
    pub fn new(capacity: usize, dedupe_capacity: usize, max_message_bytes: usize) -> Self {
        Self {
            capacity,
            max_message_bytes,
            entries: VecDeque::new(),
            dedupe: DedupeCache::new(dedupe_capacity),
        }
    }

    /// Try to admit a body for later forwarding.
    ///
    /// TTL is stored as supplied and decremented only when the entry is taken. Rejected bodies
    /// are not remembered by the dedupe cache (so a full queue can be retried later); duplicate
    /// bodies return [`RelayDecision::Duplicate`] and are not queued.
    pub fn admit(
        &mut self,
        body: Vec<u8>,
        ttl: u8,
        now_unix: u64,
    ) -> Result<RelayDecision, TransportError> {
        if body.is_empty() {
            return Err(TransportError::EmptyMessage);
        }
        if body.len() as u64 > self.max_message_bytes as u64 {
            return Err(oversize(body.len(), self.max_message_bytes));
        }
        if ttl == 0 {
            return Err(TransportError::MessageExpired);
        }
        let message_id = message_id(&body);
        if self.dedupe.contains(&message_id) {
            return Ok(RelayDecision::Duplicate);
        }
        if self.entries.len() >= self.capacity {
            return Err(TransportError::QueueCapacityExceeded {
                capacity: self.capacity,
            });
        }
        self.dedupe.observe(&message_id);
        self.entries.push_back(RelayEntry {
            message_id,
            body,
            ttl,
            received_at_unix: now_unix,
        });
        Ok(RelayDecision::Admitted)
    }

    /// Pop up to `budget` entries in FIFO order, with each returned TTL already decremented
    /// (saturating at zero). Returned entries have left the queue and are not re-queued.
    pub fn take_forwardable(&mut self, budget: usize) -> Vec<RelayEntry> {
        let mut taken = Vec::with_capacity(budget.min(self.entries.len()));
        for _ in 0..budget {
            let Some(mut entry) = self.entries.pop_front() else {
                break;
            };
            entry.ttl = entry.ttl.saturating_sub(1);
            taken.push(entry);
        }
        taken
    }

    /// Number of queued entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the queue is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Encode a message body as ordered offline text/QR bundle lines.
///
/// Each line is `KWQ1:<index>/<count>:<digest16>:<base64>` where `index` is 1-based, `digest16`
/// is the first 8 bytes of `SHA-256(body)` as 16 lowercase hex characters, and `base64` is
/// standard padded Base64 of one body slice of at most `chunk_size` raw bytes.
///
/// Empty bodies are rejected with [`TransportError::EmptyMessage`]; `chunk_size == 0` is
/// rejected with [`TransportError::InvalidConfiguration`]. The recommended chunk size is 600 raw
/// bytes per line (about 800 Base64 characters, sized for a high-density QR code), but it is
/// configurable and not part of message identity.
pub fn encode_text_bundle(body: &[u8], chunk_size: usize) -> Result<Vec<String>, TransportError> {
    if body.is_empty() {
        return Err(TransportError::EmptyMessage);
    }
    if chunk_size == 0 {
        return Err(invalid_configuration(
            "text bundle chunk_size must be at least 1",
        ));
    }
    let digest = hex::encode(sha256_prefix8(body));
    let count = body.len().div_ceil(chunk_size);
    let prefix = TEXT_BUNDLE_PREFIX;
    let mut lines = Vec::with_capacity(count);
    for (index, chunk) in body.chunks(chunk_size).enumerate() {
        let encoded = BASE64_STANDARD.encode(chunk);
        lines.push(format!("{prefix}:{}/{count}:{digest}:{encoded}", index + 1));
    }
    Ok(lines)
}

/// Decode offline text/QR bundle lines back into a message body.
///
/// Lines may be supplied in any order. The decoder requires exactly one line per index in
/// `1..=count`, a consistent declared count and `digest16`, valid standard padded Base64, and a
/// total decoded length within `max_message_bytes`; furthermore the full `SHA-256` digest of the
/// assembled body must match the advertised `digest16` prefix. Any violation is
/// [`TransportError::BundleMalformed`] (`KW-5007`), as specified for the bundle decoder.
pub fn decode_text_bundle(
    lines: &[String],
    max_message_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    if lines.is_empty() {
        return Err(bundle_malformed("bundle has no lines"));
    }
    let line_count = lines.len();
    let mut slots: Vec<Option<Vec<u8>>> = vec![None; line_count];
    let mut bundle_digest: Option<[u8; 8]> = None;
    for line in lines {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() != TEXT_BUNDLE_FIELDS {
            return Err(bundle_malformed(format!(
                "bundle line must have {TEXT_BUNDLE_FIELDS} ':'-separated fields, found {}",
                fields.len()
            )));
        }
        if fields[0] != TEXT_BUNDLE_PREFIX {
            return Err(bundle_malformed(format!(
                "bundle line prefix must be {TEXT_BUNDLE_PREFIX:?}, found {:?}",
                fields[0]
            )));
        }
        let (index_text, count_text) = fields[1]
            .split_once('/')
            .ok_or_else(|| bundle_malformed("bundle chunk field must be '<index>/<count>'"))?;
        if count_text.contains('/') {
            return Err(bundle_malformed(
                "bundle chunk field has too many '/' separators",
            ));
        }
        let index = parse_bundle_number(index_text, "index")?;
        let count = parse_bundle_number(count_text, "count")?;
        if count != line_count {
            return Err(bundle_malformed(format!(
                "declared chunk count {count} does not match the {line_count} supplied lines"
            )));
        }
        if index == 0 || index > count {
            return Err(bundle_malformed(format!(
                "chunk index {index} is outside 1..={count}"
            )));
        }
        let line_digest = parse_bundle_digest16(fields[2])?;
        match bundle_digest {
            Some(expected) if expected != line_digest => {
                return Err(bundle_malformed("bundle lines disagree about digest16"));
            }
            Some(_) => {}
            None => bundle_digest = Some(line_digest),
        }
        let payload = BASE64_STANDARD.decode(fields[3]).map_err(|_| {
            bundle_malformed(format!("chunk {index} is not valid standard padded base64"))
        })?;
        let slot = &mut slots[index - 1];
        if slot.is_some() {
            return Err(bundle_malformed(format!(
                "chunk index {index} appears more than once"
            )));
        }
        *slot = Some(payload);
    }
    let expected_digest = match bundle_digest {
        Some(digest) => digest,
        None => return Err(bundle_malformed("bundle has no lines")),
    };
    let mut body = Vec::new();
    for (position, slot) in slots.iter().enumerate() {
        let chunk = slot
            .as_ref()
            .ok_or_else(|| bundle_malformed(format!("bundle is missing chunk {}", position + 1)))?;
        let new_len = body.len().saturating_add(chunk.len());
        if new_len as u64 > max_message_bytes as u64 {
            return Err(bundle_malformed(format!(
                "decoded bundle exceeds max_message_bytes ({max_message_bytes})"
            )));
        }
        body.extend_from_slice(chunk);
    }
    if body.is_empty() {
        return Err(bundle_malformed("decoded bundle is empty"));
    }
    if sha256_prefix8(&body) != expected_digest {
        return Err(bundle_malformed(
            "decoded body does not match the advertised digest16",
        ));
    }
    Ok(body)
}

fn parse_bundle_number(text: &str, field: &str) -> Result<usize, TransportError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(bundle_malformed(format!(
            "bundle {field} must be a non-empty decimal number, found {text:?}"
        )));
    }
    text.parse::<usize>()
        .map_err(|_| bundle_malformed(format!("bundle {field} is too large: {text:?}")))
}

fn parse_bundle_digest16(text: &str) -> Result<[u8; 8], TransportError> {
    if text.len() != 16
        || !text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(bundle_malformed(format!(
            "bundle digest16 must be 16 lowercase hex characters, found {text:?}"
        )));
    }
    let mut digest = [0u8; 8];
    hex::decode_to_slice(text, &mut digest)
        .map_err(|_| bundle_malformed(format!("bundle digest16 is not hex: {text:?}")))?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

    use super::*;

    /// Deterministic 64-bit LCG (Numerical Recipes constants) for reproducible pseudo-random
    /// test traffic; no external RNG dependency.
    fn lcg_next(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *state
    }

    fn lcg_below(state: &mut u64, bound: u64) -> u64 {
        lcg_next(state) % bound
    }

    fn pseudo_body(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| (lcg_next(&mut state) >> 40) as u8)
            .collect()
    }

    fn shuffled<T>(state: &mut u64, mut items: Vec<T>) -> Vec<T> {
        for i in (1..items.len()).rev() {
            let j = lcg_below(state, i as u64 + 1) as usize;
            items.swap(i, j);
        }
        items
    }

    fn assert_code<T>(result: Result<T, TransportError>, expected: &str) {
        match result {
            Ok(_) => panic!("expected error code {expected}, got Ok"),
            Err(error) => assert_eq!(error.code(), expected, "unexpected error: {error}"),
        }
    }

    /// Feed `frames` into a fresh reassembler, asserting exactly one completion and empty state.
    fn reassemble_all(frames: Vec<Frame>, max_pending: usize) -> Vec<u8> {
        let mut reassembler = Reassembler::new(DEFAULT_MAX_MESSAGE_BYTES, max_pending);
        let mut completed = None;
        for frame in frames {
            if let Some(body) = reassembler.push(frame).expect("valid frame") {
                assert!(completed.is_none(), "message completed more than once");
                completed = Some(body);
            }
        }
        assert_eq!(reassembler.pending_count(), 0);
        completed.expect("message completed")
    }

    fn encode_single_frame(payload: &[u8]) -> Vec<u8> {
        let frame = Frame {
            kind: FrameKind::Data,
            message_id: message_id(payload),
            chunk_index: 0,
            chunk_count: 1,
            total_len: payload.len() as u32,
            payload: payload.to_vec(),
        };
        encode_frame(&frame).expect("frame encodes")
    }

    fn with_field(line: &str, field_index: usize, value: &str) -> String {
        let mut fields: Vec<&str> = line.split(':').collect();
        fields[field_index] = value;
        fields.join(":")
    }

    #[test]
    fn message_id_matches_sha256_prefix() {
        // Known SHA-256 vectors: SHA-256("") and SHA-256("abc").
        let empty: [u8; 16] = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24,
        ];
        assert_eq!(message_id(b""), empty);
        let abc: [u8; 16] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23,
        ];
        assert_eq!(message_id(b"abc"), abc);
        assert_eq!(message_id(&abc), message_id(&abc[..]));
        assert_eq!(sha256_prefix8(b"abc"), message_id(b"abc")[..8]);
    }

    #[test]
    fn frame_kind_round_trips() {
        assert_eq!(FrameKind::Data.as_u8(), 0x01);
        assert_eq!(FrameKind::Control.as_u8(), 0x02);
        for kind in [FrameKind::Data, FrameKind::Control] {
            assert_eq!(FrameKind::from_u8(kind.as_u8()), Some(kind));
        }
        assert_eq!(FrameKind::from_u8(0x00), None);
        assert_eq!(FrameKind::from_u8(0x03), None);
        assert_eq!(FrameKind::from_u8(0xFF), None);
    }

    #[test]
    fn frame_header_layout_and_crc() {
        let payload = vec![0x01, 0x02, 0x03];
        let frame = Frame {
            kind: FrameKind::Data,
            message_id: [0xAB; 16],
            chunk_index: 2,
            chunk_count: 5,
            total_len: 100,
            payload: payload.clone(),
        };
        let bytes = encode_frame(&frame).expect("encode");
        assert_eq!(bytes.len(), FRAME_HEADER_LEN + payload.len());
        assert_eq!(u16::from_be_bytes([bytes[0], bytes[1]]), FRAME_MAGIC);
        assert_eq!(bytes[2], FRAME_VERSION);
        assert_eq!(bytes[3], KIND_DATA);
        assert_eq!(bytes[4], 0x00);
        assert_eq!(bytes[5], 0x00);
        assert_eq!(&bytes[6..22], &[0xAB; 16]);
        assert_eq!(u16::from_be_bytes([bytes[22], bytes[23]]), 2);
        assert_eq!(u16::from_be_bytes([bytes[24], bytes[25]]), 5);
        assert_eq!(
            u32::from_be_bytes([bytes[26], bytes[27], bytes[28], bytes[29]]),
            100
        );
        assert_eq!(
            u32::from_be_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]),
            crc32fast::hash(&payload)
        );
        assert_eq!(u16::from_be_bytes([bytes[34], bytes[35]]), 3);
        assert_eq!(&bytes[36..], &payload[..]);
        // CRC-32/ISO-HDLC check vector from the standard.
        assert_eq!(crc32fast::hash(b"123456789"), 0xCBF4_3926);
        assert_eq!(decode_frame(&bytes, 1024).expect("decode"), frame);
    }

    #[test]
    fn control_frame_round_trips() {
        let frame = Frame {
            kind: FrameKind::Control,
            message_id: [0x11; 16],
            chunk_index: 0,
            chunk_count: 1,
            total_len: 4,
            payload: b"ctrl".to_vec(),
        };
        let bytes = encode_frame(&frame).expect("encode");
        assert_eq!(bytes[3], KIND_CONTROL);
        assert_eq!(decode_frame(&bytes, 1024).expect("decode"), frame);
    }

    #[test]
    fn fragment_reassembles_for_sizes_and_frame_payloads() {
        for frame_payload in [220usize, 600] {
            for size in [1usize, 219, 220, 221, 1000, 100_000] {
                let body = pseudo_body(size as u64 * 7 + frame_payload as u64, size);
                let frames =
                    fragment(&body, frame_payload, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment");
                let expected_chunks = size.div_ceil(frame_payload);
                assert_eq!(
                    frames.len(),
                    expected_chunks,
                    "size {size}, payload {frame_payload}"
                );
                let id = message_id(&body);
                for (index, frame) in frames.iter().enumerate() {
                    assert_eq!(frame.kind, FrameKind::Data);
                    assert_eq!(frame.message_id, id);
                    assert_eq!(usize::from(frame.chunk_index), index);
                    assert_eq!(usize::from(frame.chunk_count), expected_chunks);
                    assert_eq!(frame.total_len as usize, size);
                    let expected_len = frame_payload.min(size - index * frame_payload);
                    assert_eq!(frame.payload.len(), expected_len);
                    let encoded = encode_frame(frame).expect("encode");
                    let decoded =
                        decode_frame(&encoded, DEFAULT_MAX_MESSAGE_BYTES).expect("decode");
                    assert_eq!(&decoded, frame);
                }
                let mut seed = (size as u64) << 32 | frame_payload as u64;
                let reassembled = reassemble_all(shuffled(&mut seed, frames), 16);
                assert_eq!(reassembled, body, "size {size}, payload {frame_payload}");
            }
        }
    }

    #[test]
    fn exact_boundary_yields_single_chunk() {
        for frame_payload in [220usize, 600] {
            let body = pseudo_body(frame_payload as u64, frame_payload);
            let frames =
                fragment(&body, frame_payload, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment");
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].chunk_count, 1);
            assert_eq!(frames[0].chunk_index, 0);
            assert_eq!(frames[0].total_len as usize, frame_payload);
            let mut reassembler = Reassembler::default();
            assert_eq!(
                reassembler.push(frames[0].clone()).expect("push"),
                Some(body)
            );
            assert_eq!(reassembler.pending_count(), 0);
        }
    }

    #[test]
    fn three_chunk_message_reassembles_from_all_permutations() {
        let body = pseudo_body(3, 660);
        let frames = fragment(&body, 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment");
        assert_eq!(frames.len(), 3);
        let permutations = [
            [0usize, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in permutations {
            let ordered: Vec<Frame> = order.iter().map(|&index| frames[index].clone()).collect();
            assert_eq!(reassemble_all(ordered, 16), body);
        }
    }

    #[test]
    fn seventeen_chunk_message_reassembles_from_fifty_shuffles() {
        let body = pseudo_body(4, 17 * 220);
        let frames = fragment(&body, 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment");
        assert_eq!(frames.len(), 17);
        for seed in 0..50u64 {
            let mut state = seed
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(0x0123_4567_89AB_CDEF);
            let shuffled_frames = shuffled(&mut state, frames.clone());
            assert_eq!(reassemble_all(shuffled_frames, 16), body, "seed {seed}");
        }
    }

    #[test]
    fn interleaved_messages_reassemble() {
        let body_a = pseudo_body(5, 660);
        let body_b = pseudo_body(6, 440);
        let a = fragment(&body_a, 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment a");
        let b = fragment(&body_b, 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment b");
        assert_eq!((a.len(), b.len()), (3, 2));
        let mut reassembler = Reassembler::new(DEFAULT_MAX_MESSAGE_BYTES, 4);
        assert!(reassembler.push(b[1].clone()).expect("push").is_none());
        assert!(reassembler.push(a[2].clone()).expect("push").is_none());
        assert!(reassembler.push(a[0].clone()).expect("push").is_none());
        assert_eq!(reassembler.push(b[0].clone()).expect("push"), Some(body_b));
        assert_eq!(reassembler.pending_count(), 1);
        assert_eq!(reassembler.push(a[1].clone()).expect("push"), Some(body_a));
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn duplicate_chunks_are_idempotent() {
        let body = pseudo_body(7, 660);
        let frames = fragment(&body, 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment");
        let mut reassembler = Reassembler::new(DEFAULT_MAX_MESSAGE_BYTES, 4);
        assert!(reassembler.push(frames[0].clone()).expect("push").is_none());
        assert!(reassembler.push(frames[0].clone()).expect("push").is_none());
        assert!(reassembler.push(frames[1].clone()).expect("push").is_none());
        assert!(reassembler.push(frames[1].clone()).expect("push").is_none());
        assert_eq!(
            reassembler.push(frames[2].clone()).expect("push"),
            Some(body)
        );
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn conflicting_duplicate_chunk_is_metadata_mismatch() {
        let body = pseudo_body(8, 660);
        let frames = fragment(&body, 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment");
        let mut reassembler = Reassembler::new(DEFAULT_MAX_MESSAGE_BYTES, 4);
        assert!(reassembler.push(frames[0].clone()).expect("push").is_none());
        let mut conflicting = frames[0].clone();
        conflicting.payload[0] ^= 0xFF;
        assert_code(reassembler.push(conflicting), "KW-5009");
        // The original chunk is still buffered, so the message can still complete.
        assert!(reassembler.push(frames[1].clone()).expect("push").is_none());
        assert_eq!(
            reassembler.push(frames[2].clone()).expect("push"),
            Some(body)
        );
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn crc_corruption_is_detected() {
        let mut bytes = encode_single_frame(b"payload");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        assert_code(decode_frame(&bytes, 1024), "KW-5002");
    }

    #[test]
    fn header_bytes_are_not_integrity_protected() {
        // Demonstrates the documented non-claim: the CRC covers the payload only, so header
        // mutation (e.g. message id) decodes successfully.
        let mut bytes = encode_single_frame(b"payload");
        bytes[10] ^= 0xFF; // inside message_id
        let decoded = decode_frame(&bytes, 1024).expect("header mutation is not detected");
        assert_ne!(decoded.message_id, message_id(b"payload"));
        assert_eq!(decoded.payload, b"payload");
    }

    #[test]
    fn bad_magic_is_malformed() {
        let bytes = encode_single_frame(b"payload");
        let mut bad = bytes.clone();
        bad[0] = 0x00;
        assert_code(decode_frame(&bad, 1024), "KW-5001");
        let mut bad = bytes;
        bad[1] = 0x00;
        assert_code(decode_frame(&bad, 1024), "KW-5001");
    }

    #[test]
    fn bad_version_is_unsupported() {
        let mut bytes = encode_single_frame(b"payload");
        bytes[2] = 0x02;
        assert_code(decode_frame(&bytes, 1024), "KW-5006");
        let mut bytes = encode_single_frame(b"payload");
        bytes[2] = 0x00;
        assert_code(decode_frame(&bytes, 1024), "KW-5006");
    }

    #[test]
    fn bad_kind_flags_and_reserved_are_malformed() {
        for (offset, value) in [(3usize, 0x00u8), (3, 0x03), (4, 0x01), (5, 0x01)] {
            let mut bytes = encode_single_frame(b"payload");
            bytes[offset] = value;
            assert_code(decode_frame(&bytes, 1024), "KW-5001");
        }
    }

    #[test]
    fn truncated_header_is_malformed() {
        let bytes = encode_single_frame(b"payload");
        assert_code(
            decode_frame(&bytes[..FRAME_HEADER_LEN - 1], 1024),
            "KW-5001",
        );
        assert_code(decode_frame(&[], 1024), "KW-5001");
    }

    #[test]
    fn payload_len_mismatch_is_malformed() {
        let bytes = encode_single_frame(b"payload");
        // Actual payload truncated relative to the header's payload_len.
        let mut truncated = bytes.clone();
        truncated.pop();
        assert_code(decode_frame(&truncated, 1024), "KW-5001");
        // Extra trailing byte.
        let mut extended = bytes.clone();
        extended.push(0);
        assert_code(decode_frame(&extended, 1024), "KW-5001");
        // Header claims a longer payload than present.
        let mut lying = bytes.clone();
        let claimed = (u16::from_be_bytes([lying[34], lying[35]]) + 1).to_be_bytes();
        lying[34..36].copy_from_slice(&claimed);
        assert_code(decode_frame(&lying, 1024), "KW-5001");
    }

    #[test]
    fn chunk_index_out_of_range_is_malformed() {
        let bytes = encode_single_frame(b"payload");
        let mut bad = bytes;
        bad[22..24].copy_from_slice(&1u16.to_be_bytes());
        assert_code(decode_frame(&bad, 1024), "KW-5001");
        let frame = Frame {
            kind: FrameKind::Data,
            message_id: [0; 16],
            chunk_index: 1,
            chunk_count: 1,
            total_len: 7,
            payload: b"payload".to_vec(),
        };
        assert_code(encode_frame(&frame), "KW-5001");
    }

    #[test]
    fn incoherent_total_len_is_malformed() {
        // Zero total_len.
        let mut zero = encode_single_frame(b"payload");
        zero[26..30].copy_from_slice(&0u32.to_be_bytes());
        assert_code(decode_frame(&zero, 1024), "KW-5001");
        // total_len smaller than the payload.
        let mut small = encode_single_frame(b"payload");
        small[26..30].copy_from_slice(&3u32.to_be_bytes());
        assert_code(decode_frame(&small, 1024), "KW-5001");
        // chunk_count larger than total_len on a multi-chunk frame.
        let frames =
            fragment(&pseudo_body(9, 660), 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment");
        let mut encoded = encode_frame(&frames[0]).expect("encode");
        encoded[26..30].copy_from_slice(&2u32.to_be_bytes());
        assert_code(decode_frame(&encoded, DEFAULT_MAX_MESSAGE_BYTES), "KW-5001");
        // Encoder rejects the same incoherences.
        let mut frame = frames[0].clone();
        frame.total_len = 2;
        assert_code(encode_frame(&frame), "KW-5001");
        let mut frame = frames[0].clone();
        frame.total_len = 0;
        assert_code(encode_frame(&frame), "KW-5001");
    }

    #[test]
    fn oversize_message_is_rejected() {
        // Fragmenting beyond the configured budget.
        assert_code(fragment(&pseudo_body(10, 1024), 220, 1000), "KW-5003");
        // Chunk-count overflow: 70_000 chunks with a one-byte frame payload.
        assert_code(
            fragment(&vec![7u8; 70_000], 1, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5003",
        );
        // Decoding with a smaller message budget than the frame's total_len.
        let frames =
            fragment(&pseudo_body(11, 1000), 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment");
        let encoded = encode_frame(&frames[0]).expect("encode");
        assert_code(decode_frame(&encoded, 999), "KW-5003");
        // Encoding a payload that cannot be represented in the u16 payload_len field.
        let frame = Frame {
            kind: FrameKind::Data,
            message_id: [0; 16],
            chunk_index: 0,
            chunk_count: 1,
            total_len: (MAX_FRAME_PAYLOAD + 1) as u32,
            payload: vec![0u8; MAX_FRAME_PAYLOAD + 1],
        };
        assert_code(encode_frame(&frame), "KW-5003");
        // Reassembler enforces its own budget on push.
        let mut reassembler = Reassembler::new(999, 4);
        assert_code(reassembler.push(frames[0].clone()), "KW-5003");
    }

    #[test]
    fn unencodable_frame_payload_configuration_is_rejected() {
        assert!(matches!(
            fragment(b"x", 0, DEFAULT_MAX_MESSAGE_BYTES),
            Err(TransportError::InvalidConfiguration { .. })
        ));
        assert!(matches!(
            fragment(b"x", MAX_FRAME_PAYLOAD + 1, DEFAULT_MAX_MESSAGE_BYTES),
            Err(TransportError::InvalidConfiguration { .. })
        ));
        assert_code(fragment(b"x", 0, DEFAULT_MAX_MESSAGE_BYTES), "KW-5003");
        assert_code(
            fragment(b"x", MAX_FRAME_PAYLOAD + 1, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5003",
        );
    }

    #[test]
    fn empty_message_is_rejected() {
        assert!(matches!(
            fragment(&[], 220, DEFAULT_MAX_MESSAGE_BYTES),
            Err(TransportError::EmptyMessage)
        ));
        assert!(matches!(
            encode_text_bundle(&[], 600),
            Err(TransportError::EmptyMessage)
        ));
        assert!(matches!(
            RelayQueue::new(1, 1, 1024).admit(Vec::new(), 3, 0),
            Err(TransportError::EmptyMessage)
        ));
    }

    #[test]
    fn metadata_mismatch_leaves_state_unchanged() {
        let body = pseudo_body(12, 660);
        let frames = fragment(&body, 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment");
        let mut reassembler = Reassembler::new(DEFAULT_MAX_MESSAGE_BYTES, 4);
        assert!(reassembler.push(frames[0].clone()).expect("push").is_none());
        let mut different_count = frames[1].clone();
        different_count.chunk_count = 2;
        assert_code(reassembler.push(different_count), "KW-5009");
        let mut different_total = frames[1].clone();
        different_total.total_len += 1;
        assert_code(reassembler.push(different_total), "KW-5009");
        assert_eq!(reassembler.pending_count(), 1);
        assert!(reassembler.push(frames[1].clone()).expect("push").is_none());
        assert_eq!(
            reassembler.push(frames[2].clone()).expect("push"),
            Some(body)
        );
    }

    #[test]
    fn message_id_mismatch_is_detected() {
        let body_a = pseudo_body(13, 440);
        let body_b = pseudo_body(14, 440);
        let id_a = message_id(&body_a);
        assert_ne!(id_a, message_id(&body_b));
        let mut frames = fragment(&body_b, 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment");
        for frame in &mut frames {
            frame.message_id = id_a;
        }
        let mut reassembler = Reassembler::new(DEFAULT_MAX_MESSAGE_BYTES, 4);
        assert!(reassembler.push(frames[0].clone()).expect("push").is_none());
        assert_code(reassembler.push(frames[1].clone()), "KW-5010");
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn reassembler_evicts_least_recently_touched_message() {
        let body_a = pseudo_body(15, 660);
        let body_b = pseudo_body(16, 660);
        let body_c = pseudo_body(17, 660);
        let a = fragment(&body_a, 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment a");
        let b = fragment(&body_b, 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment b");
        let c = fragment(&body_c, 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment c");
        let mut reassembler = Reassembler::new(DEFAULT_MAX_MESSAGE_BYTES, 2);
        assert!(reassembler.push(a[0].clone()).expect("push").is_none());
        assert!(reassembler.push(b[0].clone()).expect("push").is_none());
        // Touching A makes B the least-recently-touched message.
        assert!(reassembler.push(a[0].clone()).expect("push").is_none());
        assert_eq!(reassembler.pending_count(), 2);
        // Admitting C evicts B; inserting B's remaining chunks cannot complete it because its
        // chunk 0 state was lost and a new pending message is created.
        assert!(reassembler.push(c[0].clone()).expect("push").is_none());
        assert!(reassembler.push(b[1].clone()).expect("push").is_none());
        assert!(reassembler.push(b[2].clone()).expect("push").is_none());
        assert_eq!(reassembler.pending_count(), 2);
        // Re-delivering the lost chunk 0 completes B now that chunks 1 and 2 are buffered.
        assert_eq!(reassembler.push(b[0].clone()).expect("push"), Some(body_b));
        assert_eq!(reassembler.pending_count(), 1);
        reassembler.discard(&c[0].message_id);
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn reassembler_discard_and_default_are_usable() {
        let mut reassembler = Reassembler::default();
        assert_eq!(reassembler.pending_count(), 0);
        let body = b"default configuration".to_vec();
        let frames =
            fragment(&body, DEFAULT_FRAME_PAYLOAD, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment");
        let mut completed = None;
        for frame in frames {
            if let Some(body) = reassembler.push(frame).expect("push") {
                completed = Some(body);
            }
        }
        assert_eq!(completed, Some(body));
        let body = pseudo_body(18, 660);
        let frames = fragment(&body, 220, DEFAULT_MAX_MESSAGE_BYTES).expect("fragment");
        assert!(reassembler.push(frames[0].clone()).expect("push").is_none());
        assert_eq!(reassembler.pending_count(), 1);
        reassembler.discard(&frames[0].message_id);
        assert_eq!(reassembler.pending_count(), 0);
        // A zero pending-message capacity cannot track anything.
        let mut degenerate = Reassembler::new(DEFAULT_MAX_MESSAGE_BYTES, 0);
        assert!(matches!(
            degenerate.push(frames[1].clone()),
            Err(TransportError::InvalidConfiguration { .. })
        ));
        assert_code(degenerate.push(frames[1].clone()), "KW-5003");
    }

    #[test]
    fn dedupe_cache_lru_order() {
        let a = [0x01; 16];
        let b = [0x02; 16];
        let c = [0x03; 16];
        let mut cache = DedupeCache::new(2);
        assert_eq!(cache.capacity(), 2);
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);
        assert!(cache.observe(&a));
        assert!(cache.observe(&b));
        assert!(!cache.observe(&a)); // hit refreshes recency
        assert_eq!(cache.len(), 2);
        assert!(cache.contains(&a));
        assert!(cache.contains(&b));
        assert!(cache.observe(&c)); // evicts b, the least recent
        assert!(cache.contains(&a));
        assert!(!cache.contains(&b));
        assert!(cache.contains(&c));
        assert_eq!(cache.len(), 2);
        assert!(!cache.is_empty());
        // Capacity one keeps only the newest id.
        let mut tiny = DedupeCache::new(1);
        assert!(tiny.observe(&a));
        assert!(tiny.observe(&b));
        assert!(!tiny.contains(&a));
        assert!(tiny.contains(&b));
    }

    #[test]
    fn dedupe_cache_zero_capacity() {
        let a = [0x09; 16];
        let mut cache = DedupeCache::new(0);
        assert_eq!(cache.capacity(), 0);
        assert!(cache.observe(&a));
        assert!(cache.observe(&a));
        assert!(!cache.contains(&a));
        assert_eq!(cache.len(), 0);
        assert!(cache.is_empty());
    }

    #[test]
    fn relay_queue_fifo_ttl_and_timestamp() {
        let first = b"first relay message".to_vec();
        let second = b"second relay message".to_vec();
        let mut queue = RelayQueue::new(4, 8, 1024);
        assert!(queue.is_empty());
        assert_eq!(
            queue.admit(first.clone(), 3, 1_700_000_000).expect("admit"),
            RelayDecision::Admitted
        );
        assert_eq!(
            queue
                .admit(second.clone(), 1, 1_700_000_001)
                .expect("admit"),
            RelayDecision::Admitted
        );
        assert_eq!(queue.len(), 2);
        assert!(queue.take_forwardable(0).is_empty());
        let taken = queue.take_forwardable(10);
        assert_eq!(taken.len(), 2);
        assert_eq!(taken[0].body, first);
        assert_eq!(taken[0].message_id, message_id(&first));
        assert_eq!(taken[0].ttl, 2);
        assert_eq!(taken[0].received_at_unix, 1_700_000_000);
        assert_eq!(taken[1].body, second);
        assert_eq!(taken[1].ttl, 0);
        assert_eq!(taken[1].received_at_unix, 1_700_000_001);
        assert!(queue.is_empty());
        // A TTL-1 entry is returned once with TTL 0 and is not re-queued by this type.
        assert!(queue.take_forwardable(10).is_empty());
    }

    #[test]
    fn relay_queue_dedupe_ttl_zero_and_capacity() {
        let body = b"relay body".to_vec();
        let mut queue = RelayQueue::new(1, 8, 1024);
        assert_eq!(
            queue.admit(body.clone(), 7, 0).expect("admit"),
            RelayDecision::Admitted
        );
        assert_eq!(
            queue.admit(body.clone(), 7, 0).expect("duplicate"),
            RelayDecision::Duplicate
        );
        assert_eq!(queue.len(), 1);
        // Duplicate bodies of other sizes are distinct ids.
        let other = b"other body".to_vec();
        assert_eq!(
            queue.admit(other.clone(), 7, 0).unwrap_err().code(),
            "KW-5011"
        );
        assert!(matches!(
            queue.admit(other.clone(), 7, 0),
            Err(TransportError::QueueCapacityExceeded { capacity: 1 })
        ));
        assert!(matches!(
            queue.admit(b"third".to_vec(), 0, 0),
            Err(TransportError::MessageExpired)
        ));
        // Zero-capacity queue refuses valid entries.
        let mut empty_queue = RelayQueue::new(0, 4, 1024);
        assert_code(empty_queue.admit(b"x".to_vec(), 7, 0), "KW-5011");
        // Oversized body.
        let mut queue = RelayQueue::new(4, 4, 8);
        assert_code(queue.admit(vec![0u8; 9], 7, 0), "KW-5003");
    }

    /// FI-08: what a 0.2 receipt costs on a QR channel. The module documentation gives these
    /// numbers. Signature lengths vary by a few bytes, which does not move them.
    #[test]
    fn a_typical_0_2_receipt_needs_24_qr_lines() {
        for (name, qr_lines, frames) in [
            ("rcp2-positive-001-p384", 13, 34),
            ("rcp2-positive-016-one-witness", 24, 64),
            ("rcp2-positive-012-two-witnesses", 32, 86),
        ] {
            let path = format!(
                "{}/../../fixtures/contract-0.2/receipt/positive/{name}.json",
                env!("CARGO_MANIFEST_DIR")
            );
            let receipt = std::fs::read(path).expect("fixture");
            let lines = encode_text_bundle(&receipt, 600).expect("encode");
            assert_eq!(lines.len(), qr_lines, "{name}: {} bytes", receipt.len());
            let body = decode_text_bundle(&lines, DEFAULT_MAX_MESSAGE_BYTES).expect("decode");
            assert_eq!(body, receipt);
            let count = fragment(&receipt, DEFAULT_FRAME_PAYLOAD, DEFAULT_MAX_MESSAGE_BYTES)
                .expect("fragment")
                .len();
            assert_eq!(count, frames, "{name}: {} bytes", receipt.len());
        }
    }

    #[test]
    fn text_bundle_one_line_round_trip() {
        let body = b"tiny message".to_vec();
        let lines = encode_text_bundle(&body, 600).expect("encode");
        assert_eq!(lines.len(), 1);
        let expected_prefix = format!("KWQ1:1/1:{}:", hex::encode(sha256_prefix8(&body)));
        assert!(
            lines[0].starts_with(&expected_prefix),
            "line was {}",
            lines[0]
        );
        assert_eq!(
            lines[0],
            format!("{}{}", expected_prefix, BASE64_STANDARD.encode(&body))
        );
        assert_eq!(
            decode_text_bundle(&lines, DEFAULT_MAX_MESSAGE_BYTES).expect("decode"),
            body
        );
    }

    #[test]
    fn text_bundle_three_line_round_trip_and_reordering() {
        let body = pseudo_body(19, 1500);
        let lines = encode_text_bundle(&body, 600).expect("encode");
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("KWQ1:1/3:"));
        assert!(lines[1].starts_with("KWQ1:2/3:"));
        assert!(lines[2].starts_with("KWQ1:3/3:"));
        assert_eq!(
            decode_text_bundle(&lines, DEFAULT_MAX_MESSAGE_BYTES).expect("decode"),
            body
        );
        // Decoding is order-insensitive.
        let reordered = vec![lines[2].clone(), lines[0].clone(), lines[1].clone()];
        assert_eq!(
            decode_text_bundle(&reordered, DEFAULT_MAX_MESSAGE_BYTES).expect("decode"),
            body
        );
    }

    #[test]
    fn text_bundle_missing_duplicate_and_malformed_lines() {
        let body = pseudo_body(20, 1500);
        let lines = encode_text_bundle(&body, 600).expect("encode");

        let mut missing = lines.clone();
        missing.remove(1);
        assert_code(
            decode_text_bundle(&missing, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );

        let mut duplicate = lines.clone();
        duplicate[1] = lines[0].clone();
        assert_code(
            decode_text_bundle(&duplicate, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );

        let mut duplicate_two = lines.clone();
        duplicate_two.push(lines[0].clone());
        assert_code(
            decode_text_bundle(&duplicate_two, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );

        let mut extra_field = lines.clone();
        extra_field[0].push_str(":extra");
        assert_code(
            decode_text_bundle(&extra_field, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );

        let mut missing_field = lines.clone();
        let truncate_at = missing_field[0].rfind(':').expect("has fields");
        missing_field[0].truncate(truncate_at);
        assert_code(
            decode_text_bundle(&missing_field, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );

        let mut bad_prefix = lines.clone();
        bad_prefix[0].replace_range(0..4, "KWQ2");
        assert_code(
            decode_text_bundle(&bad_prefix, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );

        let mut count_mismatch = lines.clone();
        count_mismatch[1] = with_field(&lines[1], 1, "2/4");
        assert_code(
            decode_text_bundle(&count_mismatch, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );

        let mut index_zero = lines.clone();
        index_zero[0] = with_field(&lines[0], 1, "0/3");
        assert_code(
            decode_text_bundle(&index_zero, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );

        assert_code(
            decode_text_bundle(&[], DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );
    }

    #[test]
    fn text_bundle_corrupt_base64_uppercase_digest_and_wrong_digest() {
        let body = pseudo_body(21, 1500);
        let lines = encode_text_bundle(&body, 600).expect("encode");

        let mut corrupt_base64 = lines.clone();
        corrupt_base64[0].push('!');
        assert_code(
            decode_text_bundle(&corrupt_base64, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );

        let parts: Vec<&str> = lines[0].split(':').collect();
        let uppercase_digest = parts[2].to_ascii_uppercase();
        let mut bad_digest = lines.clone();
        bad_digest[0] = with_field(&lines[0], 2, &uppercase_digest);
        assert_code(
            decode_text_bundle(&bad_digest, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );

        let replacement = if parts[2].starts_with('0') { "1" } else { "0" };
        let wrong_digest = format!("{replacement}{}", &parts[2][1..]);
        let mut bad_digest = lines.clone();
        bad_digest[0] = with_field(&lines[0], 2, &wrong_digest);
        assert_code(
            decode_text_bundle(&bad_digest, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );

        // A digest16 that matches the header prefix is not enough: the full body must hash to it.
        let mut tampered = lines.clone();
        let mut fields: Vec<String> = lines[0].split(':').map(str::to_string).collect();
        let mut chunk = BASE64_STANDARD.decode(&fields[3]).expect("base64");
        chunk[0] ^= 0xFF;
        fields[3] = BASE64_STANDARD.encode(&chunk);
        tampered[0] = fields.join(":");
        assert_code(
            decode_text_bundle(&tampered, DEFAULT_MAX_MESSAGE_BYTES),
            "KW-5007",
        );
    }

    #[test]
    fn text_bundle_budget_boundaries_and_encoding_errors() {
        let body = pseudo_body(22, 1500);
        let lines = encode_text_bundle(&body, 600).expect("encode");
        assert_eq!(
            decode_text_bundle(&lines, body.len()).expect("exact budget is allowed"),
            body
        );
        assert_code(decode_text_bundle(&lines, body.len() - 1), "KW-5007");
        assert_code(encode_text_bundle(&[], 600).map(|_| ()), "KW-5008");
        assert!(matches!(
            encode_text_bundle(b"x", 0),
            Err(TransportError::InvalidConfiguration { .. })
        ));
        assert_code(encode_text_bundle(b"x", 0), "KW-5003");
        // A chunk size larger than the body yields one line.
        let lines = encode_text_bundle(b"small", 600).expect("encode");
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("KWQ1:1/1:"));
    }

    #[test]
    fn error_codes_are_stable() {
        let id = [0x42; 16];
        let cases = [
            (
                TransportError::FrameMalformed {
                    detail: "x".to_string(),
                },
                "KW-5001",
            ),
            (
                TransportError::FrameCrcMismatch {
                    declared: 1,
                    computed: 2,
                },
                "KW-5002",
            ),
            (
                TransportError::FrameOversize { size: 2, limit: 1 },
                "KW-5003",
            ),
            (
                TransportError::ReassemblyIncomplete {
                    message_id: id,
                    received: 1,
                    expected: 3,
                },
                "KW-5004",
            ),
            (TransportError::MessageExpired, "KW-5005"),
            (
                TransportError::UnsupportedFrameVersion { version: 9 },
                "KW-5006",
            ),
            (
                TransportError::BundleMalformed {
                    detail: "x".to_string(),
                },
                "KW-5007",
            ),
            (TransportError::EmptyMessage, "KW-5008"),
            (
                TransportError::FrameMetadataMismatch {
                    detail: "x".to_string(),
                },
                "KW-5009",
            ),
            (
                TransportError::MessageIdMismatch {
                    advertised: [0; 16],
                    computed: id,
                },
                "KW-5010",
            ),
            (
                TransportError::QueueCapacityExceeded { capacity: 0 },
                "KW-5011",
            ),
            (
                TransportError::InvalidConfiguration {
                    detail: "x".to_string(),
                },
                "KW-5003",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.code(), expected, "code for {error}");
            assert!(!error.to_string().is_empty());
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    #[test]
    fn deterministic_network_simulation_with_duplicates() {
        // Twenty distinct messages of varying sizes, fragmented, globally shuffled together with
        // duplicates, then fed into one reassembler over a simulated lossless broadcast medium.
        let mut rng = 0x5EED_2026_1107u64;
        let mut expected: HashMap<[u8; 16], Vec<u8>> = HashMap::new();
        let mut frames: Vec<Frame> = Vec::new();
        for index in 0..20u64 {
            let len = 1 + ((index * 977 + 13) % 5000) as usize;
            let body = pseudo_body(rng ^ (index + 1), len);
            assert_eq!(body.len(), len);
            let id = message_id(&body);
            assert!(expected.insert(id, body.clone()).is_none());
            let fragments = fragment(&body, DEFAULT_FRAME_PAYLOAD, DEFAULT_MAX_MESSAGE_BYTES)
                .expect("fragment");
            for frame in fragments {
                let duplicate = lcg_below(&mut rng, 3) == 0;
                frames.push(frame.clone());
                if duplicate {
                    frames.push(frame);
                }
            }
        }
        let frame_count = frames.len();
        assert!(frame_count > expected.len());
        let mut shuffle_state = 0x0123_4567_89AB_CDEFu64;
        let frames = shuffled(&mut shuffle_state, frames);

        let mut reassembler = Reassembler::new(DEFAULT_MAX_MESSAGE_BYTES, 64);
        let mut completed: HashSet<[u8; 16]> = HashSet::new();
        for frame in frames {
            let id = frame.message_id;
            if completed.contains(&id) {
                // Caller-level message dedupe: the kernel would drop an already-ingested message.
                continue;
            }
            if let Some(body) = reassembler.push(frame).expect("frame accepted") {
                assert!(
                    completed.insert(id),
                    "message {id:02x?} completed more than once"
                );
                assert_eq!(
                    expected.get(&id),
                    Some(&body),
                    "reassembled body mismatch for {id:02x?}"
                );
            }
        }
        assert_eq!(completed.len(), expected.len());
        assert_eq!(reassembler.pending_count(), 0);
    }
}
