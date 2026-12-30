// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Anonymous Tokens with Hidden Metadata (ATHM)
//!
//! Privacy-preserving tokens where servers can embed metadata invisible to clients.
//!
//! # Overview
//!
//! ATHM allows servers to embed categorical metadata (like risk scores or user tiers)
//! in tokens without clients knowing which metadata values. This enables privacy-preserving authentication
//! with hidden authorization levels.
//!
//! # Example
//!
//! ```
//! use athm::*;
//!
//! // Setup with 4 metadata buckets (e.g., risk levels 0-3)
//! let params = Params::new(4, b"deployment_id".to_vec()).unwrap();
//! let (private_key, public_key, proof) = key_gen(&params);
//!
//! // Client creates blinded request
//! let (context, request) = token_request(&public_key, &proof, &params).unwrap();
//!
//! // Server responds with hidden metadata
//! let hidden_metadata = 2;
//! let response = token_response(
//!     &private_key, &public_key, &request, hidden_metadata, &params
//! ).unwrap();
//!
//! // Client unblinds token
//! let token = finalize_token(
//!     &context, &public_key, &request, &response, &params
//! ).unwrap();
//!
//! // Server verifies and recovers metadata
//! let metadata = verify_token(&private_key, &token, &params).unwrap();
//! assert_eq!(metadata, hidden_metadata);
//! ```
//!
//! # Protocol Flow
//!
//! 1. Server generates keys with [`key_gen`]
//! 2. Client creates blinded request with [`token_request`]
//! 3. Server embeds metadata with [`token_response`]
//! 4. Client unblinds with [`finalize_token`]
//! 5. Server verifies with [`verify_token`]

pub(crate) mod backend;

use backend::{AthmBackend, DefaultBackend, Point as ProjectivePoint, Scalar};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A transcript for Fiat-Shamir transform
///
/// This struct provides a clean abstraction for building transcripts
/// and generating challenges in non-interactive zero-knowledge proofs.
///
//
#[derive(Clone)]
struct Transcript {
    context_string: Vec<u8>,
    messages: Vec<Vec<u8>>,
}

impl Transcript {
    /// Create a new transcript
    fn new(context_string: Vec<u8>) -> Self {
        Self { context_string: context_string, messages: Vec::new() }
    }

    /// Add a scalar to the transcript
    fn append_scalar<B: AthmBackend>(&mut self, scalar: &B::Scalar) {
        let mut encoded = Vec::new();
        B::encode_scalar(scalar, &mut encoded);
        self.messages.push((encoded.len() as u16).to_be_bytes().to_vec());
        self.messages.push(encoded);
    }

    /// Add a point to the transcript
    fn append_point<B: AthmBackend>(&mut self, point: &B::Point) {
        let mut encoded = Vec::new();
        B::encode_point(point, &mut encoded);
        self.messages.push((encoded.len() as u16).to_be_bytes().to_vec());
        self.messages.push(encoded);
    }

    /// Generate a challenge scalar with domain separation
    fn challenge<B: AthmBackend>(&self, info: &[u8]) -> B::Scalar {
        let msgs = &self.messages.iter().map(|v| v.as_slice()).collect::<Vec<&[u8]>>();
        let dsts = &[b"HashToScalar-".as_slice(), &self.context_string, info];

        B::hash_to_scalar(msgs, dsts).unwrap()
    }
}

/// Default number of metadata buckets (from spec)
///
/// This is used as a default value for tests and examples.
/// In production use, the number of buckets should be specified
/// dynamically when calling token_response and verify_token.
#[cfg(test)]
const DEFAULT_N_BUCKETS: u8 = 4;

const SCALAR_SIZE: usize = backend::SCALAR_SIZE;
const POINT_SIZE: usize = backend::POINT_SIZE;
const DECODING_ERROR: &'static str = "decoding failed";
const INPUT_TOO_SHORT: &'static str = "input is too short";
const INVALID_N_BUCKETS: &'static str = "Number of buckets must be greater than 0";

// Helper to encode a Scalar and append it to a byte vector.
fn encode_scalar(scalar: &Scalar, out: &mut Vec<u8>) {
    DefaultBackend::encode_scalar(scalar, out);
}

// Trait for anything that can be encoded into a byte vector.
pub trait Encodable {
    fn encode(&self, out: &mut Vec<u8>);
}

// Trait for anything that can be decoded from a byte slice.
pub trait Decodable {
    fn decode<'a>(input: &'a [u8]) -> Result<Self, &'static str>
    where
        Self: Sized;
}

// Helper to decode a Scalar from a byte slice. Returns a CtOption of the resulting scalar if successful, and a new slice of the remaining input.
// Panics if the input is too small.
fn decode_scalar<'a>(input: &'a [u8]) -> (CtOption<Scalar>, &'a [u8]) {
    DefaultBackend::decode_scalar(input)
}

impl Encodable for Scalar {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_scalar(&self, out);
    }
}

impl Decodable for Scalar {
    fn decode<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        if input.len() < SCALAR_SIZE {
            return Err(INPUT_TOO_SHORT);
        }
        let (scalar, _) = decode_scalar(input);
        if !bool::from(scalar.is_some()) {
            return Err(DECODING_ERROR);
        }
        Ok(scalar.unwrap())
    }
}

// Helper to encode a ProjectivePoint and append it to a byte vector.
fn encode_point(point: &ProjectivePoint, out: &mut Vec<u8>) {
    DefaultBackend::encode_point(point, out);
}

// Helper to decode a ProjectivePoint from a byte slice. Returns a CtOption of the resulting point if successful, and a new slice of the remaining input.
// Panics if the input is too small.
fn decode_point<'a>(input: &'a [u8]) -> (CtOption<ProjectivePoint>, &'a [u8]) {
    DefaultBackend::decode_point(input)
}

impl Encodable for ProjectivePoint {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_point(&self, out);
    }
}

impl Decodable for ProjectivePoint {
    fn decode<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        if input.len() < POINT_SIZE {
            return Err(INPUT_TOO_SHORT);
        }
        let (point, _) = decode_point(input);
        if !bool::from(point.is_some()) {
            return Err(DECODING_ERROR);
        }
        Ok(point.unwrap())
    }
}

/// Server's private key for the ATHM protocol
///
/// Secret values the server uses to embed and recover hidden metadata.
/// Automatically zeroed on drop for security.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GenericPrivateKey<B: AthmBackend> {
    pub x: B::Scalar,
    pub y: B::Scalar,
    pub z: B::Scalar,
    pub r_x: B::Scalar,
    pub r_y: B::Scalar,
}

impl<B: AthmBackend> core::fmt::Debug for GenericPrivateKey<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GenericPrivateKey").finish_non_exhaustive()
    }
}

/// Private key using the default backend.
pub type PrivateKey = GenericPrivateKey<DefaultBackend>;

impl<B: AthmBackend> GenericPrivateKey<B> {
    pub const fn encoded_size() -> usize {
        5 * B::SCALAR_SIZE
    }

    pub fn encode_generic(&self, out: &mut Vec<u8>) {
        B::encode_scalar(&self.x, out);
        B::encode_scalar(&self.y, out);
        B::encode_scalar(&self.z, out);
        B::encode_scalar(&self.r_x, out);
        B::encode_scalar(&self.r_y, out);
    }

    pub fn decode_generic<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        if input.len() < Self::encoded_size() {
            return Err(INPUT_TOO_SHORT);
        }

        let (x, input) = B::decode_scalar(input);
        let (y, input) = B::decode_scalar(input);
        let (z, input) = B::decode_scalar(input);
        let (r_x, input) = B::decode_scalar(input);
        let (r_y, _input) = B::decode_scalar(input);

        let is_some = x.is_some() & y.is_some() & z.is_some() & r_x.is_some() & r_y.is_some();
        if !bool::from(is_some) {
            return Err(DECODING_ERROR);
        }
        Ok(Self {
            x: x.unwrap(),
            y: y.unwrap(),
            z: z.unwrap(),
            r_x: r_x.unwrap(),
            r_y: r_y.unwrap(),
        })
    }
}

impl Encodable for PrivateKey {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_generic(out);
    }
}

impl Decodable for PrivateKey {
    fn decode<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_generic(input)
    }
}

/// Server's public key for the ATHM protocol
///
/// Public values clients use to create token requests.
/// Must be verified with the accompanying proof.
#[derive(Clone, Debug)]
pub struct GenericPublicKey<B: AthmBackend> {
    pub big_z: B::Point,
    pub big_c_x: B::Point,
    pub big_c_y: B::Point,
}

/// Public key using the default backend.
pub type PublicKey = GenericPublicKey<DefaultBackend>;

impl<B: AthmBackend> GenericPublicKey<B> {
    pub const fn encoded_size() -> usize {
        3 * B::POINT_SIZE
    }

    pub fn encode_generic(&self, out: &mut Vec<u8>) {
        B::encode_point(&self.big_z, out);
        B::encode_point(&self.big_c_x, out);
        B::encode_point(&self.big_c_y, out);
    }

    pub fn decode_generic<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        if input.len() < Self::encoded_size() {
            return Err(INPUT_TOO_SHORT);
        }
        let (big_z, input) = B::decode_point(input);
        let (big_c_x, input) = B::decode_point(input);
        let (big_c_y, _input) = B::decode_point(input);
        let is_some = big_z.is_some() & big_c_x.is_some() & big_c_y.is_some();
        if !bool::from(is_some) {
            return Err(DECODING_ERROR);
        }
        Ok(Self { big_z: big_z.unwrap(), big_c_x: big_c_x.unwrap(), big_c_y: big_c_y.unwrap() })
    }

    /// Computes the key identifier (`key_id`) as the SHA-256 hash of the serialized public key.
    ///
    /// Per the ATHM specification (Section 4.3):
    /// `issuer_key_id = SHA-256(Serialize(verifiedPublicKey))`
    pub fn key_id_generic(&self) -> [u8; 32] {
        let mut out = Vec::with_capacity(Self::encoded_size());
        self.encode_generic(&mut out);
        B::sha256(&out)
    }
}

impl PublicKey {
    /// Computes the key identifier (`key_id`) as the SHA-256 hash of the serialized public key.
    pub fn key_id(&self) -> [u8; 32] {
        self.key_id_generic()
    }
}

impl Encodable for PublicKey {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_generic(out);
    }
}

impl Decodable for PublicKey {
    fn decode<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_generic(input)
    }
}

/// Proof of knowledge for the server's public key
///
/// Proves the server knows the private key. Clients must verify this
/// before creating token requests.
#[derive(Clone, Debug)]
pub struct GenericPublicKeyProof<B: AthmBackend> {
    pub e: B::Scalar,
    pub a_z: B::Scalar,
}

/// Public key proof using the default backend.
pub type PublicKeyProof = GenericPublicKeyProof<DefaultBackend>;

impl<B: AthmBackend> GenericPublicKeyProof<B> {
    pub const fn encoded_size() -> usize {
        2 * B::SCALAR_SIZE
    }

    pub fn encode_generic(&self, out: &mut Vec<u8>) {
        B::encode_scalar(&self.e, out);
        B::encode_scalar(&self.a_z, out);
    }

    pub fn decode_generic<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        if input.len() < Self::encoded_size() {
            return Err(INPUT_TOO_SHORT);
        }
        let (e, input) = B::decode_scalar(input);
        let (a_z, _input) = B::decode_scalar(input);
        let is_some = e.is_some() & a_z.is_some();
        if !bool::from(is_some) {
            return Err(DECODING_ERROR);
        }
        Ok(Self { e: e.unwrap(), a_z: a_z.unwrap() })
    }
}

impl Encodable for PublicKeyProof {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_generic(out);
    }
}

impl Decodable for PublicKeyProof {
    fn decode<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_generic(input)
    }
}

/// Client's context for a token request
///
/// Secret values the client needs to finalize the token after receiving
/// the server's response. Automatically zeroed on drop for security.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GenericTokenContext<B: AthmBackend> {
    pub r: B::Scalar,
    pub tc: B::Scalar,
}

impl<B: AthmBackend> core::fmt::Debug for GenericTokenContext<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GenericTokenContext").finish_non_exhaustive()
    }
}

/// Token context using the default backend.
pub type TokenContext = GenericTokenContext<DefaultBackend>;

impl<B: AthmBackend> GenericTokenContext<B> {
    pub const fn encoded_size() -> usize {
        2 * B::SCALAR_SIZE
    }

    pub fn encode_generic(&self, out: &mut Vec<u8>) {
        B::encode_scalar(&self.r, out);
        B::encode_scalar(&self.tc, out);
    }

    pub fn decode_generic<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        if input.len() < Self::encoded_size() {
            return Err(INPUT_TOO_SHORT);
        }
        let (r, input) = B::decode_scalar(input);
        let (tc, _input) = B::decode_scalar(input);
        let is_some = r.is_some() & tc.is_some();
        if !bool::from(is_some) {
            return Err(DECODING_ERROR);
        }
        Ok(Self { r: r.unwrap(), tc: tc.unwrap() })
    }
}

impl Encodable for TokenContext {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_generic(out);
    }
}

impl Decodable for TokenContext {
    fn decode<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_generic(input)
    }
}

/// Blinded token request from the client
///
/// A blinded point that hides the client's randomness from the server,
/// ensuring tokens can't be linked to their requests.
#[derive(Debug, Clone)]
pub struct GenericTokenRequest<B: AthmBackend> {
    pub big_t: B::Point,
}

/// Token request using the default backend.
pub type TokenRequest = GenericTokenRequest<DefaultBackend>;

impl<B: AthmBackend> GenericTokenRequest<B> {
    pub const fn encoded_size() -> usize {
        1 * B::POINT_SIZE
    }

    pub fn encode_generic(&self, out: &mut Vec<u8>) {
        B::encode_point(&self.big_t, out);
    }

    pub fn decode_generic<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        if input.len() < Self::encoded_size() {
            return Err(INPUT_TOO_SHORT);
        }
        let (big_t, _) = B::decode_point(input);
        if !bool::from(big_t.is_some()) {
            return Err(DECODING_ERROR);
        }
        Ok(Self { big_t: big_t.unwrap() })
    }
}

impl Encodable for TokenRequest {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_generic(out);
    }
}

impl Decodable for TokenRequest {
    fn decode<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_generic(input)
    }
}

/// Zero-knowledge proof for token issuance
///
/// Proves the server correctly embedded metadata without revealing
/// which metadata value was chosen.
#[derive(Debug, Clone)]
pub struct GenericIssuanceProof<B: AthmBackend> {
    pub big_c: B::Point,
    pub e_vec: Vec<B::Scalar>,
    pub a_vec: Vec<B::Scalar>,
    pub a_d: B::Scalar,
    pub a_rho: B::Scalar,
    pub a_w: B::Scalar,
}

/// Issuance proof using the default backend.
pub type IssuanceProof = GenericIssuanceProof<DefaultBackend>;

impl<B: AthmBackend> Default for GenericIssuanceProof<B> {
    fn default() -> Self {
        Self {
            big_c: B::point_identity(),
            e_vec: Vec::new(),
            a_vec: Vec::new(),
            a_d: B::scalar_zero(),
            a_rho: B::scalar_zero(),
            a_w: B::scalar_zero(),
        }
    }
}

impl<B: AthmBackend> GenericIssuanceProof<B> {
    pub fn encoded_size_for_buckets(n_buckets: u8) -> usize {
        3 * B::SCALAR_SIZE + 1 * B::POINT_SIZE + 2 * n_buckets as usize * B::SCALAR_SIZE
    }

    pub fn encode_generic(&self, out: &mut Vec<u8>) {
        B::encode_point(&self.big_c, out);
        for e in &self.e_vec {
            B::encode_scalar(e, out);
        }
        for a in &self.a_vec {
            B::encode_scalar(a, out);
        }
        B::encode_scalar(&self.a_d, out);
        B::encode_scalar(&self.a_rho, out);
        B::encode_scalar(&self.a_w, out);
    }

    pub fn decode_generic<'a>(input: &'a [u8], n_buckets: u8) -> Result<Self, &'static str> {
        if input.len() < Self::encoded_size_for_buckets(n_buckets) {
            return Err(INPUT_TOO_SHORT);
        }

        let (big_c, mut input) = B::decode_point(input);
        let mut is_some = big_c.is_some();
        let mut e_vec = Vec::new();
        for _ in 0..n_buckets {
            let e;
            (e, input) = B::decode_scalar(input);
            is_some &= e.is_some();
            e_vec.push(e.unwrap_or(B::scalar_zero()));
        }
        let mut a_vec = Vec::new();
        for _ in 0..n_buckets {
            let a;
            (a, input) = B::decode_scalar(input);
            is_some &= a.is_some();
            a_vec.push(a.unwrap_or(B::scalar_zero()));
        }
        let (a_d, input) = B::decode_scalar(input);
        let (a_rho, input) = B::decode_scalar(input);
        let (a_w, _input) = B::decode_scalar(input);

        is_some &= a_d.is_some() & a_rho.is_some() & a_w.is_some();
        if !bool::from(is_some) {
            return Err(DECODING_ERROR);
        }
        Ok(Self {
            big_c: big_c.unwrap(),
            e_vec,
            a_vec,
            a_d: a_d.unwrap(),
            a_rho: a_rho.unwrap(),
            a_w: a_w.unwrap(),
        })
    }
}

impl Encodable for IssuanceProof {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_generic(out);
    }
}

impl IssuanceProof {
    pub fn decode<'a>(input: &'a [u8], params: &Params) -> Result<Self, &'static str> {
        Self::decode_generic(input, params.n_buckets)
    }
}

/// Server's response to a token request
///
/// Contains signed values with hidden metadata embedded and a proof
/// of correct computation.
#[derive(Debug, Clone)]
pub struct GenericTokenResponse<B: AthmBackend> {
    pub big_u: B::Point,
    pub big_v: B::Point,
    pub ts: B::Scalar,
    pub issuance_proof: GenericIssuanceProof<B>,
}

/// Token response using the default backend.
pub type TokenResponse = GenericTokenResponse<DefaultBackend>;

impl<B: AthmBackend> Default for GenericTokenResponse<B> {
    fn default() -> Self {
        Self {
            big_u: B::point_identity(),
            big_v: B::point_identity(),
            ts: B::scalar_zero(),
            issuance_proof: GenericIssuanceProof::default(),
        }
    }
}

impl<B: AthmBackend> GenericTokenResponse<B> {
    pub fn encoded_size_for_buckets(n_buckets: u8) -> usize {
        1 * B::SCALAR_SIZE
            + 2 * B::POINT_SIZE
            + GenericIssuanceProof::<B>::encoded_size_for_buckets(n_buckets)
    }

    pub fn encode_generic(&self, out: &mut Vec<u8>) {
        B::encode_point(&self.big_u, out);
        B::encode_point(&self.big_v, out);
        B::encode_scalar(&self.ts, out);
        self.issuance_proof.encode_generic(out);
    }

    pub fn decode_generic<'a>(input: &'a [u8], n_buckets: u8) -> Result<Self, &'static str> {
        if input.len() < Self::encoded_size_for_buckets(n_buckets) {
            return Err(INPUT_TOO_SHORT);
        }
        let (big_u, input) = B::decode_point(input);
        let (big_v, input) = B::decode_point(input);
        let (ts, input) = B::decode_scalar(input);

        let is_some = big_u.is_some() & big_v.is_some() & ts.is_some();
        if !bool::from(is_some) {
            return Err(DECODING_ERROR);
        }

        let issuance_proof = GenericIssuanceProof::<B>::decode_generic(input, n_buckets)?;
        Ok(Self {
            big_u: big_u.unwrap(),
            big_v: big_v.unwrap(),
            ts: ts.unwrap(),
            issuance_proof: issuance_proof,
        })
    }
}

impl Encodable for TokenResponse {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_generic(out);
    }
}

impl TokenResponse {
    pub fn decode<'a>(input: &'a [u8], params: &Params) -> Result<Self, &'static str> {
        Self::decode_generic(input, params.n_buckets)
    }
}

/// Finalized anonymous token
///
/// The unblinded token clients present for authentication.
/// Contains hidden metadata only the server can recover.
/// Automatically zeroed on drop for security.
#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct GenericToken<B: AthmBackend> {
    pub t: B::Scalar,
    pub big_p: B::Point,
    pub big_q: B::Point,
}

/// Token using the default backend.
pub type Token = GenericToken<DefaultBackend>;

impl<B: AthmBackend> GenericToken<B> {
    pub const fn encoded_size() -> usize {
        1 * B::SCALAR_SIZE + 2 * B::POINT_SIZE
    }

    pub fn encode_generic(&self, out: &mut Vec<u8>) {
        B::encode_scalar(&self.t, out);
        B::encode_point(&self.big_p, out);
        B::encode_point(&self.big_q, out);
    }

    pub fn nonce(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(B::SCALAR_SIZE);
        B::encode_scalar(&self.t, &mut out);
        out
    }

    pub fn decode_generic<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        if input.len() < Self::encoded_size() {
            return Err(INPUT_TOO_SHORT);
        }
        let (t, input) = B::decode_scalar(input);
        let (big_p, input) = B::decode_point(input);
        let (big_q, _input) = B::decode_point(input);
        let is_some = t.is_some() & big_p.is_some() & big_q.is_some();
        if !bool::from(is_some) {
            return Err(DECODING_ERROR);
        }
        Ok(Self { t: t.unwrap(), big_p: big_p.unwrap(), big_q: big_q.unwrap() })
    }
}

impl Encodable for Token {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_generic(out);
    }
}

impl Decodable for Token {
    fn decode<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_generic(input)
    }
}

/// Protocol parameters
///
/// Defines the number of metadata buckets and elliptic curve generators.
/// Create once and reuse throughout the protocol.
///
/// ```
/// use athm::Params;
/// let params = Params::new(4, b"deployment_id".to_vec()).unwrap(); // 4 metadata buckets
/// ```
#[derive(Debug, Clone)]
pub struct GenericParams<B: AthmBackend> {
    /// Number of metadata buckets
    pub n_buckets: u8,
    /// Generator G (standard P256 generator)
    pub big_g: B::Point,
    /// Generator H (derived from G via hash-to-curve)
    pub big_h: B::Point,
    /// Deployment ID
    pub deployment_id: Vec<u8>,
}

/// Params using the default backend.
pub type Params = GenericParams<DefaultBackend>;

impl<B: AthmBackend> GenericParams<B> {
    /// Create new protocol parameters (generic over backend).
    pub fn new_generic(n_buckets: u8, deployment_id: Vec<u8>) -> Result<Self, &'static str> {
        if n_buckets == 0 {
            return Err(INVALID_N_BUCKETS);
        }
        if deployment_id.len() > 255 {
            return Err("Deployment ID must be less than 256 bytes");
        }
        let ctx = Self::build_context_string(n_buckets, &deployment_id);
        Ok(GenericParams {
            n_buckets,
            big_g: B::point_generator(),
            big_h: generator_h_generic::<B>(&ctx),
            deployment_id: deployment_id,
        })
    }

    pub fn context_string(&self) -> Vec<u8> {
        Self::build_context_string(self.n_buckets, &self.deployment_id)
    }

    fn build_context_string(n_buckets: u8, deployment_id: &[u8]) -> Vec<u8> {
        let mut out = format!("ATHMV1-P256-{n_buckets}-").into_bytes();
        out.extend_from_slice(deployment_id);
        out
    }

    pub fn encode_generic(&self, out: &mut Vec<u8>) {
        out.push(self.n_buckets);
        B::encode_point(&self.big_g, out);
        B::encode_point(&self.big_h, out);
        out.push(self.deployment_id.len() as u8);
        out.extend_from_slice(&self.deployment_id);
    }

    pub fn decode_generic<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        let min_size = 1 + 2 * B::POINT_SIZE + 1;
        if input.len() < min_size {
            return Err(INPUT_TOO_SHORT);
        }
        let (n_buckets, input) = (input[0], &input[1..]);
        if n_buckets == 0 {
            return Err(INVALID_N_BUCKETS);
        }
        let (big_g, input) = B::decode_point(input);
        let (big_h, input) = B::decode_point(input);
        let is_some = big_g.is_some() & big_h.is_some();
        if !bool::from(is_some) {
            return Err(DECODING_ERROR);
        }
        let deployment_id_len = input[0] as usize;
        let input = &input[1..];
        if input.len() < deployment_id_len {
            return Err(INPUT_TOO_SHORT);
        }
        Ok(Self {
            n_buckets,
            big_g: big_g.unwrap(),
            big_h: big_h.unwrap(),
            deployment_id: input[..deployment_id_len].to_owned(),
        })
    }
}

impl Params {
    /// Create new protocol parameters
    pub fn new(n_buckets: u8, deployment_id: Vec<u8>) -> Result<Self, &'static str> {
        Self::new_generic(n_buckets, deployment_id)
    }
}

impl Encodable for Params {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_generic(out);
    }
}

impl Decodable for Params {
    fn decode<'a>(input: &'a [u8]) -> Result<Self, &'static str> {
        Self::decode_generic(input)
    }
}

fn generator_h_generic<B: AthmBackend>(context_string: &[u8]) -> B::Point {
    let mut g_bytes = Vec::new();
    B::encode_point(&B::point_generator(), &mut g_bytes);
    let msg_array: &[&[u8]] = &[&g_bytes];
    let dst_array: &[&[u8]] = &[b"HashToGroup-", context_string, b"generatorH"];
    B::hash_to_point(msg_array, dst_array).unwrap()
}

fn create_public_key_proof_generic<B: AthmBackend>(
    z: &B::Scalar,
    big_z: &B::Point,
    params: &GenericParams<B>,
) -> GenericPublicKeyProof<B> {
    // Generate random scalar rho_z
    let rho_z = B::random_scalar();

    // Compute gamma_z = rho_z * G
    let gamma_z = params.big_g.clone() * rho_z;

    // Build transcript and compute challenge
    let mut transcript = Transcript::new(params.context_string());
    transcript.append_point::<B>(&params.big_g);
    transcript.append_point::<B>(big_z);
    transcript.append_point::<B>(&gamma_z);

    // Compute challenge e = HashToScalar(transcript, "KeyCommitments")
    let e = transcript.challenge::<B>(b"KeyCommitments");

    // Compute a_z = rho_z - (e * z)
    let a_z = rho_z - (e * *z);

    GenericPublicKeyProof { e, a_z }
}

/// Verify a public key proof
///
/// Checks that the server knows the private key. Call this before
/// creating token requests.
pub fn verify_public_key_proof(pk: &PublicKey, proof: &PublicKeyProof, params: &Params) -> bool {
    verify_public_key_proof_generic::<DefaultBackend>(pk, proof, params)
}

/// Verify a public key proof (generic over backend).
pub fn verify_public_key_proof_generic<B: AthmBackend>(
    pk: &GenericPublicKey<B>,
    proof: &GenericPublicKeyProof<B>,
    params: &GenericParams<B>,
) -> bool {
    // Recompute gamma_z = a_z * G + e * Z
    let gamma_z = params.big_g.clone() * proof.a_z + pk.big_z.clone() * proof.e;

    // Build transcript and recompute challenge
    let mut transcript = Transcript::new(params.context_string());
    transcript.append_point::<B>(&params.big_g);
    transcript.append_point::<B>(&pk.big_z);
    transcript.append_point::<B>(&gamma_z);

    // Recompute challenge e = HashToScalar(transcript, "KeyCommitments")
    let e_verify = transcript.challenge::<B>(b"KeyCommitments");

    // Verify that e_computed equals e using constant-time comparison
    proof.e.ct_eq(&e_verify).into()
}

/// Generate server keys
pub fn key_gen(params: &Params) -> (PrivateKey, PublicKey, PublicKeyProof) {
    key_gen_generic::<DefaultBackend>(params)
}

/// Generate server keys (generic over backend).
pub fn key_gen_generic<B: AthmBackend>(
    params: &GenericParams<B>,
) -> (GenericPrivateKey<B>, GenericPublicKey<B>, GenericPublicKeyProof<B>) {
    let x = B::random_scalar();
    let y = B::random_non_zero_scalar();
    let z = B::random_non_zero_scalar();
    let r_x = B::random_scalar();
    let r_y = B::random_scalar();

    let big_z = params.big_g.clone() * z;
    let big_c_x = (params.big_g.clone() * x) + (params.big_h.clone() * r_x);
    let big_c_y = (params.big_g.clone() * y) + (params.big_h.clone() * r_y);

    let pi = create_public_key_proof_generic::<B>(&z, &big_z, params);

    let private_key = GenericPrivateKey { x, y, z, r_x, r_y };
    let public_key = GenericPublicKey { big_z, big_c_x, big_c_y };

    (private_key, public_key, pi)
}

/// Create a token request (client side)
pub fn token_request(
    public_key: &PublicKey,
    public_key_proof: &PublicKeyProof,
    params: &Params,
) -> Result<(TokenContext, TokenRequest), &'static str> {
    token_request_generic::<DefaultBackend>(public_key, public_key_proof, params)
}

/// Create a token request (generic over backend).
pub fn token_request_generic<B: AthmBackend>(
    public_key: &GenericPublicKey<B>,
    public_key_proof: &GenericPublicKeyProof<B>,
    params: &GenericParams<B>,
) -> Result<(GenericTokenContext<B>, GenericTokenRequest<B>), &'static str> {
    if !verify_public_key_proof_generic::<B>(public_key, public_key_proof, params) {
        return Err("Invalid public key proof");
    }
    let r = B::random_scalar();
    let tc = B::random_scalar();
    let big_t = params.big_g.clone() * r + public_key.big_z.clone() * tc;
    Ok((GenericTokenContext { r, tc }, GenericTokenRequest { big_t }))
}

/// Create an issuance proof for the token response
#[allow(clippy::too_many_arguments)]
fn create_issuance_proof_generic<B: AthmBackend>(
    private_key: &GenericPrivateKey<B>,
    public_key: &GenericPublicKey<B>,
    hidden_metadata: u8,
    params: &GenericParams<B>,
    d: &B::Scalar,
    big_u: &B::Point,
    big_v: &B::Point,
    ts: &B::Scalar,
    big_t: &B::Point,
) -> GenericIssuanceProof<B> {
    let mut e_vec: Vec<B::Scalar> = (0..params.n_buckets)
        .map(|i| {
            B::Scalar::conditional_select(
                &B::random_scalar(),
                &B::scalar_zero(),
                i.ct_eq(&hidden_metadata),
            )
        })
        .collect();

    let r_mu = B::random_scalar();
    let mut a_vec: Vec<B::Scalar> = (0..params.n_buckets)
        .map(|i| {
            B::Scalar::conditional_select(&B::random_scalar(), &r_mu, i.ct_eq(&hidden_metadata))
        })
        .collect();

    let r_d = B::random_scalar();
    let r_rho = B::random_scalar();
    let r_w = B::random_scalar();
    let mu = B::random_scalar();

    let big_c = public_key.big_c_y.clone() * B::Scalar::from(hidden_metadata as u64)
        + params.big_h.clone() * mu;

    // SECURITY: `e_vec[i]` is zero at `i == hidden_metadata` and non-zero
    // everywhere else (with `a_vec[hidden_metadata] == r_mu`). Do NOT optimize
    // this loop by skipping the scalar multiplication when `e_vec[i] == 0` or
    // short-circuiting identity subtraction: doing so would branch directly on
    // the secret `hidden_metadata` index.
    let c_vec: Vec<B::Point> = (0..params.n_buckets)
        .map(|i| {
            params.big_h.clone() * a_vec[i as usize]
                - (big_c.clone() - public_key.big_c_y.clone() * B::Scalar::from(i as u64))
                    * e_vec[i as usize]
        })
        .collect();

    let c_d = big_u.clone() * r_d;
    let c_rho = big_v.clone() * r_d + params.big_h.clone() * r_rho;
    let c_w = big_v.clone() * r_d + params.big_g.clone() * r_w;

    let mut transcript = Transcript::new(params.context_string());
    transcript.append_point::<B>(&params.big_g);
    transcript.append_point::<B>(&params.big_h);
    transcript.append_point::<B>(&public_key.big_c_x);
    transcript.append_point::<B>(&public_key.big_c_y);
    transcript.append_point::<B>(&public_key.big_z);
    transcript.append_point::<B>(big_u);
    transcript.append_point::<B>(big_v);
    transcript.append_scalar::<B>(ts);
    transcript.append_point::<B>(big_t);
    transcript.append_point::<B>(&big_c);
    c_vec.iter().for_each(|c_i| {
        transcript.append_point::<B>(c_i);
    });
    transcript.append_point::<B>(&c_d);
    transcript.append_point::<B>(&c_rho);
    transcript.append_point::<B>(&c_w);

    let e = transcript.challenge::<B>(b"TokenResponseProof");

    let e_sum: B::Scalar = e_vec.iter().copied().fold(B::scalar_zero(), |acc, x| acc + x);
    e_vec.iter_mut().enumerate().for_each(|(i, e_val)| {
        *e_val =
            B::Scalar::conditional_select(e_val, &(e - e_sum), (i as u8).ct_eq(&hidden_metadata));
    });

    let d_inv = B::scalar_invert(d).unwrap();
    let rho = -(private_key.r_x + B::Scalar::from(hidden_metadata as u64) * private_key.r_y + mu);
    let w = private_key.x
        + B::Scalar::from(hidden_metadata as u64) * private_key.y
        + *ts * private_key.z;

    let a_hidden_metadata = r_mu + (e - e_sum) * mu;
    a_vec.iter_mut().enumerate().for_each(|(i, a_val)| {
        *a_val = B::Scalar::conditional_select(
            a_val,
            &a_hidden_metadata,
            (i as u8).ct_eq(&hidden_metadata),
        );
    });
    let a_d = r_d - e * d_inv;
    let a_rho = r_rho + e * rho;
    let a_w = r_w + e * w;

    GenericIssuanceProof { big_c, e_vec, a_vec, a_d, a_rho, a_w }
}

/// Create a token response (server side)
pub fn token_response(
    private_key: &PrivateKey,
    public_key: &PublicKey,
    token_request: &TokenRequest,
    hidden_metadata: u8,
    params: &Params,
) -> Result<TokenResponse, &'static str> {
    token_response_generic::<DefaultBackend>(
        private_key,
        public_key,
        token_request,
        hidden_metadata,
        params,
    )
}

/// Create a token response (generic over backend).
pub fn token_response_generic<B: AthmBackend>(
    private_key: &GenericPrivateKey<B>,
    public_key: &GenericPublicKey<B>,
    token_request: &GenericTokenRequest<B>,
    hidden_metadata: u8,
    params: &GenericParams<B>,
) -> Result<GenericTokenResponse<B>, &'static str> {
    if hidden_metadata >= params.n_buckets {
        return Err("Hidden metadata index out of range");
    }
    let big_t = &token_request.big_t;
    let ts = B::random_scalar();
    let d = B::random_non_zero_scalar();
    let big_u = params.big_g.clone() * d;
    let big_x = params.big_g.clone() * private_key.x;
    let big_y = params.big_g.clone() * private_key.y;
    let big_v = (big_x
        + big_y * B::Scalar::from(hidden_metadata as u64)
        + public_key.big_z.clone() * ts
        + big_t)
        * d;
    let issuance_proof = create_issuance_proof_generic::<B>(
        private_key,
        public_key,
        hidden_metadata,
        params,
        &d,
        &big_u,
        &big_v,
        &ts,
        big_t,
    );
    Ok(GenericTokenResponse { big_u, big_v, ts, issuance_proof })
}

/// Verify an issuance proof
pub fn verify_issuance_proof(
    pk: &PublicKey,
    big_t: &ProjectivePoint,
    response: &TokenResponse,
    params: &Params,
) -> bool {
    verify_issuance_proof_generic::<DefaultBackend>(pk, big_t, response, params)
}

/// Verify an issuance proof (generic over backend).
pub fn verify_issuance_proof_generic<B: AthmBackend>(
    pk: &GenericPublicKey<B>,
    big_t: &B::Point,
    response: &GenericTokenResponse<B>,
    params: &GenericParams<B>,
) -> bool {
    let proof = &response.issuance_proof;
    if proof.a_vec.len() != params.n_buckets as usize
        || proof.e_vec.len() != params.n_buckets as usize
    {
        return false;
    }
    let big_u = &response.big_u;
    let big_v = &response.big_v;
    let ts = &response.ts;

    let c_vec: Vec<B::Point> = (0..params.n_buckets)
        .map(|i| {
            params.big_h.clone() * proof.a_vec[i as usize]
                - (proof.big_c.clone() - pk.big_c_y.clone() * B::Scalar::from(i as u64))
                    * proof.e_vec[i as usize]
        })
        .collect();

    let e: B::Scalar = proof.e_vec.iter().copied().fold(B::scalar_zero(), |acc, x| acc + x);

    let c_d = big_u.clone() * proof.a_d + params.big_g.clone() * e;
    let c_rho = big_v.clone() * proof.a_d
        + params.big_h.clone() * proof.a_rho
        + (pk.big_c_x.clone() + &proof.big_c + pk.big_z.clone() * *ts + big_t) * e;
    let c_w = big_v.clone() * proof.a_d + params.big_g.clone() * proof.a_w + big_t.clone() * e;

    let mut transcript = Transcript::new(params.context_string());
    transcript.append_point::<B>(&params.big_g);
    transcript.append_point::<B>(&params.big_h);
    transcript.append_point::<B>(&pk.big_c_x);
    transcript.append_point::<B>(&pk.big_c_y);
    transcript.append_point::<B>(&pk.big_z);
    transcript.append_point::<B>(big_u);
    transcript.append_point::<B>(big_v);
    transcript.append_scalar::<B>(ts);
    transcript.append_point::<B>(big_t);
    transcript.append_point::<B>(&proof.big_c);
    c_vec.iter().for_each(|c_i| {
        transcript.append_point::<B>(c_i);
    });
    transcript.append_point::<B>(&c_d);
    transcript.append_point::<B>(&c_rho);
    transcript.append_point::<B>(&c_w);

    let e_verify = transcript.challenge::<B>(b"TokenResponseProof");
    e.ct_eq(&e_verify).into()
}

/// Finalize a token (client side)
pub fn finalize_token(
    context: &TokenContext,
    public_key: &PublicKey,
    request: &TokenRequest,
    response: &TokenResponse,
    params: &Params,
) -> Result<Token, &'static str> {
    finalize_token_generic::<DefaultBackend>(context, public_key, request, response, params)
}

/// Finalize a token (generic over backend).
pub fn finalize_token_generic<B: AthmBackend>(
    context: &GenericTokenContext<B>,
    public_key: &GenericPublicKey<B>,
    request: &GenericTokenRequest<B>,
    response: &GenericTokenResponse<B>,
    params: &GenericParams<B>,
) -> Result<GenericToken<B>, &'static str> {
    if !verify_issuance_proof_generic::<B>(public_key, &request.big_t, response, params) {
        return Err("Invalid issuance proof");
    }
    let c = B::random_non_zero_scalar();
    let big_p = response.big_u.clone() * c;
    let big_q = (response.big_v.clone() - response.big_u.clone() * context.r) * c;
    let t = context.tc + response.ts;
    Ok(GenericToken { t, big_p, big_q })
}

/// Verify token and recover metadata (server side)
pub fn verify_token(private_key: &PrivateKey, token: &Token, params: &Params) -> CtOption<u8> {
    verify_token_generic::<DefaultBackend>(private_key, token, params)
}

/// Verify token and recover metadata (generic over backend).
pub fn verify_token_generic<B: AthmBackend>(
    private_key: &GenericPrivateKey<B>,
    token: &GenericToken<B>,
    params: &GenericParams<B>,
) -> CtOption<u8> {
    let check = B::point_is_identity(&token.big_p) | B::point_is_identity(&token.big_q);

    let i_match = (0..params.n_buckets).fold(CtOption::new(0u8, Choice::from(0u8)), |acc, i| {
        let q_i = token.big_p.clone()
            * (private_key.x + token.t * private_key.z + B::Scalar::from(i as u64) * private_key.y);
        CtOption::<u8>::conditional_select(
            &acc,
            &CtOption::new(i as u8, Choice::from(1u8)),
            token.big_q.ct_eq(&q_i),
        )
    });

    CtOption::<u8>::conditional_select(&i_match, &CtOption::new(0u8, Choice::from(0u8)), check)
}

#[cfg(test)]
mod tests {
    use super::*;
    const TEST_DEPLOYMENT_ID: &[u8] = b"test_deployment_id";

    // Test helpers for the default backend.
    fn test_generator_g() -> ProjectivePoint {
        DefaultBackend::point_generator()
    }
    fn test_generator_h(ctx: &[u8]) -> ProjectivePoint {
        generator_h_generic::<DefaultBackend>(ctx)
    }
    fn test_random_scalar() -> Scalar {
        DefaultBackend::random_scalar()
    }
    fn test_random_point() -> ProjectivePoint {
        test_generator_g() * test_random_scalar()
    }
    fn test_scalar_zero() -> Scalar {
        DefaultBackend::scalar_zero()
    }
    fn test_scalar_one() -> Scalar {
        DefaultBackend::scalar_one()
    }
    fn test_point_identity() -> ProjectivePoint {
        DefaultBackend::point_identity()
    }
    fn test_scalar_is_zero(s: &Scalar) -> bool {
        bool::from(DefaultBackend::scalar_is_zero(s))
    }
    fn test_point_is_identity(p: &ProjectivePoint) -> bool {
        bool::from(DefaultBackend::point_is_identity(p))
    }

    fn gen_test_params() -> Params {
        Params::new(DEFAULT_N_BUCKETS, TEST_DEPLOYMENT_ID.into()).unwrap()
    }

    #[test]
    fn test_gen_params_fails_when_n_buckets_is_zero() {
        let result = Params::new(0, TEST_DEPLOYMENT_ID.into());
        assert!(result.is_err());
        assert!(result.err().unwrap().contains("Number of buckets"));
    }

    #[test]
    fn test_gen_params_fails_when_deployment_id_is_too_long() {
        let long_deployment_id = b"a".repeat(256);
        let result = Params::new(DEFAULT_N_BUCKETS, long_deployment_id);
        assert!(result.is_err());
        assert!(result.err().unwrap().contains("Deployment ID"));
    }

    #[test]
    fn test_params() {
        let params = gen_test_params();
        assert_eq!(params.n_buckets, DEFAULT_N_BUCKETS);
        assert_eq!(params.big_g, test_generator_g());
        assert_eq!(params.big_h, test_generator_h(&params.context_string()));
        assert_eq!(params.deployment_id, TEST_DEPLOYMENT_ID);
    }

    #[test]
    fn test_params_serialization() {
        let params = gen_test_params();
        let mut buf = vec![];
        params.encode(&mut buf);
        let params_deserialized = Params::decode(&buf).unwrap();

        assert_eq!(params_deserialized.n_buckets, DEFAULT_N_BUCKETS);
        assert_eq!(params_deserialized.big_g, test_generator_g());
        assert_eq!(params_deserialized.big_h, test_generator_h(&params.context_string()));
        assert_eq!(params_deserialized.deployment_id, TEST_DEPLOYMENT_ID);
    }

    #[test]
    fn test_params_deserialization_fails_when_no_deployment_id() {
        let params = gen_test_params();
        let mut buf = vec![];
        params.encode(&mut buf);
        let result = Params::decode(&buf[..buf.len() - 1]);
        assert!(result.is_err());
        assert_eq!(result.err().unwrap(), INPUT_TOO_SHORT);
    }

    #[test]
    fn test_params_decode_rejects_zero_buckets() {
        let params = gen_test_params();
        let mut buf = vec![];
        params.encode(&mut buf);
        buf[0] = 0;
        let result = Params::decode(&buf);
        assert_eq!(result.err(), Some(INVALID_N_BUCKETS));
    }

    #[test]
    fn test_oversize_dst_deployment_id_end_to_end() {
        for dep_len in [211usize, 255usize] {
            let deployment_id = vec![b'x'; dep_len];
            let params = Params::new(DEFAULT_N_BUCKETS, deployment_id).unwrap();
            let (sk, pk, pk_proof) = key_gen(&params);
            let (ctx, req) = token_request(&pk, &pk_proof, &params).unwrap();
            let resp = token_response(&sk, &pk, &req, 2, &params).unwrap();
            let token = finalize_token(&ctx, &pk, &req, &resp, &params).unwrap();
            assert_eq!(verify_token(&sk, &token, &params).unwrap(), 2);
        }
    }

    #[test]
    fn test_params_deserialization_fails_when_deployment_id_too_short() {
        let mut params = gen_test_params();
        params.deployment_id = b"a".to_vec();
        let mut buf = vec![];
        params.encode(&mut buf);
        let result = Params::decode(&buf[..buf.len() - 1]);
        assert!(result.is_err());
        assert_eq!(result.err().unwrap(), INPUT_TOO_SHORT);
    }

    #[test]
    fn test_key_gen() {
        let params = gen_test_params();
        let (private_key, public_key, _proof) = key_gen(&params);

        // Verify that the keys were generated
        assert!(!test_scalar_is_zero(&private_key.x));
        assert!(!test_scalar_is_zero(&private_key.y));
        assert!(!test_scalar_is_zero(&private_key.z));

        // Verify public key points are not identity
        assert!(!test_point_is_identity(&public_key.big_z));
        assert!(!test_point_is_identity(&public_key.big_c_x));
        assert!(!test_point_is_identity(&public_key.big_c_y));
    }

    #[test]
    fn test_secret_types_zeroize_on_drop_and_redact_debug() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<PrivateKey>();
        assert_zeroize_on_drop::<TokenContext>();
        assert_zeroize_on_drop::<Token>();

        let params = gen_test_params();
        let (sk, pk, proof) = key_gen(&params);
        assert_eq!(format!("{sk:?}"), "GenericPrivateKey { .. }");

        let (ctx, req) = token_request(&pk, &proof, &params).unwrap();
        assert_eq!(format!("{ctx:?}"), "GenericTokenContext { .. }");

        let resp = token_response(&sk, &pk, &req, 1, &params).unwrap();
        let mut tok = finalize_token(&ctx, &pk, &req, &resp, &params).unwrap();

        // Observe `Drop`-triggered zeroization directly on the all-`Copy`-scalar structs
        // (`PrivateKey` and `TokenContext`). `ZeroizeOnDrop::drop` writes valid `scalar_zero()`
        // values into every field without invalidating any heap pointers.
        let mut sk = core::mem::ManuallyDrop::new(sk);
        // SAFETY: `sk` is live, aligned, and wrapped in `ManuallyDrop` so it is dropped once here;
        // every field is a `Copy` `Scalar` left in a valid zeroed state after `ZeroizeOnDrop::drop`.
        unsafe { core::ptr::drop_in_place(&mut *sk) };
        assert!(test_scalar_is_zero(&sk.x));
        assert!(test_scalar_is_zero(&sk.y));
        assert!(test_scalar_is_zero(&sk.z));
        assert!(test_scalar_is_zero(&sk.r_x));
        assert!(test_scalar_is_zero(&sk.r_y));

        let mut ctx = core::mem::ManuallyDrop::new(ctx);
        // SAFETY: `ctx` is live, aligned, and wrapped in `ManuallyDrop` so it is dropped once here;
        // every field is a `Copy` `Scalar` left in a valid zeroed state after `ZeroizeOnDrop::drop`.
        unsafe { core::ptr::drop_in_place(&mut *ctx) };
        assert!(test_scalar_is_zero(&ctx.r));
        assert!(test_scalar_is_zero(&ctx.tc));

        // `Token` owns `B::Point` (which frees an `EC_POINT` on drop under BoringSSL), so test
        // `Zeroize` directly without reading after drop.
        tok.zeroize();
        assert!(test_scalar_is_zero(&tok.t));
        assert!(test_point_is_identity(&tok.big_p));
        assert!(test_point_is_identity(&tok.big_q));
    }

    #[test]
    fn test_public_key_key_id() {
        let params = gen_test_params();
        let (_private_key, public_key, _proof) = key_gen(&params);

        let key_id_gen = public_key.key_id_generic();
        let key_id_default = public_key.key_id();
        assert_eq!(key_id_gen, key_id_default);

        let mut pk_bytes = Vec::new();
        public_key.encode(&mut pk_bytes);
        let expected_key_id = DefaultBackend::sha256(&pk_bytes);
        assert_eq!(key_id_gen, expected_key_id);
    }

    #[test]
    fn test_generators() {
        let g = test_generator_g();
        let h = test_generator_h(b"test");

        assert!(g != h);
        assert!(!test_point_is_identity(&g));
        assert!(!test_point_is_identity(&h));
    }

    #[test]
    fn test_verify_public_key_proof() {
        let params = gen_test_params();
        let (_, public_key, proof) = key_gen(&params);

        // Verify that the proof is valid
        assert!(verify_public_key_proof(&public_key, &proof, &params));

        // Test with invalid proof (modified challenge)
        let mut invalid_proof = proof.clone();
        invalid_proof.e = invalid_proof.e + test_scalar_one();
        assert!(!verify_public_key_proof(&public_key, &invalid_proof, &params));

        // Test with invalid proof (modified response)
        let mut invalid_proof2 = proof.clone();
        invalid_proof2.a_z = invalid_proof2.a_z + test_scalar_one();
        assert!(!verify_public_key_proof(&public_key, &invalid_proof2, &params));
    }

    #[test]
    fn test_token_request() {
        let params = gen_test_params();
        let (_, public_key, proof) = key_gen(&params);

        // Create a token request
        let result = token_request(&public_key, &proof, &params);
        assert!(result.is_ok());

        let (context, request) = result.unwrap();

        // Verify that the request T is not identity
        assert!(!test_point_is_identity(&request.big_t));

        // Verify context contains random scalars
        assert!(!test_scalar_is_zero(&context.r));
        assert!(!test_scalar_is_zero(&context.tc));

        // Test with invalid proof
        let mut invalid_proof = proof.clone();
        invalid_proof.e = invalid_proof.e + test_scalar_one();
        let result = token_request(&public_key, &invalid_proof, &params);
        assert!(result.is_err());
    }

    #[test]
    fn test_token_response() {
        let params = gen_test_params();
        let (server_private_key, server_public_key, proof) = key_gen(&params);

        // Create a token request from client
        let (_, token_req) = token_request(&server_public_key, &proof, &params).unwrap();

        // Create token response with metadata bucket index
        let hidden_metadata: u8 = 2;
        let response = token_response(
            &server_private_key,
            &server_public_key,
            &token_req,
            hidden_metadata,
            &params,
        );
        assert!(response.is_ok());
        let response = response.unwrap();

        // Verify response elements are not identity
        assert!(!test_point_is_identity(&response.big_u));
        assert!(!test_point_is_identity(&response.big_v));

        // Test with different metadata
        let hidden_metadata_alt: u8 = 3;
        let response_alt = token_response(
            &server_private_key,
            &server_public_key,
            &token_req,
            hidden_metadata_alt,
            &params,
        )
        .unwrap();

        // Responses should be different for different metadata
        assert!(response.big_v != response_alt.big_v);

        // Test with invalid metadata index
        let invalid_metadata: u8 = DEFAULT_N_BUCKETS + 1;
        let response_err = token_response(
            &server_private_key,
            &server_public_key,
            &token_req,
            invalid_metadata,
            &params,
        );
        assert!(response_err.is_err());
    }

    #[test]
    fn test_verify_issuance_proof() {
        let params = gen_test_params();
        let (server_private_key, server_public_key, proof) = key_gen(&params);

        // Create a token request from client
        let (_, token_req) = token_request(&server_public_key, &proof, &params).unwrap();

        // Create token response with metadata bucket
        let hidden_metadata: u8 = 3;
        let response = token_response(
            &server_private_key,
            &server_public_key,
            &token_req,
            hidden_metadata,
            &params,
        )
        .unwrap();

        // Verify the issuance proof
        assert!(verify_issuance_proof(&server_public_key, &token_req.big_t, &response, &params));

        // Test with tampered proof
        let mut tampered_response = response.clone();
        if !tampered_response.issuance_proof.e_vec.is_empty() {
            tampered_response.issuance_proof.e_vec[0] =
                tampered_response.issuance_proof.e_vec[0] + test_scalar_one();
        }
        assert!(!verify_issuance_proof(
            &server_public_key,
            &token_req.big_t,
            &tampered_response,
            &params
        ));

        // Test with tampered U
        let mut tampered_response2 = response.clone();
        tampered_response2.big_u = tampered_response2.big_u + &params.big_g;
        assert!(!verify_issuance_proof(
            &server_public_key,
            &token_req.big_t,
            &tampered_response2,
            &params
        ));

        // Mismatched n_buckets (proof vectors shorter or longer than params.n_buckets) must
        // return false rather than panicking on out-of-bounds indexing.
        let larger_params = Params::new(DEFAULT_N_BUCKETS + 2, TEST_DEPLOYMENT_ID.into()).unwrap();
        assert!(!verify_issuance_proof(
            &server_public_key,
            &token_req.big_t,
            &response,
            &larger_params
        ));

        let smaller_params = Params::new(DEFAULT_N_BUCKETS - 1, TEST_DEPLOYMENT_ID.into()).unwrap();
        assert!(!verify_issuance_proof(
            &server_public_key,
            &token_req.big_t,
            &response,
            &smaller_params
        ));

        let mut short_a = response.clone();
        short_a.issuance_proof.a_vec.pop();
        assert!(!verify_issuance_proof(&server_public_key, &token_req.big_t, &short_a, &params));

        let mut short_e = response.clone();
        short_e.issuance_proof.e_vec.pop();
        assert!(!verify_issuance_proof(&server_public_key, &token_req.big_t, &short_e, &params));

        // Over-long vectors under the same `params` (pushing `0` onto `e_vec` leaves the
        // challenge sum unchanged, so only the explicit length guard rejects the proof).
        let mut long_a = response.clone();
        long_a.issuance_proof.a_vec.push(test_scalar_one());
        assert!(!verify_issuance_proof(&server_public_key, &token_req.big_t, &long_a, &params));

        let mut long_e = response.clone();
        long_e.issuance_proof.e_vec.push(test_scalar_zero());
        assert!(!verify_issuance_proof(&server_public_key, &token_req.big_t, &long_e, &params));
    }

    #[test]
    fn test_end_to_end_protocol() {
        let params = gen_test_params();

        // Server generates keys
        let (server_private_key, server_public_key, proof) = key_gen(&params);

        // Client creates token request
        let (context, token_req) = token_request(&server_public_key, &proof, &params).unwrap();

        // Server chooses hidden metadata and creates response
        let hidden_metadata: u8 = 2;
        let response = token_response(
            &server_private_key,
            &server_public_key,
            &token_req,
            hidden_metadata,
            &params,
        )
        .unwrap();

        // Client finalizes the token
        let token =
            finalize_token(&context, &server_public_key, &token_req, &response, &params).unwrap();

        let mut expected_nonce = Vec::with_capacity(32);
        DefaultBackend::encode_scalar(&token.t, &mut expected_nonce);
        assert_eq!(token.nonce(), expected_nonce);
        assert_eq!(token.nonce().len(), 32);

        // Server verifies the token and recovers the metadata
        let recovered_metadata = verify_token(&server_private_key, &token, &params).unwrap();
        assert_eq!(recovered_metadata, hidden_metadata);

        // Test with different metadata values
        (0u8..3).for_each(|metadata| {
            let (context, token_req) = token_request(&server_public_key, &proof, &params).unwrap();
            let response = token_response(
                &server_private_key,
                &server_public_key,
                &token_req,
                metadata,
                &params,
            )
            .unwrap();
            let token =
                finalize_token(&context, &server_public_key, &token_req, &response, &params)
                    .unwrap();
            let recovered = verify_token(&server_private_key, &token, &params).unwrap();
            assert_eq!(recovered, metadata);
        });
    }

    #[test]
    fn test_token_malleability_same_nonce() {
        let params = gen_test_params();

        let (server_private_key, server_public_key, proof) = key_gen(&params);

        let hidden_metadata: u8 = 2;
        let (context, token_req) = token_request(&server_public_key, &proof, &params).unwrap();
        let response = token_response(
            &server_private_key,
            &server_public_key,
            &token_req,
            hidden_metadata,
            &params,
        )
        .unwrap();

        let token =
            finalize_token(&context, &server_public_key, &token_req, &response, &params).unwrap();

        let recovered_metadata = verify_token(&server_private_key, &token, &params).unwrap();
        assert_eq!(recovered_metadata, hidden_metadata);

        // Exercise token malleability: multiply big_p and big_q by the same scalar k.
        let k = test_random_scalar();
        let malleated_token =
            Token { t: token.t, big_p: token.big_p.clone() * k, big_q: token.big_q.clone() * k };

        // 1. They still validate and recover the same metadata.
        let malleated_metadata =
            verify_token(&server_private_key, &malleated_token, &params).unwrap();
        assert_eq!(malleated_metadata, hidden_metadata);

        // 2. They don't equal each other (serialized representations differ).
        let mut original_encoded = Vec::new();
        token.encode(&mut original_encoded);
        let mut malleated_encoded = Vec::new();
        malleated_token.encode(&mut malleated_encoded);
        assert_ne!(original_encoded, malleated_encoded);

        // 3. But they still have the exact same nonce.
        assert_eq!(token.nonce(), malleated_token.nonce());
    }

    #[test]
    fn test_verify_token_edge_cases() {
        let params = gen_test_params();
        let (server_private_key, server_public_key, proof) = key_gen(&params);

        // Create a valid token
        let (context, token_req) = token_request(&server_public_key, &proof, &params).unwrap();
        let hidden_metadata: u8 = 3;
        let response = token_response(
            &server_private_key,
            &server_public_key,
            &token_req,
            hidden_metadata,
            &params,
        )
        .unwrap();
        let token =
            finalize_token(&context, &server_public_key, &token_req, &response, &params).unwrap();

        // Test with identity P (should fail)
        let mut invalid_token = token.clone();
        invalid_token.big_p = test_point_identity();
        assert!(bool::from(verify_token(&server_private_key, &invalid_token, &params).is_none()));

        // Test with identity Q (should fail)
        let mut invalid_token2 = token.clone();
        invalid_token2.big_q = test_point_identity();
        assert!(bool::from(verify_token(&server_private_key, &invalid_token2, &params).is_none()));

        // Test with modified t (should fail to find match)
        let mut invalid_token3 = token.clone();
        invalid_token3.t = invalid_token3.t + test_scalar_one();
        assert!(bool::from(verify_token(&server_private_key, &invalid_token3, &params).is_none()));
    }

    #[test]
    fn test_tampered_tokens() {
        let params = gen_test_params();
        let (server_private_key, server_public_key, proof) = key_gen(&params);

        // Create a valid token
        let (context, token_req) = token_request(&server_public_key, &proof, &params).unwrap();
        let hidden_metadata: u8 = 3;
        let response = token_response(
            &server_private_key,
            &server_public_key,
            &token_req,
            hidden_metadata,
            &params,
        )
        .unwrap();
        let token =
            finalize_token(&context, &server_public_key, &token_req, &response, &params).unwrap();

        // Test 1: Tampered scalar t values
        // Small modification
        let mut tampered = token.clone();
        tampered.t = tampered.t + test_scalar_one();
        assert!(bool::from(verify_token(&server_private_key, &tampered, &params).is_none()));

        // Large modification
        let mut tampered = token.clone();
        tampered.t = tampered.t + Scalar::from(12345u64);
        assert!(bool::from(verify_token(&server_private_key, &tampered, &params).is_none()));

        // Negated t
        let mut tampered = token.clone();
        tampered.t = -tampered.t;
        assert!(bool::from(verify_token(&server_private_key, &tampered, &params).is_none()));

        // Random t
        let mut tampered = token.clone();
        tampered.t = test_random_scalar();
        assert!(bool::from(verify_token(&server_private_key, &tampered, &params).is_none()));

        // Test 2: Tampered points P and Q
        // Modified P with random point
        let mut tampered = token.clone();
        tampered.big_p = test_random_point();
        assert!(bool::from(verify_token(&server_private_key, &tampered, &params).is_none()));

        // Modified Q with random point
        let mut tampered = token.clone();
        tampered.big_q = test_random_point();
        assert!(bool::from(verify_token(&server_private_key, &tampered, &params).is_none()));

        // Negated P
        let mut tampered = token.clone();
        tampered.big_p = -tampered.big_p.clone();
        assert!(bool::from(verify_token(&server_private_key, &tampered, &params).is_none()));

        // Negated Q
        let mut tampered = token.clone();
        tampered.big_q = -tampered.big_q.clone();
        assert!(bool::from(verify_token(&server_private_key, &tampered, &params).is_none()));

        // Test 3: Swapped P and Q
        let mut tampered = token.clone();
        core::mem::swap(&mut tampered.big_p, &mut tampered.big_q);
        assert!(bool::from(verify_token(&server_private_key, &tampered, &params).is_none()));

        // Test 4: Using generator as P or Q
        let mut tampered = token.clone();
        tampered.big_p = test_generator_g();
        assert!(bool::from(verify_token(&server_private_key, &tampered, &params).is_none()));

        let mut tampered = token.clone();
        tampered.big_q = test_generator_g();
        assert!(bool::from(verify_token(&server_private_key, &tampered, &params).is_none()));

        // Test 5: All components tampered
        let tampered = Token {
            t: test_random_scalar(),
            big_p: test_random_point(),
            big_q: test_random_point(),
        };
        assert!(bool::from(verify_token(&server_private_key, &tampered, &params).is_none()));
    }

    #[test]
    fn test_tokens_from_different_sessions() {
        let params = gen_test_params();
        let (server_private_key, server_public_key, proof) = key_gen(&params);

        // Session 1: Create first token
        let (context1, token_req1) = token_request(&server_public_key, &proof, &params).unwrap();
        let response1 =
            token_response(&server_private_key, &server_public_key, &token_req1, 2, &params)
                .unwrap();
        let token1 =
            finalize_token(&context1, &server_public_key, &token_req1, &response1, &params)
                .unwrap();

        // Session 2: Create second token with different metadata
        let (context2, token_req2) = token_request(&server_public_key, &proof, &params).unwrap();
        let response2 =
            token_response(&server_private_key, &server_public_key, &token_req2, 3, &params)
                .unwrap();
        let token2 =
            finalize_token(&context2, &server_public_key, &token_req2, &response2, &params)
                .unwrap();

        // Mix components from different sessions
        let mut mixed = token1.clone();
        mixed.t = token2.t;
        assert!(bool::from(verify_token(&server_private_key, &mixed, &params).is_none()));

        let mut mixed = token1.clone();
        mixed.big_p = token2.big_p.clone();
        assert!(bool::from(verify_token(&server_private_key, &mixed, &params).is_none()));

        let mut mixed = token1.clone();
        mixed.big_q = token2.big_q.clone();
        assert!(bool::from(verify_token(&server_private_key, &mixed, &params).is_none()));

        // Try partial component mixing
        let mixed = Token { t: token1.t, big_p: token1.big_p.clone(), big_q: token2.big_q.clone() };
        assert!(bool::from(verify_token(&server_private_key, &mixed, &params).is_none()));

        let mixed = Token { t: token1.t, big_p: token2.big_p.clone(), big_q: token1.big_q.clone() };
        assert!(bool::from(verify_token(&server_private_key, &mixed, &params).is_none()));

        let mixed = Token { t: token2.t, big_p: token1.big_p.clone(), big_q: token1.big_q.clone() };
        assert!(bool::from(verify_token(&server_private_key, &mixed, &params).is_none()));
    }

    #[test]
    fn test_forged_tokens() {
        let params = gen_test_params();
        let (server_private_key, server_public_key, _proof) = key_gen(&params);

        // Attempt 1: Completely random token
        let forged = Token {
            t: test_random_scalar(),
            big_p: test_random_point(),
            big_q: test_random_point(),
        };
        assert!(bool::from(verify_token(&server_private_key, &forged, &params).is_none()));

        // Attempt 2: Try to forge with known generator relationships
        let rs = test_random_scalar();
        let forged = Token {
            t: rs,
            big_p: test_generator_g() * rs,
            big_q: test_generator_g() * (rs + test_scalar_one()),
        };
        assert!(bool::from(verify_token(&server_private_key, &forged, &params).is_none()));

        // Attempt 3: Try to use server's public key components
        let forged = Token {
            t: Scalar::from(5u64),
            big_p: server_public_key.big_z.clone(),
            big_q: server_public_key.big_c_x.clone(),
        };
        assert!(bool::from(verify_token(&server_private_key, &forged, &params).is_none()));

        // Attempt 4: Try to construct token that might pass for metadata 0
        // Q should equal x * P for metadata 0, but without proper blinding
        let fake_c = test_random_scalar();
        let fake_p = test_generator_g() * fake_c;
        let fake_t = test_random_scalar();
        let fake_q = fake_p.clone() * server_private_key.x; // This won't work without proper protocol
        let forged = Token { t: fake_t, big_p: fake_p, big_q: fake_q };
        assert!(bool::from(verify_token(&server_private_key, &forged, &params).is_none()));
    }

    #[test]
    fn test_dynamic_buckets() {
        let test_cases = [
            (1, vec![0]),
            (2, vec![0, 1]),
            (4, (0..4).collect()),
            (8, (0..8).collect()),
            (32, vec![0, 1, 23, 31]),
            (255, vec![0, 1, 23, 42, 254]),
        ];

        // Test with different numbers of buckets
        for (n_buckets, metadata_values) in test_cases {
            let params = Params::new(n_buckets, TEST_DEPLOYMENT_ID.into()).unwrap();
            let (server_private_key, server_public_key, proof) = key_gen(&params);

            // Create token request
            let (context, token_req) = token_request(&server_public_key, &proof, &params).unwrap();

            // Test with all valid metadata values for this bucket size
            for metadata in metadata_values {
                let response = token_response(
                    &server_private_key,
                    &server_public_key,
                    &token_req,
                    metadata,
                    &params,
                )
                .unwrap();

                let token =
                    finalize_token(&context, &server_public_key, &token_req, &response, &params)
                        .unwrap();

                let recovered = verify_token(&server_private_key, &token, &params).unwrap();
                assert_eq!(recovered, metadata);
            }

            // Test that metadata index >= n_buckets fails
            let (_, token_req2) = token_request(&server_public_key, &proof, &params).unwrap();
            let invalid_response = token_response(
                &server_private_key,
                &server_public_key,
                &token_req2,
                n_buckets, // This should be out of range
                &params,
            );
            assert!(invalid_response.is_err());
        }
    }

    #[test]
    fn test_serialize_scalar() {
        let x = test_scalar_zero();
        let mut bytes = vec![];
        encode_scalar(&x, &mut bytes);
        let y = decode_scalar(&bytes).0.unwrap();
        assert_eq!(x, y);

        let x = test_random_scalar();
        bytes.clear();
        encode_scalar(&x, &mut bytes);
        let y = decode_scalar(&bytes).0.unwrap();
        assert_eq!(x, y);
    }

    #[test]
    fn test_serialize_point() {
        let x = test_point_identity();
        let mut bytes = vec![];
        encode_point(&x, &mut bytes);
        let y = decode_point(&bytes).0.unwrap();
        assert_eq!(x, y);

        let x = test_random_point();
        bytes.clear();
        encode_point(&x, &mut bytes);
        let y = decode_point(&bytes).0.unwrap();
        assert_eq!(x, y);
    }

    #[test]
    fn test_end_to_end_protocol_serialized() {
        let params = gen_test_params();
        let mut params_bytes = vec![];
        params.encode(&mut params_bytes);

        // Server generates keys
        let params = Params::decode(&params_bytes).unwrap();
        let (server_private_key, server_public_key, proof) = key_gen(&params);
        let mut server_private_key_bytes = vec![];
        server_private_key.encode(&mut server_private_key_bytes);
        let mut server_public_key_bytes = vec![];
        server_public_key.encode(&mut server_public_key_bytes);
        let mut proof_bytes = vec![];
        proof.encode(&mut proof_bytes);

        // Client creates token request
        let server_public_key = PublicKey::decode(&server_public_key_bytes).unwrap();
        let proof = PublicKeyProof::decode(&proof_bytes).unwrap();
        let params = Params::decode(&params_bytes).unwrap();
        let (context, token_req) = token_request(&server_public_key, &proof, &params).unwrap();
        let mut context_bytes = vec![];
        context.encode(&mut context_bytes);
        let mut token_req_bytes = vec![];
        token_req.encode(&mut token_req_bytes);

        // Server chooses hidden metadata and creates response
        let server_private_key = PrivateKey::decode(&server_private_key_bytes).unwrap();
        let server_public_key = PublicKey::decode(&server_public_key_bytes).unwrap();
        let token_req = TokenRequest::decode(&token_req_bytes).unwrap();
        let params = Params::decode(&params_bytes).unwrap();
        let hidden_metadata: u8 = 2;
        let response = token_response(
            &server_private_key,
            &server_public_key,
            &token_req,
            hidden_metadata,
            &params,
        )
        .unwrap();
        let mut response_bytes = vec![];
        response.encode(&mut response_bytes);

        // Client finalizes the token
        let context = TokenContext::decode(&context_bytes).unwrap();
        let server_public_key = PublicKey::decode(&server_public_key_bytes).unwrap();
        let token_req = TokenRequest::decode(&token_req_bytes).unwrap();
        let params = Params::decode(&params_bytes).unwrap();
        let response = TokenResponse::decode(&response_bytes, &params).unwrap();
        let token =
            finalize_token(&context, &server_public_key, &token_req, &response, &params).unwrap();
        let mut token_bytes = vec![];
        token.encode(&mut token_bytes);

        // Server verifies the token and recovers the metadata
        let server_private_key = PrivateKey::decode(&server_private_key_bytes).unwrap();
        let token = Token::decode(&token_bytes).unwrap();
        let params = Params::decode(&params_bytes).unwrap();
        let recovered_metadata = verify_token(&server_private_key, &token, &params).unwrap();
        assert_eq!(recovered_metadata, hidden_metadata);
    }
}
