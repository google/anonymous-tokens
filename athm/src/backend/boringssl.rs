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

//! BoringSSL backend for ATHM using `bssl_sys` FFI bindings.
//!
//! # Constant-time properties
//!
//! - **Scalar arithmetic, `decode_scalar`, and `hash_to_scalar`** avoid secret-dependent
//!   branches and variable-time division (relying on fixed 4-word `BIGNUM` widths and
//!   branchless big-endian reduction mod the P-256 order).
//! - **Point arithmetic** on the owned `EC_POINT`s is constant-time, except that
//!   `EC_POINT_add` (and so `Sub`) branches on `P == Q`, and on x86-64 also
//!   short-circuits `P + (-P)` (~1.7x faster). Don't add secret points that may be
//!   equal or inverse. Inside single-scalar `EC_POINT_mul` (`ecp_nistz256_windowed_mul` /
//!   `ec_GFp_nistp256_point_mul`), those branches are algebraically unreachable for all
//!   canonical scalars `< order`.
//! - **Point encoding and decoding** (`to_bytes33`, `decode_point`) are not constant-time;
//!   use them only on public data.

use super::AthmBackend;
use core::ptr::{null, null_mut, NonNull};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use zeroize::Zeroize;

pub const SCALAR_SIZE: usize = 32;
pub const POINT_SIZE: usize = 33; // Compressed P-256 point

/// NIST P-256 group order `n` in big-endian byte order.
const P256_ORDER_BYTES: [u8; SCALAR_SIZE] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `2^256 mod n` for the NIST P-256 group order `n`, in big-endian byte order.
const TWO_POW_256_MOD_P256_ORDER_BYTES: [u8; SCALAR_SIZE] = [
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x43, 0x19, 0x05, 0x52, 0x58, 0xe8, 0x61, 0x7b, 0x0c, 0x46, 0x35, 0x3d, 0x03, 0x9c, 0xda, 0xaf,
];

/// Constant-time big-endian subtraction `a - b` returning `(diff_mod_2_256, borrow)`,
/// where `borrow` is `1` iff `a < b` and `0` otherwise.
///
/// Uses only wrapping `u32` arithmetic so overflow-check builds emit no conditional trap.
fn ct_sub_be32(a: &[u8; SCALAR_SIZE], b: &[u8; SCALAR_SIZE]) -> ([u8; SCALAR_SIZE], u8) {
    let mut out = [0u8; SCALAR_SIZE];
    let mut borrow = 0u32;
    for i in (0..SCALAR_SIZE).rev() {
        let diff = (a[i] as u32).wrapping_sub(b[i] as u32).wrapping_sub(borrow);
        out[i] = diff as u8;
        borrow = (diff >> 8) & 1;
    }
    (out, borrow as u8)
}

/// Constant-time selection between two 32-byte arrays (`choice == 0` -> `a`, `choice == 1` -> `b`).
///
/// Computes the all-zeros / all-ones byte mask with `wrapping_sub` rather than
/// `u8::conditional_select`: `subtle` 2.6.1 uses checked unary negation on
/// `choice.unwrap_u8() as i8`, which emits a branch to `panic_const_neg_overflow` under
/// `-Coverflow-checks=yes`.
fn ct_select_bytes32(
    a: &[u8; SCALAR_SIZE],
    b: &[u8; SCALAR_SIZE],
    choice: Choice,
) -> [u8; SCALAR_SIZE] {
    let mask = 0u8.wrapping_sub(choice.unwrap_u8());
    let mut res = [0u8; SCALAR_SIZE];
    for i in 0..SCALAR_SIZE {
        res[i] = a[i] ^ (mask & (a[i] ^ b[i]));
    }
    res
}

/// Constant-time reduction of a 48-byte big-endian unsigned integer modulo the P-256 order `n`.
///
/// Splits `bytes = hi * 2^256 + lo` with `0 <= hi < 2^128 < n` and `0 <= lo < 2^256 < 2 * n`,
/// reduces `lo` with a single branchless conditional subtraction of `n`, and evaluates
/// `hi * (2^256 mod n) + lo_red (mod n)` using fixed 4-word `BIGNUM` arithmetic (avoiding
/// `BN_nnmod` / `BN_div`).
fn reduce_bytes48_mod_order(bytes: &[u8; 48]) -> [u8; SCALAR_SIZE] {
    let mut hi = [0u8; SCALAR_SIZE];
    hi[16..].copy_from_slice(&bytes[..16]);
    let mut lo = [0u8; SCALAR_SIZE];
    lo.copy_from_slice(&bytes[16..]);
    let (mut lo_minus_n, borrow) = ct_sub_be32(&lo, &P256_ORDER_BYTES);
    // Select on raw bytes before constructing `BsslScalar` so no unreduced scalar is ever formed.
    let mut lo_red = BsslScalar(ct_select_bytes32(&lo_minus_n, &lo, Choice::from(borrow)));
    let mut hi_scalar = BsslScalar(hi);
    let res = (hi_scalar * BsslScalar(TWO_POW_256_MOD_P256_ORDER_BYTES) + lo_red).0;
    hi.zeroize();
    lo.zeroize();
    lo_minus_n.zeroize();
    lo_red.zeroize();
    hi_scalar.zeroize();
    res
}

// ---------------------------------------------------------------------------
// RAII wrappers for BoringSSL types
// ---------------------------------------------------------------------------

/// Owns a `BIGNUM` through `NonNull` and frees it on drop via `BN_clear_free`.
// Safety invariant: `.0` is a non-null, properly aligned, live, initialized, exclusively owned
// `BIGNUM` allocated by `BN_new` and not yet freed.
struct BnWrapper(NonNull<bssl_sys::BIGNUM>);

impl BnWrapper {
    /// Allocate a new zero-valued BIGNUM. Panics if allocation fails.
    fn new() -> Self {
        // SAFETY: BN_new() is safe to call and returns a valid BIGNUM or null.
        let ptr = unsafe { bssl_sys::BN_new() };
        Self(NonNull::new(ptr).expect("BN_new returned null"))
    }

    /// Create a BIGNUM from big-endian bytes.
    ///
    /// Constant-time in `bytes` for a fixed `bytes.len()`: `BN_bin2bn` preserves leading zeros,
    /// so `SCALAR_SIZE` (32) bytes always yield a 4-word BIGNUM on 64-bit platforms (required by
    /// `bn_mod_mul_mont` and `raw_to_bytes32`).
    fn from_bytes(bytes: &[u8]) -> Self {
        let mut bn = Self::new();
        // SAFETY: bn is a valid BIGNUM pointer. bytes.as_ptr() and bytes.len()
        // are valid parameters for the input buffer.
        let r = unsafe { bssl_sys::BN_bin2bn(bytes.as_ptr(), bytes.len(), bn.as_mut_ptr()) };
        assert!(!r.is_null());
        bn
    }

    /// Serialize this BIGNUM to a 32-byte big-endian array.
    fn to_bytes32(&self) -> [u8; SCALAR_SIZE] {
        Self::raw_to_bytes32(self.as_ptr())
    }

    /// Serialize a BIGNUM pointer to a 32-byte big-endian array.
    ///
    /// Constant-time when `bn` has a fixed allocated width (4 words for scalars from
    /// `from_bytes`; `BN_bn2bin_padded` loops over `min(SCALAR_SIZE, width * 8)` bytes).
    fn raw_to_bytes32(bn: *const bssl_sys::BIGNUM) -> [u8; SCALAR_SIZE] {
        let mut out = [0u8; SCALAR_SIZE];
        // SAFETY: out.as_mut_ptr() points to a valid buffer of SCALAR_SIZE bytes.
        // bn is assumed to be a valid BIGNUM pointer.
        let r = unsafe { bssl_sys::BN_bn2bin_padded(out.as_mut_ptr(), SCALAR_SIZE, bn) };
        assert_eq!(r, 1);
        out
    }

    fn as_ptr(&self) -> *const bssl_sys::BIGNUM {
        self.0.as_ptr()
    }

    fn as_mut_ptr(&mut self) -> *mut bssl_sys::BIGNUM {
        self.0.as_ptr()
    }
}

impl Drop for BnWrapper {
    fn drop(&mut self) {
        // SAFETY: By `BnWrapper`'s safety invariant, `self.0` is a non-null, aligned, live,
        // exclusively owned `BIGNUM` allocated by `BN_new` and not yet freed; freed once here via
        // `BN_clear_free` (which documents erasing and freeing `BIGNUM` data).
        unsafe { bssl_sys::BN_clear_free(self.0.as_ptr()) };
    }
}

/// Scoped `!Send + !Sync` guard isolating BoringSSL's thread-local error queue.
///
/// Marks the current top error on construction (`ERR_set_mark`) and pops any errors pushed during
/// its lifetime back to that mark on drop (`ERR_pop_to_mark`), preserving unmarked caller errors
/// (subject to BoringSSL's 16-entry ring buffer eviction if the queue is already full). If the
/// queue is empty on construction, `ERR_set_mark` returns 0 and `ERR_pop_to_mark` clears only
/// errors pushed within this scope.
///
/// Limitation: BoringSSL's public `err.h` stores a single mark bit per error entry rather than a
/// nesting counter (and `ERR_save_state` is internal C++ only), so if a caller already set a mark
/// on the top error before entering this scope, `ERR_pop_to_mark` will clear that mark bit.
struct ErrMarkGuard(core::marker::PhantomData<*mut ()>);

impl ErrMarkGuard {
    fn new() -> Self {
        // SAFETY: `ERR_set_mark` operates only on BoringSSL's thread-local error queue and has no
        // pointer preconditions.
        let _ = unsafe { bssl_sys::ERR_set_mark() };
        Self(core::marker::PhantomData)
    }
}

impl Drop for ErrMarkGuard {
    fn drop(&mut self) {
        // SAFETY: `ERR_pop_to_mark` operates only on BoringSSL's thread-local error queue and has
        // no pointer preconditions.
        let _ = unsafe { bssl_sys::ERR_pop_to_mark() };
    }
}

/// Owns a `BN_CTX` through `NonNull` and frees it on drop via `BN_CTX_free`.
struct BnCtxWrapper(NonNull<bssl_sys::BN_CTX>);

impl BnCtxWrapper {
    /// Allocate a new BN_CTX. Panics if allocation fails.
    fn new() -> Self {
        // SAFETY: BN_CTX_new() is safe to call and returns a valid BN_CTX or null.
        let ptr = unsafe { bssl_sys::BN_CTX_new() };
        Self(NonNull::new(ptr).expect("BN_CTX_new returned null"))
    }

    fn as_mut_ptr(&mut self) -> *mut bssl_sys::BN_CTX {
        self.0.as_ptr()
    }
}

impl Drop for BnCtxWrapper {
    fn drop(&mut self) {
        // SAFETY: self.0 was allocated by BN_CTX_new and is a valid non-null pointer.
        unsafe { bssl_sys::BN_CTX_free(self.0.as_ptr()) };
    }
}

/// Owns a `BN_MONT_CTX` through `NonNull` and frees it on drop via `BN_MONT_CTX_free`.
struct BnMontCtxWrapper(NonNull<bssl_sys::BN_MONT_CTX>);

impl BnMontCtxWrapper {
    /// Create a Montgomery context for the given modulus.
    /// Panics if the context cannot be created.
    fn new_for_modulus(modulus: *const bssl_sys::BIGNUM) -> Self {
        // SAFETY: modulus is a valid BIGNUM pointer. Passing null for ctx makes BoringSSL
        // allocate one internally.
        let ptr = unsafe { bssl_sys::BN_MONT_CTX_new_for_modulus(modulus, null_mut()) };
        Self(NonNull::new(ptr).expect("BN_MONT_CTX_new_for_modulus returned null"))
    }

    fn as_ptr(&self) -> *const bssl_sys::BN_MONT_CTX {
        self.0.as_ptr()
    }
}

// SAFETY: BN_MONT_CTX is a precomputed read-only structure after creation and is safe to share
// across threads.
unsafe impl Send for BnMontCtxWrapper {}
unsafe impl Sync for BnMontCtxWrapper {}

impl Drop for BnMontCtxWrapper {
    fn drop(&mut self) {
        // SAFETY: self.0 was allocated by BN_MONT_CTX_new_for_modulus and is a valid non-null
        // pointer.
        unsafe { bssl_sys::BN_MONT_CTX_free(self.0.as_ptr()) };
    }
}

// ---------------------------------------------------------------------------
// Low-level FFI helpers
// ---------------------------------------------------------------------------

/// Returns a non-null, properly aligned pointer to BoringSSL's process-static immutable P-256
/// `EC_GROUP`. Valid for the lifetime of the process and never freed.
fn p256_group() -> *const bssl_sys::EC_GROUP {
    // SAFETY: `EC_group_p256` has no preconditions and returns BoringSSL's built-in static P-256
    // `EC_GROUP` pointer (asserted non-null below).
    let g = unsafe { bssl_sys::EC_group_p256() };
    assert!(!g.is_null());
    g
}

/// Returns a pointer to the group order BIGNUM (owned by the group, do NOT free).
fn p256_order() -> *const bssl_sys::BIGNUM {
    // SAFETY: p256_group() returns a valid group object, so
    // EC_GROUP_get0_order is safe to call and returns a valid pointer to
    // the group order, owned by the group.
    let o = unsafe { bssl_sys::EC_GROUP_get0_order(p256_group()) };
    assert!(!o.is_null());
    o
}

/// Returns a reference to a lazily-initialized Montgomery context for the P-256 order.
/// The context is created once and cached for the lifetime of the process.
fn p256_order_mont_ctx() -> &'static BnMontCtxWrapper {
    use std::sync::OnceLock;
    static MONT: OnceLock<BnMontCtxWrapper> = OnceLock::new();
    MONT.get_or_init(|| BnMontCtxWrapper::new_for_modulus(p256_order()))
}

/// The P-256 order minus 2, used for Fermat inversion: a^{-1} = a^{order-2} (mod order).
/// Lazily computed and cached.
fn p256_order_minus_2() -> &'static [u8; SCALAR_SIZE] {
    use std::sync::OnceLock;
    static ORDER_M2: OnceLock<[u8; SCALAR_SIZE]> = OnceLock::new();
    ORDER_M2.get_or_init(|| {
        let mut result = BnWrapper::new();
        // SAFETY: result.as_mut_ptr() and p256_order() are valid BIGNUM pointers.
        let rc = unsafe { bssl_sys::BN_copy(result.as_mut_ptr(), p256_order()) };
        assert!(!rc.is_null());
        // SAFETY: result.as_mut_ptr() is a valid BIGNUM pointer.
        let rc = unsafe { bssl_sys::BN_sub_word(result.as_mut_ptr(), 2) };
        assert_eq!(rc, 1);
        result.to_bytes32()
    })
}

/// Perform (a OP b) mod order using a constant-time "quick" variant.
/// The _quick variants (BN_mod_add_quick, BN_mod_sub_quick) require that both
/// operands are non-negative and less than the modulus, which is always true for
/// our reduced scalars. They are constant-time because they internally use
/// bn_mod_add_words / bn_mod_sub_words (the same primitives as ec_scalar_add).
///
/// SAFETY: `a` and `b` must be valid big-endian scalar values, less than the order, and `op` must
/// be one of the boringssl mod_*_quick functions.
unsafe fn bn_mod_op_quick(
    a: &[u8; SCALAR_SIZE],
    b: &[u8; SCALAR_SIZE],
    op: unsafe extern "C" fn(
        *mut bssl_sys::BIGNUM,
        *const bssl_sys::BIGNUM,
        *const bssl_sys::BIGNUM,
        *const bssl_sys::BIGNUM,
    ) -> i32,
) -> [u8; SCALAR_SIZE] {
    let bn_a = BnWrapper::from_bytes(a);
    let bn_b = BnWrapper::from_bytes(b);
    let mut bn_r = BnWrapper::new();

    // SAFETY: bn_r, bn_a, bn_b, and p256_order() are all valid pointers. However, this still
    // assumes that `op` is safe to call on the arguments, which is why this function is unsafe.
    let rc = unsafe { op(bn_r.as_mut_ptr(), bn_a.as_ptr(), bn_b.as_ptr(), p256_order()) };
    assert_eq!(rc, 1);

    bn_r.to_bytes32()
    // bn_a, bn_b, bn_r freed automatically on drop.
}

/// Constant-time scalar multiplication mod the P-256 order via Montgomery multiplication.
///
/// Requires both operands to have the same allocated width as the modulus (4 words, guaranteed
/// by `BnWrapper::from_bytes`) so `BN_mod_mul_montgomery` takes its fixed-width fast path.
fn bn_mod_mul_mont(a: &[u8; SCALAR_SIZE], b: &[u8; SCALAR_SIZE]) -> [u8; SCALAR_SIZE] {
    let bn_a = BnWrapper::from_bytes(a);
    let bn_b = BnWrapper::from_bytes(b);
    let mut mont_a = BnWrapper::new();
    let mut bn_r = BnWrapper::new();
    let mut ctx = BnCtxWrapper::new();
    let mont = p256_order_mont_ctx();

    // Compute a * b = MulMont(ToMont(a), b). This saves two montgomery reductions compared to computing
    // FromMont(MulMont(ToMont(a), ToMont(b))).

    // Convert a to Montgomery form.
    // SAFETY: All BIGNUM and MONT_CTX pointers are valid.
    let rc = unsafe {
        bssl_sys::BN_to_montgomery(
            mont_a.as_mut_ptr(),
            bn_a.as_ptr(),
            mont.as_ptr(),
            ctx.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 1);

    // Multiply in Montgomery domain (constant-time).
    // SAFETY: All pointers are valid.
    let rc = unsafe {
        bssl_sys::BN_mod_mul_montgomery(
            bn_r.as_mut_ptr(),
            mont_a.as_ptr(),
            bn_b.as_ptr(),
            mont.as_ptr(),
            ctx.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 1);

    bn_r.to_bytes32()
    // All BnWrappers and BnCtxWrapper freed automatically on drop.
}

// ---------------------------------------------------------------------------
// BsslScalar – a SCALAR_SIZE-byte big-endian scalar mod P-256 order
// ---------------------------------------------------------------------------

/// Canonical big-endian scalar in `[0, P256_ORDER)`.
// Invariant: `.0` is strictly less than `P256_ORDER_BYTES` for every constructed `BsslScalar`
// (enforced by keeping the tuple field private and reducing/masking raw bytes before wrapping).
#[derive(Clone, Copy, Zeroize, Default)]
pub struct BsslScalar([u8; SCALAR_SIZE]);

impl core::fmt::Debug for BsslScalar {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BsslScalar(..)")
    }
}

impl BsslScalar {
    pub const ZERO: BsslScalar = BsslScalar([0u8; SCALAR_SIZE]);
    pub const ONE: BsslScalar = {
        let mut b = [0u8; SCALAR_SIZE];
        b[SCALAR_SIZE - 1] = 1;
        BsslScalar(b)
    };

    pub fn random() -> Self {
        random_scalar()
    }

    pub fn is_zero(&self) -> Choice {
        self.ct_eq(&Self::ZERO)
    }

    /// Constant-time modular inversion (`a^{order-2} mod order`). Returns `None` if `self` is zero.
    ///
    /// Uses `BN_mod_exp_mont_consttime` as defense-in-depth (treating base, exponent, and modulus
    /// as secret, even though `order - 2` is public).
    pub fn invert(&self) -> CtOption<BsslScalar> {
        // Always perform the inversion to avoid leaking whether self is zero.
        let is_nonzero = !self.is_zero();
        // Use 1 as a fallback input so the exponentiation always succeeds and satisfies
        // `0 <= a < order`.
        let mut safe_input = BsslScalar::conditional_select(&BsslScalar::ONE, self, is_nonzero);

        let bn_a = BnWrapper::from_bytes(&safe_input.0);
        safe_input.zeroize();
        let bn_exp = BnWrapper::from_bytes(p256_order_minus_2());
        let mut bn_r = BnWrapper::new();
        let mut ctx = BnCtxWrapper::new();
        let mont = p256_order_mont_ctx();

        // Compute safe_input^{order-2} mod order.
        //
        // SAFETY: `bn_r` and `ctx` are exclusively owned, live, aligned BoringSSL objects; `bn_a`,
        // `bn_exp`, `p256_order()`, and `mont` (built for `p256_order()`) are valid read-only
        // pointers. By `BsslScalar`'s `< P256_ORDER_BYTES` invariant and the `ONE` fallback, `bn_a`
        // is in `[1, order)` (an out-of-range input would return `rc == 0` and panic below, not
        // cause UB).
        let rc = unsafe {
            bssl_sys::BN_mod_exp_mont_consttime(
                bn_r.as_mut_ptr(),
                bn_a.as_ptr(),
                bn_exp.as_ptr(),
                p256_order(),
                ctx.as_mut_ptr(),
                mont.as_ptr(),
            )
        };
        assert_eq!(rc, 1);

        let result = bn_r.to_bytes32();
        CtOption::new(BsslScalar(result), is_nonzero)
        // `bn_a`, `bn_exp`, `bn_r` are erased/freed via `BN_clear_free`; `ctx` via `BN_CTX_free`.
    }
}

impl From<u64> for BsslScalar {
    fn from(v: u64) -> Self {
        let mut bytes = [0u8; SCALAR_SIZE];
        bytes[SCALAR_SIZE - 8..].copy_from_slice(&v.to_be_bytes());
        BsslScalar(bytes)
    }
}

impl core::ops::Add<BsslScalar> for BsslScalar {
    type Output = BsslScalar;
    // Constant-time because both operands are guaranteed to be < order.
    fn add(self, rhs: BsslScalar) -> BsslScalar {
        BsslScalar(
            // SAFETY: calling BN_mod_add_quick is safe because both operands are valid bignums and
            // guaranteed to be less than the order.
            unsafe { bn_mod_op_quick(&self.0, &rhs.0, bssl_sys::BN_mod_add_quick) },
        )
    }
}

impl core::ops::Sub<BsslScalar> for BsslScalar {
    type Output = BsslScalar;
    // Constant-time because both operands are guaranteed to be < order.
    fn sub(self, rhs: BsslScalar) -> BsslScalar {
        BsslScalar(
            // SAFETY: calling BN_mod_sub_quick is safe because both operands are valid bignums and
            // guaranteed to be less than the order.
            unsafe { bn_mod_op_quick(&self.0, &rhs.0, bssl_sys::BN_mod_sub_quick) },
        )
    }
}

impl core::ops::Mul<BsslScalar> for BsslScalar {
    type Output = BsslScalar;
    // Constant-time via Montgomery multiplication.
    fn mul(self, rhs: BsslScalar) -> BsslScalar {
        BsslScalar(bn_mod_mul_mont(&self.0, &rhs.0))
    }
}

impl core::ops::Mul<&BsslScalar> for BsslScalar {
    type Output = BsslScalar;
    fn mul(self, rhs: &BsslScalar) -> BsslScalar {
        self * *rhs
    }
}

impl core::ops::Neg for BsslScalar {
    type Output = BsslScalar;
    // Constant-time (delegates to Sub).
    fn neg(self) -> BsslScalar {
        BsslScalar::ZERO - self
    }
}

impl<'a> core::iter::Sum<&'a BsslScalar> for BsslScalar {
    fn sum<I: Iterator<Item = &'a BsslScalar>>(iter: I) -> BsslScalar {
        iter.fold(BsslScalar::ZERO, |acc, x| acc + *x)
    }
}

impl ConditionallySelectable for BsslScalar {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        BsslScalar(ct_select_bytes32(&a.0, &b.0, choice))
    }
}

impl ConstantTimeEq for BsslScalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for BsslScalar {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for BsslScalar {}

// ---------------------------------------------------------------------------
// BsslPoint – an owned BoringSSL EC_POINT on P-256
// ---------------------------------------------------------------------------

/// Owns an `EC_POINT` on P-256 through `NonNull` and frees it on drop via `EC_POINT_free`.
// Safety invariant: `.0` is a non-null, properly aligned, live, exclusively owned `EC_POINT`
// allocated via `EC_POINT_new` on the process-static immutable P-256 `EC_GROUP` (`p256_group()`)
// and not yet freed.
pub struct BsslPoint(NonNull<bssl_sys::EC_POINT>);

// SAFETY: By `BsslPoint`'s safety invariant, `self.0` is exclusively owned with no thread-local
// affinity, and its associated P-256 `EC_GROUP` is process-static and immutable
// (`EC_GROUP_dup`/`EC_GROUP_free` are no-ops on built-in static groups). Transferring ownership
// across threads therefore cannot introduce data races.
unsafe impl Send for BsslPoint {}

// SAFETY: BoringSSL's `ec_point_st` stores only the process-static immutable `EC_GROUP` pointer
// and plain Jacobian coordinate word arrays with no interior mutability. `as_mut_ptr` requires
// `&mut self`, and all `&self` methods only pass `self.as_ptr()` as `const EC_POINT *` with
// `ctx = null_mut()`, so concurrent shared reads across threads cannot race.
unsafe impl Sync for BsslPoint {}

impl Drop for BsslPoint {
    fn drop(&mut self) {
        // SAFETY: By `BsslPoint`'s safety invariant, `self.0` is a non-null, aligned, live,
        // exclusively owned `EC_POINT` allocated via `EC_POINT_new` and not yet freed. `Drop::drop`
        // runs at most once per value, so `EC_POINT_free` is called exactly once with no aliases.
        unsafe { bssl_sys::EC_POINT_free(self.0.as_ptr()) };
    }
}

impl Clone for BsslPoint {
    fn clone(&self) -> Self {
        let mut dst = Self::new();
        // SAFETY: By `BsslPoint`'s safety invariant, both `dst.as_mut_ptr()` and `self.as_ptr()`
        // are non-null, aligned, live `EC_POINT`s allocated on `p256_group()`. `dst` is freshly
        // allocated and exclusively owned, so it does not alias `self` (read-only).
        let rc = unsafe { bssl_sys::EC_POINT_copy(dst.as_mut_ptr(), self.as_ptr()) };
        assert_eq!(rc, 1, "EC_POINT_copy failed");
        dst
    }
}

impl Default for BsslPoint {
    fn default() -> Self {
        Self::identity()
    }
}

impl core::fmt::Debug for BsslPoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("BsslPoint").field(&self.to_bytes33()).finish()
    }
}

impl Zeroize for BsslPoint {
    fn zeroize(&mut self) {
        let group = p256_group();
        // SAFETY: `group` is the non-null, aligned, process-static immutable P-256 `EC_GROUP`.
        // By `BsslPoint`'s safety invariant and `&mut self`, `self.as_mut_ptr()` is a non-null,
        // aligned, live, exclusively borrowed `EC_POINT` allocated on `group`. Note that
        // `EC_POINT_set_to_infinity` delegates to `ec_GFp_simple_point_init` (`OPENSSL_memset`,
        // not `OPENSSL_cleanse`); `EC_POINT_free` cleanses memory on drop.
        let rc = unsafe { bssl_sys::EC_POINT_set_to_infinity(group, self.as_mut_ptr()) };
        assert_eq!(rc, 1);
    }
}

impl BsslPoint {
    /// Allocate a new `EC_POINT` on P-256. Panics if allocation fails.
    fn new() -> Self {
        // SAFETY: `p256_group()` returns a non-null, aligned, process-static immutable P-256
        // `EC_GROUP`. `EC_POINT_new` allocates and initializes a fresh `EC_POINT` on that group
        // or returns null (checked via `NonNull::new`), establishing `BsslPoint`'s safety invariant.
        let ptr = unsafe { bssl_sys::EC_POINT_new(p256_group()) };
        Self(NonNull::new(ptr).expect("EC_POINT_new returned null"))
    }

    fn as_ptr(&self) -> *const bssl_sys::EC_POINT {
        self.0.as_ptr()
    }

    fn as_mut_ptr(&mut self) -> *mut bssl_sys::EC_POINT {
        self.0.as_ptr()
    }

    /// Return the identity element (point at infinity).
    pub fn identity() -> BsslPoint {
        let group = p256_group();
        let mut pt = Self::new();
        // Note: EC_POINT_new already zeroes X, Y, and Z via ec_GFp_simple_point_init,
        // but we call EC_POINT_set_to_infinity explicitly as defense-in-depth against
        // future BoringSSL changes.
        // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s
        // safety invariant, `pt.as_mut_ptr()` is a non-null, aligned, live, exclusively owned
        // `EC_POINT` allocated on `group`.
        let rc = unsafe { bssl_sys::EC_POINT_set_to_infinity(group, pt.as_mut_ptr()) };
        assert_eq!(rc, 1);
        pt
    }

    pub fn is_identity(&self) -> Choice {
        let group = p256_group();
        // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s
        // safety invariant, `self.as_ptr()` is a non-null, aligned, live `EC_POINT` allocated on
        // `group`, passed read-only. `EC_POINT_is_at_infinity` checks Z == 0 using constant-time
        // word masks (`ec_felem_non_zero_mask`).
        let rc = unsafe { bssl_sys::EC_POINT_is_at_infinity(group, self.as_ptr()) };
        Choice::from((rc == 1) as u8)
    }

    /// Serialize this EC_POINT to 33-byte compressed form.
    /// Returns all-zeros for the point at infinity (identity).
    ///
    /// This function is only called at serialization boundaries.
    fn to_bytes33(&self) -> [u8; POINT_SIZE] {
        let group = p256_group();
        // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s
        // safety invariant, `self.as_ptr()` is a non-null, aligned, live `EC_POINT` allocated on
        // `group`, passed read-only.
        if unsafe { bssl_sys::EC_POINT_is_at_infinity(group, self.as_ptr()) } == 1 {
            return [0u8; POINT_SIZE];
        }
        let mut buf = [0u8; POINT_SIZE];
        // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s
        // safety invariant, `self.as_ptr()` is a non-null, aligned, live `EC_POINT` allocated on
        // `group`, passed read-only. `buf.as_mut_ptr()` points to a writable, initialized,
        // non-aliasing `[u8; POINT_SIZE]` buffer of `POINT_SIZE` (33) bytes. `ctx` is permitted
        // to be null (ignored by BoringSSL).
        let len = unsafe {
            bssl_sys::EC_POINT_point2oct(
                group,
                self.as_ptr(),
                bssl_sys::point_conversion_form_t::POINT_CONVERSION_COMPRESSED,
                buf.as_mut_ptr(),
                POINT_SIZE,
                /*ctx=*/ null_mut(),
            )
        };
        assert_eq!(len, POINT_SIZE);
        buf
    }

    /// Return the standard P-256 generator.
    /// Note: This is not `const` since it requires FFI calls.
    pub fn generator() -> BsslPoint {
        point_generator()
    }

    // Stub: BsslPoint doesn't have a meaningful `random` in the same sense
    // as ProjectivePoint, but tests call it. Generate generator * random_scalar.
    pub fn random() -> BsslPoint {
        // This approach should only be used for actual random point generation, not for hashing to
        // points.
        point_generator() * random_scalar()
    }
}

impl core::ops::Neg for BsslPoint {
    type Output = BsslPoint;
    fn neg(mut self) -> BsslPoint {
        let group = p256_group();
        // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s
        // safety invariant and by-value ownership, `self.as_mut_ptr()` is a non-null, aligned,
        // live, exclusively owned `EC_POINT` allocated on `group`. `ctx` may be null.
        let rc = unsafe {
            bssl_sys::EC_POINT_invert(group, self.as_mut_ptr(), /*ctx=*/ null_mut())
        };
        assert_eq!(rc, 1);
        self
    }
}

impl core::ops::Neg for &BsslPoint {
    type Output = BsslPoint;
    fn neg(self) -> BsslPoint {
        -self.clone()
    }
}

impl core::ops::Add<BsslPoint> for BsslPoint {
    type Output = BsslPoint;

    fn add(self, rhs: BsslPoint) -> BsslPoint {
        &self + &rhs
    }
}

impl core::ops::Add<&BsslPoint> for BsslPoint {
    type Output = BsslPoint;
    fn add(self, rhs: &BsslPoint) -> BsslPoint {
        &self + rhs
    }
}

impl core::ops::Add<BsslPoint> for &BsslPoint {
    type Output = BsslPoint;
    fn add(self, rhs: BsslPoint) -> BsslPoint {
        self + &rhs
    }
}

impl core::ops::Add<&BsslPoint> for &BsslPoint {
    type Output = BsslPoint;
    fn add(self, rhs: &BsslPoint) -> BsslPoint {
        let group = p256_group();
        let mut r = BsslPoint::new();
        // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s
        // safety invariant, `r.as_mut_ptr()`, `self.as_ptr()`, and `rhs.as_ptr()` are non-null,
        // aligned, live `EC_POINT`s allocated on `group`. `r` is freshly allocated and exclusively
        // owned, so it does not alias `self` or `rhs`; `self` and `rhs` are passed read-only as
        // `const EC_POINT *` (aliasing `self == rhs` is supported by `EC_POINT_add`). `ctx` may
        // be null.
        let rc = unsafe {
            bssl_sys::EC_POINT_add(
                group,
                r.as_mut_ptr(),
                self.as_ptr(),
                rhs.as_ptr(),
                /*ctx=*/ null_mut(),
            )
        };
        assert_eq!(rc, 1);
        r
    }
}

impl core::ops::Sub<BsslPoint> for BsslPoint {
    type Output = BsslPoint;

    fn sub(self, mut rhs: BsslPoint) -> BsslPoint {
        let group = p256_group();
        // Negate rhs in place since we own it.
        // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s
        // safety invariant and by-value ownership, `rhs.as_mut_ptr()` is a non-null, aligned,
        // live, exclusively owned `EC_POINT` allocated on `group`. `ctx` may be null.
        let rc = unsafe {
            bssl_sys::EC_POINT_invert(group, rhs.as_mut_ptr(), /*ctx=*/ null_mut())
        };
        assert_eq!(rc, 1);
        &self + &rhs
    }
}

impl core::ops::Sub<&BsslPoint> for BsslPoint {
    type Output = BsslPoint;
    fn sub(self, rhs: &BsslPoint) -> BsslPoint {
        self - rhs.clone()
    }
}

impl core::ops::Sub<BsslPoint> for &BsslPoint {
    type Output = BsslPoint;
    fn sub(self, mut rhs: BsslPoint) -> BsslPoint {
        let group = p256_group();
        // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s
        // safety invariant and by-value ownership, `rhs.as_mut_ptr()` is a non-null, aligned,
        // live, exclusively owned `EC_POINT` allocated on `group`. `ctx` may be null.
        let rc = unsafe {
            bssl_sys::EC_POINT_invert(group, rhs.as_mut_ptr(), /*ctx=*/ null_mut())
        };
        assert_eq!(rc, 1);
        self + &rhs
    }
}

impl core::ops::Sub<&BsslPoint> for &BsslPoint {
    type Output = BsslPoint;
    fn sub(self, rhs: &BsslPoint) -> BsslPoint {
        self - rhs.clone()
    }
}

impl core::ops::Mul<BsslScalar> for BsslPoint {
    type Output = BsslPoint;

    fn mul(self, rhs: BsslScalar) -> BsslPoint {
        &self * &rhs
    }
}

impl core::ops::Mul<&BsslScalar> for BsslPoint {
    type Output = BsslPoint;
    fn mul(self, rhs: &BsslScalar) -> BsslPoint {
        &self * rhs
    }
}

impl core::ops::Mul<BsslScalar> for &BsslPoint {
    type Output = BsslPoint;
    fn mul(self, rhs: BsslScalar) -> BsslPoint {
        self * &rhs
    }
}

impl core::ops::Mul<&BsslScalar> for &BsslPoint {
    type Output = BsslPoint;
    fn mul(self, rhs: &BsslScalar) -> BsslPoint {
        let group = p256_group();
        let bn_s = BnWrapper::from_bytes(&rhs.0);
        let mut r = BsslPoint::new();
        // r = NULL*gen + self*bn_s  (i.e. self * scalar)
        // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s
        // safety invariant, `r.as_mut_ptr()` and `self.as_ptr()` are non-null, aligned, live
        // `EC_POINT`s allocated on `group`, and `r` is freshly allocated and exclusively owned so
        // it does not alias `self` (read-only). By `BnWrapper`'s safety invariant, `bn_s.as_ptr()`
        // is a non-null, aligned, live, initialized `BIGNUM`, passed read-only. Passing
        // `g_scalar = null()` is valid because both `self` and `bn_s` are non-null. `ctx` may be
        // null.
        let rc = unsafe {
            bssl_sys::EC_POINT_mul(
                group,
                r.as_mut_ptr(),
                null(),
                self.as_ptr(),
                bn_s.as_ptr(),
                /*ctx=*/ null_mut(),
            )
        };
        assert_eq!(rc, 1);
        r
        // bn_s freed automatically on drop.
    }
}

impl ConstantTimeEq for BsslPoint {
    fn ct_eq(&self, other: &Self) -> Choice {
        let group = p256_group();
        // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s
        // safety invariant, `self.as_ptr()` and `other.as_ptr()` are non-null, aligned, live
        // `EC_POINT`s allocated on `group`, passed read-only (aliasing `self == other` is
        // permitted). `ctx` may be null. `EC_POINT_cmp` delegates to `ec_GFp_simple_points_equal`,
        // which compares Jacobian coordinates in constant time and returns 0 for equality, 1 for
        // inequality, or -1 on error (checked below).
        let rc = unsafe {
            bssl_sys::EC_POINT_cmp(group, self.as_ptr(), other.as_ptr(), /*ctx=*/ null_mut())
        };
        assert!(rc >= 0, "EC_POINT_cmp failed");
        Choice::from((rc == 0) as u8)
    }
}

impl PartialEq for BsslPoint {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for BsslPoint {}

// ---------------------------------------------------------------------------
// Public API functions
// ---------------------------------------------------------------------------

pub fn point_generator() -> BsslPoint {
    let group = p256_group();
    // SAFETY: `group` is the non-null, aligned, process-static immutable P-256 `EC_GROUP`, so
    // `EC_GROUP_get0_generator` returns a read-only pointer to `group`'s static generator
    // `EC_POINT` valid for the lifetime of the process (asserted non-null below; never freed).
    let generator = unsafe { bssl_sys::EC_GROUP_get0_generator(group) };
    assert!(!generator.is_null());
    let mut pt = BsslPoint::new();
    // SAFETY: By `BsslPoint`'s safety invariant, `pt.as_mut_ptr()` is a non-null, aligned, live,
    // freshly allocated, exclusively owned `EC_POINT` on `group`, so it does not alias the static
    // read-only `generator` `EC_POINT` on the same group.
    let rc = unsafe { bssl_sys::EC_POINT_copy(pt.as_mut_ptr(), generator) };
    assert_eq!(rc, 1, "EC_POINT_copy failed");
    pt
}

/// Not constant-time, but operates only on untrusted public input.
pub fn decode_point(input: &[u8]) -> (CtOption<BsslPoint>, &[u8]) {
    if input.len() < POINT_SIZE {
        return (CtOption::new(BsslPoint::identity(), Choice::from(0u8)), input);
    }
    let mut bytes = [0u8; POINT_SIZE];
    bytes.copy_from_slice(&input[..POINT_SIZE]);

    if bytes == [0u8; POINT_SIZE] {
        return (CtOption::new(BsslPoint::identity(), Choice::from(1u8)), &input[POINT_SIZE..]);
    }

    let _err_guard = ErrMarkGuard::new();
    let group = p256_group();
    let mut pt = BsslPoint::new();
    // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s safety
    // invariant, `pt.as_mut_ptr()` is a non-null, aligned, live, exclusively owned `EC_POINT`
    // allocated on `group`. `bytes.as_ptr()` points to a readable, initialized, non-aliasing
    // `[u8; POINT_SIZE]` buffer of `POINT_SIZE` (33) bytes. `ctx` may be null.
    let r = unsafe {
        bssl_sys::EC_POINT_oct2point(
            group,
            pt.as_mut_ptr(),
            bytes.as_ptr(),
            POINT_SIZE,
            /*ctx=*/ null_mut(),
        )
    };
    if r != 1 {
        // `_err_guard` pops any BoringSSL errors pushed by `EC_POINT_oct2point` on drop (see
        // `ErrMarkGuard` for single-bit mark and ring-buffer limits). Reset `pt` to identity.
        // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s
        // safety invariant, `pt.as_mut_ptr()` is a non-null, aligned, live, exclusively owned
        // `EC_POINT` allocated on `group` (failed `EC_POINT_oct2point` leaves `pt` live).
        let rc = unsafe { bssl_sys::EC_POINT_set_to_infinity(group, pt.as_mut_ptr()) };
        assert_eq!(rc, 1);
    }

    let valid = Choice::from((r == 1) as u8);
    (CtOption::new(pt, valid), &input[POINT_SIZE..])
}

/// Validates that `bytes < P256_ORDER_BYTES` in constant time and masks invalid inputs to
/// `BsslScalar::ZERO` before constructing `BsslScalar`.
fn decode_scalar_checked(bytes: &[u8; SCALAR_SIZE]) -> (BsslScalar, Choice) {
    let (_, borrow) = ct_sub_be32(bytes, &P256_ORDER_BYTES);
    let valid = Choice::from(borrow);
    let masked = ct_select_bytes32(&[0u8; SCALAR_SIZE], bytes, valid);
    (BsslScalar(masked), valid)
}

/// Decode a canonical 32-byte big-endian scalar in `[0, order)` in constant time
/// (with respect to the byte contents; `input.len()` is public).
pub fn decode_scalar(input: &[u8]) -> (CtOption<BsslScalar>, &[u8]) {
    if input.len() < SCALAR_SIZE {
        return (CtOption::new(BsslScalar::ZERO, Choice::from(0u8)), input);
    }
    let mut bytes = [0u8; SCALAR_SIZE];
    bytes.copy_from_slice(&input[..SCALAR_SIZE]);

    let (scalar, valid) = decode_scalar_checked(&bytes);
    bytes.zeroize();
    (CtOption::new(scalar, valid), &input[SCALAR_SIZE..])
}

pub fn encode_point(point: &BsslPoint, out: &mut Vec<u8>) {
    out.extend_from_slice(&point.to_bytes33());
}

pub fn encode_scalar(scalar: &BsslScalar, out: &mut Vec<u8>) {
    out.extend_from_slice(&scalar.0);
}

/// Hash to a curve point using the RFC 9380 SSWU map.
///
/// Constant-time in the *contents* of `msgs` and `dsts` (runtime depends only on input lengths).
pub fn hash_to_point(msgs: &[&[u8]], dsts: &[&[u8]]) -> Result<BsslPoint, &'static str> {
    // Concatenate msgs and dsts like the rustcrypto backend does.
    let msg_cat: Vec<u8> = msgs.iter().flat_map(|m| m.iter().copied()).collect();
    let dst_cat: Vec<u8> = dsts.iter().flat_map(|d| d.iter().copied()).collect();

    let _err_guard = ErrMarkGuard::new();
    let group = p256_group();
    let mut pt = BsslPoint::new();
    // SAFETY: `group` is the process-static immutable P-256 `EC_GROUP`. By `BsslPoint`'s safety
    // invariant, `pt.as_mut_ptr()` is a non-null, aligned, live, exclusively owned `EC_POINT`
    // allocated on `group` and does not alias `dst_cat` or `msg_cat`. `dst_cat.as_ptr()` and
    // `msg_cat.as_ptr()` are non-null and valid for reads of `dst_cat.len()` and `msg_cat.len()`
    // initialized bytes respectively (when `dst_cat` is empty, BoringSSL rejects `dst_len == 0`
    // without dereferencing; when `msg_cat` is empty, `EVP_DigestUpdate` does not dereference the
    // pointer for length 0).
    let rc = unsafe {
        bssl_sys::EC_hash_to_curve_p256_xmd_sha256_sswu(
            group,
            pt.as_mut_ptr(),
            dst_cat.as_ptr(),
            dst_cat.len(),
            msg_cat.as_ptr(),
            msg_cat.len(),
        )
    };
    if rc != 1 {
        return Err("hash_to_curve failed");
    }
    Ok(pt)
}

/// Hash to a scalar mod the P-256 order (RFC 9380 §5).
///
/// Reduces the 48-byte `expand_message_xmd` output in constant time using fixed-width
/// 4-word `BIGNUM` arithmetic (no `BN_nnmod` / `BN_div`). Input slice lengths remain public.
pub fn hash_to_scalar(msgs: &[&[u8]], dsts: &[&[u8]]) -> Result<BsslScalar, &'static str> {
    // Implement hash-to-scalar per RFC 9380 §5:
    // 1. Concatenate messages and DSTs
    // 2. Use expand_message_xmd (SHA-256) to get 48 bytes
    // 3. Interpret as big-endian integer, reduce mod order without division
    let msg_cat: Vec<u8> = msgs.iter().flat_map(|m| m.iter().copied()).collect();
    let dst_cat: Vec<u8> = dsts.iter().flat_map(|d| d.iter().copied()).collect();

    // expand_message_xmd with SHA-256 producing 48 bytes (L = 48 for P-256)
    let uniform_bytes = expand_message_xmd_sha256(&msg_cat, &dst_cat, 48)?;
    let uniform_arr: [u8; 48] =
        uniform_bytes.try_into().expect("expand_message_xmd returned 48 bytes");
    Ok(BsslScalar(reduce_bytes48_mod_order(&uniform_arr)))
}

struct Sha256(bssl_sys::SHA256_CTX);

impl Sha256 {
    fn new() -> Self {
        let mut ctx = core::mem::MaybeUninit::<bssl_sys::SHA256_CTX>::uninit();
        // SAFETY: `SHA256_Init` fully initializes `ctx` and returns 1
        let r = unsafe { bssl_sys::SHA256_Init(ctx.as_mut_ptr()) };
        assert_eq!(r, 1);
        // SAFETY: `SHA256_Init` initialized every field of `ctx`.
        Self(unsafe { ctx.assume_init() })
    }

    fn update(&mut self, data: &[u8]) {
        // SAFETY: `self.0` is a valid initialized SHA256_CTX.
        // `data` is a valid (possibly empty) slice of `data.len()` bytes.
        let r = unsafe {
            bssl_sys::SHA256_Update(
                &mut self.0,
                data.as_ptr().cast::<core::ffi::c_void>(),
                data.len(),
            )
        };
        assert_eq!(r, 1);
    }

    fn finalize(mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        // SAFETY: `out` has SHA256_DIGEST_LENGTH (=32) bytes and `self.0` is a valid initialized SHA256_CTX.
        let r = unsafe { bssl_sys::SHA256_Final(out.as_mut_ptr(), &mut self.0) };
        assert_eq!(r, 1);
        out
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        // SAFETY: `core::ptr::addr_of_mut!(self.0)` points to an exclusively owned, aligned
        // `SHA256_CTX` (plain C POD for which all-zeros is a valid bit pattern, and nothing reads
        // `self.0` after `drop`); `OPENSSL_cleanse` wipes `size_of::<SHA256_CTX>()` bytes.
        unsafe {
            bssl_sys::OPENSSL_cleanse(
                core::ptr::addr_of_mut!(self.0).cast::<core::ffi::c_void>(),
                core::mem::size_of::<bssl_sys::SHA256_CTX>(),
            );
        }
    }
}

/// expand_message_xmd using SHA-256, per RFC 9380 §5.3.1 (and §5.3.3 for DST > 255 bytes).
fn expand_message_xmd_sha256(
    msg: &[u8],
    dst: &[u8],
    len_in_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let b_in_bytes = 32usize; // SHA-256 output length
    let s_in_bytes = 64usize; // SHA-256 block length
    if len_in_bytes == 0 || dst.is_empty() {
        return Err("expand_message_xmd: invalid parameters");
    }
    let ell = len_in_bytes.div_ceil(b_in_bytes);
    if ell > 255 {
        return Err("expand_message_xmd: invalid parameters");
    }

    // RFC 9380 §5.3.3: hash DSTs longer than 255 bytes with "H2C-OVERSIZE-DST-".
    let hashed_dst: [u8; 32];
    let effective_dst: &[u8] = if dst.len() > 255 {
        let mut h = Sha256::new();
        h.update(b"H2C-OVERSIZE-DST-");
        h.update(dst);
        hashed_dst = h.finalize();
        &hashed_dst
    } else {
        dst
    };

    let dst_prime: Vec<u8> =
        effective_dst.iter().copied().chain(std::iter::once(effective_dst.len() as u8)).collect();
    let z_pad = vec![0u8; s_in_bytes];
    let l_i_b_str = (len_in_bytes as u16).to_be_bytes();

    // b_0 = H(Z_pad || msg || l_i_b_str || 0x00 || DST_prime)
    let mut h0 = Sha256::new();
    h0.update(&z_pad);
    h0.update(msg);
    h0.update(&l_i_b_str);
    h0.update(&[0u8]);
    h0.update(&dst_prime);
    let b_0 = h0.finalize();

    // b_1 = H(b_0 || 0x01 || DST_prime)
    let mut h1 = Sha256::new();
    h1.update(&b_0);
    h1.update(&[1u8]);
    h1.update(&dst_prime);
    let mut b_vals = vec![h1.finalize()];

    for i in 2..=(ell as u8) {
        let mut hi = Sha256::new();
        // strxor(b_0, b_{i-1})
        let prev = &b_vals[b_vals.len() - 1];
        let xored: Vec<u8> = b_0.iter().zip(prev.iter()).map(|(a, b)| a ^ b).collect();
        hi.update(&xored);
        hi.update(&[i]);
        hi.update(&dst_prime);
        b_vals.push(hi.finalize());
    }

    let mut uniform_bytes: Vec<u8> = b_vals.into_iter().flat_map(|b| b.to_vec()).collect();
    uniform_bytes.truncate(len_in_bytes);
    Ok(uniform_bytes)
}

/// Sample a uniformly random scalar in `[0, order)` (may return zero; see `random_non_zero_scalar`).
pub fn random_scalar() -> BsslScalar {
    // Use BoringSSL's built-in CSPRNG.
    let order = p256_order();
    let mut bn = BnWrapper::new();
    // SAFETY: bn and order are valid pointers.
    let rc = unsafe { bssl_sys::BN_rand_range(bn.as_mut_ptr(), order) };
    assert_eq!(rc, 1);
    BsslScalar(bn.to_bytes32())
    // bn freed automatically on drop.
}

/// Sample a uniformly random scalar in `[1, order)`.
pub fn random_non_zero_scalar() -> BsslScalar {
    let order = p256_order();
    let mut bn = BnWrapper::new();
    // SAFETY: `bn.as_mut_ptr()` is a live, exclusively owned `BIGNUM` and `order` is the
    // process-static P-256 group order (`> 1`), so `BN_rand_range_ex` samples uniformly in
    // `[1, order)`.
    let rc = unsafe { bssl_sys::BN_rand_range_ex(bn.as_mut_ptr(), 1, order) };
    assert_eq!(rc, 1);
    BsslScalar(bn.to_bytes32())
}

// ---------------------------------------------------------------------------
// AthmBackend implementation
// ---------------------------------------------------------------------------

/// Zero-sized marker type for the BoringSSL backend.
#[derive(Clone)]
pub struct BoringSslBackend;

impl AthmBackend for BoringSslBackend {
    type Scalar = BsslScalar;
    type Point = BsslPoint;

    const SCALAR_SIZE: usize = SCALAR_SIZE;
    const POINT_SIZE: usize = POINT_SIZE;

    fn scalar_zero() -> Self::Scalar {
        BsslScalar::ZERO
    }

    fn scalar_one() -> Self::Scalar {
        BsslScalar::ONE
    }

    fn scalar_is_zero(s: &Self::Scalar) -> Choice {
        s.is_zero()
    }

    fn scalar_invert(s: &Self::Scalar) -> CtOption<Self::Scalar> {
        s.invert()
    }

    fn point_identity() -> Self::Point {
        BsslPoint::identity()
    }

    fn point_generator() -> Self::Point {
        point_generator()
    }

    fn point_is_identity(p: &Self::Point) -> Choice {
        p.is_identity()
    }

    fn sha256(data: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.finalize()
    }

    fn hash_to_point(msgs: &[&[u8]], dsts: &[&[u8]]) -> Result<Self::Point, &'static str> {
        hash_to_point(msgs, dsts)
    }

    fn hash_to_scalar(msgs: &[&[u8]], dsts: &[&[u8]]) -> Result<Self::Scalar, &'static str> {
        hash_to_scalar(msgs, dsts)
    }

    fn encode_scalar(scalar: &Self::Scalar, out: &mut Vec<u8>) {
        encode_scalar(scalar, out)
    }

    fn decode_scalar(input: &[u8]) -> (CtOption<Self::Scalar>, &[u8]) {
        decode_scalar(input)
    }

    fn encode_point(point: &Self::Point, out: &mut Vec<u8>) {
        encode_point(point, out)
    }

    fn decode_point(input: &[u8]) -> (CtOption<Self::Point>, &[u8]) {
        decode_point(input)
    }

    fn random_scalar() -> Self::Scalar {
        random_scalar()
    }

    fn random_non_zero_scalar() -> Self::Scalar {
        random_non_zero_scalar()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn test_scalar_add_sub() {
        let a = BsslScalar::from(10u64);
        let b = BsslScalar::from(20u64);
        let c = a + b;
        let d = c - a;
        assert!(bool::from(d.ct_eq(&b)));
    }

    #[test]
    fn test_scalar_mul() {
        let a = BsslScalar::from(7u64);
        let b = BsslScalar::from(6u64);
        let c = a * b;
        let expected = BsslScalar::from(42u64);
        assert!(bool::from(c.ct_eq(&expected)));
    }

    #[test]
    fn test_scalar_neg() {
        let a = BsslScalar::from(5u64);
        let neg_a = -a;
        let sum = a + neg_a;
        assert!(bool::from(sum.ct_eq(&BsslScalar::ZERO)));
    }

    #[test]
    fn test_scalar_invert() {
        let a = BsslScalar::from(7u64);
        let inv_a = a.invert().unwrap();
        let product = a * inv_a;
        assert!(bool::from(product.ct_eq(&BsslScalar::ONE)));
    }

    #[test]
    fn test_one_equals_from_1u64() {
        assert!(bool::from(BsslScalar::ONE.ct_eq(&BsslScalar::from(1u64))));
    }

    #[test]
    fn test_one_plus_zero_equals_one() {
        assert!(bool::from((BsslScalar::ONE + BsslScalar::ZERO).ct_eq(&BsslScalar::ONE)));
    }

    #[test]
    fn test_one_times_one_equals_one() {
        assert!(bool::from((BsslScalar::ONE * BsslScalar::ONE).ct_eq(&BsslScalar::ONE)));
    }

    #[test]
    fn test_scalar_from_u64() {
        assert!(bool::from(BsslScalar::from(0u64).ct_eq(&BsslScalar::ZERO)));
        assert!(bool::from(BsslScalar::from(1u64).ct_eq(&BsslScalar::ONE)));
        assert_eq!(
            BsslScalar::from(1234567890u64).0,
            [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                73, 150, 2, 210
            ]
        );
        assert_eq!(
            BsslScalar::from(u64::MAX).0,
            [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255,
                255, 255, 255, 255, 255, 255
            ]
        );
    }

    #[test]
    fn test_scalar_zero_invert() {
        let z = BsslScalar::ZERO;
        assert!(!bool::from(z.invert().is_some()));
    }

    #[test]
    fn test_point_generator_not_identity() {
        let g = point_generator();
        assert!(!bool::from(g.is_identity()));
    }

    #[test]
    fn test_point_scalar_mul_identity() {
        let g = point_generator();
        let g0 = &g * BsslScalar::ZERO;
        assert!(bool::from(g0.is_identity()));
        assert!(bool::from(g0.ct_eq(&BsslPoint::identity())));
        let g1 = &g * BsslScalar::ONE;
        assert!(bool::from(g1.ct_eq(&g)));
    }

    #[test]
    fn test_point_add_sub() {
        let g = point_generator();
        let two = BsslScalar::from(2u64);
        let g2 = &g * two;
        let g_plus_g = &g + &g;
        assert!(bool::from(g2.ct_eq(&g_plus_g)));

        let back = &g2 - &g;
        assert!(bool::from(back.ct_eq(&g)));
    }

    #[test]
    fn test_hash_to_point() {
        let p = hash_to_point(&[b"test"], &[b"DST"]).unwrap();
        assert!(!bool::from(p.is_identity()));
        // Deterministic
        let p2 = hash_to_point(&[b"test"], &[b"DST"]).unwrap();
        assert!(bool::from(p.ct_eq(&p2)));
    }

    #[test]
    fn test_sha256() {
        assert_eq!(
            BoringSslBackend::sha256(b""),
            hex!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            BoringSslBackend::sha256(b"hello world"),
            hex!("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")
        );
    }

    /// Test hash_to_scalar using VOPRF test vectors from
    /// <https://www.ietf.org/archive/id/draft-irtf-cfrg-voprf-16.html#name-oprfp-256-sha-256-2>.
    /// These are the same test vectors used by the RustCrypto p256 crate
    /// (see `hash_to_scalar_voprf` in
    /// <https://github.com/RustCrypto/elliptic-curves/blob/45fe4010f1f0f622599a601e28eb296acde02dfb/p256/src/arithmetic/hash2curve.rs#L252>).
    #[test]
    fn test_hash_to_scalar_voprf_vectors() {
        struct TestVector {
            dst: &'static [u8],
            key_info: &'static [u8],
            seed: &'static [u8; 32],
            sk_sm: &'static [u8; 32],
        }

        const TEST_VECTORS: &[TestVector] = &[
            TestVector {
                dst: b"DeriveKeyPairOPRFV1-\x00-P256-SHA256",
                key_info: b"test key",
                seed: &hex!("a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"),
                sk_sm: &hex!("159749d750713afe245d2d39ccfaae8381c53ce92d098a9375ee70739c7ac0bf"),
            },
            TestVector {
                dst: b"DeriveKeyPairOPRFV1-\x01-P256-SHA256",
                key_info: b"test key",
                seed: &hex!("a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"),
                sk_sm: &hex!("ca5d94c8807817669a51b196c34c1b7f8442fde4334a7121ae4736364312fca6"),
            },
            TestVector {
                dst: b"DeriveKeyPairOPRFV1-\x02-P256-SHA256",
                key_info: b"test key",
                seed: &hex!("a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"),
                sk_sm: &hex!("6ad2173efa689ef2c27772566ad7ff6e2d59b3b196f00219451fb2c89ee4dae2"),
            },
        ];

        // The VOPRF DeriveKeyPair function (draft-irtf-cfrg-voprf-16, Section 3.2)
        // calls hash_to_scalar with:
        //   msgs = [seed, I2OSP(len(key_info), 2), key_info, I2OSP(counter, 1)]
        //   dst  = [contextString]
        // and iterates counter from 0 until a non-zero scalar is found.
        'outer: for test_vector in TEST_VECTORS {
            let key_info_len = u16::try_from(test_vector.key_info.len()).unwrap().to_be_bytes();

            for counter in 0_u8..=u8::MAX {
                let scalar = hash_to_scalar(
                    &[
                        test_vector.seed.as_slice(),
                        &key_info_len,
                        test_vector.key_info,
                        &counter.to_be_bytes(),
                    ],
                    &[test_vector.dst],
                )
                .unwrap();

                if !bool::from(scalar.is_zero()) {
                    assert_eq!(
                        &scalar.0, test_vector.sk_sm,
                        "hash_to_scalar mismatch for DST {:?}",
                        test_vector.dst
                    );
                    continue 'outer;
                }
            }

            panic!("deriving key failed — all 256 counters produced zero");
        }
    }

    #[test]
    fn test_hash_to_scalar_deterministic() {
        let s = hash_to_scalar(&[b"test"], &[b"DST"]).unwrap();
        assert!(!bool::from(s.is_zero()));
        // Deterministic
        let s2 = hash_to_scalar(&[b"test"], &[b"DST"]).unwrap();
        assert!(bool::from(s.ct_eq(&s2)));
    }

    #[test]
    fn test_expand_message_xmd_boundaries_and_oversize_dst() {
        assert!(expand_message_xmd_sha256(b"msg", b"", 48).is_err());
        assert!(expand_message_xmd_sha256(b"msg", b"DST", 0).is_err());
        assert_eq!(expand_message_xmd_sha256(b"msg", b"DST", 8160).unwrap().len(), 8160);
        assert!(expand_message_xmd_sha256(b"msg", b"DST", 8161).is_err());
        assert!(expand_message_xmd_sha256(b"msg", b"DST", usize::MAX).is_err());

        // 255 bytes is the maximum unhashed DST length.
        let dst_255 = vec![b'a'; 255];
        assert_eq!(expand_message_xmd_sha256(b"msg", &dst_255, 48).unwrap().len(), 48);

        // RFC 9380 Appendix K.1 long-DST expand_message_xmd (SHA-256) known-answer vectors.
        const LONG_DST: &[u8] = b"QUUX-V01-CS02-with-expander-SHA256-128-long-DST-1111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111";
        assert_eq!(
            expand_message_xmd_sha256(b"", LONG_DST, 32).unwrap(),
            hex!("e8dc0c8b686b7ef2074086fbdd2f30e3f8bfbd3bdf177f73f04b97ce618a3ed3"),
        );
        assert_eq!(
            expand_message_xmd_sha256(b"abc", LONG_DST, 32).unwrap(),
            hex!("52dbf4f36cf560fca57dedec2ad924ee9c266341d8f3d6afe5171733b16bbb12"),
        );
        assert_eq!(
            expand_message_xmd_sha256(b"abc", LONG_DST, 128).unwrap(),
            hex!(
                "1a30a5e36fbdb87077552b9d18b9f0aee16e80181d5b951d0471d55b66684914"
                "aef87dbb3626eaabf5ded8cd0686567e503853e5c84c259ba0efc37f71c839da"
                "2129fe81afdaec7fbdc0ccd4c794727a17c0d20ff0ea55e1389d6982d1241cb8"
                "d165762dbc39fb0cee4474d2cbbd468a835ae5b2f20e4f959f56ab24cd6fe267"
            ),
        );

        let dst_302 = vec![b'c'; 302];
        assert!(hash_to_scalar(&[b"msg"], &[&dst_302]).is_ok());
    }

    #[test]
    fn test_random_scalar() {
        let s1 = random_scalar();
        let s2 = random_scalar();
        assert!(!bool::from(s1.ct_eq(&s2)));
        for _ in 0..16 {
            let nz = random_non_zero_scalar();
            assert!(!bool::from(nz.is_zero()));
            let (_, borrow) = ct_sub_be32(&nz.0, &P256_ORDER_BYTES);
            assert_eq!(borrow, 1);
        }
    }

    #[test]
    fn test_encode_decode_scalar() {
        let s = BsslScalar::from(42u64);
        let mut buf = Vec::new();
        encode_scalar(&s, &mut buf);
        let (decoded, rest) = decode_scalar(&buf);
        assert!(bool::from(decoded.is_some()));
        assert!(bool::from(decoded.unwrap().ct_eq(&s)));
        assert!(rest.is_empty());
    }

    #[test]
    fn test_encode_decode_point() {
        let g = point_generator();
        let mut buf = Vec::new();
        encode_point(&g, &mut buf);
        let (decoded, rest) = decode_point(&buf);
        assert!(bool::from(decoded.is_some()));
        assert!(bool::from(decoded.unwrap().ct_eq(&g)));
        assert!(rest.is_empty());
    }

    #[test]
    fn test_decode_scalar_invalid() {
        // Too short
        let (res, rest) = decode_scalar(&[1, 2, 3]);
        assert!(!bool::from(res.is_some()));
        assert_eq!(rest.len(), 3);

        // Valid length but >= order
        let (res, rest) = decode_scalar(&P256_ORDER_BYTES);
        assert!(!bool::from(res.is_some()));
        assert_eq!(rest.len(), 0);

        // All 0xFFs is > order
        let ff_bytes = [0xFFu8; SCALAR_SIZE];
        let (res, rest) = decode_scalar(&ff_bytes);
        assert!(!bool::from(res.is_some()));
        assert_eq!(rest.len(), 0);
    }

    #[test]
    fn test_decode_point_invalid() {
        // Too short
        let (res, rest) = decode_point(&[1, 2, 3]);
        assert!(!bool::from(res.is_some()));
        assert_eq!(rest.len(), 3);

        // Bad prefix (0xFF is not 0x00, 0x02, 0x03)
        let bad_point = [0xFFu8; POINT_SIZE];
        let (res, rest) = decode_point(&bad_point);
        assert!(!bool::from(res.is_some()));
        assert_eq!(rest.len(), 0);

        // Another bad prefix
        let bad_point_2 = [0x01u8; POINT_SIZE];
        let (res, rest) = decode_point(&bad_point_2);
        assert!(!bool::from(res.is_some()));
        assert_eq!(rest.len(), 0);
    }

    #[test]
    fn test_error_queue_isolation_per_operation() {
        fn push_sentinel() -> u32 {
            // SAFETY: `ERR_clear_error`, `ERR_put_error`, and `ERR_peek_error` operate only on
            // BoringSSL's thread-local error queue; filename is a static NUL-terminated string.
            unsafe {
                bssl_sys::ERR_clear_error();
                bssl_sys::ERR_put_error(
                    bssl_sys::ERR_LIB_USER as core::ffi::c_int,
                    0,
                    42,
                    b"boringssl_test\0".as_ptr().cast::<core::ffi::c_char>(),
                    1,
                );
                let sentinel = bssl_sys::ERR_peek_error();
                assert_ne!(sentinel, 0);
                sentinel
            }
        }

        fn assert_only_sentinel(sentinel: u32) {
            // SAFETY: `ERR_get_error` operates only on BoringSSL's thread-local error queue.
            unsafe {
                assert_eq!(bssl_sys::ERR_get_error(), sentinel);
                assert_eq!(bssl_sys::ERR_get_error(), 0);
            }
        }

        // Construct an off-curve compressed point with `0x02` prefix and `x < p`.
        let mut off_curve = [0u8; POINT_SIZE];
        off_curve[0] = 0x02;
        for candidate in 1u8..=255 {
            off_curve[POINT_SIZE - 1] = candidate;
            if !bool::from(decode_point(&off_curve).0.is_some()) {
                break;
            }
        }
        assert!(!bool::from(decode_point(&off_curve).0.is_some()));

        let valid_compressed_03 = point_generator().to_bytes33();
        let valid_compressed_02 = (-point_generator()).to_bytes33();
        assert_eq!(valid_compressed_03[0], 0x03);
        assert_eq!(valid_compressed_02[0], 0x02);
        let invalid_form = [0xFFu8; POINT_SIZE];
        let mut x_ge_p = [0xFFu8; POINT_SIZE];
        x_ge_p[0] = 0x02;

        // Positive controls: verify unguarded BoringSSL calls actually push errors on every
        // failing test input so our isolation assertions below are non-vacuous.
        for failing_point in [invalid_form, x_ge_p, off_curve] {
            let mut pt = BsslPoint::new();
            // SAFETY: Valid thread-local error queue and valid `EC_POINT` / input slice.
            unsafe {
                bssl_sys::ERR_clear_error();
                let rc = bssl_sys::EC_POINT_oct2point(
                    p256_group(),
                    pt.as_mut_ptr(),
                    failing_point.as_ptr(),
                    POINT_SIZE,
                    null_mut(),
                );
                assert_eq!(rc, 0);
                assert_ne!(bssl_sys::ERR_peek_error(), 0);
                bssl_sys::ERR_clear_error();
            }
        }
        {
            let mut pt = BsslPoint::new();
            let empty_dst = b"";
            let msg = b"msg";
            // SAFETY: Valid thread-local error queue and valid `EC_POINT` / slices.
            unsafe {
                bssl_sys::ERR_clear_error();
                let rc = bssl_sys::EC_hash_to_curve_p256_xmd_sha256_sswu(
                    p256_group(),
                    pt.as_mut_ptr(),
                    empty_dst.as_ptr(),
                    0,
                    msg.as_ptr(),
                    msg.len(),
                );
                assert_eq!(rc, 0);
                assert_ne!(bssl_sys::ERR_peek_error(), 0);
                bssl_sys::ERR_clear_error();
            }
        }

        // Test each operation independently from both an empty queue and an unmarked sentinel.
        let decode_cases: [(&[u8], bool); 5] = [
            (&valid_compressed_03, true),
            (&valid_compressed_02, true),
            (&invalid_form, false),
            (&x_ge_p, false),
            (&off_curve, false),
        ];
        for (input, expect_ok) in decode_cases {
            // SAFETY: Thread-local error queue calls with no pointer preconditions.
            unsafe { bssl_sys::ERR_clear_error() };
            let (res, _) = decode_point(input);
            assert_eq!(bool::from(res.is_some()), expect_ok);
            // SAFETY: `ERR_peek_error` has no pointer preconditions.
            assert_eq!(unsafe { bssl_sys::ERR_peek_error() }, 0);

            let sentinel = push_sentinel();
            let (res, _) = decode_point(input);
            assert_eq!(bool::from(res.is_some()), expect_ok);
            assert_only_sentinel(sentinel);
        }

        // Separate check for `hash_to_point` failure (empty DST).
        // SAFETY: `ERR_clear_error` has no pointer preconditions.
        unsafe { bssl_sys::ERR_clear_error() };
        assert!(hash_to_point(&[b"msg"], &[b""]).is_err());
        // SAFETY: `ERR_peek_error` has no pointer preconditions.
        assert_eq!(unsafe { bssl_sys::ERR_peek_error() }, 0);

        let sentinel = push_sentinel();
        assert!(hash_to_point(&[b"msg"], &[b""]).is_err());
        assert_only_sentinel(sentinel);
    }

    #[test]
    fn test_point_zeroize() {
        let g = point_generator();
        let mut p = g.clone();
        assert!(!bool::from(p.is_identity()));

        p.zeroize();
        assert!(bool::from(p.is_identity()));
        assert!(bool::from(p.ct_eq(&BsslPoint::identity())));
        // Point remains a valid identity element usable in further operations.
        assert!(bool::from((&p + &g).ct_eq(&g)));

        // Zeroizing an already-identity point is a valid no-op.
        p.zeroize();
        assert!(bool::from(p.is_identity()));
    }

    #[test]
    fn test_point_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<BsslPoint>();
        assert_send_sync::<BsslScalar>();
        assert_send_sync::<crate::GenericParams<BoringSslBackend>>();
        assert_send_sync::<crate::GenericPublicKey<BoringSslBackend>>();
        assert_send_sync::<crate::GenericPrivateKey<BoringSslBackend>>();

        // Exercise concurrent read-only operations on a shared &BsslPoint.
        let g = point_generator();
        let expected = &g + &g;
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let g_ref = &g;
                    s.spawn(move || g_ref + g_ref)
                })
                .collect();
            for handle in handles {
                assert!(bool::from(handle.join().unwrap().ct_eq(&expected)));
            }
        });
    }

    /// Recomputes `bytes mod p256_order()` via BoringSSL's `BN_nnmod` wrapper
    /// (test-only reference oracle; not constant-time).
    fn bssl_nnmod_bytes(bytes: &[u8]) -> [u8; SCALAR_SIZE] {
        let bn = BnWrapper::from_bytes(bytes);
        let mut bn_rem = BnWrapper::new();
        let mut ctx = BnCtxWrapper::new();
        // SAFETY: `bn_rem`, `bn`, `p256_order()`, and `ctx` are valid non-null pointers.
        let rc = unsafe {
            bssl_sys::BN_nnmod(bn_rem.as_mut_ptr(), bn.as_ptr(), p256_order(), ctx.as_mut_ptr())
        };
        assert_eq!(rc, 1);
        bn_rem.to_bytes32()
    }

    #[test]
    fn test_hardcoded_p256_constants_match_bssl() {
        // Recompute the P-256 group order `n` directly from BoringSSL's `EC_GROUP`.
        assert_eq!(P256_ORDER_BYTES, BnWrapper::raw_to_bytes32(p256_order()));

        // Recompute `2^256 mod n` directly via BoringSSL's `BIGNUM` wrappers.
        let mut two_pow_256 = [0u8; SCALAR_SIZE + 1];
        two_pow_256[0] = 1;
        assert_eq!(TWO_POW_256_MOD_P256_ORDER_BYTES, bssl_nnmod_bytes(&two_pow_256));
    }

    #[test]
    fn test_scalar_conditional_select_and_decode_boundaries() {
        let a = BsslScalar([0x11; SCALAR_SIZE]);
        let b = BsslScalar([0xee; SCALAR_SIZE]);
        assert_eq!(format!("{a:?}"), "BsslScalar(..)");
        assert_eq!(BsslScalar::conditional_select(&a, &b, Choice::from(0)).0, a.0);
        assert_eq!(BsslScalar::conditional_select(&a, &b, Choice::from(1)).0, b.0);

        let mut order_minus_1 = P256_ORDER_BYTES;
        order_minus_1[SCALAR_SIZE - 1] -= 1;
        let mut order_plus_1 = P256_ORDER_BYTES;
        order_plus_1[SCALAR_SIZE - 1] += 1;
        let mut high_lt = P256_ORDER_BYTES;
        high_lt[0] -= 1;
        let mut mid_gt = P256_ORDER_BYTES;
        mid_gt[16] += 1;

        for valid in [[0u8; SCALAR_SIZE], BsslScalar::ONE.0, high_lt, order_minus_1] {
            let (scalar, is_valid) = decode_scalar_checked(&valid);
            assert!(bool::from(is_valid));
            assert_eq!(scalar.0, valid);

            let (opt, rem) = decode_scalar(&valid);
            assert!(bool::from(opt.is_some()));
            assert!(rem.is_empty());
            assert_eq!(opt.unwrap().0, valid);
        }
        for invalid in [P256_ORDER_BYTES, order_plus_1, mid_gt, [0xff; SCALAR_SIZE]] {
            // Test `decode_scalar_checked` directly rather than via `CtOption::map` (which
            // substitutes `Default::default()` on `None`) so removing the mask fails this test.
            let (scalar, is_valid) = decode_scalar_checked(&invalid);
            assert!(!bool::from(is_valid));
            assert_eq!(scalar.0, BsslScalar::ZERO.0);

            let (opt, rem) = decode_scalar(&invalid);
            assert!(!bool::from(opt.is_some()));
            assert!(rem.is_empty());
        }
    }

    #[test]
    fn test_reduce_bytes48_mod_order_boundaries() {
        let mut order_48 = [0u8; 48];
        order_48[16..].copy_from_slice(&P256_ORDER_BYTES);

        let mut order_minus_1_48 = order_48;
        order_minus_1_48[47] -= 1;
        let mut expected_n_minus_1 = P256_ORDER_BYTES;
        expected_n_minus_1[31] -= 1;

        let mut max_u256_48 = [0u8; 48];
        max_u256_48[16..].fill(0xff);

        let mut two_pow_256 = [0u8; 48];
        two_pow_256[15] = 1;

        let mut alternating_48 = [0u8; 48];
        for (i, byte) in alternating_48.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(37).wrapping_add(0x5a);
        }

        let mut borrow_chain_48 = [0u8; 48];
        borrow_chain_48[16..24].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01]);

        let mut double_wrap_48 = [0xffu8; 48];
        double_wrap_48[..16].fill(0);
        double_wrap_48[11] = 1;

        let mut exact_cancel_48 = [0u8; 48];
        exact_cancel_48[15] = 1;
        exact_cancel_48[16..].copy_from_slice(&[
            0xff, 0xff, 0xff, 0xfe, 0x00, 0x00, 0x00, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0x79, 0xcd, 0xf5, 0x5b, 0x4e, 0x2f, 0x3d, 0x09, 0xe7, 0x73, 0x95, 0x85,
            0xf8, 0xc6, 0x4a, 0xa2,
        ]);

        assert_eq!(reduce_bytes48_mod_order(&[0u8; 48]), [0u8; SCALAR_SIZE]);
        assert_eq!(reduce_bytes48_mod_order(&order_48), [0u8; SCALAR_SIZE]);
        assert_eq!(reduce_bytes48_mod_order(&order_minus_1_48), expected_n_minus_1);
        assert_eq!(reduce_bytes48_mod_order(&two_pow_256), TWO_POW_256_MOD_P256_ORDER_BYTES);
        assert_eq!(reduce_bytes48_mod_order(&exact_cancel_48), [0u8; SCALAR_SIZE]);

        for input in [
            [0u8; 48],
            order_48,
            order_minus_1_48,
            max_u256_48,
            two_pow_256,
            [0xff; 48],
            alternating_48,
            borrow_chain_48,
            double_wrap_48,
            exact_cancel_48,
        ] {
            assert_eq!(reduce_bytes48_mod_order(&input), bssl_nnmod_bytes(&input));
        }

        // Deterministic pseudo-random differential check against BoringSSL `BN_nnmod`,
        // forcing `lo`'s high 32 bits on alternating iterations so `lo >= n` is exercised too.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for i in 0..128 {
            let mut input = [0u8; 48];
            for chunk in input.chunks_exact_mut(8) {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                chunk.copy_from_slice(&z.to_be_bytes());
            }
            if i % 2 == 1 {
                input[16..20].fill(0xff);
            }
            assert_eq!(reduce_bytes48_mod_order(&input), bssl_nnmod_bytes(&input));
        }
    }
}
