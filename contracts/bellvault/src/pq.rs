use soroban_sdk::{Address, Bytes, BytesN, Env};

use crate::errors::BellVaultError;

/// Domain separation context passed directly to Protocol 30's native
/// `ml_dsa_44_verify` host function (FIPS 204 §5.2 context parameter).
/// Bumped to `v2` for `BV2\0` canonical payloads binding `current_contract_address()`.
pub const PQ_CONTEXT: &[u8] = b"bellvault.p30.v2";

pub const ACTION_CREATE_SUB: u8 = 1;
pub const ACTION_UPDATE_POLICY: u8 = 2;
pub const ACTION_SET_FROZEN: u8 = 3;
pub const ACTION_ADD_MERCHANT: u8 = 4;
pub const ACTION_REMOVE_MERCHANT: u8 = 5;
pub const ACTION_GLOBAL_FREEZE: u8 = 6;
pub const ACTION_ROTATE_PQ_KEY: u8 = 7;
pub const ACTION_RECLAIM_FUNDS: u8 = 8;

/// Computes a 32-byte SHA-256 digest of an Address's canonical Stellar StrKey string
/// (`G...` or `C...`) so both Rust and TypeScript clients construct identical digests.
pub fn hash_address(env: &Env, addr: &Address) -> BytesN<32> {
    let s = addr.to_string();
    let len = s.len() as usize;
    let mut buf = [0u8; 64];
    let copy_len = if len > 64 { 64 } else { len };
    s.copy_into_slice(&mut buf[..copy_len]);
    let b = Bytes::from_slice(env, &buf[..copy_len]);
    env.crypto().sha256(&b).into()
}

/// Computes a 32-byte SHA-256 digest of a 1,312-byte ML-DSA-44 public key.
pub fn hash_pq_pubkey(env: &Env, pubkey: &BytesN<1312>) -> BytesN<32> {
    let b: Bytes = pubkey.clone().into();
    env.crypto().sha256(&b).into()
}

pub fn zero_digest(env: &Env) -> BytesN<32> {
    BytesN::from_array(env, &[0u8; 32])
}

/// Builds the exact 157-byte canonical payload (`BV2\0`) signed by the owner's FIPS 204 ML-DSA-44 key:
/// - `b"BV2\0"` (4 bytes — protocol version tag)
/// - `action_code: u8` (1 byte)
/// - `sub_id: u64` (8 bytes big-endian)
/// - `val_a: i128` (16 bytes big-endian)
/// - `val_b: i128` (16 bytes big-endian)
/// - `nonce: u64` (8 bytes big-endian)
/// - `expires_at: u64` (8 bytes big-endian)
/// - `network_id: [u8; 32]` (32 bytes — prevents cross-network replay)
/// - `contract_digest: [u8; 32]` (32 bytes — SHA-256 of `current_contract_address()`, prevents cross-contract replay)
/// - `extra_digest: [u8; 32]` (32 bytes — binds target address or rotated PQ pubkey)
pub fn build_canonical_payload(
    env: &Env,
    action_code: u8,
    sub_id: u64,
    val_a: i128,
    val_b: i128,
    nonce: u64,
    expires_at: u64,
    extra_digest: &BytesN<32>,
) -> Bytes {
    let mut out = [0u8; 157];
    out[0..4].copy_from_slice(b"BV2\0");
    out[4] = action_code;
    out[5..13].copy_from_slice(&sub_id.to_be_bytes());
    out[13..29].copy_from_slice(&val_a.to_be_bytes());
    out[29..45].copy_from_slice(&val_b.to_be_bytes());
    out[45..53].copy_from_slice(&nonce.to_be_bytes());
    out[53..61].copy_from_slice(&expires_at.to_be_bytes());
    let net_id: [u8; 32] = env.ledger().network_id().to_array();
    out[61..93].copy_from_slice(&net_id);
    let contract_digest: [u8; 32] = hash_address(env, &env.current_contract_address()).to_array();
    out[93..125].copy_from_slice(&contract_digest);
    let extra: [u8; 32] = extra_digest.to_array();
    out[125..157].copy_from_slice(&extra);
    Bytes::from_slice(env, &out)
}

/// Verifies expiration against ledger timestamp and invokes Stellar Protocol 30's
/// native CAP-0087 `ml_dsa_44_verify` host function.
/// Traps/panics immediately if the ML-DSA-44 signature is invalid or forged.
pub fn verify_owner_pq_sig(
    env: &Env,
    pq_pubkey: &BytesN<1312>,
    action_code: u8,
    sub_id: u64,
    val_a: i128,
    val_b: i128,
    expected_nonce: u64,
    expires_at: u64,
    extra_digest: &BytesN<32>,
    pq_sig: &BytesN<2420>,
) -> Result<(), BellVaultError> {
    let now = env.ledger().timestamp();
    if expires_at < now {
        return Err(BellVaultError::SignatureExpired);
    }

    let message = build_canonical_payload(
        env,
        action_code,
        sub_id,
        val_a,
        val_b,
        expected_nonce,
        expires_at,
        extra_digest,
    );
    let context = Bytes::from_slice(env, PQ_CONTEXT);

    // Protocol 30 CAP-0087 native FIPS 204 ML-DSA-44 verification (panics on invalid sig)
    env.crypto()
        .ml_dsa_44_verify(pq_pubkey, &message, pq_sig, &context);

    Ok(())
}
