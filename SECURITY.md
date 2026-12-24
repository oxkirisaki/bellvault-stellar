# Security Policy & Threat Model — BellVault (`Protocol 30`)

This document describes BellVault's cryptographic boundary, on-chain invariants, threat model, and **honest security findings** prior to any Mainnet treasury deployment.

> **Audit Status:** Unaudited hackathon smart contract deployed and verified on **Stellar Testnet Protocol 30 ("Bell")** (`CCTT3VMIXJGIJJHPCMLFG4XOR34G77XMOUK7G4DQ3KFX4OSJNLKMHH3H`). Do **not** hold production Mainnet funds without an independent external audit.

---

## 1. Trust Boundary & Key Separation

| Actor | Key Type | Privileges | Blast Radius if Compromised |
| :--- | :--- | :--- | :--- |
| **Treasury Owner** | **FIPS 204 `ML-DSA-44`** (`1,312B` pubkey, `2,420B` sig) | Create sub-vaults, update caps, manage merchant allowlists, freeze/unfreeze sub-vaults or global circuit breaker, rotate PQ key, reclaim funds | Full treasury governance (mitigated by offline signing & expiry timestamps) |
| **Autonomous AI Agent** | Delegated **Ed25519** (`agentSecret`) | Call `agent_spend()` **only** within its own isolated `sub_id`, allowlisted merchants, `per_tx_cap`, and rolling 24h `daily_cap` | Strictly bounded to one sub-vault's remaining 24h budget & allowlisted recipients; **zero** governance power |
| **Depositor** | Any Stellar account | Call `deposit_muxed()` (`W...` CAP-0084) or `deposit()` | Deposit-only; cannot withdraw or alter policy |

---

## 2. Canonical Post-Quantum Payload (`BV1\0`, 125 bytes)

Every owner governance action invokes Stellar Protocol 30's native CAP-0087 host function:

```rust
env.crypto().ml_dsa_44_verify(pq_pubkey, &message, pq_sig, b"bellvault.p30.v1");
```

| Offset | Length | Field | Security Property |
| :---: | :---: | :--- | :--- |
| `0..4` | `4B` | `b"BV1\0"` | Protocol version tag |
| `4..5` | `1B` | `action_code` (`1..8`) | Prevents cross-method signature reuse |
| `5..13` | `8B` | `sub_id` (`u64 BE`) | Binds action to one isolated sub-vault |
| `13..29` | `16B` | `val_a` (`i128 BE`) | Binds `per_tx_cap`, `frozen` flag, or reclaim `amount` |
| `29..45` | `16B` | `val_b` (`i128 BE`) | Binds `daily_cap` |
| `45..53` | `8B` | `pq_nonce` (`u64 BE`) | Strict monotonic replay protection |
| `53..61` | `8B` | `expires_at` (`u64 BE`) | Bounds signature lifetime against ledger timestamp |
| `61..93` | `32B` | `network_id` | Blocks cross-network replay (Testnet ↔ Mainnet) |
| `93..125` | `32B` | `extra_digest` (`SHA-256`) | Binds target `agent`, `merchant`, `recipient`, or rotated `new_pq_pubkey` |

---

## 3. On-Chain Invariants & Error Matrix

| Error | Code | Enforced At | Verified By |
| :--- | :---: | :--- | :--- |
| `AlreadyInitialized` | `#1` | `initialize()` | `test_init_guards_and_uninitialized_views` |
| `NotInitialized` | `#2` | `load_config()` | `test_init_guards_and_uninitialized_views` |
| `InvalidNonce` | `#3` | Reserved (monotonic `pq_nonce` enforced inside `ml_dsa_44_verify`) | `test_replayed_pq_signature_panics_after_nonce_increment` |
| `SignatureExpired` | `#4` | `verify_owner_pq_sig()` | `test_expired_pq_signature_and_global_freeze_and_merchant_revocation` |
| `SubVaultNotFound` | `#5` | `load_sub_vault()` | `test_sub_vault_existence_and_policy_bounds` |
| `SubVaultAlreadyExists` | `#6` | `create_sub_vault()` | `test_sub_vault_existence_and_policy_bounds` |
| `VaultFrozen` | `#7` | `agent_spend()` | `test_pq_kill_switch_key_rotation_and_reclaim` |
| `GlobalEmergencyFreeze` | `#8` | `agent_spend()` | `test_expired_pq_signature_and_global_freeze_and_merchant_revocation` |
| `PerTxCapExceeded` | `#9` | `agent_spend()` | `test_red_team_rogue_merchant_and_caps_rejected` |
| `DailyBudgetExceeded` | `#10` | `agent_spend()` | `test_red_team_rogue_merchant_and_caps_rejected` & `test_exact_24h_rolling_window_boundary` |
| `MerchantNotApproved` | `#11` | `agent_spend()` | `test_red_team_rogue_merchant_and_caps_rejected` & revocation test |
| `InsufficientSubBalance` | `#12` | `agent_spend()` / `reclaim_funds()` | `test_insufficient_balance_and_sub_vault_isolation` |
| `InvalidAmount` | `#13` | `deposit*()` / `agent_spend()` / `reclaim_funds()` | `test_invalid_amounts_rejected_across_entrypoints` |
| `InvalidMuxedTarget` | `#14` | `deposit_muxed()` | `test_invalid_muxed_target_rejected` |
| `InvalidPolicy` | `#15` | `create_sub_vault()` / `update_policy()` | `test_sub_vault_existence_and_policy_bounds` |
| `MerchantAlreadyApproved` | `#16` | `add_merchant()` | `test_duplicate_merchant_rejected` |

---

## 4. Honest Internal Audit Findings & v3 Roadmap

| ID | Severity | Finding | Status / Mitigation |
| :--- | :---: | :--- | :--- |
| **`BV-F01`** | **Medium** | `build_canonical_payload` (`contracts/bellvault/src/pq.rs:50`) binds `network_id` and `pq_nonce`, but **does not bind `env.current_contract_address()`**. If the exact same `ML-DSA-44` keypair governs two separate BellVault contract deployments on the same network at matching nonces, a signature for Contract A could be replayed on Contract B. | **Documented (preserving ABI compatibility with deployed Testnet WASM `CCTT3VMIX...`).** Mitigated today by single-contract CAP-0084 multiplexing and unique per-vault PQ keys in the Web Console. **v3 Fix:** upgrade payload magic to `BV2\0` and include the 32-byte contract hash. |
| **`BV-F02`** | **Low** | `sub.window_spent + amount` and `cfg.total_volume + amount` rely on Rust release overflow checks / `i128` range (`~1.7e38` stroops). | Using `checked_add` and returning a typed error in `BV2` hardens arithmetic explicitly even for adversarial `i128::MAX` inputs. |
| **`BV-F03`** | **Low** | `remove_merchant` rebuilds the `Vec<Address>` cleanly without erroring if the address was already absent (idempotent no-op, increments nonce). | Acceptable operational idempotency; consider emitting `MerchantRemoved` only when removed. |
| **`BV-F04`** | **Info** | `BellVaultError::InvalidNonce` (`#3`) is retained for ABI clarity while nonce binding is enforced cryptographically by signing `cfg.pq_nonce`. | Documented above. |

---

## 5. Reporting Security Issues
Please open a private security advisory or contact the maintainer on GitHub (`@oxkirisaki`) before public disclosure.
