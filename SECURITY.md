# Security Policy & Threat Model — BellVault (`Protocol 30`, `BV2\0`)

This document describes BellVault's cryptographic boundary, on-chain invariants, threat model, and **internal security audit status** prior to any Mainnet treasury deployment.

> **Audit Status:** Unaudited hackathon smart contract upgraded to **`BV2\0` (`bellvault.p30.v2`)**, deployed and verified live on **Stellar Testnet Protocol 30 ("Bell")** (`CAUYGYR4WGQHILWOYUDMJO5UBILTIYHOWNZGI56YF2MVNL3G7NHZMLEL`, WASM hash `1137cac84fd61fd9ff46e302d8b31f3394e97a508ae8c9db6714fd727e1b8818`). Do **not** hold production Mainnet funds without an independent external audit.

---

## 1. Trust Boundary & Key Separation

| Actor | Key Type | Privileges | Blast Radius if Compromised |
| :--- | :--- | :--- | :--- |
| **Treasury Owner** | **FIPS 204 `ML-DSA-44`** (`1,312B` pubkey, `2,420B` sig) | Create sub-vaults, update caps, manage merchant allowlists, freeze/unfreeze sub-vaults or global circuit breaker, rotate PQ key, reclaim funds | Full treasury governance (mitigated by offline signing, contract-binding `BV2\0`, & expiry timestamps) |
| **Autonomous AI Agent** | Delegated **Ed25519** (`agentSecret`) | Call `agent_spend()` **only** within its own isolated `sub_id`, allowlisted merchants, `per_tx_cap`, and rolling 24h `daily_cap` (via SDK or stdio MCP Server) | Strictly bounded to one sub-vault's remaining 24h budget & allowlisted recipients; **zero** governance power |
| **Depositor** | Any Stellar account | Call `deposit_muxed()` (`W...` CAP-0084) or `deposit()` | Deposit-only; cannot withdraw or alter policy |

---

## 2. Canonical Post-Quantum Payload (`BV2\0`, 157 bytes)

Every owner governance action invokes Stellar Protocol 30's native CAP-0087 host function with domain context **`b"bellvault.p30.v2"`**:

```rust
env.crypto().ml_dsa_44_verify(pq_pubkey, &message, pq_sig, b"bellvault.p30.v2");
```

| Offset | Length | Field | Security Property |
| :---: | :---: | :--- | :--- |
| `0..4` | `4B` | `b"BV2\0"` | Protocol v2 version tag (disjoint from `BV1\0`) |
| `4..5` | `1B` | `action_code` (`1..8`) | Prevents cross-method signature reuse |
| `5..13` | `8B` | `sub_id` (`u64 BE`) | Binds action to one isolated sub-vault |
| `13..29` | `16B` | `val_a` (`i128 BE`) | Binds `per_tx_cap`, `frozen` flag, or reclaim `amount` |
| `29..45` | `16B` | `val_b` (`i128 BE`) | Binds `daily_cap` |
| `45..53` | `8B` | `pq_nonce` (`u64 BE`) | Strict monotonic replay protection |
| `53..61` | `8B` | `expires_at` (`u64 BE`) | Bounds signature lifetime against ledger timestamp |
| `61..93` | `32B` | `network_id` | Blocks cross-network replay (Testnet ↔ Mainnet) |
| `93..125` | `32B` | `contract_digest` (`SHA-256`) | Binds `env.current_contract_address()` — **blocks cross-contract replay** (`BV-F01` closed!) |
| `125..157` | `32B` | `extra_digest` (`SHA-256`) | Binds target `agent`, `merchant`, `recipient`, or rotated `new_pq_pubkey` |

---

## 3. On-Chain Invariants & Error Matrix (`#1`–`#17`)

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
| `ArithmeticOverflow` | `#17` | All balance, volume, spend-count & nonce arithmetic | Explicit `checked_add` / `checked_sub` across `contracts/bellvault/src/lib.rs` |

---

## 4. Internal Security Audit Findings (All Actionable Items Closed in `BV2\0`)

| ID | Severity | Finding | Status |
| :--- | :---: | :--- | :--- |
| **`BV-F01`** | **Medium** | `BV1\0` canonical payload bound `network_id` and `pq_nonce`, but did **not** bind `env.current_contract_address()`, allowing theoretical cross-contract replay if one ML-DSA-44 key governed two contracts on the same network at matching nonces. | **FIXED in `BV2\0` (`bellvault.p30.v2`)** — 157-byte payload embeds `SHA-256(current_contract_address())` at bytes `93..125`. Proven by `test_cross_contract_replay_panics_host` (`19/19` passing). |
| **`BV-F02`** | **Low** | Balance, volume, spend-count, and nonce updates previously used `+` / `-` operators relying on release `overflow-checks`. | **FIXED in `BV2\0`** — replaced with explicit `checked_add` / `checked_sub` returning typed `BellVaultError::ArithmeticOverflow` (`#17`) and `saturating_add` on `window_start + DAY_SECONDS`. |
| **`BV-F03`** | **Low** | `remove_merchant` emitted `MerchantRemoved` even when the merchant was already absent. | **FIXED in `BV2\0`** — emits `MerchantRemoved` only when actually removed (remains idempotent). Proven by `test_remove_merchant_absent_is_idempotent_no_false_event`. |
| **`BV-F04`** | **Info** | `BellVaultError::InvalidNonce` (`#3`) is retained for ABI clarity while nonce binding is enforced cryptographically by signing `cfg.pq_nonce`. | Documented above (no action required). |

---

## 5. Reporting Security Issues
Please open a private security advisory or contact the maintainer on GitHub (`@oxkirisaki`) before public disclosure.
