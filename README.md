# BellVault — Post-Quantum (`ML-DSA-44`) Smart Treasury & AI Agent Spending Vault on Stellar Protocol 30 ("Bell")

> **Built for Stellar Hacks: Full Orbit (Dec 14–29, 2026)**
> Showcasing **CAP-0087 Native Post-Quantum ML-DSA-44 Verification**, **CAP-0084 Muxed Contract Sub-Accounts (`W...`)**, **Zero-Trust On-Chain AI Agent Spending Guardrails**, and a **Drop-In `BellVaultAgent` SDK** live on **Stellar Testnet Protocol 30**.

[![CI — Soroban Rust + Web Console](https://github.com/oxkirisaki/bellvault-stellar/actions/workflows/ci.yml/badge.svg)](https://github.com/oxkirisaki/bellvault-stellar/actions/workflows/ci.yml)
[![Live Console](https://img.shields.io/badge/Live%20Console-GitHub%20Pages-10B981)](https://oxkirisaki.github.io/bellvault-stellar/)

## Live Console Preview (Stellar Testnet Protocol 30)

![BellVault Live Console — KPI Strip, CAP-0084 Sub-Vaults & Red-Team Security Lab](./docs/01-live-console.png)

*Live Stellar Testnet Protocol 30 console reading contract `CCTT3VMIX...` directly via Soroban RPC — showing ML-DSA-44 verification count, single-contract `W...` muxed sub-vaults, and live on-chain Red-Team rejects.*

![BellVault Audit Ledger & Protocol 30 Cryptographic Proof](./docs/02-audit-ledger-and-proof.png)

*Frozen sub-vault kill-switch (`#1003`), on-chain Spend Receipts ledger, single-line `BLOCKED ON-CHAIN` revert proofs, and uploaded Testnet WASM hash (`a33d6574...1374410e`).*

## Architecture & Cryptographic Boundary

```mermaid
flowchart LR
  Owner["Treasury Owner (FIPS 204 ML-DSA-44)"] -->|"125B canonical payload + 2,420B sig (bellvault.p30.v1)"| PQVerify["CAP-0087 Host Verify: env.crypto().ml_dsa_44_verify()"]
  PQVerify -->|"Create / Freeze / Update Policy / Rotate PQ Key"| Contract["Single BellVault Soroban Contract (25 KB WASM)"]
  Depositor["Treasury / Depositor"] -->|"CAP-0084 W... Muxed Contract Address"| Muxed["deposit_muxed() -> Isolated 64-bit Sub-Vaults (#1001, #1002, #1003...)"]
  Muxed --> Contract
  Agent["Autonomous AI Agent (BellVaultAgent SDK · Delegated Ed25519 ONLY)"] -->|"agent_spend(sub_id, merchant, amount)"| Guardrails["On-Chain Guardrails: Freeze? Allowlist? Per-Tx Cap? 24h Rolling Cap?"]
  Guardrails -->|"PASS: Real XLM SAC Transfer"| Merchant["Approved Merchant / Compute API"]
  Guardrails -->|"FAIL: HostError #7/#9/#10/#11"| Blocked["Reverted On-Chain (0 Funds Lost)"]
```

## What It Does
Autonomous AI agents increasingly need to pay for compute, inference APIs, and data feeds — yet handing an LLM a raw private key is an unacceptable security risk, and long-lived institutional treasuries face harvest-now-decrypt-later quantum threats.

**BellVault** solves both problems natively on **Stellar Protocol 30 ("Bell")** inside a single `25 KB` Soroban Rust smart contract (`soroban-sdk 30.0.0`):

1. **CAP-0087 Native Post-Quantum Governance (`env.crypto().ml_dsa_44_verify`)**
   - Every privileged treasury action (`create_sub_vault`, `update_policy`, `add_merchant`, `remove_merchant`, `set_sub_frozen`, `set_global_freeze`, `rotate_pq_key`, `reclaim_funds`) is signed off-chain with a **real NIST FIPS 204 `ML-DSA-44` keypair** (`1,312`-byte pubkey, `2,420`-byte signature via `@noble/post-quantum`) and verified **natively on-chain** by Stellar Protocol 30's host function.
   - Domain-separated (`context = "bellvault.p30.v1"`), network-bound (`env.ledger().network_id()`), nonce-protected (`pq_nonce`), and deadline-bounded (`expires_at`) to prevent replay and cross-network attacks.
2. **CAP-0084 Muxed Contract Sub-Accounts ("One Contract, a Million Agent Vaults")**
   - Instead of deploying a separate contract per AI agent or team, **one single `BellVault` contract** accepts **CAP-0084 `W...` Muxed Contract Addresses** in `deposit_muxed()`, extracts the 64-bit `sub_id`, and routes real **Stellar Asset Contract (XLM SAC)** tokens into isolated agent sub-vaults.
3. **Zero-Trust On-Chain AI Agent Spending Guardrails**
   - Delegated agents authenticate with their own Ed25519 key (`agent.require_auth()`) and can **only** execute `agent_spend()` if **all 5 on-chain invariants pass**:
     1. Neither Global Circuit Breaker nor Sub-Vault Kill-Switch is frozen (`VaultFrozen` / `GlobalEmergencyFreeze`).
     2. Recipient is in the on-chain Approved Merchant Allowlist (`MerchantNotApproved`).
     3. Transfer amount `<= per_tx_cap` (`PerTxCapExceeded`).
     4. Rolling 24-hour window `window_spent + amount <= daily_cap` (`DailyBudgetExceeded`).
     5. Isolated sub-vault balance `>= amount` (`InsufficientSubBalance`).
4. **Zero-Friction Live Testnet Console + Live Red-Team Attack Lab**
   - Immediately reads live on-chain state from our deployed Testnet showcase contract.
   - Includes a **1-Click Interactive Testnet Sandbox** (Friendbot-funded in browser, zero wallet extensions required) that deploys a fresh `BellVault` instance from our uploaded Testnet WASM, generates a browser FIPS 204 `ML-DSA-44` keypair, routes a real `W...` muxed deposit, executes real agent spends, rotates the PQ key live, and fires **4 real Red-Team Attacks** directly against Stellar Testnet RPC.

---

## Live Stellar Testnet Deployment (Verified Protocol 30 "Bell")

- **Live Web Console:** https://oxkirisaki.github.io/bellvault-stellar/
- **Network:** Stellar Testnet (`Test SDF Network ; September 2015`)
- **Contract ID:** `CCTT3VMIXJGIJJHPCMLFG4XOR34G77XMOUK7G4DQ3KFX4OSJNLKMHH3H`
  - Stellar Lab: https://lab.stellar.org/r/testnet/contract/CCTT3VMIXJGIJJHPCMLFG4XOR34G77XMOUK7G4DQ3KFX4OSJNLKMHH3H
- **WASM Hash:** `a33d6574ec3a7fc4e686e4b1cc20459a5d71f2c779d0a4432eb065fe1374410e` (`25,050` bytes optimized, 17 exported functions)
- **XLM Native SAC (Testnet):** `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
- **Verified Testnet Transactions (Click to inspect on Stellar Expert):**
  - Upload WASM: https://stellar.expert/explorer/testnet/tx/3fa4c36d8a9d6e5fedafe8775842a686b937b94b6fc265e68a86c8fa98e27c23
  - Deploy Contract: https://stellar.expert/explorer/testnet/tx/c6a06d210c7a4141036a8af988b17009bcdcb7d386890152f7725ce36b92f9af
  - Initialize with `ML-DSA-44` Key: https://stellar.expert/explorer/testnet/tx/ebc4525f16eec6d4215ec66c17e6247a0ab53b10c64a0a0f0be7ab02602d6af7
  - `ML-DSA-44` Create Sub-Vault `#1001`: https://stellar.expert/explorer/testnet/tx/759a0eaa2afedcbd36c0bb3d26b4afc092121da78742ce7d47fb5dff29b2ab43
  - `CAP-0084` Muxed Deposit (`15 XLM` -> `WCTT3VMIXJGI...`): https://stellar.expert/explorer/testnet/tx/34ab062aa6ebc4b4ab6bd2e211e4acecb92e6687b4918c7249390beb51740b0e
  - Delegated `agent_spend` (`3.5 XLM` to Approved Merchant): https://stellar.expert/explorer/testnet/tx/ab4b79d52f132f7f5f72ed394cb771930a2a83b85085f96db48f1bcde212bee3
  - `ML-DSA-44` Emergency Kill-Switch Freeze (`#1003`): https://stellar.expert/explorer/testnet/tx/a4390688147f215fb9e2206f1227959ff91c27daa689681c86c652b5bada0966
- **Full Verified Manifest:** [`src/data/testnet-deployment.json`](./src/data/testnet-deployment.json)

---

## How to Run

### Prerequisites
- Node.js `>= 22.12` (tested on `v24.14.1`)
- *(Optional, for rebuilding/testing the Soroban contract)* Rust stable + `wasm32v1-none` target + `stellar-cli >= 30.0.1`

### 1. Start the Live Web Console (One Command)
```bash
npm install
npm run dev
```
Open `http://localhost:5173`. No `.env` file or secret keys are required — the console connects directly to `https://soroban-testnet.stellar.org` and uses public Testnet Friendbot funding for interactive sandboxes.

### 2. Run Soroban Rust Unit & Adversarial Tests (17/17 Passing, 0 Warnings)
```bash
cd contracts/bellvault
cargo test
```
Covers every `BellVaultError` invariant (`#1`–`#16`): `ML-DSA-44` verification, `CAP-0084` `MuxedAddress` deposit routing & invalid target rejection, `PerTxCapExceeded`, `DailyBudgetExceeded` + exact `86,400s` rolling window boundary, `MerchantNotApproved` & duplicate merchant rejection, `InsufficientSubBalance` & cross-vault isolation, `InvalidAmount` across all entrypoints, `InvalidPolicy` bounds, init guards, 1-bit corrupted `ML-DSA-44` signature host trap, nonce replay trap, cross-network replay trap, old key rejection after live rotation, policy tightening, `SignatureExpired`, `VaultFrozen`, `GlobalEmergencyFreeze`, `reclaim_funds`, and `get_recent_spends` pagination (`<= 50`, descending).

### 3. Run the `BellVaultAgent` SDK & MCP Server Unit Tests (20/20 Passing)
```bash
npm run test:sdk
```
Verifies `CAP-0084` muxed StrKey encoding (including max `u64` boundary), exact decimal `xlmToStroops` parsing (zero float drift), 24-hour rolling window reset (`DAY_SECONDS = 86,400`), tightened-policy clamping (`remainingDailyXlm >= 0`), constructor validation, pre-spend policy guardrail checks, Soroban simulation revert error propagation, native `ScVal` response decoding, and the full **stdio JSON-RPC 2.0 MCP server** (including a real spawned child-process integration test).

### 4. Connect BellVault to Any AI Agent via MCP (Claude Desktop / Cursor / Antigravity)
BellVault ships a zero-extra-dependency **Model Context Protocol (MCP) stdio server** (`mcp/bellvault-mcp-server.mjs`) so autonomous agents can inspect budgets and settle approved invoices using **only** a delegated Ed25519 key (never touching owner or `ML-DSA-44` governance keys):
```bash
npm run mcp
```
Copy [`mcp/mcp-config.example.json`](./mcp/mcp-config.example.json) into your MCP host configuration. Exposed tools:
- `bellvault_get_muxed_address` — derive deterministic CAP-0084 `W...` deposit route (read-only, no secret needed)
- `bellvault_get_status` — live balance, per-tx cap, 24h rolling window reset state, remaining budget, freeze state & allowlist
- `bellvault_check_policy` — dry-run pre-flight check against every on-chain guardrail
- `bellvault_pay_merchant` — execute a real on-chain `agent_spend` (propagates Soroban `HostError` codes on violation)

### 5. Run the Autonomous AI Agent SDK Demo Live on Stellar Testnet
```bash
npm run demo:agent
```
Demonstrates `BellVaultAgent` (`sdk/bellvault-agent.mjs`): deploys a fresh Protocol 30 vault, funds Agent `#2048` via CAP-0084 `W...` muxed deposit, settles a legitimate API payment, and proves both a simulated **prompt-injection exfiltration (`Error #11`)** and **runaway loop over-cap spend (`Error #9`)** revert on-chain.

### 6. Build & Deploy Your Own Instance on Testnet
```bash
cd contracts/bellvault
stellar contract build
stellar keys generate deployer --network testnet --fund
stellar contract deploy --wasm target/wasm32v1-none/release/bellvault.wasm --source-account deployer --network testnet
```
Then run the live end-to-end verification script against your new contract ID:
```bash
BELLVAULT_CONTRACT_ID=<YOUR_CONTRACT_ID> npm run verify:testnet
```

---

## Project Structure
```text
contracts/bellvault/
  src/
    lib.rs        # 17 exported Soroban Protocol 30 entrypoints
    pq.rs         # CAP-0087 ML-DSA-44 canonical 125-byte payload + host verification
    types.rs      # VaultConfig, SubVault, SpendReceipt, DataKey storage structs
    errors.rs     # Typed BellVaultError enum (#1–#16)
    events.rs     # Protocol 30 #[contractevent] definitions (0 deprecation warnings)
    test.rs       # 17 happy-path & adversarial FIPS 204 unit tests
mcp/
  bellvault-mcp-server.mjs     # Zero-dep stdio JSON-RPC 2.0 MCP server (4 tools)
  mcp-config.example.json      # Drop-in config for Claude Desktop / Cursor / Antigravity
sdk/
  bellvault-agent.mjs  # Drop-in zero-trust AI agent SDK (delegated Ed25519 only)
tests/
  bellvault-agent.test.mjs  # 15 SDK unit tests (node --test)
  bellvault-mcp.test.mjs    # 5 MCP protocol & spawned stdio integration tests
scripts/
  verify-testnet.mjs   # Full live Testnet deployment verifier & 4-attack red-team suite
src/
  lib/bellvault.ts     # Typed @stellar/stellar-sdk 17.4.0 + @noble/post-quantum client
  App.tsx              # Institutional Treasury & Post-Quantum Policy Console
  data/testnet-deployment.json  # Public verified Testnet deployment & TX proof manifest
SECURITY.md            # Threat model, BV1 payload table, error matrix & honest findings
```

## Security Policy & Threat Model
See [`SECURITY.md`](./SECURITY.md) for the complete trust boundary, `BV1\0` 125-byte canonical payload specification, all 16 `BellVaultError` invariants mapped to unit tests, and **honest internal audit findings** (`BV-F01`–`BV-F04`), including the `BV2\0` roadmap upgrade binding `env.current_contract_address()`.

## Honest Scope & Disclosures
- Deployed and verified on **Stellar Testnet Protocol 30** using the native Testnet XLM Stellar Asset Contract (`CDLZFC3S...`).
- Unaudited hackathon smart contract — intended for Testnet demonstration and security review prior to any Mainnet treasury custody.
- All cryptographic keys, `ML-DSA-44` signatures, `W...` Muxed Contract Addresses, Soroban contract state, XLM transfers, and red-team reverts are **100% real and live on Stellar Testnet** (zero mocked transactions).

## License
MIT
