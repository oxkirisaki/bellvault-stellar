# AGENTS.md — BellVault Run & Verification Guide

This file provides deterministic setup, build, test, and verification commands for automated judges and developer agents evaluating **BellVault** (`Stellar Hacks: Full Orbit`).

## Quick Start (Web Console)
```bash
npm install
npm run dev
```
- **Default URL:** `http://localhost:5173`
- **Environment Variables Required:** None (connects directly to `https://soroban-testnet.stellar.org` and `https://friendbot.stellar.org`; zero private keys or secrets required).
- **Production Build Check:** `npm run build`
- **Autonomous AI Agent SDK Live Testnet Demo:** `npm run demo:agent`

## Soroban Rust Contract Tests & Build (Protocol 30)
Requires Rust `>= 1.84` with target `wasm32v1-none` and `stellar-cli >= 30.0.1`:
```bash
cargo test --manifest-path contracts/bellvault/Cargo.toml
stellar contract build --manifest-path contracts/bellvault/Cargo.toml
```

## Live Testnet Verification
- **Live Deployed Contract ID:** `CCTT3VMIXJGIJJHPCMLFG4XOR34G77XMOUK7G4DQ3KFX4OSJNLKMHH3H`
- **WASM Hash:** `a33d6574ec3a7fc4e686e4b1cc20459a5d71f2c779d0a4432eb065fe1374410e`
- **XLM Native SAC (Testnet):** `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`

To deploy a fresh BellVault instance and execute the full live Protocol 30 E2E + 4 Red-Team attack verification suite against Stellar Testnet:
```bash
stellar contract deploy --wasm contracts/bellvault/target/wasm32v1-none/release/bellvault.wasm --source-account <testnet-alias> --network testnet
BELLVAULT_CONTRACT_ID=<NEW_CONTRACT_ID> npm run verify:testnet
```
