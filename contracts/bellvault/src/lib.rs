#![no_std]

pub mod errors;
pub mod events;
pub mod pq;
pub mod types;

use soroban_sdk::{
    contract, contractimpl, token, Address, Bytes, BytesN, Env, MuxedAddress, String, Vec,
};

use crate::errors::BellVaultError;
use crate::events::{
    AgentSpendExecuted, FundsReclaimed, GlobalFreezeChanged, MerchantAdded, MerchantRemoved,
    MuxedDepositReceived, PolicyUpdated, PqKeyRotated, SubDepositReceived, SubVaultCreated,
    SubVaultFreezeChanged, VaultInitialized,
};
use crate::pq::{
    build_canonical_payload, hash_address, hash_pq_pubkey, verify_owner_pq_sig, zero_digest,
    ACTION_ADD_MERCHANT, ACTION_CREATE_SUB, ACTION_GLOBAL_FREEZE, ACTION_RECLAIM_FUNDS,
    ACTION_REMOVE_MERCHANT, ACTION_ROTATE_PQ_KEY, ACTION_SET_FROZEN, ACTION_UPDATE_POLICY,
};
use crate::types::{DataKey, SpendReceipt, SubVault, VaultConfig, DAY_SECONDS};

#[contract]
pub struct BellVaultContract;

#[contractimpl]
impl BellVaultContract {
    /// Initializes the BellVault treasury anchored to an owner's FIPS 204 ML-DSA-44
    /// post-quantum public key (1,312 bytes) and a Stellar Asset Contract token (e.g. XLM SAC).
    pub fn initialize(
        env: Env,
        owner: Address,
        token: Address,
        pq_pubkey: BytesN<1312>,
    ) -> Result<VaultConfig, BellVaultError> {
        if env.storage().instance().has(&DataKey::Config) {
            return Err(BellVaultError::AlreadyInitialized);
        }
        owner.require_auth();

        let cfg = VaultConfig {
            owner: owner.clone(),
            token,
            pq_pubkey,
            pq_nonce: 0,
            global_frozen: false,
            total_sub_vaults: 0,
            total_spends: 0,
            total_volume: 0,
            pq_verifications: 0,
            muxed_deposits: 0,
            created_at: env.ledger().timestamp(),
        };

        env.storage().instance().set(&DataKey::Config, &cfg);
        let ids: Vec<u64> = Vec::new(&env);
        env.storage().instance().set(&DataKey::SubVaultIds, &ids);

        VaultInitialized {
            owner,
            created_at: cfg.created_at,
        }
        .publish(&env);
        Ok(cfg)
    }

    /// Creates an isolated AI Agent sub-vault identified by a 64-bit muxed `sub_id`,
    /// authorized via a Protocol 30 ML-DSA-44 post-quantum signature.
    pub fn create_sub_vault(
        env: Env,
        sub_id: u64,
        label: String,
        agent: Address,
        per_tx_cap: i128,
        daily_cap: i128,
        initial_merchants: Vec<Address>,
        expires_at: u64,
        pq_sig: BytesN<2420>,
    ) -> Result<SubVault, BellVaultError> {
        if per_tx_cap <= 0 || daily_cap <= 0 || per_tx_cap > daily_cap {
            return Err(BellVaultError::InvalidPolicy);
        }
        if env.storage().persistent().has(&DataKey::SubVault(sub_id)) {
            return Err(BellVaultError::SubVaultAlreadyExists);
        }

        let mut cfg = Self::load_config(&env)?;
        let digest = hash_address(&env, &agent);
        verify_owner_pq_sig(
            &env,
            &cfg.pq_pubkey,
            ACTION_CREATE_SUB,
            sub_id,
            per_tx_cap,
            daily_cap,
            cfg.pq_nonce,
            expires_at,
            &digest,
            &pq_sig,
        )?;

        cfg.pq_nonce = cfg.pq_nonce.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.pq_verifications = cfg.pq_verifications.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.total_sub_vaults = cfg.total_sub_vaults.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;

        let sub = SubVault {
            sub_id,
            label,
            agent: agent.clone(),
            balance: 0,
            per_tx_cap,
            daily_cap,
            window_start: env.ledger().timestamp(),
            window_spent: 0,
            frozen: false,
            merchants: initial_merchants,
            spend_count: 0,
            total_spent: 0,
            last_spend_ts: 0,
        };

        env.storage().persistent().set(&DataKey::SubVault(sub_id), &sub);
        let mut ids: Vec<u64> = env
            .storage()
            .instance()
            .get(&DataKey::SubVaultIds)
            .unwrap_or_else(|| Vec::new(&env));
        ids.push_back(sub_id);
        env.storage().instance().set(&DataKey::SubVaultIds, &ids);
        env.storage().instance().set(&DataKey::Config, &cfg);

        SubVaultCreated {
            sub_id,
            agent,
            per_tx_cap,
            daily_cap,
        }
        .publish(&env);
        Ok(sub)
    }

    /// CAP-0084 Native Muxed Contract Deposit Routing ("One contract, a million agent vaults").
    /// Accepts a MuxedAddress (`W...` muxed contract address), verifies the underlying contract
    /// address equals this BellVault contract, extracts the 64-bit `sub_id`, and transfers real
    /// SAC tokens (e.g. XLM) into that isolated sub-vault.
    pub fn deposit_muxed(
        env: Env,
        from: Address,
        to_muxed: MuxedAddress,
        amount: i128,
    ) -> Result<SubVault, BellVaultError> {
        if amount <= 0 {
            return Err(BellVaultError::InvalidAmount);
        }
        if to_muxed.address() != env.current_contract_address() {
            return Err(BellVaultError::InvalidMuxedTarget);
        }
        let sub_id = to_muxed.id().ok_or(BellVaultError::InvalidMuxedTarget)?;

        from.require_auth();
        let mut cfg = Self::load_config(&env)?;
        let mut sub = Self::load_sub_vault(&env, sub_id)?;

        let client = token::Client::new(&env, &cfg.token);
        client.transfer(&from, &env.current_contract_address(), &amount);

        sub.balance = sub.balance.checked_add(amount).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.muxed_deposits = cfg.muxed_deposits.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;

        env.storage().persistent().set(&DataKey::SubVault(sub_id), &sub);
        env.storage().instance().set(&DataKey::Config, &cfg);

        MuxedDepositReceived {
            sub_id,
            from,
            amount,
        }
        .publish(&env);
        Ok(sub)
    }

    /// Direct convenience deposit into an existing sub-vault `sub_id` (transfers real SAC tokens).
    pub fn deposit(
        env: Env,
        from: Address,
        sub_id: u64,
        amount: i128,
    ) -> Result<SubVault, BellVaultError> {
        if amount <= 0 {
            return Err(BellVaultError::InvalidAmount);
        }
        from.require_auth();
        let cfg = Self::load_config(&env)?;
        let mut sub = Self::load_sub_vault(&env, sub_id)?;

        let client = token::Client::new(&env, &cfg.token);
        client.transfer(&from, &env.current_contract_address(), &amount);

        sub.balance = sub.balance.checked_add(amount).ok_or(BellVaultError::ArithmeticOverflow)?;
        env.storage().persistent().set(&DataKey::SubVault(sub_id), &sub);

        SubDepositReceived {
            sub_id,
            from,
            amount,
        }
        .publish(&env);
        Ok(sub)
    }

    /// Delegated AI Agent spend with strict on-chain enforcement:
    /// 1. Agent Ed25519 signature (`agent.require_auth()`)
    /// 2. Neither global emergency freeze nor sub-vault kill-switch is active
    /// 3. Recipient `merchant` is in the sub-vault's on-chain allowlist
    /// 4. `amount <= per_tx_cap`
    /// 5. Rolling 24h window `window_spent + amount <= daily_cap`
    /// 6. Isolated `sub.balance >= amount`
    /// Transfers real SAC tokens straight from BellVault to `merchant` and records a SpendReceipt.
    pub fn agent_spend(
        env: Env,
        sub_id: u64,
        merchant: Address,
        amount: i128,
        memo: String,
    ) -> Result<SpendReceipt, BellVaultError> {
        if amount <= 0 {
            return Err(BellVaultError::InvalidAmount);
        }

        let mut cfg = Self::load_config(&env)?;
        if cfg.global_frozen {
            return Err(BellVaultError::GlobalEmergencyFreeze);
        }

        let mut sub = Self::load_sub_vault(&env, sub_id)?;
        sub.agent.require_auth();

        if sub.frozen {
            return Err(BellVaultError::VaultFrozen);
        }

        // Verify merchant allowlist
        let mut approved = false;
        for m in sub.merchants.iter() {
            if m == merchant {
                approved = true;
                break;
            }
        }
        if !approved {
            return Err(BellVaultError::MerchantNotApproved);
        }

        if amount > sub.per_tx_cap {
            return Err(BellVaultError::PerTxCapExceeded);
        }

        let now = env.ledger().timestamp();
        if now >= sub.window_start.saturating_add(DAY_SECONDS) {
            sub.window_start = now;
            sub.window_spent = 0;
        }
        let next_window_spent = sub
            .window_spent
            .checked_add(amount)
            .ok_or(BellVaultError::ArithmeticOverflow)?;
        if next_window_spent > sub.daily_cap {
            return Err(BellVaultError::DailyBudgetExceeded);
        }

        if sub.balance < amount {
            return Err(BellVaultError::InsufficientSubBalance);
        }

        // Execute real on-chain SAC transfer to approved merchant
        let client = token::Client::new(&env, &cfg.token);
        client.transfer(&env.current_contract_address(), &merchant, &amount);

        sub.balance = sub.balance.checked_sub(amount).ok_or(BellVaultError::ArithmeticOverflow)?;
        sub.window_spent = next_window_spent;
        sub.spend_count = sub.spend_count.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        sub.total_spent = sub.total_spent.checked_add(amount).ok_or(BellVaultError::ArithmeticOverflow)?;
        sub.last_spend_ts = now;

        cfg.total_spends = cfg.total_spends.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.total_volume = cfg.total_volume.checked_add(amount).ok_or(BellVaultError::ArithmeticOverflow)?;

        let receipt = SpendReceipt {
            seq: cfg.total_spends,
            sub_id,
            agent: sub.agent.clone(),
            merchant: merchant.clone(),
            amount,
            memo,
            ledger_ts: now,
            ledger_seq: env.ledger().sequence(),
        };

        env.storage().persistent().set(&DataKey::SubVault(sub_id), &sub);
        env.storage()
            .persistent()
            .set(&DataKey::SpendReceipt(receipt.seq), &receipt);
        env.storage().instance().set(&DataKey::Config, &cfg);

        AgentSpendExecuted {
            sub_id,
            merchant,
            amount,
            seq: receipt.seq,
        }
        .publish(&env);
        Ok(receipt)
    }

    /// Post-Quantum ML-DSA-44 signed per-agent instant kill-switch / unfreeze.
    pub fn set_sub_frozen(
        env: Env,
        sub_id: u64,
        frozen: bool,
        expires_at: u64,
        pq_sig: BytesN<2420>,
    ) -> Result<SubVault, BellVaultError> {
        let mut cfg = Self::load_config(&env)?;
        let mut sub = Self::load_sub_vault(&env, sub_id)?;
        let digest = zero_digest(&env);
        verify_owner_pq_sig(
            &env,
            &cfg.pq_pubkey,
            ACTION_SET_FROZEN,
            sub_id,
            if frozen { 1 } else { 0 },
            0,
            cfg.pq_nonce,
            expires_at,
            &digest,
            &pq_sig,
        )?;

        cfg.pq_nonce = cfg.pq_nonce.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.pq_verifications = cfg.pq_verifications.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        sub.frozen = frozen;

        env.storage().persistent().set(&DataKey::SubVault(sub_id), &sub);
        env.storage().instance().set(&DataKey::Config, &cfg);

        SubVaultFreezeChanged { sub_id, frozen }.publish(&env);
        Ok(sub)
    }

    /// Post-Quantum ML-DSA-44 signed global emergency circuit breaker.
    pub fn set_global_freeze(
        env: Env,
        frozen: bool,
        expires_at: u64,
        pq_sig: BytesN<2420>,
    ) -> Result<VaultConfig, BellVaultError> {
        let mut cfg = Self::load_config(&env)?;
        let digest = zero_digest(&env);
        verify_owner_pq_sig(
            &env,
            &cfg.pq_pubkey,
            ACTION_GLOBAL_FREEZE,
            0,
            if frozen { 1 } else { 0 },
            0,
            cfg.pq_nonce,
            expires_at,
            &digest,
            &pq_sig,
        )?;

        cfg.pq_nonce = cfg.pq_nonce.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.pq_verifications = cfg.pq_verifications.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.global_frozen = frozen;
        env.storage().instance().set(&DataKey::Config, &cfg);

        GlobalFreezeChanged { frozen }.publish(&env);
        Ok(cfg)
    }

    /// Post-Quantum ML-DSA-44 signed policy update (per_tx_cap & daily_cap).
    pub fn update_policy(
        env: Env,
        sub_id: u64,
        per_tx_cap: i128,
        daily_cap: i128,
        expires_at: u64,
        pq_sig: BytesN<2420>,
    ) -> Result<SubVault, BellVaultError> {
        if per_tx_cap <= 0 || daily_cap <= 0 || per_tx_cap > daily_cap {
            return Err(BellVaultError::InvalidPolicy);
        }
        let mut cfg = Self::load_config(&env)?;
        let mut sub = Self::load_sub_vault(&env, sub_id)?;
        let digest = zero_digest(&env);
        verify_owner_pq_sig(
            &env,
            &cfg.pq_pubkey,
            ACTION_UPDATE_POLICY,
            sub_id,
            per_tx_cap,
            daily_cap,
            cfg.pq_nonce,
            expires_at,
            &digest,
            &pq_sig,
        )?;

        cfg.pq_nonce = cfg.pq_nonce.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.pq_verifications = cfg.pq_verifications.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        sub.per_tx_cap = per_tx_cap;
        sub.daily_cap = daily_cap;

        env.storage().persistent().set(&DataKey::SubVault(sub_id), &sub);
        env.storage().instance().set(&DataKey::Config, &cfg);

        PolicyUpdated {
            sub_id,
            per_tx_cap,
            daily_cap,
        }
        .publish(&env);
        Ok(sub)
    }

    /// Post-Quantum ML-DSA-44 signed merchant allowlist addition.
    pub fn add_merchant(
        env: Env,
        sub_id: u64,
        merchant: Address,
        expires_at: u64,
        pq_sig: BytesN<2420>,
    ) -> Result<SubVault, BellVaultError> {
        let mut cfg = Self::load_config(&env)?;
        let mut sub = Self::load_sub_vault(&env, sub_id)?;
        for m in sub.merchants.iter() {
            if m == merchant {
                return Err(BellVaultError::MerchantAlreadyApproved);
            }
        }
        let digest = hash_address(&env, &merchant);
        verify_owner_pq_sig(
            &env,
            &cfg.pq_pubkey,
            ACTION_ADD_MERCHANT,
            sub_id,
            0,
            0,
            cfg.pq_nonce,
            expires_at,
            &digest,
            &pq_sig,
        )?;

        cfg.pq_nonce = cfg.pq_nonce.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.pq_verifications = cfg.pq_verifications.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        sub.merchants.push_back(merchant.clone());

        env.storage().persistent().set(&DataKey::SubVault(sub_id), &sub);
        env.storage().instance().set(&DataKey::Config, &cfg);

        MerchantAdded { sub_id, merchant }.publish(&env);
        Ok(sub)
    }

    /// Post-Quantum ML-DSA-44 signed merchant revocation.
    pub fn remove_merchant(
        env: Env,
        sub_id: u64,
        merchant: Address,
        expires_at: u64,
        pq_sig: BytesN<2420>,
    ) -> Result<SubVault, BellVaultError> {
        let mut cfg = Self::load_config(&env)?;
        let mut sub = Self::load_sub_vault(&env, sub_id)?;
        let digest = hash_address(&env, &merchant);
        verify_owner_pq_sig(
            &env,
            &cfg.pq_pubkey,
            ACTION_REMOVE_MERCHANT,
            sub_id,
            0,
            0,
            cfg.pq_nonce,
            expires_at,
            &digest,
            &pq_sig,
        )?;

        let mut next: Vec<Address> = Vec::new(&env);
        let mut removed = false;
        for m in sub.merchants.iter() {
            if m != merchant {
                next.push_back(m);
            } else {
                removed = true;
            }
        }
        sub.merchants = next;
        cfg.pq_nonce = cfg.pq_nonce.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.pq_verifications = cfg.pq_verifications.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;

        env.storage().persistent().set(&DataKey::SubVault(sub_id), &sub);
        env.storage().instance().set(&DataKey::Config, &cfg);

        if removed {
            MerchantRemoved { sub_id, merchant }.publish(&env);
        }
        Ok(sub)
    }

    /// Post-Quantum ML-DSA-44 signed live key rotation (old key signs hash of new 1,312-byte PQ key).
    pub fn rotate_pq_key(
        env: Env,
        new_pq_pubkey: BytesN<1312>,
        expires_at: u64,
        pq_sig: BytesN<2420>,
    ) -> Result<VaultConfig, BellVaultError> {
        let mut cfg = Self::load_config(&env)?;
        let digest = hash_pq_pubkey(&env, &new_pq_pubkey);
        verify_owner_pq_sig(
            &env,
            &cfg.pq_pubkey,
            ACTION_ROTATE_PQ_KEY,
            0,
            0,
            0,
            cfg.pq_nonce,
            expires_at,
            &digest,
            &pq_sig,
        )?;

        cfg.pq_pubkey = new_pq_pubkey;
        cfg.pq_nonce = cfg.pq_nonce.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.pq_verifications = cfg.pq_verifications.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        env.storage().instance().set(&DataKey::Config, &cfg);

        PqKeyRotated {
            new_nonce: cfg.pq_nonce,
        }
        .publish(&env);
        Ok(cfg)
    }

    /// Post-Quantum ML-DSA-44 signed treasury reclaim from an isolated sub-vault.
    pub fn reclaim_funds(
        env: Env,
        sub_id: u64,
        recipient: Address,
        amount: i128,
        expires_at: u64,
        pq_sig: BytesN<2420>,
    ) -> Result<SubVault, BellVaultError> {
        if amount <= 0 {
            return Err(BellVaultError::InvalidAmount);
        }
        let mut cfg = Self::load_config(&env)?;
        let mut sub = Self::load_sub_vault(&env, sub_id)?;
        if sub.balance < amount {
            return Err(BellVaultError::InsufficientSubBalance);
        }
        let digest = hash_address(&env, &recipient);
        verify_owner_pq_sig(
            &env,
            &cfg.pq_pubkey,
            ACTION_RECLAIM_FUNDS,
            sub_id,
            amount,
            0,
            cfg.pq_nonce,
            expires_at,
            &digest,
            &pq_sig,
        )?;

        let client = token::Client::new(&env, &cfg.token);
        client.transfer(&env.current_contract_address(), &recipient, &amount);

        sub.balance = sub.balance.checked_sub(amount).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.pq_nonce = cfg.pq_nonce.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;
        cfg.pq_verifications = cfg.pq_verifications.checked_add(1).ok_or(BellVaultError::ArithmeticOverflow)?;

        env.storage().persistent().set(&DataKey::SubVault(sub_id), &sub);
        env.storage().instance().set(&DataKey::Config, &cfg);

        FundsReclaimed {
            sub_id,
            recipient,
            amount,
        }
        .publish(&env);
        Ok(sub)
    }

    // --- Read-Only View Methods ---

    pub fn get_config(env: Env) -> Result<VaultConfig, BellVaultError> {
        Self::load_config(&env)
    }

    pub fn get_sub_vault(env: Env, sub_id: u64) -> Result<SubVault, BellVaultError> {
        Self::load_sub_vault(&env, sub_id)
    }

    pub fn list_sub_vaults(env: Env) -> Vec<SubVault> {
        let ids: Vec<u64> = env
            .storage()
            .instance()
            .get(&DataKey::SubVaultIds)
            .unwrap_or_else(|| Vec::new(&env));
        let mut out: Vec<SubVault> = Vec::new(&env);
        for id in ids.iter() {
            if let Some(sub) = env.storage().persistent().get(&DataKey::SubVault(id)) {
                out.push_back(sub);
            }
        }
        out
    }

    pub fn get_recent_spends(env: Env, limit: u32) -> Vec<SpendReceipt> {
        let mut out: Vec<SpendReceipt> = Vec::new(&env);
        let cfg = match env.storage().instance().get::<DataKey, VaultConfig>(&DataKey::Config) {
            Some(c) => c,
            None => return out,
        };
        let cap = if limit > 50 { 50 } else { limit } as u64;
        let total = cfg.total_spends;
        let start = if total > cap { total - cap + 1 } else { 1 };
        let mut seq = total;
        while seq >= start && seq > 0 {
            if let Some(r) = env
                .storage()
                .persistent()
                .get::<DataKey, SpendReceipt>(&DataKey::SpendReceipt(seq))
            {
                out.push_back(r);
            }
            if seq == 1 {
                break;
            }
            seq -= 1;
        }
        out
    }

    /// Helper view returning the exact 157-byte canonical BV2\0 payload for off-chain PQ signers.
    pub fn preview_pq_payload(
        env: Env,
        action_code: u32,
        sub_id: u64,
        val_a: i128,
        val_b: i128,
        nonce: u64,
        expires_at: u64,
        extra_digest: BytesN<32>,
    ) -> Bytes {
        build_canonical_payload(
            &env,
            action_code as u8,
            sub_id,
            val_a,
            val_b,
            nonce,
            expires_at,
            &extra_digest,
        )
    }

    fn load_config(env: &Env) -> Result<VaultConfig, BellVaultError> {
        env.storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(BellVaultError::NotInitialized)
    }

    fn load_sub_vault(env: &Env, sub_id: u64) -> Result<SubVault, BellVaultError> {
        env.storage()
            .persistent()
            .get(&DataKey::SubVault(sub_id))
            .ok_or(BellVaultError::SubVaultNotFound)
    }
}

#[cfg(test)]
mod test;
