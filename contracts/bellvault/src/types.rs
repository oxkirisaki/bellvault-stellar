use soroban_sdk::{contracttype, Address, BytesN, String, Vec};

pub const DAY_SECONDS: u64 = 86_400;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Config,
    SubVault(u64),
    SubVaultIds,
    SpendReceipt(u64),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultConfig {
    pub owner: Address,
    pub token: Address,
    pub pq_pubkey: BytesN<1312>,
    pub pq_nonce: u64,
    pub global_frozen: bool,
    pub total_sub_vaults: u32,
    pub total_spends: u64,
    pub total_volume: i128,
    pub pq_verifications: u64,
    pub muxed_deposits: u64,
    pub created_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubVault {
    pub sub_id: u64,
    pub label: String,
    pub agent: Address,
    pub balance: i128,
    pub per_tx_cap: i128,
    pub daily_cap: i128,
    pub window_start: u64,
    pub window_spent: i128,
    pub frozen: bool,
    pub merchants: Vec<Address>,
    pub spend_count: u64,
    pub total_spent: i128,
    pub last_spend_ts: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendReceipt {
    pub seq: u64,
    pub sub_id: u64,
    pub agent: Address,
    pub merchant: Address,
    pub amount: i128,
    pub memo: String,
    pub ledger_ts: u64,
    pub ledger_seq: u32,
}
