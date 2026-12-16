use soroban_sdk::{contractevent, Address};

#[contractevent(topics = ["bellvault", "init"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultInitialized {
    pub owner: Address,
    pub created_at: u64,
}

#[contractevent(topics = ["bellvault", "sub_new"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubVaultCreated {
    #[topic]
    pub sub_id: u64,
    pub agent: Address,
    pub per_tx_cap: i128,
    pub daily_cap: i128,
}

#[contractevent(topics = ["bellvault", "mux_dep"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MuxedDepositReceived {
    #[topic]
    pub sub_id: u64,
    pub from: Address,
    pub amount: i128,
}

#[contractevent(topics = ["bellvault", "sub_dep"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubDepositReceived {
    #[topic]
    pub sub_id: u64,
    pub from: Address,
    pub amount: i128,
}

#[contractevent(topics = ["bellvault", "ag_spend"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentSpendExecuted {
    #[topic]
    pub sub_id: u64,
    pub merchant: Address,
    pub amount: i128,
    pub seq: u64,
}

#[contractevent(topics = ["bellvault", "sub_frz"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubVaultFreezeChanged {
    #[topic]
    pub sub_id: u64,
    pub frozen: bool,
}

#[contractevent(topics = ["bellvault", "glb_frz"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GlobalFreezeChanged {
    pub frozen: bool,
}

#[contractevent(topics = ["bellvault", "pol_upd"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyUpdated {
    #[topic]
    pub sub_id: u64,
    pub per_tx_cap: i128,
    pub daily_cap: i128,
}

#[contractevent(topics = ["bellvault", "mrc_add"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerchantAdded {
    #[topic]
    pub sub_id: u64,
    pub merchant: Address,
}

#[contractevent(topics = ["bellvault", "mrc_rem"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerchantRemoved {
    #[topic]
    pub sub_id: u64,
    pub merchant: Address,
}

#[contractevent(topics = ["bellvault", "pq_rot"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqKeyRotated {
    pub new_nonce: u64,
}

#[contractevent(topics = ["bellvault", "reclaim"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FundsReclaimed {
    #[topic]
    pub sub_id: u64,
    pub recipient: Address,
    pub amount: i128,
}
