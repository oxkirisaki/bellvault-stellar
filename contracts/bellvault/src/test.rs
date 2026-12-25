#![cfg(test)]

use super::*;
use ml_dsa::{Keypair, MlDsa44, SigningKey};
use soroban_sdk::{
    testutils::{Address as _, Ledger as _, MuxedAddress as _},
    token::{Client as TokenClient, StellarAssetClient},
    Address, Bytes, BytesN, Env, MuxedAddress, String, Vec,
};

fn make_pq_keypair(seed_byte: u8) -> (SigningKey<MlDsa44>, [u8; 1312]) {
    let seed = [seed_byte; 32].into();
    let sk = SigningKey::<MlDsa44>::from_seed(&seed);
    let vk_bytes = sk.verifying_key().encode();
    let mut pk = [0u8; 1312];
    pk.copy_from_slice(vk_bytes.as_slice());
    (sk, pk)
}

fn sign_pq(sk: &SigningKey<MlDsa44>, payload: &Bytes) -> [u8; 2420] {
    let mut msg = [0u8; 157];
    payload.copy_into_slice(&mut msg);
    let sig = sk
        .expanded_key()
        .sign_deterministic(&msg, crate::pq::PQ_CONTEXT)
        .expect("deterministic ML-DSA-44 signing");
    let sig_enc = sig.encode();
    let mut out = [0u8; 2420];
    out.copy_from_slice(sig_enc.as_slice());
    out
}

fn setup_env() -> (
    Env,
    BellVaultContractClient<'static>,
    Address,
    Address,
    Address,
    TokenClient<'static>,
    StellarAssetClient<'static>,
    SigningKey<MlDsa44>,
) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| {
        li.timestamp = 1_797_000_000;
        li.sequence_number = 500_000;
    });

    let token_admin = Address::generate(&env);
    let token_contract = env.register_stellar_asset_contract_v2(token_admin);
    let token_id = token_contract.address();
    let token_client = TokenClient::new(&env, &token_id);
    let token_sac = StellarAssetClient::new(&env, &token_id);

    let contract_id = env.register(BellVaultContract, ());
    let client = BellVaultContractClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let (sk, pk) = make_pq_keypair(0x42);

    client.initialize(&owner, &token_id, &BytesN::from_array(&env, &pk));
    token_sac.mint(&owner, &1_000_000_000); // 100 XLM in stroops

    (env, client, contract_id, owner, token_id, token_client, token_sac, sk)
}

#[test]
fn test_full_protocol30_lifecycle_pq_muxed_and_agent_spend() {
    let (env, client, contract_id, owner, _token_id, token_client, _sac, sk) = setup_env();
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let expires_at = env.ledger().timestamp() + 300;

    let digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &agent));
    let payload = client.preview_pq_payload(
        &(ACTION_CREATE_SUB as u32),
        &1001,
        &50_000_000,  // 5 XLM per-tx cap
        &200_000_000, // 20 XLM daily cap
        &0,
        &expires_at,
        &digest,
    );
    let sig = BytesN::from_array(&env, &sign_pq(&sk, &payload));

    let mut merchants = Vec::new(&env);
    merchants.push_back(merchant.clone());

    let sub = client.create_sub_vault(
        &1001,
        &String::from_str(&env, "Research Agent #1001"),
        &agent,
        &50_000_000,
        &200_000_000,
        &merchants,
        &expires_at,
        &sig,
    );
    assert_eq!(sub.sub_id, 1001);
    assert_eq!(sub.balance, 0);

    // Deposit real tokens via CAP-0084 MuxedAddress (W... muxed contract address!)
    let muxed = MuxedAddress::new(contract_id.clone(), 1001u64);
    let funded = client.deposit_muxed(&owner, &muxed, &300_000_000);
    assert_eq!(funded.balance, 300_000_000);

    // Agent pays approved merchant within caps
    let receipt = client.agent_spend(
        &1001,
        &merchant,
        &35_000_000,
        &String::from_str(&env, "Compute inference batch #1"),
    );
    assert_eq!(receipt.seq, 1);
    assert_eq!(receipt.amount, 35_000_000);
    assert_eq!(token_client.balance(&merchant), 35_000_000);

    let sub_after = client.get_sub_vault(&1001);
    assert_eq!(sub_after.balance, 265_000_000);
    assert_eq!(sub_after.window_spent, 35_000_000);

    let cfg = client.get_config();
    assert_eq!(cfg.pq_verifications, 1);
    assert_eq!(cfg.muxed_deposits, 1);
    assert_eq!(cfg.total_spends, 1);
}

#[test]
fn test_red_team_rogue_merchant_and_caps_rejected() {
    let (env, client, contract_id, owner, _token_id, _tc, _sac, sk) = setup_env();
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let attacker = Address::generate(&env);
    let expires_at = env.ledger().timestamp() + 300;

    let digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &agent));
    let payload = client.preview_pq_payload(
        &(ACTION_CREATE_SUB as u32),
        &2002,
        &50_000_000,
        &80_000_000,
        &0,
        &expires_at,
        &digest,
    );
    let sig = BytesN::from_array(&env, &sign_pq(&sk, &payload));
    let mut merchants = Vec::new(&env);
    merchants.push_back(merchant.clone());

    client.create_sub_vault(
        &2002,
        &String::from_str(&env, "SRE Bot #2002"),
        &agent,
        &50_000_000,
        &80_000_000,
        &merchants,
        &expires_at,
        &sig,
    );
    client.deposit(&owner, &2002, &200_000_000);

    // 1. Rogue unapproved merchant MUST fail with MerchantNotApproved
    let rogue_res = client.try_agent_spend(
        &2002,
        &attacker,
        &10_000_000,
        &String::from_str(&env, "Exfiltrate funds"),
    );
    assert_eq!(rogue_res, Err(Ok(BellVaultError::MerchantNotApproved)));

    // 2. Over per-tx cap MUST fail with PerTxCapExceeded
    let cap_res = client.try_agent_spend(
        &2002,
        &merchant,
        &60_000_000,
        &String::from_str(&env, "Over per-tx cap"),
    );
    assert_eq!(cap_res, Err(Ok(BellVaultError::PerTxCapExceeded)));

    // 3. First valid spend 50M succeeds, second spend 40M exceeds 80M daily budget
    client.agent_spend(&2002, &merchant, &50_000_000, &String::from_str(&env, "OK #1"));
    let daily_res = client.try_agent_spend(
        &2002,
        &merchant,
        &40_000_000,
        &String::from_str(&env, "Over daily cap"),
    );
    assert_eq!(daily_res, Err(Ok(BellVaultError::DailyBudgetExceeded)));

    // 4. Advance ledger 24h -> rolling window resets -> spend succeeds!
    env.ledger().with_mut(|li| li.timestamp += DAY_SECONDS + 1);
    let reset_ok = client.agent_spend(&2002, &merchant, &40_000_000, &String::from_str(&env, "Next day OK"));
    assert_eq!(reset_ok.amount, 40_000_000);
}

#[test]
#[should_panic]
fn test_red_team_corrupted_ml_dsa_44_signature_panics_host() {
    let (env, client, contract_id, _owner, _token_id, _tc, _sac, sk) = setup_env();
    let agent = Address::generate(&env);
    let expires_at = env.ledger().timestamp() + 300;
    let digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &agent));
    let payload = client.preview_pq_payload(
        &(ACTION_CREATE_SUB as u32),
        &3003,
        &50_000_000,
        &100_000_000,
        &0,
        &expires_at,
        &digest,
    );
    let mut bad_sig = sign_pq(&sk, &payload);
    bad_sig[17] ^= 0x01; // Flip 1 single bit in the 2,420-byte ML-DSA-44 signature!

    client.create_sub_vault(
        &3003,
        &String::from_str(&env, "Forged Vault"),
        &agent,
        &50_000_000,
        &100_000_000,
        &Vec::new(&env),
        &expires_at,
        &BytesN::from_array(&env, &bad_sig),
    );
}

#[test]
fn test_pq_kill_switch_key_rotation_and_reclaim() {
    let (env, client, contract_id, owner, _token_id, token_client, _sac, sk1) = setup_env();
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let expires_at = env.ledger().timestamp() + 300;

    let digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &agent));
    let p0 = client.preview_pq_payload(&(ACTION_CREATE_SUB as u32), &4004, &50_000_000, &200_000_000, &0, &expires_at, &digest);
    let mut merchants = Vec::new(&env);
    merchants.push_back(merchant.clone());
    client.create_sub_vault(
        &4004,
        &String::from_str(&env, "Trading Agent #4004"),
        &agent,
        &50_000_000,
        &200_000_000,
        &merchants,
        &expires_at,
        &BytesN::from_array(&env, &sign_pq(&sk1, &p0)),
    );
    client.deposit(&owner, &4004, &100_000_000);

    // 1. PQ-signed Kill-Switch freezes agent immediately
    let zero = BytesN::from_array(&env, &[0u8; 32]);
    let p1 = client.preview_pq_payload(&(ACTION_SET_FROZEN as u32), &4004, &1, &0, &1, &expires_at, &zero);
    client.set_sub_frozen(&4004, &true, &expires_at, &BytesN::from_array(&env, &sign_pq(&sk1, &p1)));

    let frozen_res = client.try_agent_spend(&4004, &merchant, &10_000_000, &String::from_str(&env, "Blocked"));
    assert_eq!(frozen_res, Err(Ok(BellVaultError::VaultFrozen)));

    // 2. Rotate PQ key to a brand-new FIPS 204 ML-DSA-44 keypair
    let (sk2, pk2) = make_pq_keypair(0x99);
    let pk2_bn = BytesN::from_array(&env, &pk2);
    let pk2_digest = env.as_contract(&contract_id, || crate::pq::hash_pq_pubkey(&env, &pk2_bn));
    let p2 = client.preview_pq_payload(&(ACTION_ROTATE_PQ_KEY as u32), &0, &0, &0, &2, &expires_at, &pk2_digest);
    let cfg_rot = client.rotate_pq_key(&pk2_bn, &expires_at, &BytesN::from_array(&env, &sign_pq(&sk1, &p2)));
    assert_eq!(cfg_rot.pq_nonce, 3);

    // 3. Reclaim funds signed with NEW keypair sk2
    let owner_before = token_client.balance(&owner);
    let rec_digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &owner));
    let p3 = client.preview_pq_payload(&(ACTION_RECLAIM_FUNDS as u32), &4004, &100_000_000, &0, &3, &expires_at, &rec_digest);
    let sub_after = client.reclaim_funds(
        &4004,
        &owner,
        &100_000_000,
        &expires_at,
        &BytesN::from_array(&env, &sign_pq(&sk2, &p3)),
    );
    assert_eq!(sub_after.balance, 0);
    assert_eq!(token_client.balance(&owner), owner_before + 100_000_000);
}

#[test]
fn test_expired_pq_signature_and_global_freeze_and_merchant_revocation() {
    let (env, client, contract_id, owner, _token_id, _tc, _sac, sk) = setup_env();
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);

    // 1. Expired ML-DSA-44 signature MUST fail with SignatureExpired
    let past_expiry = env.ledger().timestamp() - 10;
    let digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &agent));
    let p_exp = client.preview_pq_payload(
        &(ACTION_CREATE_SUB as u32),
        &5005,
        &25_000_000,
        &100_000_000,
        &0,
        &past_expiry,
        &digest,
    );
    let exp_res = client.try_create_sub_vault(
        &5005,
        &String::from_str(&env, "Expired Agent"),
        &agent,
        &25_000_000,
        &100_000_000,
        &Vec::new(&env),
        &past_expiry,
        &BytesN::from_array(&env, &sign_pq(&sk, &p_exp)),
    );
    assert_eq!(exp_res, Err(Ok(BellVaultError::SignatureExpired)));

    // 2. Create valid sub-vault + add merchant + revoke merchant -> blocked
    let valid_exp = env.ledger().timestamp() + 300;
    let p0 = client.preview_pq_payload(
        &(ACTION_CREATE_SUB as u32),
        &5005,
        &25_000_000,
        &100_000_000,
        &0,
        &valid_exp,
        &digest,
    );
    client.create_sub_vault(
        &5005,
        &String::from_str(&env, "Revoke Test Agent"),
        &agent,
        &25_000_000,
        &100_000_000,
        &Vec::new(&env),
        &valid_exp,
        &BytesN::from_array(&env, &sign_pq(&sk, &p0)),
    );
    client.deposit(&owner, &5005, &80_000_000);

    let m_digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &merchant));
    let p_add = client.preview_pq_payload(&(ACTION_ADD_MERCHANT as u32), &5005, &0, &0, &1, &valid_exp, &m_digest);
    client.add_merchant(&5005, &merchant, &valid_exp, &BytesN::from_array(&env, &sign_pq(&sk, &p_add)));

    // Spend succeeds while approved
    client.agent_spend(&5005, &merchant, &10_000_000, &String::from_str(&env, "Approved"));

    // Global emergency freeze blocks all spends
    let zero = BytesN::from_array(&env, &[0u8; 32]);
    let p_gf = client.preview_pq_payload(&(ACTION_GLOBAL_FREEZE as u32), &0, &1, &0, &2, &valid_exp, &zero);
    client.set_global_freeze(&true, &valid_exp, &BytesN::from_array(&env, &sign_pq(&sk, &p_gf)));
    let gf_res = client.try_agent_spend(&5005, &merchant, &5_000_000, &String::from_str(&env, "During freeze"));
    assert_eq!(gf_res, Err(Ok(BellVaultError::GlobalEmergencyFreeze)));

    // Unfreeze global, then revoke merchant -> MerchantNotApproved
    let p_un = client.preview_pq_payload(&(ACTION_GLOBAL_FREEZE as u32), &0, &0, &0, &3, &valid_exp, &zero);
    client.set_global_freeze(&false, &valid_exp, &BytesN::from_array(&env, &sign_pq(&sk, &p_un)));
    let p_rem = client.preview_pq_payload(&(ACTION_REMOVE_MERCHANT as u32), &5005, &0, &0, &4, &valid_exp, &m_digest);
    client.remove_merchant(&5005, &merchant, &valid_exp, &BytesN::from_array(&env, &sign_pq(&sk, &p_rem)));
    let rev_res = client.try_agent_spend(&5005, &merchant, &5_000_000, &String::from_str(&env, "After revoke"));
    assert_eq!(rev_res, Err(Ok(BellVaultError::MerchantNotApproved)));
}

fn create_test_sub_vault(
    env: &Env,
    client: &BellVaultContractClient<'static>,
    contract_id: &Address,
    sk: &SigningKey<MlDsa44>,
    sub_id: u64,
    label: &str,
    agent: &Address,
    merchants: &Vec<Address>,
    per_tx_cap: i128,
    daily_cap: i128,
    nonce: u64,
) {
    let expires_at = env.ledger().timestamp() + 300;
    let digest = env.as_contract(contract_id, || crate::pq::hash_address(env, agent));
    let payload = client.preview_pq_payload(
        &(ACTION_CREATE_SUB as u32),
        &sub_id,
        &per_tx_cap,
        &daily_cap,
        &nonce,
        &expires_at,
        &digest,
    );
    let sig = BytesN::from_array(env, &sign_pq(sk, &payload));
    client.create_sub_vault(
        &sub_id,
        &String::from_str(env, label),
        agent,
        &per_tx_cap,
        &daily_cap,
        merchants,
        &expires_at,
        &sig,
    );
}

#[test]
fn test_init_guards_and_uninitialized_views() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| {
        li.timestamp = 1_797_000_000;
        li.sequence_number = 500_000;
    });

    let token_admin = Address::generate(&env);
    let token_id = env.register_stellar_asset_contract_v2(token_admin).address();
    let contract_id = env.register(BellVaultContract, ());
    let client = BellVaultContractClient::new(&env, &contract_id);
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let (sk, pk) = make_pq_keypair(0x51);
    let pk_bn = BytesN::from_array(&env, &pk);

    // Uninitialized reads and actions fail cleanly
    assert_eq!(client.try_get_config(), Err(Ok(BellVaultError::NotInitialized)));
    assert_eq!(client.list_sub_vaults().len(), 0);
    assert_eq!(client.get_recent_spends(&10).len(), 0);

    let expires_at = env.ledger().timestamp() + 300;
    let digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &agent));
    let payload = client.preview_pq_payload(
        &(ACTION_CREATE_SUB as u32),
        &100,
        &10_000_000,
        &50_000_000,
        &0,
        &expires_at,
        &digest,
    );
    let uninit_create = client.try_create_sub_vault(
        &100,
        &String::from_str(&env, "Pre-Init"),
        &agent,
        &10_000_000,
        &50_000_000,
        &Vec::new(&env),
        &expires_at,
        &BytesN::from_array(&env, &sign_pq(&sk, &payload)),
    );
    assert_eq!(uninit_create, Err(Ok(BellVaultError::NotInitialized)));

    // First initialize succeeds; second initialize MUST reject with AlreadyInitialized
    client.initialize(&owner, &token_id, &pk_bn);
    assert_eq!(
        client.try_initialize(&owner, &token_id, &pk_bn),
        Err(Ok(BellVaultError::AlreadyInitialized))
    );
}

#[test]
#[should_panic]
fn test_replayed_pq_signature_panics_after_nonce_increment() {
    let (env, client, contract_id, _owner, _token_id, _tc, _sac, sk) = setup_env();
    let agent = Address::generate(&env);
    let expires_at = env.ledger().timestamp() + 300;
    let digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &agent));

    let payload = client.preview_pq_payload(
        &(ACTION_CREATE_SUB as u32),
        &6006,
        &25_000_000,
        &100_000_000,
        &0,
        &expires_at,
        &digest,
    );
    let sig = BytesN::from_array(&env, &sign_pq(&sk, &payload));
    client.create_sub_vault(
        &6006,
        &String::from_str(&env, "First"),
        &agent,
        &25_000_000,
        &100_000_000,
        &Vec::new(&env),
        &expires_at,
        &sig,
    );

    // Replay the EXACT same nonce-0 signature for a new sub_id after pq_nonce incremented to 1 -> host trap!
    client.create_sub_vault(
        &6007,
        &String::from_str(&env, "Replayed"),
        &agent,
        &25_000_000,
        &100_000_000,
        &Vec::new(&env),
        &expires_at,
        &sig,
    );
}

#[test]
fn test_sub_vault_existence_and_policy_bounds() {
    let (env, client, contract_id, _owner, _token_id, _tc, _sac, sk) = setup_env();
    let agent = Address::generate(&env);
    let expires_at = env.ledger().timestamp() + 300;
    let digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &agent));
    let dummy_sig = BytesN::from_array(&env, &[0u8; 2420]);

    // Missing sub-vault lookup
    assert_eq!(client.try_get_sub_vault(&9999), Err(Ok(BellVaultError::SubVaultNotFound)));

    // Invalid policy bounds on create_sub_vault
    assert_eq!(
        client.try_create_sub_vault(
            &7001,
            &String::from_str(&env, "Bad1"),
            &agent,
            &0,
            &100_000_000,
            &Vec::new(&env),
            &expires_at,
            &dummy_sig,
        ),
        Err(Ok(BellVaultError::InvalidPolicy))
    );
    assert_eq!(
        client.try_create_sub_vault(
            &7001,
            &String::from_str(&env, "Bad2"),
            &agent,
            &50_000_000,
            &0,
            &Vec::new(&env),
            &expires_at,
            &dummy_sig,
        ),
        Err(Ok(BellVaultError::InvalidPolicy))
    );
    assert_eq!(
        client.try_create_sub_vault(
            &7001,
            &String::from_str(&env, "Bad3"),
            &agent,
            &60_000_000,
            &50_000_000,
            &Vec::new(&env),
            &expires_at,
            &dummy_sig,
        ),
        Err(Ok(BellVaultError::InvalidPolicy))
    );

    // Valid sub-vault creation, then duplicate ID rejected
    let payload = client.preview_pq_payload(
        &(ACTION_CREATE_SUB as u32),
        &7001,
        &25_000_000,
        &100_000_000,
        &0,
        &expires_at,
        &digest,
    );
    let sig = BytesN::from_array(&env, &sign_pq(&sk, &payload));
    client.create_sub_vault(
        &7001,
        &String::from_str(&env, "Valid"),
        &agent,
        &25_000_000,
        &100_000_000,
        &Vec::new(&env),
        &expires_at,
        &sig,
    );
    assert_eq!(
        client.try_create_sub_vault(
            &7001,
            &String::from_str(&env, "Dup"),
            &agent,
            &25_000_000,
            &100_000_000,
            &Vec::new(&env),
            &expires_at,
            &sig,
        ),
        Err(Ok(BellVaultError::SubVaultAlreadyExists))
    );

    // Invalid policy bounds on update_policy
    assert_eq!(
        client.try_update_policy(&7001, &80_000_000, &50_000_000, &expires_at, &dummy_sig),
        Err(Ok(BellVaultError::InvalidPolicy))
    );
    assert_eq!(
        client.try_update_policy(&7001, &-1, &50_000_000, &expires_at, &dummy_sig),
        Err(Ok(BellVaultError::InvalidPolicy))
    );
}

#[test]
fn test_exact_24h_rolling_window_boundary() {
    let (env, client, contract_id, owner, _token_id, _tc, _sac, sk) = setup_env();
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let mut merchants = Vec::new(&env);
    merchants.push_back(merchant.clone());

    let start_ts = env.ledger().timestamp();
    create_test_sub_vault(
        &env,
        &client,
        &contract_id,
        &sk,
        7100,
        "Boundary Bot",
        &agent,
        &merchants,
        50_000_000,
        50_000_000,
        0,
    );
    client.deposit(&owner, &7100, &200_000_000);

    // Consume full 50M daily budget
    client.agent_spend(&7100, &merchant, &50_000_000, &String::from_str(&env, "Day 0 full"));

    // At start_ts + DAY_SECONDS - 1, window MUST NOT reset
    env.ledger().with_mut(|li| li.timestamp = start_ts + DAY_SECONDS - 1);
    let still_blocked = client.try_agent_spend(
        &7100,
        &merchant,
        &1_000_000,
        &String::from_str(&env, "1s too early"),
    );
    assert_eq!(still_blocked, Err(Ok(BellVaultError::DailyBudgetExceeded)));

    // At exact start_ts + DAY_SECONDS, window resets and spend succeeds
    env.ledger().with_mut(|li| li.timestamp = start_ts + DAY_SECONDS);
    let receipt = client.agent_spend(
        &7100,
        &merchant,
        &50_000_000,
        &String::from_str(&env, "Exact boundary ok"),
    );
    assert_eq!(receipt.amount, 50_000_000);
    let after = client.get_sub_vault(&7100);
    assert_eq!(after.window_start, start_ts + DAY_SECONDS);
    assert_eq!(after.window_spent, 50_000_000);
}

#[test]
fn test_insufficient_balance_and_sub_vault_isolation() {
    let (env, client, contract_id, owner, _token_id, _tc, _sac, sk) = setup_env();
    let agent_a = Address::generate(&env);
    let agent_b = Address::generate(&env);
    let merchant = Address::generate(&env);
    let mut merchants = Vec::new(&env);
    merchants.push_back(merchant.clone());

    create_test_sub_vault(
        &env,
        &client,
        &contract_id,
        &sk,
        8001,
        "Agent A",
        &agent_a,
        &merchants,
        50_000_000,
        100_000_000,
        0,
    );
    create_test_sub_vault(
        &env,
        &client,
        &contract_id,
        &sk,
        8002,
        "Agent B",
        &agent_b,
        &merchants,
        50_000_000,
        100_000_000,
        1,
    );

    // Fund A heavily (100M) and B lightly (10M) on the SAME contract
    client.deposit(&owner, &8001, &100_000_000);
    client.deposit(&owner, &8002, &10_000_000);

    // Agent B cannot draw from Agent A's pool even though the contract holds 110M total
    let spend_res = client.try_agent_spend(
        &8002,
        &merchant,
        &15_000_000,
        &String::from_str(&env, "Cross-vault drain attempt"),
    );
    assert_eq!(spend_res, Err(Ok(BellVaultError::InsufficientSubBalance)));

    // Owner reclaim exceeding B's balance MUST also fail
    let expires_at = env.ledger().timestamp() + 300;
    let rec_digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &owner));
    let p_rec = client.preview_pq_payload(
        &(ACTION_RECLAIM_FUNDS as u32),
        &8002,
        &20_000_000,
        &0,
        &2,
        &expires_at,
        &rec_digest,
    );
    let reclaim_res = client.try_reclaim_funds(
        &8002,
        &owner,
        &20_000_000,
        &expires_at,
        &BytesN::from_array(&env, &sign_pq(&sk, &p_rec)),
    );
    assert_eq!(reclaim_res, Err(Ok(BellVaultError::InsufficientSubBalance)));

    // Agent A's balance remains completely untouched
    assert_eq!(client.get_sub_vault(&8001).balance, 100_000_000);
    assert_eq!(client.get_sub_vault(&8002).balance, 10_000_000);
}

#[test]
fn test_invalid_amounts_rejected_across_entrypoints() {
    let (env, client, contract_id, owner, _token_id, _tc, _sac, _sk) = setup_env();
    let merchant = Address::generate(&env);
    let muxed = MuxedAddress::new(contract_id, 9001u64);
    let expires_at = env.ledger().timestamp() + 300;
    let dummy_sig = BytesN::from_array(&env, &[0u8; 2420]);

    for bad in [0i128, -1i128, -50_000_000i128] {
        assert_eq!(
            client.try_deposit(&owner, &9001, &bad),
            Err(Ok(BellVaultError::InvalidAmount))
        );
        assert_eq!(
            client.try_deposit_muxed(&owner, &muxed, &bad),
            Err(Ok(BellVaultError::InvalidAmount))
        );
        assert_eq!(
            client.try_agent_spend(&9001, &merchant, &bad, &String::from_str(&env, "bad")),
            Err(Ok(BellVaultError::InvalidAmount))
        );
        assert_eq!(
            client.try_reclaim_funds(&9001, &owner, &bad, &expires_at, &dummy_sig),
            Err(Ok(BellVaultError::InvalidAmount))
        );
    }
}

#[test]
fn test_invalid_muxed_target_rejected() {
    let (env, client, contract_id, owner, _token_id, _tc, _sac, _sk) = setup_env();
    let foreign_contract = Address::generate(&env);
    let wrong_muxed = MuxedAddress::new(foreign_contract, 1001u64);

    assert_eq!(
        client.try_deposit_muxed(&owner, &wrong_muxed, &10_000_000),
        Err(Ok(BellVaultError::InvalidMuxedTarget))
    );

    // Right contract address, but non-existent sub_id fails with SubVaultNotFound
    let unknown_sub_muxed = MuxedAddress::new(contract_id, 424242u64);
    assert_eq!(
        client.try_deposit_muxed(&owner, &unknown_sub_muxed, &10_000_000),
        Err(Ok(BellVaultError::SubVaultNotFound))
    );
}

#[test]
fn test_duplicate_merchant_rejected() {
    let (env, client, contract_id, _owner, _token_id, _tc, _sac, sk) = setup_env();
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let mut merchants = Vec::new(&env);
    merchants.push_back(merchant.clone());

    create_test_sub_vault(
        &env,
        &client,
        &contract_id,
        &sk,
        9100,
        "Merchant Guard",
        &agent,
        &merchants,
        25_000_000,
        100_000_000,
        0,
    );

    let expires_at = env.ledger().timestamp() + 300;
    let m_digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &merchant));
    let p_add = client.preview_pq_payload(
        &(ACTION_ADD_MERCHANT as u32),
        &9100,
        &0,
        &0,
        &1,
        &expires_at,
        &m_digest,
    );
    let dup_res = client.try_add_merchant(
        &9100,
        &merchant,
        &expires_at,
        &BytesN::from_array(&env, &sign_pq(&sk, &p_add)),
    );
    assert_eq!(dup_res, Err(Ok(BellVaultError::MerchantAlreadyApproved)));
}

#[test]
#[should_panic]
fn test_old_pq_key_rejected_after_rotation() {
    let (env, client, contract_id, _owner, _token_id, _tc, _sac, sk1) = setup_env();
    let expires_at = env.ledger().timestamp() + 300;
    let (_sk2, pk2) = make_pq_keypair(0xAA);
    let pk2_bn = BytesN::from_array(&env, &pk2);
    let pk2_digest = env.as_contract(&contract_id, || crate::pq::hash_pq_pubkey(&env, &pk2_bn));

    let p_rot = client.preview_pq_payload(
        &(ACTION_ROTATE_PQ_KEY as u32),
        &0,
        &0,
        &0,
        &0,
        &expires_at,
        &pk2_digest,
    );
    client.rotate_pq_key(&pk2_bn, &expires_at, &BytesN::from_array(&env, &sign_pq(&sk1, &p_rot)));

    // Attempting global freeze with revoked old key sk1 at the new nonce 1 MUST panic!
    let zero = BytesN::from_array(&env, &[0u8; 32]);
    let p_old = client.preview_pq_payload(
        &(ACTION_GLOBAL_FREEZE as u32),
        &0,
        &1,
        &0,
        &1,
        &expires_at,
        &zero,
    );
    client.set_global_freeze(&true, &expires_at, &BytesN::from_array(&env, &sign_pq(&sk1, &p_old)));
}

#[test]
fn test_update_policy_tightening_blocks_spend() {
    let (env, client, contract_id, owner, _token_id, _tc, _sac, sk) = setup_env();
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let mut merchants = Vec::new(&env);
    merchants.push_back(merchant.clone());

    create_test_sub_vault(
        &env,
        &client,
        &contract_id,
        &sk,
        9200,
        "Policy Bot",
        &agent,
        &merchants,
        50_000_000,
        100_000_000,
        0,
    );
    client.deposit(&owner, &9200, &100_000_000);
    client.agent_spend(&9200, &merchant, &30_000_000, &String::from_str(&env, "Before tighten"));

    // Tighten policy to 10M per-tx, 25M daily (already spent 30M today!)
    let expires_at = env.ledger().timestamp() + 300;
    let zero = BytesN::from_array(&env, &[0u8; 32]);
    let p_upd = client.preview_pq_payload(
        &(ACTION_UPDATE_POLICY as u32),
        &9200,
        &10_000_000,
        &25_000_000,
        &1,
        &expires_at,
        &zero,
    );
    let updated = client.update_policy(
        &9200,
        &10_000_000,
        &25_000_000,
        &expires_at,
        &BytesN::from_array(&env, &sign_pq(&sk, &p_upd)),
    );
    assert_eq!(updated.per_tx_cap, 10_000_000);
    assert_eq!(updated.daily_cap, 25_000_000);

    // Above new per-tx cap -> PerTxCapExceeded
    assert_eq!(
        client.try_agent_spend(&9200, &merchant, &15_000_000, &String::from_str(&env, "Too big")),
        Err(Ok(BellVaultError::PerTxCapExceeded))
    );
    // Within new per-tx cap, but window_spent (30M) already exceeds tightened daily_cap (25M)
    assert_eq!(
        client.try_agent_spend(&9200, &merchant, &5_000_000, &String::from_str(&env, "Over tight daily")),
        Err(Ok(BellVaultError::DailyBudgetExceeded))
    );
}

#[test]
#[should_panic]
fn test_cross_network_replay_panics_host() {
    let (env, client, _contract_id, _owner, _token_id, _tc, _sac, sk) = setup_env();
    let expires_at = env.ledger().timestamp() + 300;
    let zero = BytesN::from_array(&env, &[0u8; 32]);

    // Sign payload against network A (default)
    let p_net_a = client.preview_pq_payload(
        &(ACTION_GLOBAL_FREEZE as u32),
        &0,
        &1,
        &0,
        &0,
        &expires_at,
        &zero,
    );
    let sig_net_a = BytesN::from_array(&env, &sign_pq(&sk, &p_net_a));

    // Switch ledger network_id to network B -> host ML-DSA-44 verification MUST trap!
    env.ledger().with_mut(|li| {
        li.network_id = [0x77u8; 32];
    });
    client.set_global_freeze(&true, &expires_at, &sig_net_a);
}

#[test]
fn test_get_recent_spends_descending_and_capped_at_50() {
    let (env, client, contract_id, owner, _token_id, _tc, _sac, sk) = setup_env();
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let mut merchants = Vec::new(&env);
    merchants.push_back(merchant.clone());

    create_test_sub_vault(
        &env,
        &client,
        &contract_id,
        &sk,
        9300,
        "High-Freq Bot",
        &agent,
        &merchants,
        10_000_000,
        200_000_000,
        0,
    );
    client.deposit(&owner, &9300, &200_000_000);

    for _ in 0..55 {
        client.agent_spend(&9300, &merchant, &1_000_000, &String::from_str(&env, "tick"));
    }

    let capped = client.get_recent_spends(&100);
    assert_eq!(capped.len(), 50);
    assert_eq!(capped.get(0).unwrap().seq, 55);
    assert_eq!(capped.get(49).unwrap().seq, 6);

    let top5 = client.get_recent_spends(&5);
    assert_eq!(top5.len(), 5);
    assert_eq!(top5.get(0).unwrap().seq, 55);
    assert_eq!(top5.get(4).unwrap().seq, 51);
}

#[test]
#[should_panic]
fn test_cross_contract_replay_panics_host() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| {
        li.timestamp = 1_797_000_000;
        li.sequence_number = 500_000;
    });

    let token_admin = Address::generate(&env);
    let token_id = env.register_stellar_asset_contract_v2(token_admin).address();
    let owner = Address::generate(&env);
    let (sk, pk) = make_pq_keypair(0x42);
    let pk_bn = BytesN::from_array(&env, &pk);

    // Register TWO separate BellVault contracts on the SAME network sharing the SAME ML-DSA-44 key
    let contract_a = env.register(BellVaultContract, ());
    let contract_b = env.register(BellVaultContract, ());
    let client_a = BellVaultContractClient::new(&env, &contract_a);
    let client_b = BellVaultContractClient::new(&env, &contract_b);
    client_a.initialize(&owner, &token_id, &pk_bn);
    client_b.initialize(&owner, &token_id, &pk_bn);

    // Sign global freeze strictly for Contract A at nonce 0
    let expires_at = env.ledger().timestamp() + 300;
    let zero = BytesN::from_array(&env, &[0u8; 32]);
    let p_a = client_a.preview_pq_payload(
        &(ACTION_GLOBAL_FREEZE as u32),
        &0,
        &1,
        &0,
        &0,
        &expires_at,
        &zero,
    );
    let sig_for_a = BytesN::from_array(&env, &sign_pq(&sk, &p_a));

    // Replaying Contract A's valid signature on Contract B MUST trap inside ml_dsa_44_verify (BV-F01 CLOSED!)
    client_b.set_global_freeze(&true, &expires_at, &sig_for_a);
}

#[test]
fn test_remove_merchant_absent_is_idempotent_no_false_event() {
    use soroban_sdk::testutils::Events as _;
    let (env, client, contract_id, _owner, _token_id, _tc, _sac, sk) = setup_env();
    let agent = Address::generate(&env);
    let absent_merchant = Address::generate(&env);

    create_test_sub_vault(
        &env,
        &client,
        &contract_id,
        &sk,
        9400,
        "Idempotent Bot",
        &agent,
        &Vec::new(&env),
        25_000_000,
        100_000_000,
        0,
    );

    let expires_at = env.ledger().timestamp() + 300;
    let m_digest = env.as_contract(&contract_id, || crate::pq::hash_address(&env, &absent_merchant));
    let p_rem = client.preview_pq_payload(
        &(ACTION_REMOVE_MERCHANT as u32),
        &9400,
        &0,
        &0,
        &1,
        &expires_at,
        &m_digest,
    );
    let events_before = env.events().all().events().len();
    client.remove_merchant(
        &9400,
        &absent_merchant,
        &expires_at,
        &BytesN::from_array(&env, &sign_pq(&sk, &p_rem)),
    );
    // No spurious MerchantRemoved event emitted when address was already absent (BV-F03 CLOSED!)
    assert_eq!(env.events().all().events().len(), events_before);
    assert_eq!(client.get_config().pq_nonce, 2);
}
