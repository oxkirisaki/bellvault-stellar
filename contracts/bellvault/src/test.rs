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
    let mut msg = [0u8; 125];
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
