use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum BellVaultError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidNonce = 3,
    SignatureExpired = 4,
    SubVaultNotFound = 5,
    SubVaultAlreadyExists = 6,
    VaultFrozen = 7,
    GlobalEmergencyFreeze = 8,
    PerTxCapExceeded = 9,
    DailyBudgetExceeded = 10,
    MerchantNotApproved = 11,
    InsufficientSubBalance = 12,
    InvalidAmount = 13,
    InvalidMuxedTarget = 14,
    InvalidPolicy = 15,
    MerchantAlreadyApproved = 16,
    ArithmeticOverflow = 17,
}
