//! Who we are on this device: our account, and this device's own keys.

use super::account::{Account, Device};
use std::cell::RefCell;

pub struct Identity {
    pub device: Device,
    pub user_id: String,
    /// Our account's log. Changes as devices are added and removed, on this device or another.
    pub account: RefCell<Account>,
}

impl Identity {
    pub fn new(device: Device, account: Account) -> Self {
        Self { device, user_id: account.user_id.clone(), account: RefCell::new(account) }
    }
}
