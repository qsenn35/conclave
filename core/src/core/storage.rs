//! A small key-value store, held in memory and written behind.
//!
//! Keys: see `app.rs`.
//!
//! The worker's script reads every saved value before the app starts, so reading is a map
//! lookup. Writes go to `conclaveHost.persist`, which saves them to the origin's private file
//! system off the page's thread. Outside a browser (tests) values stay in memory.

use std::collections::HashMap;

#[derive(Default)]
pub struct Storage {
    values: HashMap<String, String>,
}

#[cfg(target_family = "wasm")]
mod host {
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    extern "C" {
        /// Saves a value, or removes it given none.
        #[wasm_bindgen(js_namespace = conclaveHost)]
        pub fn persist(key: &str, value: Option<String>);
    }
}

#[cfg(not(target_family = "wasm"))]
mod host {
    pub fn persist(_key: &str, _value: Option<String>) {}
}

impl Storage {
    pub fn new(values: HashMap<String, String>) -> Self {
        Self { values }
    }

    /// Every value held, for tests and benchmarks.
    #[cfg(test)]
    pub fn values(&self) -> &HashMap<String, String> {
        &self.values
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.values.get(key).cloned()
    }

    pub fn has(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    pub fn set(&mut self, key: &str, value: &str) {
        if self.values.get(key).is_some_and(|v| v == value) {
            return;
        }
        self.values.insert(key.to_string(), value.to_string());
        host::persist(key, Some(value.to_string()));
    }

    pub fn remove(&mut self, key: &str) {
        if self.values.remove(key).is_some() {
            host::persist(key, None);
        }
    }

    pub fn clear(&mut self) {
        for key in std::mem::take(&mut self.values).into_keys() {
            host::persist(&key, None);
        }
    }
}
