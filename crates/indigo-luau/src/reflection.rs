//! Instance reference cache and signal slot metadata.

use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Default)]
pub struct InstanceCache {
    aliases: Mutex<HashMap<usize, usize>>,
}

impl InstanceCache {
    pub fn register_alias(&self, wrapper_ptr: usize, raw_instance: usize) {
        if let Ok(mut map) = self.aliases.lock() {
            map.insert(wrapper_ptr, raw_instance);
        }
    }

    pub fn resolve_raw(&self, ptr: usize) -> usize {
        self.aliases
            .lock()
            .ok()
            .and_then(|map| map.get(&ptr).copied())
            .unwrap_or(ptr)
    }

    pub fn same_instance(&self, a: usize, b: usize) -> bool {
        self.resolve_raw(a) == self.resolve_raw(b)
    }
}
