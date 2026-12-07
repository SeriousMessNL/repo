//! RakNet / RbxTransport hook state.

use std::sync::atomic::{AtomicBool, Ordering};

static RAKNET_ENABLED: AtomicBool = AtomicBool::new(false);

pub fn set_enabled(enabled: bool) {
    RAKNET_ENABLED.store(enabled, Ordering::Release);
}

pub fn is_enabled() -> bool {
    RAKNET_ENABLED.load(Ordering::Acquire)
}
