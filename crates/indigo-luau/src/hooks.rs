//! Closure tracking and blocked Roblox method guard.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

#[derive(Default)]
pub struct ClosureTracker {
    closures: Mutex<HashSet<usize>>,
}

impl ClosureTracker {
    pub fn track(&self, closure_ptr: usize) {
        if closure_ptr != 0
            && let Ok(mut set) = self.closures.lock()
        {
            set.insert(closure_ptr);
        }
    }

    pub fn contains(&self, closure_ptr: usize) -> bool {
        self.closures
            .lock()
            .map(|set| set.contains(&closure_ptr))
            .unwrap_or(false)
    }
}

pub fn is_blocked_roblox_method(method_name: &str) -> bool {
    static BLOCKED: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let set = BLOCKED.get_or_init(|| {
        [
            "Load",
            "OpenScreenshotsFolder",
            "OpenVideosFolder",
            "AddCoreScriptLocal",
            "SaveScriptProfilingData",
            "GetRobuxBalance",
            "PerformPurchase",
            "PerformPurchaseV2",
            "PromptPurchase",
            "ReportAbuse",
            "ReportAbuseV3",
            "TakeScreenshot",
            "ToggleRecording",
            "OpenBrowserWindow",
            "OpenNativeOverlay",
            "ExecuteJavaScript",
            "OpenUrl",
            "RequestInternal",
            "requestInternal",
            "RequestAsync",
            "GetAsync",
            "PostAsync",
            "HttpRequestAsync",
            "Run",
        ]
        .into_iter()
        .collect()
    });
    set.contains(method_name)
}
