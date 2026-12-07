//! Roblox & Luau offset tables, pointer-encryption wrappers (`VMValue0..4`),
//! capability masks, and AOB/xref signature scanner for Indigo.

pub mod encryption;
pub mod offsets;
pub mod scan;

pub use encryption::{VmValue0, VmValue1, VmValue2, VmValue3, VmValue4};
pub use offsets::{ClientBuild, ClientOffsets, MAX_CAPABILITIES, rebase};
pub use scan::{
    Pattern, ScanError, SignatureSpec, find_pattern, parse_ida_pattern, resolve_rip_relative,
    scan_signature_table,
};
