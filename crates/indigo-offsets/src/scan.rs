//! AOB pattern parsing, byte-slice scanning, and RIP-relative address resolution.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    pub bytes: Vec<u8>,
    pub mask: Vec<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    EmptyPattern,
    InvalidByte(String),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPattern => write!(f, "pattern is empty"),
            Self::InvalidByte(tok) => write!(f, "invalid hex byte in pattern: {tok}"),
        }
    }
}

impl std::error::Error for ScanError {}

pub fn parse_ida_pattern(pattern: &str) -> Result<Pattern, ScanError> {
    let mut bytes = Vec::new();
    let mut mask = Vec::new();
    for token in pattern.split_whitespace() {
        if token == "?" || token == "??" {
            bytes.push(0);
            mask.push(false);
        } else {
            let b = u8::from_str_radix(token, 16)
                .map_err(|_| ScanError::InvalidByte(token.to_string()))?;
            bytes.push(b);
            mask.push(true);
        }
    }
    if bytes.is_empty() {
        return Err(ScanError::EmptyPattern);
    }
    Ok(Pattern { bytes, mask })
}

pub fn find_pattern(haystack: &[u8], pattern: &Pattern) -> Option<usize> {
    let plen = pattern.bytes.len();
    if plen == 0 || haystack.len() < plen {
        return None;
    }
    'outer: for i in 0..=haystack.len() - plen {
        for j in 0..plen {
            if pattern.mask[j] && haystack[i + j] != pattern.bytes[j] {
                continue 'outer;
            }
        }
        return Some(i);
    }
    None
}

pub fn resolve_rip_relative(
    image: &[u8],
    insn_offset: usize,
    disp_offset: usize,
    insn_len: usize,
) -> Option<usize> {
    let disp_pos = insn_offset.checked_add(disp_offset)?;
    let raw: [u8; 4] = image.get(disp_pos..disp_pos + 4)?.try_into().ok()?;
    let disp = i32::from_le_bytes(raw) as isize;
    let next_rip = insn_offset.checked_add(insn_len)? as isize;
    usize::try_from(next_rip + disp).ok()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureSpec {
    pub name: String,
    pub pattern: String,
    #[serde(default)]
    pub disp_offset: Option<usize>,
    #[serde(default)]
    pub insn_len: Option<usize>,
}

pub fn scan_signature_table(image: &[u8], specs: &[SignatureSpec]) -> BTreeMap<String, usize> {
    let mut results = BTreeMap::new();
    for spec in specs {
        let Ok(pat) = parse_ida_pattern(&spec.pattern) else {
            continue;
        };
        if let Some(off) = find_pattern(image, &pat) {
            let resolved = match (spec.disp_offset, spec.insn_len) {
                (Some(disp_off), Some(len)) => resolve_rip_relative(image, off, disp_off, len),
                _ => Some(off),
            };
            if let Some(addr) = resolved {
                results.insert(spec.name.clone(), addr);
            }
        }
    }
    results
}
