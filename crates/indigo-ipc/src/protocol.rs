//! Binary-framed TCP execution server/client (`127.0.0.1:6969`) and
//! line-oriented output stream (`127.0.0.1:6970`) with 32-byte hex token auth.

use crate::settings::token_path;
use serde_json::Value::String;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const EXEC_HOST: &str = "127.0.0.1";
pub const EXEC_PORT: u16 = 6969;
pub const OUTPUT_PORT: u16 = 6970;
pub const TOKEN_LEN: usize = 32;
pub const MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const CFG_PREFIX: &str = "__INDIGO_CFG__:";

pub type Token = [u8; TOKEN_LEN];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputLine {
    pub level: String,
    pub message: String,
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_and_write_token() -> io::Result<Token> {
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    seed ^= (std::process::id() as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut token = [0u8; TOKEN_LEN];
    for byte in &mut token {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        let val = seed.wrapping_mul(0x2545_F491_4F6C_DD1D);
        *byte = HEX[(val & 0xF) as usize];
    }

    let path = token_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, token)?;
    Ok(token)
}

pub fn read_token_file() -> io::Result<Token> {
    let raw = fs::read_to_string(token_path())?;
    let trimmed = raw.trim().as_bytes();
    if trimmed.len() != TOKEN_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid port.token length",
        ));
    }
    let mut token = [0u8; TOKEN_LEN];
    token.copy_from_slice(trimmed);
    Ok(token)
}

pub fn escape_output_line(level: &str, message: &str) -> String {
    let mut out = String::with_capacity(level.len() + message.len() + 8);
    out.push_str(level);
    out.push('|');
    for ch in message.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            other => out.push(other),
        }
    }
    out.push('\n');
    out
}

pub fn unescape_output_line(line: &str) -> Option<OutputLine> {
    let (level, raw_msg) = line.split_once('|')?;
    if level.is_empty() {
        return None;
    }
    let mut msg = String::with_capacity(raw_msg.len());
    let mut chars = raw_msg.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => msg.push('\n'),
                Some('r') => msg.push('\r'),
                Some('\\') => msg.push('\\'),
                Some(other) => {
                    msg.push('\\');
                    msg.push(other);
                }
                None => msg.push('\\'),
            }
        } else {
            msg.push(c);
        }
    }
    Some(OutputLine {
        level: level.to_string(),
        message: msg,
    })
}

pub fn send_payload(payload: &str) -> io::Result<()> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "payload is empty",
        ));
    }
    let bytes = payload.as_bytes();
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "script exceeds 8 MB limit",
        ));
    }
    let token = read_token_file()?;
    let mut stream = TcpStream::connect((EXEC_HOST, EXEC_PORT))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(&token)?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(bytes)?;
    stream.flush()
}

pub fn send_config(key: &str, enabled: bool) -> io::Result<()> {
    let val = if enabled { "1" } else { "0" };
    send_payload(&format!("{CFG_PREFIX}{key}={val}"))
}

pub fn spawn_exec_server<F>(token: Token, on_message: F) -> io::Result<std::thread::JoinHandle<()>>
where
    F: Fn(std::string::String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind((EXEC_HOST, EXEC_PORT))?;
    let handler = Arc::new(on_message);
    Ok(std::thread::spawn(move || {
        for result in listener.incoming() {
            let mut stream = match result {
                Ok(stream) => stream,
                Err(e) => {
                    eprintln!("[Exec Server] Failed to accept incoming connection: {e}");
                    continue;
                }
            };
            let mut rx_token = [0u8; TOKEN_LEN];
            if let Err(e) = stream.read_exact(&mut rx_token) {
                eprintln!("[Exec Server] Failed to read rx_token {e}");
                continue;
            }
            if !constant_time_eq(&rx_token, &token) {
                eprintln!("[Exec Server] Invalid token received");
                continue;
            }
            let mut len_buf = [0u8; 4];
            if let Err(e) = stream.read_exact(&mut len_buf) {
                eprintln!("[Exec Server] Failed to read payload len: {e}");
                continue;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 || len > MAX_PAYLOAD_BYTES {
                eprintln!("[Exec Server] Invalid payload size");
                continue;
            }
            let mut buf = vec![0u8; len];
            if let Err(e) = stream.read_exact(&mut buf) {
                eprintln!("[Exec Server] Failed to read payload: {e}");
                continue;
            }
            match std::string::String::from_utf8(buf) {
                Ok(text) => {
                    handler(text);
                }
                Err(e) => {
                    eprintln!("[Exec Server] UTF-8 Conversion error: {e}");
                }
            }
        }
    }))
}

#[derive(Clone, Default)]
pub struct OutputBroadcaster {
    clients: Arc<Mutex<Vec<TcpStream>>>,
}

impl OutputBroadcaster {
    pub fn broadcast(&self, level: &str, message: &str) {
        let line = escape_output_line(level, message);
        let bytes = line.as_bytes();
        let Ok(mut guard) = self.clients.lock() else {
            return;
        };
        guard.retain_mut(|client| client.write_all(bytes).is_ok());
    }
}

pub fn spawn_output_server(
    token: Token,
    broadcaster: OutputBroadcaster,
) -> io::Result<std::thread::JoinHandle<()>> {
    let listener = TcpListener::bind((EXEC_HOST, OUTPUT_PORT))?;
    Ok(std::thread::spawn(move || {
        for result in listener.incoming() {
            let mut stream = match result {
                Ok(stream) => stream,
                Err(e) => {
                    eprintln!("[Output Server] Failed to accept incoming connection: {e}");
                    continue;
                }
            };
            let mut rx_token = [0u8; TOKEN_LEN];
            if stream.read_exact(&mut rx_token).is_err() || !constant_time_eq(&rx_token, &token) {
                continue;
            }
            if let Ok(mut guard) = broadcaster.clients.lock() {
                guard.push(stream);
            }
        }
    }))
}

pub fn stream_output<F>(mut on_line: F) -> io::Result<()>
where
    F: FnMut(OutputLine),
{
    let token = read_token_file()?;
    let mut stream = TcpStream::connect((EXEC_HOST, OUTPUT_PORT))?;
    stream.write_all(&token)?;
    stream.flush()?;

    let reader = BufReader::new(stream);
    for line in reader.lines() {
        let line = line?;
        if let Some(parsed) = unescape_output_line(&line) {
            on_line(parsed);
        }
    }
    Ok(())
}
