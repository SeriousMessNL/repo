//! Luau bytecode wire encoder (`OpcodeWireMultiplier = 227`).

use indigo_offsets::ClientOffsets;

pub fn encode_wire_opcodes(
    instructions: &mut [u32],
    lookup_table: &[u8; 256],
    op_len: impl Fn(u8) -> usize,
) {
    let mut i = 0;
    while i < instructions.len() {
        let opcode = (instructions[i] & 0xFF) as u8;
        let idx = opcode.wrapping_mul(ClientOffsets::OPCODE_WIRE_MULTIPLIER);
        let encoded = lookup_table[idx as usize] as u32;
        instructions[i] = encoded | (instructions[i] & !0xFF);
        i += op_len(opcode).max(1);
    }
}
