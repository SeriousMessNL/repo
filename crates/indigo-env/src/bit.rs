//! `bit` / `bit32` 32-bit bitwise operations.

#[inline]
pub fn band(args: &[u32]) -> u32 {
    args.iter().copied().fold(u32::MAX, |acc, x| acc & x)
}

#[inline]
pub fn bor(args: &[u32]) -> u32 {
    args.iter().copied().fold(0, |acc, x| acc | x)
}

#[inline]
pub fn bxor(args: &[u32]) -> u32 {
    args.iter().copied().fold(0, |acc, x| acc ^ x)
}

#[inline]
pub const fn bnot(x: u32) -> u32 {
    !x
}

#[inline]
pub const fn lshift(x: u32, disp: i32) -> u32 {
    if disp >= 32 || disp <= -32 {
        0
    } else if disp >= 0 {
        x.wrapping_shl(disp as u32)
    } else {
        x.wrapping_shr((-disp) as u32)
    }
}

#[inline]
pub const fn rshift(x: u32, disp: i32) -> u32 {
    if disp >= 32 || disp <= -32 {
        0
    } else if disp >= 0 {
        x.wrapping_shr(disp as u32)
    } else {
        x.wrapping_shl((-disp) as u32)
    }
}

#[inline]
pub const fn arshift(x: u32, disp: i32) -> u32 {
    if disp < 0 {
        lshift(x, -disp)
    } else if disp >= 32 {
        if (x as i32) < 0 { u32::MAX } else { 0 }
    } else {
        ((x as i32) >> disp) as u32
    }
}

#[inline]
pub const fn rol(x: u32, disp: i32) -> u32 {
    x.rotate_left(disp.rem_euclid(32) as u32)
}

#[inline]
pub const fn ror(x: u32, disp: i32) -> u32 {
    x.rotate_right(disp.rem_euclid(32) as u32)
}

#[inline]
pub const fn bswap(x: u32) -> u32 {
    x.swap_bytes()
}
