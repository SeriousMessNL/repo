//! Pointer-encryption wrappers matching `Module/RBX/update.hpp` (`VMValue0..4`).

use core::marker::PhantomData;

#[repr(transparent)]
#[derive(Copy, Clone, Debug)]
pub struct VmValue0<T: Copy> {
    storage: usize,
    _marker: PhantomData<T>,
}

impl<T: Copy> VmValue0<T> {
    #[inline]
    pub const fn get_raw(&self) -> usize {
        self.storage
    }

    #[inline]
    pub fn set_raw(&mut self, value: usize) {
        self.storage = value;
    }
}

#[repr(transparent)]
#[derive(Copy, Clone, Debug)]
pub struct VmValue1<T: Copy> {
    storage: usize,
    _marker: PhantomData<T>,
}

impl<T: Copy> VmValue1<T> {
    #[inline]
    pub fn get_raw(&self) -> usize {
        self.storage.wrapping_sub(self as *const Self as usize)
    }

    #[inline]
    pub fn set_raw(&mut self, value: usize) {
        self.storage = value.wrapping_add(self as *const Self as usize);
    }
}

#[repr(transparent)]
#[derive(Copy, Clone, Debug)]
pub struct VmValue2<T: Copy> {
    storage: usize,
    _marker: PhantomData<T>,
}

impl<T: Copy> VmValue2<T> {
    #[inline]
    pub fn get_raw(&self) -> usize {
        (self as *const Self as usize).wrapping_sub(self.storage)
    }

    #[inline]
    pub fn set_raw(&mut self, value: usize) {
        self.storage = (self as *const Self as usize).wrapping_sub(value);
    }
}

#[repr(transparent)]
#[derive(Copy, Clone, Debug)]
pub struct VmValue3<T: Copy> {
    storage: usize,
    _marker: PhantomData<T>,
}

impl<T: Copy> VmValue3<T> {
    #[inline]
    pub fn get_raw(&self) -> usize {
        (self as *const Self as usize) ^ self.storage
    }

    #[inline]
    pub fn set_raw(&mut self, value: usize) {
        self.storage = value ^ (self as *const Self as usize);
    }
}

#[repr(transparent)]
#[derive(Copy, Clone, Debug)]
pub struct VmValue4<T: Copy> {
    storage: usize,
    _marker: PhantomData<T>,
}

impl<T: Copy> VmValue4<T> {
    #[inline]
    pub fn get_raw(&self) -> usize {
        (self as *const Self as usize).wrapping_add(self.storage)
    }

    #[inline]
    pub fn set_raw(&mut self, value: usize) {
        self.storage = value.wrapping_sub(self as *const Self as usize);
    }
}
