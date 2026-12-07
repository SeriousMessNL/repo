//! 2D Drawing primitives (`Line`, `Text`, `Image`, `Circle`, `Square`, `Quad`, `Triangle`).

use std::sync::Mutex;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Vec2 {
    pub x: f32,
    pub y: f32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Color3 {
    pub r: f32,
    pub g: f32,
    pub b: f32,
}

#[derive(Debug, Clone)]
pub struct DrawingBase {
    pub visible: bool,
    pub z_index: i32,
    pub transparency: f32,
    pub color: Color3,
}

impl Default for DrawingBase {
    fn default() -> Self {
        Self {
            visible: true,
            z_index: 0,
            transparency: 1.0,
            color: Color3 {
                r: 1.0,
                g: 1.0,
                b: 1.0,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub enum DrawingPrimitive {
    Line {
        base: DrawingBase,
        from: Vec2,
        to: Vec2,
        thickness: f32,
    },
    Text {
        base: DrawingBase,
        text: String,
        position: Vec2,
        size: f32,
        center: bool,
        outline: bool,
    },
    Circle {
        base: DrawingBase,
        position: Vec2,
        radius: f32,
        num_sides: i32,
        filled: bool,
    },
    Square {
        base: DrawingBase,
        position: Vec2,
        size: Vec2,
        filled: bool,
    },
    Quad {
        base: DrawingBase,
        a: Vec2,
        b: Vec2,
        c: Vec2,
        d: Vec2,
        filled: bool,
    },
    Triangle {
        base: DrawingBase,
        a: Vec2,
        b: Vec2,
        c: Vec2,
        filled: bool,
    },
    Image {
        base: DrawingBase,
        position: Vec2,
        size: Vec2,
        data: Vec<u8>,
    },
}

impl DrawingPrimitive {
    pub fn z_index(&self) -> i32 {
        match self {
            Self::Line { base, .. }
            | Self::Text { base, .. }
            | Self::Circle { base, .. }
            | Self::Square { base, .. }
            | Self::Quad { base, .. }
            | Self::Triangle { base, .. }
            | Self::Image { base, .. } => base.z_index,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DrawingObject {
    pub id: u64,
    pub primitive: DrawingPrimitive,
}

#[derive(Default)]
pub struct DrawingRegistry {
    next_id: Mutex<u64>,
    objects: Mutex<Vec<DrawingObject>>,
}

impl DrawingRegistry {
    pub fn insert(&self, primitive: DrawingPrimitive) -> u64 {
        let mut id_guard = self.next_id.lock().unwrap();
        *id_guard += 1;
        let id = *id_guard;
        drop(id_guard);

        let mut list = self.objects.lock().unwrap();
        list.push(DrawingObject { id, primitive });
        list.sort_by_key(|o| o.primitive.z_index());
        id
    }

    pub fn remove(&self, id: u64) -> bool {
        let mut list = self.objects.lock().unwrap();
        let before = list.len();
        list.retain(|o| o.id != id);
        list.len() != before
    }

    pub fn clear(&self) {
        self.objects.lock().unwrap().clear();
    }
}
