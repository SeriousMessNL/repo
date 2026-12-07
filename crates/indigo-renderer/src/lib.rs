//! 2D Drawing API and diagnostic file logging for Indigo.

pub mod drawing;
pub mod logging;

pub use drawing::{Color3, DrawingObject, DrawingPrimitive, DrawingRegistry, Vec2};
pub use logging::LogFile;
