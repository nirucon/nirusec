//! The NIRU X11 toolkit comes from NIRUKIT (the crate shared by the NIRUX
//! GUI apps), with its widget layer as `ui`; NIRUSEC adds its logo and
//! window icons.
#![allow(dead_code)]
pub mod logo;
pub use nirukit::widgets as ui;
pub use nirukit::{canvas, shell, theme, x};
