//! The one place the product name lives: **Radaio** (named 2026-12-19; radaio.io / radaio.dev / getradaio.com).
//! Everything user-visible reads it from here; nothing on the wire or in module/crate names depends on it.

/// Product name. Rename here only.
pub const PRODUCT_NAME: &str = "Radaio";
/// Public web properties.
pub const SITE_URL: &str = "https://radaio.io";
/// Documentation site.
pub const DOCS_URL: &str = "https://radaio.dev";
/// Internal codename used for module, crate and config names.
pub const CODENAME: &str = "pipe";
/// Wire-protocol domain prefix. Deliberately the codename, not the brand: it is baked into signatures and can never change.
pub const WIRE_DOMAIN: &str = "pipe/v1";
/// Copyright holder for footers, NOTICE files and package metadata.
pub const OWNER: &str = "Code Freeze LLC";
/// Directory name under the platform data dir (`$XDG_DATA_HOME/radaio`, `~/Library/Application Support/radaio`,
/// `%APPDATA%\radaio`).
pub const STATE_DIR_NAME: &str = "radaio";
/// Pre-rename location, still read when it exists and the new one does not.
pub const LEGACY_STATE_DIR_NAME: &str = ".pipe";
/// Environment variable that overrides the state directory.
pub const STATE_DIR_ENV: &str = "RADAIO_STATE_DIR";
