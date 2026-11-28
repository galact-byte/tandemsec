//! Window rules for the desktop build of the tandemsec web interface.

use std::path::{Path, PathBuf};

use url::Url;

/// Whether the window may navigate from the start link to `target`: only
/// pages of the same local server (scheme, host and port) load in the window.
/// Opaque origins (`file:`, `javascript:`, `data:`) never match.
pub fn stays_inside(start: &Url, target: &Url) -> bool {
    let origin = start.origin();
    origin.is_tuple() && origin == target.origin()
}

/// Where the webview keeps its cache and cookies: inside the tandemsec data
/// directory, so a portable copy leaves nothing in the user profile.
pub fn webview_dir(data: &Path) -> PathBuf {
    data.join("webview")
}
