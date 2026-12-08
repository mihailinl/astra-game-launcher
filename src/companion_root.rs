// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The desktop companion's USER root, as every destination below it uses it
//! (`${astra_pack_inbox}`, [`crate::pack_inbox`]; `${astra_accessories}`, [`crate::accessories`]):
//! the root a caller names and how it is judged, the folders walked below it without following a
//! link, the engine's id rule for a folder name, and the HOLDS — one dot-led file per profile
//! inside a folder several installs share, which the engine never reads.
//!
//! `<user root>` is the `ASTRA_USER_PACK` Astra pairs with the engine (the daemon's
//! `CompanionLocation`), and only the caller can name it
//! ([`crate::plan_install_with_user_pack_root`], the CLI's `--user-pack-root`).

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::digest::sha256_hex;
use crate::error::{LauncherError, Result, codes};
use crate::paths::{
    LEDGER_FILE, absolute, canonical_dir, check_component, prepare_target, require_local,
    resolve_lenient, windows_text_verdict, write_atomic,
};

/// A hold's name: `.astra-launcher-<16 hex digits>.holds`.
const HOLD_PREFIX: &str = ".astra-launcher-";
const HOLD_EXT: &str = ".holds";
/// The hold the LAST uninstall leaves in a folder it could not remove (a file the person changed
/// or put there): one per folder, whichever profile wrote it, naming the integration, so a later
/// install of it takes the folder back (and no other integration's can). An accessory pack's
/// folder ([`crate::accessories`]) and a game plugin folder ([`crate::known_loader`]) alike.
pub(crate) const LEFT_HOLD: &str = ".astra-launcher-left.holds";

/// The most of another profile's hold read.
const MAX_HOLD: u64 = 64 * 1024;

pub(crate) fn escapes(path: &Path, reason: &str) -> LauncherError {
    LauncherError::new(codes::PATH_ESCAPES)
        .with("path", path.display().to_string())
        .with("reason", reason)
}

/// The engine's id rule (`valid_integration_id`, and `config::accessories::valid_id`):
/// `[a-z0-9._-]{1,64}`, not dot-led — an inbox folder, a uid's tail and an accessory pack alike.
pub(crate) fn engine_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

/// [`engine_id`] as a folder's name: one the engine reads, and a name Windows keeps as written (no
/// trailing dot, no device name).
pub(crate) fn folder_id_ok(id: &str) -> bool {
    engine_id(id) && check_component(id)
}

/// The user root a caller named, or a ledger recorded: an absolute local path with no `..`,
/// judged both by this machine's rules ([`require_local`]) and by its text as Windows reads it
/// ([`windows_text_verdict`]: a share, a device or a verbatim namespace is refused on every
/// machine), before anything touches it.
pub(crate) fn check_root(root: &Path) -> Result<()> {
    // The text first, so a share is `unc` on every machine (on Linux `\\host\x` is otherwise a
    // relative name, and `//host/x` a local one).
    windows_text_verdict(&root.to_string_lossy()).map_err(|reason| escapes(root, reason))?;
    require_local(root)?;
    if root.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(escapes(root, "parent"));
    }
    Ok(())
}

/// The user root as planning judges it: absolute, never overlapping the game's folder
/// (`path-escapes{reason=overlap}`), and a folder or nothing yet (the install makes it, as the
/// engine would at its first start): `unavailable{reason=not-a-directory}` otherwise.
/// `canonical` is the folder as it is now, when it exists.
pub(crate) struct PlannedRoot {
    pub(crate) user_root: PathBuf,
    pub(crate) canonical: Option<PathBuf>,
}

pub(crate) fn plan_root(
    root: &Path,
    game_dir: &Path,
    unavailable: &'static str,
    overlap: &str,
) -> Result<PlannedRoot> {
    check_root(root)?;
    let user_root = absolute(root)?;
    let resolved = resolve_lenient(&user_root)?;
    if resolved.starts_with(game_dir) || game_dir.starts_with(&resolved) {
        return Err(escapes(&user_root, overlap));
    }
    let canonical = match fs::metadata(&user_root) {
        Ok(m) if m.is_dir() => Some(canonical_dir(&user_root)?),
        Ok(_) => {
            return Err(LauncherError::new(unavailable)
                .with("reason", "not-a-directory")
                .with("path", user_root.display().to_string()));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(LauncherError::io_at(&e, &user_root)),
    };
    Ok(PlannedRoot {
        user_root,
        canonical,
    })
}

/// The recorded user root an uninstall acts in, canonical: `None` when it is gone (or no folder),
/// so is the companion data below it.
pub(crate) fn open_recorded_root(user_root: &Path) -> Result<Option<PathBuf>> {
    match fs::metadata(user_root) {
        Ok(m) if m.is_dir() => canonical_dir(user_root).map(Some),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(LauncherError::io_at(&e, user_root)),
    }
}

/// The folder `rel` below the canonical `root` as it is now: `Some` when every folder on the way
/// is a real folder, `None` when one is missing; `path-escapes` for a link or a file on the way.
/// Creates nothing.
pub(crate) fn existing_dir(root: &Path, rel: &[&str]) -> Result<Option<PathBuf>> {
    let mut cur = root.to_path_buf();
    for c in rel {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => return Err(escapes(&cur, "link")),
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(escapes(&cur, "not-a-directory")),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(LauncherError::io_at(&e, &cur)),
        }
    }
    Ok(Some(cur))
}

/// Whether two user roots are one folder.
pub(crate) fn same_root(a: &Path, b: &Path) -> bool {
    match (resolve_lenient(a), resolve_lenient(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// The hold of the profile at the canonical `profile`: its name in a shared folder.
pub(crate) fn hold_name(profile: &Path) -> String {
    let key = sha256_hex(profile.to_string_lossy().as_bytes());
    format!("{HOLD_PREFIX}{}{HOLD_EXT}", &key[..16])
}

/// Writes `hold` as the hold of `profile` in the folder `dir` (below the canonical `root`), the
/// folders on the way made through the jail ([`prepare_target`]).
pub(crate) fn write_hold<T: Serialize>(
    root: &Path,
    dir: &[String],
    profile: &Path,
    hold: &T,
) -> Result<()> {
    write_hold_named(root, dir, &hold_name(profile), hold)
}

/// [`write_hold`] under a name of the caller's, which must be a hold's
/// (`.astra-launcher-<…>.holds`, so [`holds_in`] reads it).
pub(crate) fn write_hold_named<T: Serialize>(
    root: &Path,
    dir: &[String],
    name: &str,
    hold: &T,
) -> Result<()> {
    debug_assert!(name.starts_with(HOLD_PREFIX) && name.ends_with(HOLD_EXT));
    let text = serde_json::to_vec_pretty(hold).map_err(LauncherError::io)?;
    let mut rel = dir.to_vec();
    rel.push(name.to_owned());
    write_atomic(&prepare_target(root, &rel)?, &text)
}

/// Removes the hold of `profile` from `dir`, if it is a file there.
pub(crate) fn remove_hold(dir: &Path, profile: &Path) -> Result<()> {
    let p = dir.join(hold_name(profile));
    if fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
        fs::remove_file(&p).map_err(|e| LauncherError::io_at(&e, &p))?;
    }
    Ok(())
}

/// The holds in `dir` but `own` (a hold's name), each read as a `T` and paired with its name. One
/// that is no file, too large or does not read as a `T` is left out: it holds nothing.
pub(crate) fn holds_in<T: DeserializeOwned>(dir: &Path, own: &str) -> Vec<(String, T)> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name == own || !name.starts_with(HOLD_PREFIX) || !name.ends_with(HOLD_EXT) {
            continue;
        }
        let p = e.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !m.is_file() || m.len() > MAX_HOLD {
            continue;
        }
        let Ok(Ok(hold)) = fs::read(&p).map(|b| serde_json::from_slice::<T>(&b)) else {
            continue;
        };
        out.push((name, hold));
    }
    out
}

/// **A folder one integration claims whole** — an accessory pack's ([`crate::accessories`]), a game
/// plugin folder or a community integration's own folder in the game ([`crate::game_folders`]):
/// claimed by creating it ([`claim_folder`]), held while installed, and — when the last
/// uninstall cannot remove it because something stays in it — left with a [`LEFT_HOLD`] naming the
/// integration ([`leave_folder`]), which a later install of it takes back ([`take_back`]).
/// Another integration's install is refused there. The one set of rules for all three.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct LeftHold {
    pub(crate) schema: u32,
    pub(crate) integration: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) profile: Option<PathBuf>,
    #[serde(default)]
    pub(crate) left: bool,
}

/// What every hold names: the integration.
#[derive(Deserialize)]
struct Names {
    integration: String,
}

/// Whether a hold in `dir` (any: a profile's or a left one) names `integration`.
pub(crate) fn held_by(dir: &Path, integration: &str) -> bool {
    holds_in::<Names>(dir, "")
        .iter()
        .any(|(_, h)| h.integration == integration)
}

/// Claims `<parent>/<name>` (`parent` a real folder) for `integration`: the folder is CREATED here
/// (`create_dir`, which only one caller can win), or it already exists, a real folder, and a hold
/// in it names `integration` (or `ours`: the caller knows it is this integration's). `Ok(false)`:
/// it is someone else's. A link in its place is `path-escapes`.
pub(crate) fn claim_folder(
    parent: &Path,
    name: &str,
    integration: &str,
    ours: bool,
) -> Result<bool> {
    let dir = parent.join(name);
    match fs::create_dir(&dir) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => match fs::symlink_metadata(&dir) {
            Ok(m) if m.file_type().is_symlink() => Err(escapes(&dir, "link")),
            Ok(m) if m.is_dir() => Ok(ours || held_by(&dir, integration)),
            Ok(_) => Ok(false),
            Err(e) => Err(LauncherError::io_at(&e, &dir)),
        },
        Err(e) => Err(LauncherError::io_at(&e, &dir)),
    }
}

/// The last uninstall's end for a claimed folder `dir` (`rel` below the canonical `root`, the
/// integration's files already gone): removed when empty, else left with `hold` as its
/// [`LEFT_HOLD`]. Whether it was removed.
pub(crate) fn leave_folder<T: Serialize>(
    root: &Path,
    rel: &[String],
    dir: &Path,
    hold: &T,
) -> Result<bool> {
    if fs::remove_dir(dir).is_ok() {
        return Ok(true);
    }
    if fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        write_hold_named(root, rel, LEFT_HOLD, hold)?;
    }
    Ok(false)
}

/// An install's end for a claimed folder `dir`: a [`LEFT_HOLD`] in it has done its job.
pub(crate) fn take_back(dir: &Path) -> Result<()> {
    let left = dir.join(LEFT_HOLD);
    if fs::symlink_metadata(&left).is_ok_and(|m| m.is_file()) {
        fs::remove_file(&left).map_err(|e| LauncherError::io_at(&e, &left))?;
    }
    Ok(())
}

/// Whether a hold's profile still holds a ledger: a hold whose profile no longer does (removed
/// by hand) holds nothing. A file on disk names the profile, so it is judged before it is touched.
pub(crate) fn profile_alive(profile: &Path) -> bool {
    check_root(profile).is_ok()
        && fs::symlink_metadata(profile.join(LEDGER_FILE)).is_ok_and(|m| m.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_id_is_what_the_engine_reads() {
        for ok in ["astra.peak", "a", "a-b_c.d", "0", &"a".repeat(64)] {
            assert!(engine_id(ok), "{ok}");
        }
        for bad in [
            "",
            ".hidden",
            "..",
            "Astra.Peak",
            "a/b",
            "a b",
            "a:b",
            &"a".repeat(65),
        ] {
            assert!(!engine_id(bad), "{bad}");
        }
        // A trailing dot Windows drops, a device name Windows opens: never a folder of ours.
        for bad in ["a.", "con", "nul", "com1", "lpt9"] {
            assert!(!folder_id_ok(bad), "{bad}");
        }
    }

    /// The user root as Windows reads its text, on every machine: a share, a device, a verbatim
    /// namespace or a drive-relative path is refused before anything touches it; `..` too.
    #[test]
    fn a_user_root_is_a_local_absolute_folder_on_every_machine() {
        let reason = |s: &str| {
            check_root(Path::new(s))
                .unwrap_err()
                .param("reason")
                .unwrap_or_default()
                .to_owned()
        };
        assert_eq!(reason(r"\\server\share\pack"), "unc");
        assert_eq!(reason("//server/share/pack"), "unc");
        assert_eq!(reason(r"\\?\UNC\server\share\pack"), "verbatim-unc");
        assert_eq!(reason(r"\\.\pipe\pack"), "device");
        assert_eq!(reason(r"\\?\GLOBALROOT\Device\x"), "verbatim");
        assert_eq!(reason("C:pack"), "not-absolute");
        assert_eq!(reason("relative/pack"), "not-absolute");
        if cfg!(windows) {
            assert!(
                check_root(Path::new(
                    r"C:\Users\me\AppData\Roaming\Astra\companion\pack"
                ))
                .is_ok()
            );
            assert!(check_root(Path::new(r"\\?\C:\Users\me\pack")).is_ok());
            assert_eq!(reason(r"C:\Users\me\..\pack"), "parent");
        } else {
            assert!(check_root(Path::new("/home/me/.config/astra/companion/pack")).is_ok());
            assert_eq!(reason("/home/me/../pack"), "parent");
            // `C:\…` is a relative name here, never a drive.
            assert_eq!(reason(r"C:\Users\me\pack"), "not-absolute");
        }
    }
}
