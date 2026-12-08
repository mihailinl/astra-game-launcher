// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A mod loader the player already has beside the game, shared instead of refused: the package's
//! own copy of it is not written ([`crate::GameAction::ShareLoader`]), Play checks the player's
//! still does the job, and uninstall leaves it exactly as it is. The one table, [`KnownLoader`]:
//!
//! - **Doorstop** ([`crate::doorstop`]): another mod manager's Unity Doorstop proxy, by any
//!   hijack-loaded name, shared when it honours every Doorstop option the launch passes — judged
//!   from its bytes against ours ([`crate::doorstop::stands_in`]).
//! - **RED4ext** (0.9.0; WopsS/RED4ext): Cyberpunk 2077's plugin loader. Its loader
//!   `winmm.dll` beside the program finds the game's install folder from the program's path and
//!   loads `<install folder>/red4ext/RED4ext.dll`, which loads every plugin in
//!   `<install folder>/red4ext/plugins/`. Shared when BOTH: the `winmm.dll` beside the program is
//!   RED4ext's loader ([`is_red4ext_loader`]) for the program's machine, and
//!   `${game_root}/red4ext/RED4ext.dll` is a file. Then the package's own `winmm.dll` and
//!   `RED4ext.dll` there are shared, and only its plugin is placed. Ours must be RED4ext's loader
//!   too, as with Doorstop: a package shipping another `winmm.dll` never stands in for theirs.
//!   Which RED4ext version: not the launcher's question — RED4ext refuses a plugin built for
//!   another one itself.
//!
//! A known loader may name a **plugin folder** ([`KnownLoader::plugins`]): a package's files in
//! a folder directly below it (`${game_root}/red4ext/plugins/<name>/`) claim that folder whole.
//! A folder there that exists and is not this integration's — no file of the installed ledger
//! below it, and no [`LEFT_HOLD`] of this integration in it — is `plugin-folder-taken{folder}`;
//! the last uninstall removes what is left of it once empty, or leaves that hold in it so that
//! the integration takes it back later (as `crate::accessories` keeps a pack folder).

use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::companion_root::{LEFT_HOLD, holds_in, write_hold_named};
use crate::digest::sha256_hex;
use crate::doorstop;
use crate::error::{LauncherError, Result, codes};
use crate::game_dirs::GameDirs;
use crate::ledger::Ledger;
use crate::package::{GiPackage, PackFile};
use crate::paths::{Root, find_any_case};

/// A loader a player may already have, which an install shares rather than replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KnownLoader {
    Doorstop,
    Red4ext,
}

/// RED4ext's loader, beside the program.
const RED4EXT_PROXY: &str = "winmm.dll";
/// RED4ext itself, below the install folder.
const RED4EXT_CORE: &[&str] = &["red4ext", "RED4ext.dll"];
/// RED4ext's plugin folder, below the install folder.
const RED4EXT_PLUGINS: &[&str] = &["red4ext", "plugins"];
/// What RED4ext's loader writes in its version resource's `FileDescription` ("The loader for
/// RED4ext.", `src/loader/Resource.rc` and `cmake/ConfigureResourceRc.cmake` alike).
const RED4EXT_MARK: &str = "red4ext";

impl KnownLoader {
    const ALL: [KnownLoader; 2] = [KnownLoader::Doorstop, KnownLoader::Red4ext];

    /// The plugin folder its plugins go in, below the install folder: each folder below it a
    /// package places files in is claimed whole.
    fn plugins(self) -> Option<&'static [&'static str]> {
        match self {
            KnownLoader::Doorstop => None,
            KnownLoader::Red4ext => Some(RED4EXT_PLUGINS),
        }
    }
}

/// The spelling ([`GameDirs::spelling`]) of a path below the install folder.
fn spelled(dirs: &GameDirs, below_root: &[&str]) -> String {
    let rel: Vec<String> = below_root.iter().map(|c| (*c).to_owned()).collect();
    dirs.spelling(Root::Install, &rel)
}

/// The spellings of RED4ext's two files: its loader beside the program, and itself.
fn red4ext_files(dirs: &GameDirs) -> [String; 2] {
    [RED4EXT_PROXY.to_owned(), spelled(dirs, RED4EXT_CORE)]
}

/// Whether `rel` (a spelling) is one of RED4ext's two files, in any letter case.
fn is_red4ext_file(dirs: &GameDirs, rel: &str) -> bool {
    red4ext_files(dirs)
        .iter()
        .any(|f| f.eq_ignore_ascii_case(rel))
}

/// Whether `bytes` is RED4ext's loader: a PE image whose version resource's `FileDescription`
/// names RED4ext. A cheap content check is enough: sharing only means the launcher does not touch
/// that file, and a file that merely claims the name loads nothing of ours.
pub(crate) fn is_red4ext_loader(bytes: &[u8]) -> bool {
    doorstop::pe_machine(bytes).is_some()
        && crate::engines::mods::pe::version_value_of_bytes(bytes, "FileDescription")
            .is_some_and(|d| d.to_ascii_lowercase().contains(RED4EXT_MARK))
}

/// The player's RED4ext, as it is now: the digest of the loader beside the program (from the bytes
/// judged), when it is RED4ext's for `exe_machine` and RED4ext itself is a file below the install
/// folder. `None` otherwise. Nothing is followed through a link.
fn red4ext_present(dirs: &GameDirs, exe_machine: Option<u16>) -> Option<String> {
    let proxy = find_any_case(dirs.exe(), &[RED4EXT_PROXY])?;
    let bytes = doorstop::read_proxy(&proxy)?;
    if !is_red4ext_loader(&bytes)
        || exe_machine.is_none()
        || doorstop::pe_machine(&bytes) != exe_machine
    {
        return None;
    }
    let core = find_any_case(dirs.root(), RED4EXT_CORE)?;
    let below = core.strip_prefix(dirs.root()).ok()?;
    // Every folder on the way a real folder, the file a real file.
    let mut cur = dirs.root().to_path_buf();
    for c in below.components() {
        cur.push(c);
        let m = std::fs::symlink_metadata(&cur).ok()?;
        if m.file_type().is_symlink() {
            return None;
        }
    }
    std::fs::symlink_metadata(&core)
        .is_ok_and(|m| m.is_file())
        .then(|| sha256_hex(&bytes))
}

/// Planning: the digest of the file already at `path` — where the package's game file `f`, spelled
/// `rel`, goes — when it is part of a known loader the player has that does what ours was shipped
/// to do: then it is shared, never written. `None`: not shared. `hijack`: the name is one a
/// loader hijack-loads by ([`crate::plan::LoaderPolicy::hijack`]): only then is it asked as a
/// Doorstop.
pub(crate) fn share(
    pkg: &GiPackage,
    f: &PackFile,
    rel: &str,
    path: &Path,
    dirs: &GameDirs,
    exe_machine: Option<u16>,
    hijack: bool,
) -> Result<Option<String>> {
    for loader in KnownLoader::ALL {
        let shared = match loader {
            KnownLoader::Doorstop if hijack => {
                let Some(theirs) = doorstop::read_proxy(path) else {
                    continue;
                };
                let ours = pkg.read(&mut pkg.archive()?, f)?;
                let args = &pkg.manifest().launch.args;
                doorstop::stands_in(&ours, &theirs, exe_machine, args).then(|| sha256_hex(&theirs))
            }
            KnownLoader::Doorstop => None,
            KnownLoader::Red4ext => red4ext_share(pkg, rel, path, dirs, exe_machine)?,
        };
        if shared.is_some() {
            return Ok(shared);
        }
    }
    Ok(None)
}

/// [`share`] for RED4ext: `rel` is one of its two files, the package's own loader is RED4ext's,
/// and the player's RED4ext is there ([`red4ext_present`]). The digest is of the file at `path`
/// as read now.
fn red4ext_share(
    pkg: &GiPackage,
    rel: &str,
    path: &Path,
    dirs: &GameDirs,
    exe_machine: Option<u16>,
) -> Result<Option<String>> {
    if !is_red4ext_file(dirs, rel) {
        return Ok(None);
    }
    let Some(ours) = pkg.game_files.iter().find(|g| {
        dirs.spelling(g.root, &g.rel)
            .eq_ignore_ascii_case(RED4EXT_PROXY)
    }) else {
        return Ok(None);
    };
    if !is_red4ext_loader(&pkg.read(&mut pkg.archive()?, ours)?) {
        return Ok(None);
    }
    let Some(proxy) = red4ext_present(dirs, exe_machine) else {
        return Ok(None);
    };
    if rel.eq_ignore_ascii_case(RED4EXT_PROXY) {
        return Ok(Some(proxy));
    }
    Ok(read_file(path).map(|b| sha256_hex(&b)))
}

/// A plain file's bytes (a link is never followed), at most [`MAX_SHARED_BYTES`].
fn read_file(path: &Path) -> Option<Vec<u8>> {
    if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_SHARED_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    (buf.len() as u64 <= MAX_SHARED_BYTES).then_some(buf)
}

/// The most of a shared loader's file read to hash it (RED4ext's own DLL is a few MB).
const MAX_SHARED_BYTES: u64 = 64 * 1024 * 1024;

/// Whether an install's game files (`rels`, spellings) include RED4ext itself: only then is the
/// `winmm.dll` among them RED4ext's loader (a Doorstop may go by that name too).
pub(crate) fn ships_red4ext<'a>(dirs: &GameDirs, mut rels: impl Iterator<Item = &'a str>) -> bool {
    let core = spelled(dirs, RED4EXT_CORE);
    rels.any(|r| r.eq_ignore_ascii_case(&core))
}

/// Play: whether the file of the install at `rel` that is a known loader's — shared, reused, or
/// ours relinked — still does the job. One of RED4ext's files of an install that ships RED4ext
/// (`red4ext`, [`ships_red4ext`]): the player's RED4ext is still there ([`red4ext_present`]);
/// any other: `doorstop` of the proxy's bytes, as read now.
pub(crate) fn still_serves(
    dirs: &GameDirs,
    rel: &str,
    path: Option<&Path>,
    exe_machine: Option<u16>,
    red4ext: bool,
    doorstop: &dyn Fn(&[u8]) -> bool,
) -> bool {
    if red4ext && is_red4ext_file(dirs, rel) {
        return red4ext_present(dirs, exe_machine).is_some();
    }
    path.and_then(doorstop::read_proxy)
        .is_some_and(|bytes| doorstop(&bytes))
}

/// Play: whether a file at `rel` of an install that ships RED4ext (`red4ext`) is one of RED4ext's,
/// which the player may update over ours: then it is theirs once their RED4ext is there
/// ([`still_serves`]), as a Doorstop proxy relinked by its manager is.
pub(crate) fn relinkable(dirs: &GameDirs, rel: &str, red4ext: bool) -> bool {
    red4ext && is_red4ext_file(dirs, rel)
}

/// The plugin folders `rels` (spellings) place files in: each a known loader's plugin folder's
/// child, as its spelling's components, once each (by letter case).
fn plugin_folders<'a>(dirs: &GameDirs, rels: impl Iterator<Item = &'a str>) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    let roots: Vec<Vec<String>> = KnownLoader::ALL
        .iter()
        .filter_map(|l| l.plugins())
        .map(|p| {
            // The spelling of a file two below it: the folder's own spelling is what precedes.
            let mut probe: Vec<&str> = p.to_vec();
            probe.extend(["x", "y"]);
            let s = spelled(dirs, &probe);
            let mut comps: Vec<String> = s.split('/').map(str::to_owned).collect();
            comps.truncate(comps.len() - 2);
            comps
        })
        .collect();
    for rel in rels {
        let comps: Vec<&str> = rel.split('/').collect();
        for root in &roots {
            let below = comps.len() > root.len() + 1
                && root
                    .iter()
                    .zip(&comps)
                    .all(|(a, b)| a.eq_ignore_ascii_case(b));
            if !below {
                continue;
            }
            let folder: Vec<String> = comps[..=root.len()]
                .iter()
                .map(|c| (*c).to_owned())
                .collect();
            if !out.iter().any(|o| {
                o.len() == folder.len()
                    && o.iter()
                        .zip(&folder)
                        .all(|(a, b)| a.eq_ignore_ascii_case(b))
            }) {
                out.push(folder);
            }
        }
    }
    out
}

/// Whether `ledger` places a game file below `folder` (a spelling's components).
fn places_below(ledger: &Ledger, folder: &[String]) -> bool {
    ledger.game_files.iter().any(|g| {
        let comps: Vec<&str> = g.rel.split('/').collect();
        comps.len() > folder.len()
            && folder
                .iter()
                .zip(&comps)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

/// The hold the last uninstall leaves in a plugin folder it could not remove: it names the
/// integration, so a later install of it takes the folder back, and no other integration's can.
#[derive(Debug, Serialize, Deserialize)]
struct LeftHold {
    integration: String,
    #[serde(default)]
    left: bool,
}

/// Whether the left hold in `dir` names `integration`.
fn left_for(dir: &Path, integration: &str) -> bool {
    holds_in::<LeftHold>(dir, "")
        .iter()
        .any(|(name, h)| name == LEFT_HOLD && h.left && h.integration == integration)
}

fn taken(folder: &[String]) -> LauncherError {
    LauncherError::new(codes::PLUGIN_FOLDER_TAKEN).with("folder", folder.join("/"))
}

/// Planning: every plugin folder `rels` (the plan's spellings) place files in is absent, or this
/// integration's — `here` (the installed ledger, when its files are in these folders) places a
/// file below it, or it holds this integration's left hold. `plugin-folder-taken{folder}`
/// otherwise (the player's own plugin, another integration's); `path-escapes` for a link or a
/// file on the way.
pub(crate) fn check_plugin_folders<'a>(
    dirs: &GameDirs,
    rels: impl Iterator<Item = &'a str>,
    here: Option<&Ledger>,
    integration: &str,
) -> Result<()> {
    for folder in plugin_folders(dirs, rels) {
        // The folder, when it and every folder on the way are real folders (a link is
        // `path-escapes`; a file in its place is the install's own refusal as it writes).
        let mut probe = folder.clone();
        probe.push("x".to_owned());
        let Some(dir) = dirs
            .existing_target(&probe)?
            .and_then(|p| p.parent().map(Path::to_path_buf))
        else {
            continue;
        };
        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        if here.is_some_and(|l| places_below(l, &folder)) || left_for(&dir, integration) {
            continue;
        }
        return Err(taken(&folder));
    }
    Ok(())
}

/// Install: the left hold in each plugin folder the plan places files in goes, once its files are
/// in place: the ledger holds the folder now.
pub(crate) fn take_back<'a>(dirs: &GameDirs, rels: impl Iterator<Item = &'a str>) {
    for folder in plugin_folders(dirs, rels) {
        let hold = dirs.path_of(&folder).join(LEFT_HOLD);
        if std::fs::symlink_metadata(&hold).is_ok_and(|m| m.is_file()) {
            let _ = std::fs::remove_file(&hold);
        }
    }
}

/// Uninstall, once the game files are undone: each plugin folder `ledger` placed files in goes
/// when nothing but empty folders is left in it; otherwise (a file the player changed or put
/// there, one our plugin wrote) it stays with a left hold naming the integration. Best effort:
/// the files are undone already. A link is never followed or removed through.
pub(crate) fn leave_plugin_folders(dirs: &GameDirs, ledger: &Ledger) {
    let rels = ledger.game_files.iter().map(|g| g.rel.as_str());
    for folder in plugin_folders(dirs, rels) {
        let dir = dirs.path_of(&folder);
        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        remove_empty(&dir);
        if std::fs::remove_dir(&dir).is_ok() {
            continue;
        }
        let hold = LeftHold {
            integration: ledger.integration.id.clone(),
            left: true,
        };
        let (base, rel) = dirs.locate(&folder);
        let _ = write_hold_named(base, rel, LEFT_HOLD, &hold);
    }
}

/// Removes every empty folder below `dir` (deepest first), never following a link.
fn remove_empty(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
            remove_empty(&p);
            let _ = std::fs::remove_dir(&p);
        }
    }
}
