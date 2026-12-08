// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `${astra_accessories}`: a game integration's accessory packs — the things a game puts ON the
//! desktop companion by id (armour, a hat) — placed where the companion's engine reads them
//! (astra-companion `docs/integration-packs.md` §1, §3; the engine's reader is its
//! `config/accessories.rs`).
//!
//! A `[[files]]` entry whose destination is `${astra_accessories}/<pack>/` (a folder, from a
//! `dir/**`) or `${astra_accessories}/<pack>/<rel>` (one file) places files in
//! `<user root>/accessories/<pack>/`. The engine reads that folder DIRECTLY — no inbox, no import
//! step: placing the folder is the install, and removing it is the uninstall. `<user root>` is the
//! companion's user root ([`crate::companion_root`]), the one `${astra_pack_inbox}` uses, and only
//! the caller names it: a plan of a package that places a pack without it is
//! `accessories-unavailable{reason=no-user-root}`, never a guessed path. (A code of its own, not
//! `pack-inbox-unavailable`: Astra words each code for the person, and that one says "animations".)
//!
//! - **What may go in a pack folder** (`accessory-pack-invalid{pack, file, reason}` when the
//!   package is opened): `<pack>` is an id the engine reads (`[a-z0-9._-]{1,64}`, not dot-led);
//!   the folder holds `accessories.toml` (at most the engine's `MAX_TOML_BYTES`, TOML with an
//!   integer `schema` ≥ 1 and `[[items]]` whose every `file` passes the engine's `file_ref_ok` and
//!   is placed in the SAME pack folder, spelled exactly so) and the `.glb`/`.vrm` models those
//!   items name (any letter case of the extension; at most 16 MiB each, the engine's
//!   `MAX_ITEM_BYTES`; each read from an entry of the release that is itself a content-typed model
//!   of that extension, glTF binary magic for both). Nothing else: no file no item names, no
//!   dot-led name, and `..`, a link or a drive never get this far (the jail, the zip's own
//!   checks). The engine's full reader is not re-implemented here: it judges bones, offsets and
//!   the rest at load, and warns the game; this keeps the install sane.
//! - **Whose folder**: one that exists and holds no hold of THIS integration (the person's own
//!   pack, a Studio import, another integration's) is never written into: the plan is refused
//!   (`accessory-pack-taken{pack}`). An update of the same integration replaces its own files.
//! - **The writes**: jailed below the root as `${astra_pack_inbox}`'s are
//!   ([`crate::paths::prepare_target`]: folders made one by one, a link on the way refused, a root
//!   that overlaps the game's folder refused); each file is a dot-led temporary file plus a
//!   rename; the models FIRST and `accessories.toml` LAST, so the engine never reads a toml naming
//!   a model not there yet. An update removes a file it no longer ships while it still has our
//!   digest.
//! - **Holds**: every profile that placed a pack leaves a hold in its folder
//!   (`.astra-launcher-<key>.holds`, naming the integration and the profile). The engine reads only
//!   `accessories.toml` (`config/accessories.rs:374`, `dir.join(FILE)`) and the files its items
//!   name (`:441`, `dir.join(&item.file)`), and the Studio's catalogue only `pack.json`
//!   (`render/accessory/catalog.rs:76`), so a dot-led hold is inert to both. An uninstall leaves a
//!   pack another profile's live install holds as it is; the last one removes the files that
//!   still have our digest (one the person changed stays, reported in `kept`), then the folder
//!   once it is empty. When something stays in it (that changed file, a `.DS_Store`, a file the
//!   person put there), it keeps one hold that holds nothing but names the integration
//!   (`.astra-launcher-left.holds`): a later install of the same integration takes the folder
//!   back, and no other integration's can.
//!
//! Launchers before 0.8.0 refuse the placeholder when they parse the manifest
//! (`unknown-placeholder`): launcher 0.7.1 is what Astra 0.2.8 pins, so a release that uses it
//! needs `min_astra` 0.2.9 (`gi-probe compat`: `needs-newer-astra{min_astra}`). A ledger that
//! records a pack is schema 6, which older launchers refuse (`schema-too-new`) rather than
//! uninstall leaving the pack on her.

use std::collections::BTreeSet;
use std::fs;
use std::io::Cursor;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::companion_root::{
    PlannedRoot, check_root, existing_dir, folder_id_ok, holds_in, open_recorded_root, plan_root,
    profile_alive, remove_hold, same_root, write_hold, write_hold_named,
};
use crate::ctx::Ctx;
use crate::error::{LauncherError, Result, codes};
use crate::ledger::{Ledger, LedgerFile};
use crate::package::{GiPackage, PackFile};
use crate::paths::{
    FileState, JailPath, canonical_dir, check_component, check_regular_or_absent, existing_target,
    file_state, plain, prepare_target, write_atomic,
};

/// The placeholder's name.
pub(crate) const VARIABLE: &str = "astra_accessories";
/// The destination root as a manifest writes it.
pub(crate) const DESTINATION: &str = "${astra_accessories}";
/// The folder below the user root (the engine's `config::accessories::DIR`).
const DIR: &str = "accessories";
/// A pack's manifest in its folder (the engine's `FILE`).
pub(crate) const FILE: &str = "accessories.toml";
/// The largest `accessories.toml` the engine reads (`MAX_TOML_BYTES`).
const MAX_TOML_BYTES: u64 = 256 << 10;
/// The largest model the engine loads (`render::accessory::worn_set::MAX_ITEM_BYTES`).
const MAX_MODEL_BYTES: u64 = 16 << 20;
/// The models an item may name (the engine's `MODEL_EXTS`), as [`crate::content::extension`]
/// spells them.
const MODEL_EXTS: [&str; 2] = [".glb", ".vrm"];

/// `${astra_accessories}`'s packs, as an install would place them: the plan's
/// [`crate::InstallPlan::accessories`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessoriesPlan {
    /// The companion's user root the caller named (`ASTRA_USER_PACK`), absolute, as given.
    pub user_root: PathBuf,
    /// In the manifest's order.
    pub packs: Vec<AccessoryPackPlan>,
}

/// One accessory pack an install places.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessoryPackPlan {
    /// The pack's id: what a game wears its items by (`<pack>/<item>`).
    pub pack: String,
    /// `<user root>/accessories/<pack>/`: where its files go.
    pub dir: PathBuf,
    /// In the order they are written: the models, then `accessories.toml`.
    pub files: Vec<AccessoryFile>,
}

/// One file of an accessory pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessoryFile {
    /// Below the pack's folder, `/`-separated, as `accessories.toml` names it.
    pub rel: String,
    pub sha256: String,
    pub size: u64,
}

/// The packs an install placed: [`crate::Ledger::accessories`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerAccessories {
    /// The user root they went below, as the plan gave it.
    pub user_root: PathBuf,
    pub packs: Vec<LedgerAccessoryPack>,
}

/// One pack an install placed, and its files (`rel` below the pack's folder).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerAccessoryPack {
    pub pack: String,
    pub files: Vec<LedgerFile>,
}

/// What an uninstall did to the accessory packs: [`crate::UninstallReport::accessories`]. Files
/// are named `<pack>/<rel>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessoriesReport {
    /// Files of ours, with our digest: removed.
    #[serde(default)]
    pub removed: Vec<String>,
    /// Files of ours that changed since (the person edited them), or a link or a folder in their
    /// place: left where they are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<String>,
    /// Packs another profile's install of the integration still holds: left as they are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held: Vec<String>,
    /// Packs whose folder went, empty.
    #[serde(default)]
    pub packs_removed: Vec<String>,
    /// Something was not done, and why: `root-missing` (the user root is gone, and the packs
    /// with it), `path-escapes` (a ledger record this launcher never writes, or a link or a file
    /// on the way to a pack's folder: never written through).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
}

/// A pack of the package: [`GiPackage`]'s, read when it is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccessoryPack {
    pub(crate) pack: String,
    /// Each `rel` is `<pack>/<rel below the folder>`, in the order they are written: the models in
    /// the manifest's order, then `accessories.toml`.
    pub(crate) files: Vec<PackFile>,
}

impl AccessoryPack {
    /// `f`'s path below the pack's folder.
    fn rel(f: &PackFile) -> String {
        f.rel[1..].join("/")
    }
}

/// A hold: the profile that placed a pack, and for which integration.
#[derive(Serialize, Deserialize)]
struct Hold {
    schema: u32,
    integration: String,
    /// The canonical profile.
    profile: PathBuf,
    /// Written by the LAST uninstall when the folder could not go (a file the person changed or
    /// put there, a `.DS_Store`): it holds nothing, and keeps the folder the integration's, so a
    /// later install of it takes the folder back (and no other integration's can).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    left: bool,
}

/// [`Hold::left`]'s name: one per folder, whichever profile wrote it.
const LEFT_HOLD: &str = ".astra-launcher-left.holds";

fn invalid(reason: &str) -> LauncherError {
    LauncherError::new(codes::ACCESSORY_PACK_INVALID).with("reason", reason)
}

fn is_model_name(name: &str) -> bool {
    MODEL_EXTS.contains(&crate::content::extension(name).as_str())
}

/// The engine's `file_ref_ok`: relative, every component a plain name (no `..`, `.`, root or
/// drive), no backslash or colon, a model's extension.
fn engine_file_ref_ok(file: &str) -> bool {
    if file.is_empty() || file.contains('\\') || file.contains(':') {
        return false;
    }
    let p = Path::new(file);
    let ext = p
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    p.components().all(|c| matches!(c, Component::Normal(_)))
        && ext.is_some_and(|e| e == "glb" || e == "vrm")
}

/// A path below a pack's folder as this launcher writes one: plain components a file system keeps
/// as written, none dot-led (the engine leaves dot-led names alone, and the holds and temporary
/// files are dot-led).
fn rel_ok(rel: &str) -> bool {
    !rel.is_empty()
        && rel
            .split('/')
            .all(|c| check_component(c) && !c.starts_with('.'))
}

/// [`Manifest::parse`](crate::Manifest::parse)'s check of one `[[files]]` entry whose
/// destination is `${astra_accessories}` (`key` = `files[n].to`): the destination names a pack
/// folder, `<pack>/` or `<pack>/<rel>`, with an id the engine reads and no dot-led name.
pub(crate) fn check_rule(to: &JailPath, key: &str) -> Result<()> {
    let Some(pack) = to.rel.first() else {
        return Err(invalid("no-pack").with("key", key));
    };
    if !folder_id_ok(pack) {
        return Err(invalid("pack-id")
            .with("key", key)
            .with("pack", pack.clone())
            .with(
                "detail",
                "the companion reads [a-z0-9._-] pack ids, 1-64 long, not dot-led",
            ));
    }
    if !to.is_dir && to.rel.len() < 2 {
        return Err(invalid("no-pack").with("key", key));
    }
    if let Some(c) = to.rel.iter().find(|c| c.starts_with('.')) {
        return Err(invalid("dot-led")
            .with("key", key)
            .with("pack", pack.clone())
            .with("file", c.clone()));
    }
    Ok(())
}

/// [`GiPackage::open`]'s half: the files `${astra_accessories}` entries place (`rel` =
/// `<pack>/…`, `dir/**` expansions included), grouped into packs, each held to what the engine
/// reads (see the module's doc). `read` gives an entry's bytes (its CRC and size checked); each
/// file's `sha256` is set here.
pub(crate) fn read_packs(
    files: Vec<PackFile>,
    mut read: impl FnMut(&PackFile) -> Result<Vec<u8>>,
) -> Result<Vec<AccessoryPack>> {
    // Grouped by pack, in the order the manifest first names each.
    struct Group {
        pack: String,
        models: Vec<PackFile>,
        /// `accessories.toml`, and its text.
        toml: Option<(PackFile, String)>,
    }
    let mut packs: Vec<Group> = Vec::new();
    for mut f in files {
        let pack = f.rel.first().cloned().unwrap_or_default();
        let bad = |reason: &str| {
            invalid(reason)
                .with("pack", pack.clone())
                .with("file", f.entry.clone())
        };
        let rel = f.rel.get(1..).unwrap_or_default().join("/");
        if rel.is_empty() || !folder_id_ok(&pack) {
            return Err(bad("no-pack"));
        }
        if f.rel.iter().any(|c| c.starts_with('.')) {
            return Err(bad("dot-led"));
        }
        let is_toml = rel == FILE;
        if !is_toml && !is_model_name(&rel) {
            return Err(bad("stray-file").with("name", rel));
        }
        let limit = if is_toml {
            MAX_TOML_BYTES
        } else {
            MAX_MODEL_BYTES
        };
        if f.size > limit {
            return Err(bad("too-large")
                .with("size", f.size.to_string())
                .with("limit", limit.to_string()));
        }
        let bytes = read(&f)?;
        f.sha256 = crate::digest::sha256_hex(&bytes);
        let at = match packs.iter().position(|g| g.pack == pack) {
            Some(i) => i,
            None => {
                packs.push(Group {
                    pack: pack.clone(),
                    models: Vec::new(),
                    toml: None,
                });
                packs.len() - 1
            }
        };
        if is_toml {
            let text = String::from_utf8(bytes).map_err(|_| {
                bad("toml-unreadable").with("detail", "accessories.toml is not UTF-8")
            })?;
            packs[at].toml = Some((f, text));
        } else {
            // What the engine loads is a file the release's content check sees: the release's own
            // entry a content-typed model of the same extension (glTF binary magic), never bytes
            // renamed into one by the destination.
            if crate::content::extension(&f.entry) != crate::content::extension(&rel)
                || !crate::content::is_content_typed(&f.entry, &bytes)
            {
                return Err(bad("not-content-typed"));
            }
            packs[at].models.push(f);
        }
    }

    let mut out = Vec::new();
    for Group { pack, models, toml } in packs {
        let Some((toml, text)) = toml else {
            return Err(invalid("no-accessories-toml").with("pack", pack));
        };
        let named = check_toml(&pack, &toml.entry, &text)?;
        let placed: BTreeSet<String> = models.iter().map(AccessoryPack::rel).collect();
        if let Some(missing) = named.iter().find(|n| !placed.contains(*n)) {
            return Err(invalid("file-missing")
                .with("pack", pack.clone())
                .with("file", toml.entry.clone())
                .with("missing", missing.clone()));
        }
        if let Some(stray) = models
            .iter()
            .find(|m| !named.contains(&AccessoryPack::rel(m)))
        {
            return Err(invalid("unnamed")
                .with("pack", pack.clone())
                .with("file", stray.entry.clone()));
        }
        let mut files = models;
        files.push(toml);
        out.push(AccessoryPack { pack, files });
    }
    Ok(out)
}

/// `accessories.toml`'s text, as far as the install needs it: TOML, an integer `schema` ≥ 1 (the
/// engine reads a newer one as far as it understands it), and `[[items]]` whose every `file` is a
/// reference the engine follows and this launcher places. Returns the files the items name.
fn check_toml(pack: &str, entry: &str, text: &str) -> Result<BTreeSet<String>> {
    let bad = |reason: &str| invalid(reason).with("pack", pack).with("file", entry);
    let table: toml::Table = toml::from_str(text)
        .map_err(|e| bad("toml-unreadable").with("detail", e.message().to_owned()))?;
    match table.get("schema") {
        Some(toml::Value::Integer(n)) if *n >= 1 => {}
        _ => {
            return Err(bad("schema").with("detail", "write `schema = 1`"));
        }
    }
    let items: &[toml::Value] = match table.get("items") {
        None => &[],
        Some(toml::Value::Array(rows)) => rows,
        Some(_) => return Err(bad("items").with("detail", "write [[items]] tables")),
    };
    let mut named = BTreeSet::new();
    for (i, row) in items.iter().enumerate() {
        let Some(row) = row.as_table() else {
            return Err(bad("items").with("item", i.to_string()));
        };
        let file = row.get("file").and_then(toml::Value::as_str);
        match file {
            Some(f) if engine_file_ref_ok(f) && rel_ok(f) => {
                named.insert(f.to_owned());
            }
            _ => {
                return Err(bad("item-file")
                    .with("item", i.to_string())
                    .with("name", file.unwrap_or_default()));
            }
        }
    }
    Ok(named)
}

/// `<user root>`-relative components of `rel` below `pack`'s folder.
fn target_rel(pack: &str, rel: &str) -> Vec<String> {
    let mut out = vec![DIR.to_owned(), pack.to_owned()];
    out.extend(rel.split('/').map(str::to_owned));
    out
}

/// Whether the pack folder `dir` is this integration's: one of its holds names `integration`.
fn owned_by(dir: &Path, integration: &str) -> bool {
    holds_in::<Hold>(dir, "")
        .iter()
        .any(|(_, h)| h.integration == integration)
}

fn taken(pack: &str) -> LauncherError {
    LauncherError::new(codes::ACCESSORY_PACK_TAKEN).with("pack", pack)
}

/// Planning's half ([`crate::plan_install_with_user_pack_root`]): `None` when the package places
/// no pack. Changes nothing on disk.
pub(crate) fn plan(
    pkg: &GiPackage,
    user_root: Option<&Path>,
    game_dir: &Path,
) -> Result<Option<AccessoriesPlan>> {
    if pkg.accessory_packs.is_empty() {
        return Ok(None);
    }
    let id = &pkg.manifest().integration.id;
    let Some(root) = user_root else {
        let packs: Vec<&str> = pkg
            .accessory_packs
            .iter()
            .map(|p| p.pack.as_str())
            .collect();
        return Err(LauncherError::new(codes::ACCESSORIES_UNAVAILABLE)
            .with("reason", "no-user-root")
            .with("packs", packs.join(",")));
    };
    let PlannedRoot {
        user_root,
        canonical,
    } = plan_root(
        root,
        game_dir,
        codes::ACCESSORIES_UNAVAILABLE,
        "accessories-overlap-game",
    )?;
    // As the folders are now: none of them anyone else's, no link or file on the way, nothing
    // but a file (or nothing) where a file goes. Install checks again as it writes.
    if let Some(canon) = &canonical {
        for p in &pkg.accessory_packs {
            let Some(dir) = pack_dir(canon, &p.pack)? else {
                continue;
            };
            if !owned_by(&dir, id) {
                return Err(taken(&p.pack));
            }
            for f in &p.files {
                if let Some(t) = existing_target(&dir, &f.rel[1..])? {
                    check_regular_or_absent(&t)?;
                }
            }
        }
    }
    let packs = pkg
        .accessory_packs
        .iter()
        .map(|p| {
            let mut dir = user_root.clone();
            dir.push(DIR);
            dir.push(&p.pack);
            AccessoryPackPlan {
                pack: p.pack.clone(),
                dir: plain(&dir),
                files: p
                    .files
                    .iter()
                    .map(|f| AccessoryFile {
                        rel: AccessoryPack::rel(f),
                        sha256: f.sha256.clone(),
                        size: f.size,
                    })
                    .collect(),
            }
        })
        .collect();
    Ok(Some(AccessoriesPlan { user_root, packs }))
}

/// The ledger's record of `plan`.
pub(crate) fn ledger_of(plan: &AccessoriesPlan) -> LedgerAccessories {
    LedgerAccessories {
        user_root: plan.user_root.clone(),
        packs: plan
            .packs
            .iter()
            .map(|p| LedgerAccessoryPack {
                pack: p.pack.clone(),
                files: p
                    .files
                    .iter()
                    .map(|f| LedgerFile {
                        rel: f.rel.clone(),
                        sha256: f.sha256.clone(),
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// `<root>/accessories/` as it is now, below the canonical `root`: `None` when it is not there.
/// A link (a junction on Windows) there is refused with words of its own,
/// `path-escapes{reason=accessories-folder-is-a-link}`: the engine follows one, this launcher
/// never writes through one (debt row 59).
fn accessories_dir(root: &Path) -> Result<Option<PathBuf>> {
    let base = root.join(DIR);
    if fs::symlink_metadata(&base).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(LauncherError::new(codes::PATH_ESCAPES)
            .with("path", base.display().to_string())
            .with("reason", "accessories-folder-is-a-link")
            .with(
                "detail",
                "the companion's accessories folder is a link or a junction to another place; Astra installs accessory packs only into a real folder there",
            ));
    }
    existing_dir(root, &[DIR])
}

/// `<root>/accessories/<pack>/` as it is now: [`accessories_dir`]'s refusal first, then
/// [`existing_dir`]'s.
fn pack_dir(root: &Path, pack: &str) -> Result<Option<PathBuf>> {
    accessories_dir(root)?;
    existing_dir(root, &[DIR, pack])
}

/// Makes `<root>/accessories/<pack>/` this integration's to write into, below the canonical
/// `root`: the folder is CREATED here (`create_dir`, which only one caller can win), or it
/// already exists and one of its holds names `integration`. So two integrations installing the
/// same pack id at once never both pass: the one whose `create_dir` lost finds a folder with no
/// hold of its own (`accessory-pack-taken`), whatever the winner has written yet. A link on the
/// way is `path-escapes`.
fn claim(root: &Path, pack: &str, integration: &str) -> Result<()> {
    let io = |e: std::io::Error, p: &Path| LauncherError::io_at(&e, p);
    let base = root.join(DIR);
    if accessories_dir(root)?.is_none() {
        match fs::create_dir(&base) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io(e, &base)),
        }
        // Made by us or by someone at the same moment: a real folder either way, or refused.
        accessories_dir(root)?;
    }
    let dir = base.join(pack);
    match fs::create_dir(&dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match pack_dir(root, pack)? {
            Some(d) if owned_by(&d, integration) => Ok(()),
            _ => Err(taken(pack)),
        },
        Err(e) => Err(io(e, &dir)),
    }
}

/// Install's half: per pack, its folder checked to be this integration's (or none yet), the hold
/// first (an uninstall of another profile reading the folder before the first file lands sees
/// this one holding it), then every file in the plan's order — the models, `accessories.toml`
/// last — each checked against the plan.
pub(crate) fn place(
    pkg: &GiPackage,
    plan: &AccessoriesPlan,
    profile: &Path,
    ar: &mut ZipArchive<Cursor<&[u8]>>,
    ctx: &Ctx,
) -> Result<()> {
    let id = &pkg.manifest().integration.id;
    let stale = || LauncherError::new(codes::PLAN_STALE).with("detail", "accessories");
    if pkg.accessory_packs.len() != plan.packs.len() {
        return Err(stale());
    }
    fs::create_dir_all(&plan.user_root).map_err(|e| LauncherError::io_at(&e, &plan.user_root))?;
    let root = canonical_dir(&plan.user_root)?;
    let total: u64 = plan.packs.iter().map(|p| p.files.len() as u64).sum();
    let mut done = 0;
    for (p, pp) in pkg.accessory_packs.iter().zip(&plan.packs) {
        if p.pack != pp.pack || p.files.len() != pp.files.len() {
            return Err(stale());
        }
        claim(&root, &pp.pack, id)?;
        let hold = Hold {
            schema: 1,
            integration: id.clone(),
            profile: profile.to_path_buf(),
            left: false,
        };
        write_hold(&root, &[DIR.to_owned(), pp.pack.clone()], profile, &hold)?;
        // A folder a last uninstall left (`Hold::left`) is held again: that hold has done its job.
        let left = root.join(DIR).join(&pp.pack).join(LEFT_HOLD);
        if fs::symlink_metadata(&left).is_ok_and(|m| m.is_file()) {
            fs::remove_file(&left).map_err(|e| LauncherError::io_at(&e, &left))?;
        }
        for (f, af) in p.files.iter().zip(&pp.files) {
            ctx.check()?;
            if AccessoryPack::rel(f) != af.rel || f.sha256 != af.sha256 {
                return Err(stale());
            }
            let bytes = pkg.read(ar, f)?;
            write_atomic(
                &prepare_target(&root, &target_rel(&pp.pack, &af.rel))?,
                &bytes,
            )?;
            done += 1;
            ctx.report("accessories", done, total);
        }
    }
    Ok(())
}

/// Uninstall's half, for `ledger` of the canonical `profile`. Per pack: one another profile's live
/// install holds is left as it is (only this profile's hold goes); otherwise every file of ours
/// that still has our digest goes (`accessories.toml` first, so the engine never reads a toml
/// naming a model already gone), then this profile's hold, then holds of the same integration
/// whose profile no longer holds a ledger, then the folder once it is empty — or, when something
/// stays in it, a [`Hold::left`] that keeps it this integration's. With `again` (the
/// plan of the update replacing this install, below the same root) a pack it places again is
/// left as it is — hold, folder, files — and [`prune`] removes what the update dropped once the
/// update's own files are in place. `None` when the ledger placed no pack.
pub(crate) fn undo(
    profile: &Path,
    ledger: &Ledger,
    again: Option<&AccessoriesPlan>,
) -> Result<Option<AccessoriesReport>> {
    let Some(rec) = &ledger.accessories else {
        return Ok(None);
    };
    let mut report = AccessoriesReport::default();
    // A ledger is a file on disk: what it names is checked again before anything is touched. A
    // record this launcher never writes is skipped, not refused: refusing would leave an
    // uninstall that can never finish.
    let sound = check_root(&rec.user_root).is_ok()
        && rec
            .packs
            .iter()
            .all(|p| folder_id_ok(&p.pack) && p.files.iter().all(|f| rel_ok(&f.rel)));
    if !sound {
        report.skipped = Some(codes::PATH_ESCAPES.to_owned());
        return Ok(Some(report));
    }
    let Some(root) = open_recorded_root(&rec.user_root)? else {
        report.skipped = Some("root-missing".to_owned());
        return Ok(Some(report));
    };
    let through_link = |e: &LauncherError| e.code == codes::PATH_ESCAPES;
    let again = again.filter(|a| same_root(&a.user_root, &rec.user_root));
    let own = crate::companion_root::hold_name(profile);
    for pack in &rec.packs {
        let dir = match pack_dir(&root, &pack.pack) {
            Ok(Some(d)) => d,
            Ok(None) => continue,
            Err(e) if through_link(&e) => {
                report.skipped = Some(codes::PATH_ESCAPES.to_owned());
                continue;
            }
            Err(e) => return Err(e),
        };
        // A pack the update places again is left as it is, hold and all: the update writes its
        // files over ours, and [`prune`] removes the ones it dropped once its own
        // `accessories.toml` no longer names them.
        if again.is_some_and(|a| a.packs.iter().any(|p| p.pack == pack.pack)) {
            continue;
        }
        let others = holds_in::<Hold>(&dir, &own);
        if others
            .iter()
            .any(|(_, h)| !h.left && profile_alive(&h.profile))
        {
            remove_hold(&dir, profile)?;
            report.held.push(pack.pack.clone());
            continue;
        }
        // `accessories.toml` first (the ledger's last), so the engine never reads a toml naming a
        // model already gone.
        remove_ours(&dir, &pack.pack, pack.files.iter().rev(), &mut report)?;
        remove_emptied_folders(&dir, &pack.files);
        remove_hold(&dir, profile)?;
        // Holds of this integration that hold nothing (their profile is gone, or a previous last
        // uninstall left them): they go with the folder.
        for (name, h) in &others {
            if h.integration == ledger.integration.id && (h.left || !profile_alive(&h.profile)) {
                let p = dir.join(name);
                fs::remove_file(&p).map_err(|e| LauncherError::io_at(&e, &p))?;
            }
        }
        if fs::remove_dir(&dir).is_ok() {
            report.packs_removed.push(pack.pack.clone());
        } else if fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            // Something stays (a file the person changed or put there): the folder stays the
            // integration's, or no later install of it could ever take it back.
            let left = Hold {
                schema: 1,
                integration: ledger.integration.id.clone(),
                profile: profile.to_path_buf(),
                left: true,
            };
            write_hold_named(
                &root,
                &[DIR.to_owned(), pack.pack.clone()],
                LEFT_HOLD,
                &left,
            )?;
        }
    }
    Ok(Some(report))
}

/// Removes each of `files` (below the pack folder `dir`) that still has our digest; one that
/// changed since, or a link or a folder in its place, is left and reported in `kept`.
fn remove_ours<'a>(
    dir: &Path,
    pack: &str,
    files: impl Iterator<Item = &'a LedgerFile>,
    report: &mut AccessoriesReport,
) -> Result<()> {
    let through_link = |e: &LauncherError| e.code == codes::PATH_ESCAPES;
    for f in files {
        let name = format!("{pack}/{}", f.rel);
        let comps: Vec<String> = f.rel.split('/').map(str::to_owned).collect();
        let p = match existing_target(dir, &comps) {
            Ok(Some(p)) => p,
            Ok(None) => continue,
            Err(e) if through_link(&e) => {
                report.kept.push(name);
                continue;
            }
            Err(e) => return Err(e),
        };
        match file_state(&p) {
            Ok(FileState::File { sha256 }) if sha256 == f.sha256 => {
                fs::remove_file(&p).map_err(|e| LauncherError::io_at(&e, &p))?;
                report.removed.push(name);
            }
            Ok(FileState::File { .. }) => report.kept.push(name),
            Ok(FileState::Absent) => {}
            // A link or a folder in its place: never followed.
            Err(e) if through_link(&e) => report.kept.push(name),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// After an update placed `new` (its models, then its `accessories.toml`), the files of `old`
/// (the ledger it replaced) that it no longer ships, in a pack it placed again below the same
/// root: removed while they still have the old digest, with the folders they emptied — never
/// while another profile's live install holds the pack (it may still wear them). Until now they
/// stayed, so that no `accessories.toml` on disk ever named a model already gone.
pub(crate) fn prune(profile: &Path, old: &Ledger, new: &AccessoriesPlan) -> Result<()> {
    let Some(rec) = &old.accessories else {
        return Ok(());
    };
    let sound = check_root(&rec.user_root).is_ok()
        && rec
            .packs
            .iter()
            .all(|p| folder_id_ok(&p.pack) && p.files.iter().all(|f| rel_ok(&f.rel)));
    if !sound || !same_root(&new.user_root, &rec.user_root) {
        return Ok(());
    }
    let Some(root) = open_recorded_root(&rec.user_root)? else {
        return Ok(());
    };
    let own = crate::companion_root::hold_name(profile);
    for pack in &rec.packs {
        let Some(placed) = new.packs.iter().find(|p| p.pack == pack.pack) else {
            continue;
        };
        let Ok(Some(dir)) = pack_dir(&root, &pack.pack) else {
            continue;
        };
        if holds_in::<Hold>(&dir, &own)
            .iter()
            .any(|(_, h)| !h.left && profile_alive(&h.profile))
        {
            continue;
        }
        let dropped = dropped(&pack.files, &placed.files);
        remove_ours(
            &dir,
            &pack.pack,
            dropped.iter(),
            &mut AccessoriesReport::default(),
        )?;
        remove_emptied_folders(&dir, &dropped);
    }
    Ok(())
}

/// The files of `old` that `new` no longer places. Compared in any letter case, as the package
/// dedupes destinations: on Windows and macOS `hat.glb` opens the update's `Hat.glb`, which has
/// our digest when only the name's case changed, so it must never count as dropped.
fn dropped(old: &[LedgerFile], new: &[AccessoryFile]) -> Vec<LedgerFile> {
    old.iter()
        .filter(|f| {
            let rel = f.rel.to_lowercase();
            !new.iter().any(|n| n.rel.to_lowercase() == rel)
        })
        .cloned()
        .collect()
}

/// Removes the folders below `dir` that `files` were in, deepest first, each only when it is now
/// empty and a real folder.
fn remove_emptied_folders(dir: &Path, files: &[LedgerFile]) {
    let mut folders: BTreeSet<Vec<&str>> = BTreeSet::new();
    for f in files {
        let comps: Vec<&str> = f.rel.split('/').collect();
        for n in 1..comps.len() {
            folders.insert(comps[..n].to_vec());
        }
    }
    let mut folders: Vec<Vec<&str>> = folders.into_iter().collect();
    folders.sort_by_key(|c| std::cmp::Reverse(c.len()));
    for f in folders {
        let p = f.iter().fold(dir.to_path_buf(), |p, c| p.join(c));
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
            let _ = fs::remove_dir(&p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A model an update renames only by case is no dropped file: on a disk that folds case its
    /// old path IS the new file, and pruning it would delete what the new toml names.
    #[test]
    fn a_case_only_rename_is_not_dropped() {
        let old = |rel: &str| LedgerFile {
            rel: rel.to_owned(),
            sha256: "ab".to_owned(),
        };
        let new = |rel: &str| AccessoryFile {
            rel: rel.to_owned(),
            sha256: "ab".to_owned(),
            size: 1,
        };
        let gone = dropped(
            &[old("hat.glb"), old("Boots/Boot.glb"), old("cape.glb")],
            &[
                new("Hat.glb"),
                new("boots/boot.glb"),
                new("accessories.toml"),
            ],
        );
        assert_eq!(gone, [old("cape.glb")]);
    }

    /// The folder is claimed by creating it: a folder that is there already with no hold of this
    /// integration — another integration's install that won the `create_dir` a moment before and
    /// has not written its hold yet — is taken; one with this integration's hold is ours.
    #[test]
    fn a_pack_folder_is_claimed_by_creating_it() {
        let root = std::env::temp_dir().join(format!("agl-claim-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        claim(&root, "mc", "a.one").expect("a fresh folder is ours");
        assert!(root.join("accessories/mc").is_dir());
        let e = claim(&root, "mc", "b.two").unwrap_err();
        assert_eq!(
            (e.code, e.param("pack")),
            (codes::ACCESSORY_PACK_TAKEN, Some("mc"))
        );
        let hold = Hold {
            schema: 1,
            integration: "a.one".to_owned(),
            profile: root.join("profile"),
            left: false,
        };
        write_hold(
            &root,
            &[DIR.to_owned(), "mc".to_owned()],
            &root.join("profile"),
            &hold,
        )
        .unwrap();
        claim(&root, "mc", "a.one").expect("its own folder");
        assert_eq!(
            claim(&root, "mc", "b.two").unwrap_err().code,
            codes::ACCESSORY_PACK_TAKEN
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_item_file_is_what_the_engine_follows_and_the_launcher_places() {
        for ok in ["hat.glb", "models/Hat.GLB", "a/b/c.vrm"] {
            assert!(engine_file_ref_ok(ok) && rel_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "hat.gltf",
            "hat",
            "../hat.glb",
            "/hat.glb",
            "C:hat.glb",
            "a\\hat.glb",
            "./hat.glb",
        ] {
            assert!(!engine_file_ref_ok(bad), "{bad}");
        }
        // Ones the engine would follow that this launcher never writes: dot-led, a `.` the path
        // reader skips, a doubled separator, a device name.
        for bad in [
            ".hat.glb",
            "a/./hat.glb",
            "a//hat.glb",
            "con.glb",
            "hat.glb.",
        ] {
            assert!(!(engine_file_ref_ok(bad) && rel_ok(bad)), "{bad}");
        }
    }
}
