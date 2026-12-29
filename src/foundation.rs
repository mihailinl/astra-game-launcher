// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A newer foundation under an installed integration, without a release of the integration.
//!
//! An integration made for one game carries a copy of the foundation it was built on (Astra's
//! code every Unity integration shares), so a fix of the foundation reached a game only with a
//! new release of its integration. [`place_foundation`] puts the foundation's own newer release
//! in place of that copy, and [`restore_own_foundation`] puts the copy back.
//!
//! - **The profile only.** Not one file of the game's folder is written, added or removed: a
//!   foundation that needs another loader there is refused (`foundation-refused{reason=loader}`).
//! - **Only what the integration asks for.** Its `[integration.foundation]` names the foundation
//!   and the version it was built against; a release fits when it is newer and of the same major
//!   version ([`foundation_version_fits`]), as the SDK's own dependency range says. No claim: the
//!   integration keeps its copy.
//! - **First-party on both sides.** A community integration keeps the copy it was reviewed with.
//!   That the foundation itself is Astra's own is the caller's to know, as at install: it opens
//!   the package against the digest its signed catalogue gives.
//! - **Anti-cheat** is asked as install and Play ask it, before anything is written.
//! - **All or nothing.** The integration's copy is kept in the profile's backups, and the ledger
//!   says `installing` until the last file is in place: a launcher that does not know this module
//!   refuses such a profile (`needs-reinstall`), and this one puts the copy back at the next Play.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::digest::sha256_hex;
use crate::engines::EngineSet;
use crate::error::{LauncherError, Result, codes};
use crate::game::GameTarget;
use crate::ledger::{self, Ledger, LedgerFile, LedgerState, ProfileLock};
use crate::manifest::{FoundationClaim, Manifest};
use crate::package::GiPackage;
use crate::paths::{BACKUP_DIR, canonical_dir, checked_rel, plain};
use crate::plan::{GameAction, Provenance, refuse_anti_cheat, trusted_appid};
use crate::running::refuse_if_running;
use crate::safe_dir::{self, SafeDir};

/// Where the integration's own copy is kept, below the profile's backups (so an uninstall, and an
/// update of the integration, take it away with them).
const OWN_COPY: &str = "foundation";
/// The largest file of a foundation read back from the profile.
const MAX_FILE: u64 = 256 * 1024 * 1024;

/// The foundation in place of the one the integration brought ([`Ledger::foundation`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerFoundation {
    pub id: String,
    pub version: String,
    /// The digest of its release's zip.
    pub sha256: String,
    /// Not every file is in place: the ledger's state is `installing` meanwhile.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub placing: bool,
    /// The files of the integration's own copy that were replaced, as its release has them. Each
    /// is kept in the backups.
    pub own: Vec<LedgerFile>,
    /// The files its own copy had none of, below the profile.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
}

fn refused(reason: &str) -> LauncherError {
    LauncherError::new(codes::FOUNDATION_REFUSED).with("reason", reason)
}

fn numbers(version: &str) -> Option<[u64; 3]> {
    let mut parts = version.split('.');
    let mut next = || {
        let p = parts.next()?;
        let digits = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| p.parse().ok()).flatten()
    };
    let v = [next()?, next()?, next()?];
    parts.next().is_none().then_some(v)
}

/// Whether the foundation release `version` may stand in for the one `claim` names: newer, and of
/// the same major version. Never a pre-release, nor a version that is not three numbers.
pub fn foundation_version_fits(claim: &FoundationClaim, version: &str) -> bool {
    match (numbers(&claim.version), numbers(version)) {
        (Some(built), Some(now)) => now > built && now[0] == built[0],
        _ => false,
    }
}

/// The claim of an installed integration that can take a newer foundation: installed, first-party
/// and with `[integration.foundation]`. What a caller asks before it looks for one.
pub fn foundation_claim(ledger: &Ledger) -> Option<FoundationClaim> {
    if ledger.state != LedgerState::Installed || ledger.provenance != Provenance::FirstParty {
        return None;
    }
    Manifest::parse(&ledger.manifest)
        .ok()?
        .foundation()
        .cloned()
}

/// Whether `base` can stand in for the foundation `ledger`'s integration brought.
fn check_fits(ledger: &Ledger, m: &Manifest, base: &GiPackage) -> Result<()> {
    if ledger.provenance != Provenance::FirstParty {
        return Err(refused("community"));
    }
    let Some(claim) = m.foundation() else {
        return Err(refused("not-declared"));
    };
    let b = base.manifest();
    if b.integration.id != claim.id
        || b.target.steam_appid.is_some()
        || b.engine_code().as_ref() != Some(&claim.engine)
    {
        return Err(refused("another-foundation"));
    }
    if !foundation_version_fits(claim, &b.integration.version) {
        return Err(refused("version").with("version", b.integration.version.clone()));
    }
    // What stands beside the game's program and starts the foundation is the integration's: the
    // foundation must be started the very same way, and find every setting it reads written.
    let args = &b.launch.args;
    let same_start = args.is_empty()
        || m.launch
            .args
            .windows(args.len())
            .any(|w| w == args.as_slice());
    let same_loader = b.game_files.iter().all(|g| {
        m.game_files
            .iter()
            .any(|o| o.to.eq_ignore_ascii_case(&g.to) && o.sha256 == g.sha256)
    });
    let settings = b.config_writes.iter().all(|c| {
        m.config_writes.iter().any(|o| {
            o.file == c.file
                && o.section == c.section
                && c.set.iter().all(|(k, v)| o.set.get(k) == Some(v))
        })
    });
    // The files beside the game, by what is there: ours must be the very bytes this foundation
    // ships. One left alone at install (the player's own) starts the integration as it is.
    let ours = |a: GameAction| {
        matches!(
            a,
            GameAction::Add | GameAction::Replace | GameAction::ReuseKnownProxy
        )
    };
    let same_bytes = base.game_files.iter().all(|g| {
        ledger
            .game_files
            .iter()
            .find(|l| l.rel.eq_ignore_ascii_case(&g.named()))
            .is_some_and(|l| !ours(l.action) || l.sha256 == g.sha256)
    });
    // What the integration's own manifest starts the game with is all this foundation gets.
    let env = b
        .launch
        .env
        .iter()
        .all(|(k, v)| m.launch.env.get(k) == Some(v));
    let overrides = b
        .launch
        .proton_dll_overrides
        .iter()
        .all(|(k, v)| m.launch.proton_dll_overrides.get(k) == Some(v));
    let platforms = m
        .target
        .platforms
        .iter()
        .all(|p| b.target.platforms.contains(p));
    if !(same_start && same_loader && settings && same_bytes && env && overrides && platforms) {
        return Err(refused("loader"));
    }
    // Nothing the person was not asked about when they installed the integration.
    if !b.capabilities_within(m) {
        return Err(refused("capabilities"));
    }
    if !base.inbox_files.is_empty()
        || !base.accessory_packs.is_empty()
        || !b.third_party().is_empty()
        || base.profile_files.is_empty()
    {
        return Err(refused("layout"));
    }
    Ok(())
}

fn parent(rel: &str) -> String {
    rel.rsplit_once('/')
        .map_or("", |(p, _)| p)
        .to_ascii_lowercase()
}

/// A file of the integration under a folder of the foundation, which `new` does not have: the
/// integration's own, or one the foundation dropped and would still load. Not told apart.
fn left_over<'a>(ledger: &'a Ledger, new: &BTreeMap<String, &str>) -> Option<&'a str> {
    let folders: BTreeSet<String> = new.keys().map(|r| parent(r)).collect();
    let added = ledger.foundation.as_ref().map(|f| f.added.as_slice());
    ledger
        .files
        .iter()
        .map(|f| f.rel.as_str())
        .filter(|rel| !added.unwrap_or_default().iter().any(|a| a == rel))
        .find(|rel| {
            let mut at = parent(rel);
            let under = loop {
                if folders.contains(&at) {
                    break true;
                }
                if at.is_empty() {
                    break false;
                }
                at = parent(&at);
            };
            under && !new.contains_key(*rel)
        })
}

fn read_profile_file(profile: &Path, rel: &str) -> Result<Option<Vec<u8>>> {
    let comps = checked_rel(rel)?;
    let (parents, name) = safe_dir::split(&comps)?;
    let Some(dir) = SafeDir::open(profile, parents, false)? else {
        return Ok(None);
    };
    Ok(dir.read(name, MAX_FILE)?.map(|r| r.bytes))
}

fn write_profile_file(profile: &Path, rel: &str, bytes: &[u8]) -> Result<()> {
    let comps = checked_rel(rel)?;
    let (parents, name) = safe_dir::split(&comps)?;
    let dir = SafeDir::open(profile, parents, true)?
        .ok_or_else(|| LauncherError::new(codes::PATH_ESCAPES))?;
    dir.check_regular_or_absent(name)?;
    dir.write_atomic(name, bytes, false)
}

fn kept_at(rel: &str) -> String {
    format!("{BACKUP_DIR}/{OWN_COPY}/{rel}")
}

/// Puts the integration's own copy back and writes the ledger. A file that is the integration's
/// already is left alone, so one that could not be replaced (another program holds it) does not
/// stand in the way back. Every other's copy is read and checked before the first is written: with
/// one gone or changed nothing is, and only installing the integration again helps
/// (`needs-reinstall`).
fn put_own_back(profile: &Path, ledger: &mut Ledger) -> Result<bool> {
    let Some(f) = ledger.foundation.clone() else {
        return Ok(false);
    };
    let mut own = Vec::new();
    for o in &f.own {
        if read_profile_file(profile, &o.rel)?.is_some_and(|b| sha256_hex(&b) == o.sha256) {
            continue;
        }
        let rel = kept_at(&o.rel);
        match read_profile_file(profile, &rel)? {
            Some(bytes) if sha256_hex(&bytes) == o.sha256 => own.push((o, bytes)),
            _ => return Err(LauncherError::new(codes::NEEDS_REINSTALL).with("file", rel)),
        }
    }
    // Interrupted here, the next Play starts over from the copies, which go last.
    ledger.state = LedgerState::Installing;
    if let Some(f) = &mut ledger.foundation {
        f.placing = true;
    }
    ledger::write(profile, ledger)?;
    for rel in &f.added {
        safe_dir::remove_in(profile, &checked_rel(rel)?)?;
    }
    for (o, bytes) in &own {
        if write_profile_file(profile, &o.rel, bytes).is_err() {
            // A full disk: the file it replaces makes the room.
            safe_dir::remove_in(profile, &checked_rel(&o.rel)?)?;
            write_profile_file(profile, &o.rel, bytes)?;
        }
    }
    ledger.files.retain(|l| !f.added.contains(&l.rel));
    for l in &mut ledger.files {
        if let Some(o) = f.own.iter().find(|o| o.rel == l.rel) {
            l.sha256 = o.sha256.clone();
        }
    }
    ledger.foundation = None;
    ledger.state = LedgerState::Installed;
    ledger::write(profile, ledger)?;
    forget_own_copy(profile, &f)?;
    Ok(true)
}

fn forget_own_copy(profile: &Path, f: &LedgerFoundation) -> Result<()> {
    for o in &f.own {
        safe_dir::remove_in(profile, &checked_rel(&kept_at(&o.rel))?)?;
    }
    Ok(())
}

/// Under the profile lock, before a Play reads the install: a placing that was interrupted is
/// undone, so the game starts on the integration's own copy.
pub(crate) fn heal(profile: &Path, ledger: &mut Ledger) -> Result<()> {
    if ledger.foundation.as_ref().is_some_and(|f| f.placing) {
        put_own_back(profile, ledger)?;
    }
    Ok(())
}

/// The profile's lock and its ledger, for an integration installed for this very game that is not
/// running.
fn open_installed(
    profile_dir: &Path,
    game: &GameTarget,
) -> Result<(std::path::PathBuf, ProfileLock, Ledger)> {
    let profile =
        canonical_dir(profile_dir).map_err(|_| LauncherError::new(codes::NOT_INSTALLED))?;
    let lock = ProfileLock::acquire(&profile)?;
    let Some(mut ledger) = ledger::read(&profile)? else {
        return Err(LauncherError::new(codes::NOT_INSTALLED));
    };
    let dir = plain(&canonical_dir(&game.dir)?);
    if dir != ledger.game.dir {
        return Err(LauncherError::new(codes::GAME_MISMATCH).with("field", "dir"));
    }
    refuse_if_running(&game.exe_file_name()?)?;
    heal(&profile, &mut ledger)?;
    if ledger.state != LedgerState::Installed {
        return Err(LauncherError::new(codes::NEEDS_REINSTALL).with("file", ""));
    }
    Ok((profile, lock, ledger))
}

/// Puts the foundation `base` in place of the one the installed integration brought (the module's
/// rules). `Ok(false)` when it is there already. A foundation placed before gives way to this one;
/// what is kept is always the integration's own copy.
///
/// Refused: `foundation-refused{reason}` (`community`, `not-declared`, `another-foundation`,
/// `version`, `loader`, `capabilities`, `layout`; `changed` with the `file` of the profile that is
/// no longer what the integration's release has, or that nobody recorded; `unrecorded` when an
/// older launcher rewrote the ledger over a placed one), `anti-cheat`, `game-running`, `not-installed`. After any
/// of them the profile is as it was, but for a foundation placed before, which `changed` and a
/// write that fails leave replaced by the integration's own copy.
pub fn place_foundation(
    profile_dir: &Path,
    game: &GameTarget,
    base: &GiPackage,
    engines: &EngineSet,
) -> Result<bool> {
    let (profile, _lock, mut ledger) = open_installed(profile_dir, game)?;
    if ledger
        .foundation
        .as_ref()
        .is_some_and(|f| f.sha256 == base.sha256())
    {
        return Ok(false);
    }
    let m = Manifest::parse(&ledger.manifest)?;
    check_fits(&ledger, &m, base)?;
    refuse_anti_cheat(
        game,
        &canonical_dir(&game.dir)?,
        trusted_appid(game)?,
        engines,
    )?;
    let new: BTreeMap<String, &str> = base
        .profile_files
        .iter()
        .map(|f| (f.rel_string(), f.sha256.as_str()))
        .collect();
    if let Some(rel) = left_over(&ledger, &new) {
        return Err(refused("layout").with("file", rel));
    }
    put_own_back(&profile, &mut ledger)?;

    let changed = |rel: &str| refused("changed").with("file", rel.to_owned());
    let mut own = Vec::new();
    let mut kept = Vec::new();
    let mut added = Vec::new();
    for rel in new.keys() {
        let there = read_profile_file(&profile, rel)?;
        match ledger.files.iter().find(|f| f.rel == *rel) {
            Some(f) => match there {
                Some(bytes) if sha256_hex(&bytes) == f.sha256 => {
                    // A copy kept already, of another file than the one there: what is there is
                    // not the integration's own.
                    if read_profile_file(&profile, &kept_at(rel))?.is_some_and(|k| k != bytes) {
                        return Err(refused("unrecorded").with("file", rel.clone()));
                    }
                    if f.sha256 != new[rel] {
                        own.push(f.clone());
                        kept.push((kept_at(rel), bytes));
                    }
                }
                _ => return Err(changed(rel)),
            },
            None if there.is_none() => added.push(rel.clone()),
            None => return Err(changed(rel)),
        }
    }
    // The copies first, and read back, with no record of them yet: until the ledger is written the
    // profile plays as it did.
    for (at, bytes) in &kept {
        write_profile_file(&profile, at, bytes)?;
        if read_profile_file(&profile, at)?.as_deref() != Some(bytes) {
            return Err(LauncherError::io(
                "the foundation's copy does not read back",
            ));
        }
    }
    drop(kept);

    for rel in &added {
        ledger.files.push(LedgerFile {
            rel: rel.clone(),
            sha256: new[rel].to_owned(),
        });
    }
    let replaced: BTreeSet<String> = own
        .iter()
        .map(|f| f.rel.clone())
        .chain(added.iter().cloned())
        .collect();
    ledger.state = LedgerState::Installing;
    ledger.foundation = Some(LedgerFoundation {
        id: base.manifest().integration.id.clone(),
        version: base.manifest().integration.version.clone(),
        sha256: base.sha256().to_owned(),
        placing: true,
        own,
        added,
    });
    ledger::write(&profile, &ledger)?;

    let placed = (|| -> Result<()> {
        let mut ar = base.archive()?;
        for f in &base.profile_files {
            let rel = f.rel_string();
            if replaced.contains(&rel) {
                write_profile_file(&profile, &rel, &base.read(&mut ar, f)?)?;
            }
        }
        Ok(())
    })();
    if let Err(e) = placed {
        put_own_back(&profile, &mut ledger)?;
        return Err(e);
    }
    for l in &mut ledger.files {
        if let Some(sha256) = new.get(&l.rel) {
            l.sha256 = (*sha256).to_owned();
        }
    }
    if let Some(f) = &mut ledger.foundation {
        f.placing = false;
    }
    ledger.state = LedgerState::Installed;
    ledger::write(&profile, &ledger)?;
    Ok(true)
}

/// Puts the foundation the integration brought back in place of a newer one; `Ok(false)` when it
/// is there already. Refused as `game-running` while the game runs.
pub fn restore_own_foundation(profile_dir: &Path, game: &GameTarget) -> Result<bool> {
    let (profile, _lock, mut ledger) = open_installed(profile_dir, game)?;
    put_own_back(&profile, &mut ledger)
}
