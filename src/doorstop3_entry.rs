// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The entry shim a shared Doorstop 3 host is pointed at (`assets/doorstop3-entry/`).
//!
//! A Doorstop 3 host runs the first static method named `Main` of its target assembly. BepInEx
//! 5.4.23's `BepInEx.Preloader.dll` is built for Doorstop 4 (its entry is
//! `Doorstop.Entrypoint.Start()`), so a v3 launch targets `Astra.Doorstop3Entry.dll`, written
//! beside the preloader in the PROFILE (never the game folder), which calls that entry. This
//! module is the one place that knows it: [`prepare`] before the game starts, [`remove`] at
//! uninstall.

use std::path::Path;

use crate::doorstop::{self, Generation};
use crate::error::{LauncherError, Result, codes};
use crate::ledger::Ledger;
use crate::safe_dir::{self, SafeDir};

/// The shim, as built by `scripts/build-doorstop3-entry.sh`.
const ENTRY: &[u8] = include_bytes!("../assets/doorstop3-entry/Astra.Doorstop3Entry.dll");
/// The SHA-256 of [`ENTRY`] (the README beside the source says the same).
#[cfg(test)]
const ENTRY_SHA256: &str = "895c1c2558a7a1ebdc5d30063b0a22c5521ec9686c45c6aabf038c9951c001e0";
const ENTRY_NAME: &str = "Astra.Doorstop3Entry.dll";
const PRELOADER_NAME: &str = "BepInEx.Preloader.dll";
const MAX_SHIM_BYTES: u64 = 1024 * 1024;

fn refused(reason: &str, path: &str) -> LauncherError {
    LauncherError::new(codes::DOORSTOP3_ENTRY_REFUSED)
        .with("reason", reason)
        .with("path", path)
}

/// Points the `--doorstop-target` of `args` (already expanded; `profile_text` is how they spell
/// the profile) at the shim, written beside the preloader the manifest named. Refused, and
/// nothing started, when that preloader is not inside the profile, is not `BepInEx.Preloader.dll`,
/// or the shim cannot be written. Does nothing for a Doorstop 4 host.
pub(crate) fn prepare(
    profile: &Path,
    profile_text: &str,
    generation: Generation,
    args: &mut [String],
) -> Result<()> {
    if generation != Generation::V3 {
        return Ok(());
    }
    let option = doorstop::target_option(Generation::V3);
    let at = args
        .iter()
        .position(|a| a.eq_ignore_ascii_case(option))
        .map(|i| i + 1)
        .filter(|&i| i < args.len())
        .ok_or_else(|| refused("no-target", ""))?;
    let value = args[at].clone();
    // Expanding turns the slashes of a Windows-style path (the whole argument) into backslashes,
    // so the two spellings are compared as one.
    let slashed = value.replace('\\', "/");
    let rest = slashed
        .strip_prefix(profile_text.replace('\\', "/").as_str())
        .and_then(|r| r.strip_prefix('/'))
        .ok_or_else(|| refused("outside-profile", &value))?;
    let comps: Vec<String> = rest.split('/').map(str::to_owned).collect();
    if comps.iter().any(|c| c.is_empty() || c == "." || c == "..") {
        return Err(refused("outside-profile", &value));
    }
    let (parents, name) = comps.split_at(comps.len() - 1);
    if !name[0].eq_ignore_ascii_case(PRELOADER_NAME) {
        return Err(refused("not-the-preloader", &value));
    }
    let write = || -> Result<()> {
        let dir = SafeDir::open(profile, parents, true)?
            .ok_or_else(|| LauncherError::new(codes::PATH_ESCAPES))?;
        let there = dir.read(ENTRY_NAME, MAX_SHIM_BYTES)?;
        if there.is_none_or(|r| r.bytes != ENTRY) {
            dir.write_atomic(ENTRY_NAME, ENTRY, false)?;
        }
        Ok(())
    };
    write().map_err(|e| refused("write-failed", &value).with("cause", e.code))?;
    args[at].truncate(value.len() - PRELOADER_NAME.len());
    args[at].push_str(ENTRY_NAME);
    Ok(())
}

/// Removes the shims a launch wrote: one beside each `BepInEx.Preloader.dll` the ledger lists.
/// Best effort, through the folder held open (never a link).
pub(crate) fn remove(profile: &Path, ledger: &Ledger) {
    for f in &ledger.files {
        let mut rel: Vec<String> = f.rel.split(['/', '\\']).map(str::to_owned).collect();
        if rel
            .last()
            .is_some_and(|n| n.eq_ignore_ascii_case(PRELOADER_NAME))
        {
            rel.pop();
            rel.push(ENTRY_NAME.to_owned());
            let _ = safe_dir::remove_in(profile, &rel);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn the_embedded_shim_is_the_one_the_constant_names() {
        assert_eq!(hex::encode(Sha256::digest(ENTRY)), ENTRY_SHA256);
    }

    /// Rebuilds the shim with `scripts/build-doorstop3-entry.sh`: the committed bytes must be
    /// what the source builds. Skipped without `dotnet`.
    #[test]
    #[ignore = "needs dotnet and network (the net35 reference package)"]
    fn the_committed_shim_is_what_its_source_builds() {
        if std::process::Command::new("dotnet")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/build-doorstop3-entry.sh");
        let out = std::process::Command::new(script).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), ENTRY_SHA256);
    }
}
