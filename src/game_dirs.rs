// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The two folders a game file goes below: `${game}`, the folder of the game's program, and
//! `${game_root}` (0.9.0), the game's install folder — [`GameTarget::dir`], for Steam the
//! `steamapps/common/<installdir>` folder the caller scans. The program's folder is always inside
//! the install folder ([`GameTarget::exe_dir`] refuses it otherwise).
//!
//! **One spelling per file.** A game file is recorded (`GameFileAction::rel_path`,
//! `LedgerGameFile::rel`) by its path below the program's folder, as every launcher before 0.9.0
//! recorded it, when it lies there — whether the manifest named it through `${game}` or through
//! `${game_root}` — and as `${game_root}/<path below the install folder>` only when it lies
//! elsewhere ([`GameDirs::spelling`]). So a file is one entry whatever key named it, compared by
//! the folder it is in on disk, never by its spelling; and a package without a `${game_root}`
//! file elsewhere plans exactly as launcher 0.8.0 did. A manifest can never write `${` in a path
//! below `${game}` ([`crate::paths::parse_jailed`]), so the two spellings never collide.
//!
//! Every path below either folder goes through the jail of [`crate::paths`]: [`GameDirs`]
//! only picks the folder a recorded spelling is below.

use std::path::{Path, PathBuf};

use crate::error::{LauncherError, Result, codes};
use crate::game::GameTarget;
use crate::paths::{self, Root, canonical_dir, checked_rel};

/// The placeholder: `${game_root}`.
pub(crate) const DESTINATION: &str = "${game_root}";
/// Its name, as `unknown-placeholder{name}` and `gi-probe compat` spell it.
pub(crate) const VARIABLE: &str = "game_root";

/// `path-escapes{reason}` when the program's folder is not inside the install folder.
pub(crate) const OUTSIDE: &str = "program-outside-game-root";

/// The two folders of one game, canonical, the program's inside the install folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GameDirs {
    exe: PathBuf,
    root: PathBuf,
}

impl GameDirs {
    /// The folders of `game` as planning and Play read them: the program must exist.
    pub(crate) fn of(game: &GameTarget) -> Result<GameDirs> {
        GameDirs::new(game.exe_dir()?, canonical_dir(&game.dir)?)
    }

    /// `exe` (canonical) inside `root` (canonical): `path-escapes{reason=program-outside-game-root}`
    /// otherwise.
    pub(crate) fn new(exe: PathBuf, root: PathBuf) -> Result<GameDirs> {
        if !exe.starts_with(&root) {
            return Err(LauncherError::new(codes::PATH_ESCAPES)
                .with("path", exe.display().to_string())
                .with("reason", OUTSIDE));
        }
        Ok(GameDirs { exe, root })
    }

    /// `${game}`: the folder of the game's program.
    pub(crate) fn exe(&self) -> &Path {
        &self.exe
    }

    /// `${game_root}`: the game's install folder.
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// The program's folder below the install folder, as components (empty when they are one).
    fn exe_below_root(&self) -> Vec<String> {
        self.exe
            .strip_prefix(&self.root)
            .map(|r| {
                r.components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// How a destination below `root` (`Root::Game` or `Root::Install`, its checked components)
    /// is recorded: below the program's folder when it lies there — the folder on the way found on
    /// disk, no link followed, compared canonically — else `${game_root}/…`.
    pub(crate) fn spelling(&self, root: Root, rel: &[String]) -> String {
        if root != Root::Install {
            return rel.join("/");
        }
        let exe = self.exe_below_root();
        if rel.len() > exe.len() && self.is_exe_dir(&rel[..exe.len()]) {
            return rel[exe.len()..].join("/");
        }
        format!("{DESTINATION}/{}", rel.join("/"))
    }

    /// Whether `dir` (components below the install folder) is the program's folder on disk: every
    /// folder on the way a real folder (never a link), and the last one the program's.
    fn is_exe_dir(&self, dir: &[String]) -> bool {
        let mut cur = self.root.clone();
        for c in dir {
            cur.push(c);
            if !std::fs::symlink_metadata(&cur).is_ok_and(|m| m.is_dir()) {
                return false;
            }
        }
        std::fs::canonicalize(&cur).is_ok_and(|c| c == self.exe)
    }

    /// The checked components of a recorded spelling (a ledger is a file on disk), the
    /// `${game_root}` mark kept as the first one. `path-escapes` for anything else: an empty
    /// path, `..`, a `\`, a `${` anywhere but that mark.
    pub(crate) fn checked(rel: &str) -> Result<Vec<String>> {
        let (mark, rest) = match rel
            .strip_prefix(DESTINATION)
            .and_then(|r| r.strip_prefix('/'))
        {
            Some(rest) => (true, rest),
            None => (false, rel),
        };
        let mut comps = checked_rel(rest)?;
        if comps.iter().any(|c| c.contains("${")) {
            return Err(LauncherError::new(codes::PATH_ESCAPES).with("path", rel));
        }
        if mark {
            comps.insert(0, DESTINATION.to_owned());
        }
        Ok(comps)
    }

    /// The folder a spelling's components ([`Self::checked`]) are below, and the components below
    /// it.
    pub(crate) fn locate<'a>(&self, comps: &'a [String]) -> (&Path, &'a [String]) {
        match comps.split_first() {
            Some((first, rest)) if first == DESTINATION => (&self.root, rest),
            _ => (&self.exe, comps),
        }
    }

    /// [`paths::existing_target`] of a spelling's components.
    pub(crate) fn existing_target(&self, comps: &[String]) -> Result<Option<PathBuf>> {
        let (base, rel) = self.locate(comps);
        paths::existing_target(base, rel)
    }

    /// [`paths::prepare_target`] of a spelling's components.
    pub(crate) fn prepare_target(&self, comps: &[String]) -> Result<PathBuf> {
        let (base, rel) = self.locate(comps);
        paths::prepare_target(base, rel)
    }

    /// [`paths::real_case`] of a spelling's components, the mark kept.
    pub(crate) fn real_case(&self, comps: &[String]) -> Result<Vec<String>> {
        let (base, rel) = self.locate(comps);
        let mut real = paths::real_case(base, rel)?;
        if comps.len() > rel.len() {
            real.insert(0, DESTINATION.to_owned());
        }
        Ok(real)
    }

    /// The path of a folder given as a spelling's components (no check on disk).
    pub(crate) fn path_of(&self, comps: &[String]) -> PathBuf {
        let (base, rel) = self.locate(comps);
        rel.iter().fold(base.to_path_buf(), |p, c| p.join(c))
    }
}

/// Whether a recorded spelling is below `${game_root}` outside the program's folder.
pub(crate) fn below_game_root(rel: &str) -> bool {
    rel.strip_prefix(DESTINATION)
        .is_some_and(|r| r.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spelling_keeps_the_mark_first_and_refuses_it_elsewhere() {
        assert_eq!(
            GameDirs::checked("${game_root}/red4ext/RED4ext.dll").unwrap(),
            ["${game_root}", "red4ext", "RED4ext.dll"]
        );
        assert_eq!(GameDirs::checked("winmm.dll").unwrap(), ["winmm.dll"]);
        for bad in [
            "a/${game_root}/x.dll",
            "${game_root}",
            "${game_root}/",
            "${game_root}/../x",
            "${game}/x",
            "../x",
            "",
            "a\\b",
        ] {
            assert_eq!(
                GameDirs::checked(bad).unwrap_err().code,
                codes::PATH_ESCAPES,
                "{bad}"
            );
        }
        assert!(below_game_root("${game_root}/a"));
        assert!(!below_game_root("${game_root}x/a"));
        assert!(!below_game_root("a"));
    }
}
