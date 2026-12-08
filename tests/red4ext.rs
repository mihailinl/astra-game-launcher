// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sharing a RED4ext the player already has (0.9.0, `src/known_loader.rs`): with their RED4ext's
//! loader beside the program and RED4ext itself in `<install>/red4ext/`, an integration that ships
//! RED4ext places only its plugin, Play checks theirs is still there, and uninstall leaves it —
//! while without one, ours is placed and removed as any game file. The plugin's folder is claimed.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use astra_game_launcher::{
    GameAction, GameTarget, InstallPlan, Platform, codes, installed, plan_install, prepare_launch,
    uninstall,
};
use common::*;

const EXE: &str = "bin/x64/Cyberpunk2077.exe";
const CORE: &[u8] = b"MZ our RED4ext.dll";
const THEIR_CORE: &[u8] = b"MZ their RED4ext.dll, a newer one";
const PLUGIN: &[u8] = b"MZ AstraRED4.dll";

/// A RED4ext loader as its build writes it: a PE image whose version resource says what it is.
fn loader(version: &str) -> Vec<u8> {
    pe_with_resource(&[
        ("FileDescription", "The loader for RED4ext."),
        ("ProductName", "winmm"),
        ("FileVersion", version),
    ])
}

fn ours() -> Vec<u8> {
    loader("1.25.0")
}

fn theirs() -> Vec<u8> {
    loader("1.27.0")
}

fn manifest(id: &str, plugin: &str) -> String {
    format!(
        "schema = 1\n\n[integration]\nid = \"{id}\"\nname = \"RED4ext test\"\nversion = \"1.0.0\"\nauthors = [\"t\"]\nlicense = \"MIT\"\n\n[target]\nexe = \"{EXE}\"\nplatforms = [\"windows-x64\", \"linux-proton\"]\nanti_cheat = \"none\"\n\n[[game_files]]\nfrom = \"winmm.dll\"\nto = \"${{game}}/winmm.dll\"\n\n[[game_files]]\nfrom = \"red4ext/RED4ext.dll\"\nto = \"${{game_root}}/red4ext/RED4ext.dll\"\n\n[[game_files]]\nfrom = \"{plugin}/{plugin}.dll\"\nto = \"${{game_root}}/red4ext/plugins/{plugin}/{plugin}.dll\"\n"
    )
}

/// An integration shipping RED4ext (`proxy` as its loader) and its plugin.
fn package_with(id: &str, plugin: &str, proxy: &[u8]) -> astra_game_launcher::GiPackage {
    let m = manifest(id, plugin);
    let plugin_entry = format!("{plugin}/{plugin}.dll");
    open(&zip(&[
        E::File("astra-gi.toml", m.as_bytes()),
        E::File("winmm.dll", proxy),
        E::File("red4ext/RED4ext.dll", CORE),
        E::File(&plugin_entry, PLUGIN),
    ]))
    .unwrap()
}

fn package() -> astra_game_launcher::GiPackage {
    package_with("astra.cyberpunk2077", "AstraRED4", &ours())
}

struct World {
    game: Tmp,
    profiles: Tmp,
}

impl World {
    fn new() -> World {
        let game = Tmp::new("cp2077");
        write(&game.join(EXE), &pe_with_options(X64, &[], b"game"));
        World {
            game,
            profiles: Tmp::new("profiles"),
        }
    }

    /// The player's own RED4ext: its loader beside the program, itself below the root, and a
    /// plugin of theirs.
    fn with_their_red4ext(self) -> World {
        write(&self.root().join("bin/x64/winmm.dll"), &theirs());
        write(&self.root().join("red4ext/RED4ext.dll"), THEIR_CORE);
        write(
            &self.root().join("red4ext/plugins/TweakXL/TweakXL.dll"),
            b"MZ theirs",
        );
        self
    }

    fn root(&self) -> &Path {
        self.game.path()
    }

    fn profile(&self) -> PathBuf {
        self.profiles.join("p")
    }

    fn target(&self) -> GameTarget {
        target(self.root(), EXE, None, Platform::Windows)
    }

    fn play(&self) -> Result<(), astra_game_launcher::LauncherError> {
        prepare_launch(
            &self.profile(),
            &self.target(),
            &vars(),
            fake_steam(),
            &no_markers(),
        )
        .map(|_| ())
    }
}

fn actions(plan: &InstallPlan) -> Vec<(&str, GameAction)> {
    plan.game_files
        .iter()
        .map(|g| (g.rel_path.as_str(), g.action))
        .collect()
}

const PLUGIN_REL: &str = "${game_root}/red4ext/plugins/AstraRED4/AstraRED4.dll";

#[test]
fn their_red4ext_is_shared_and_only_the_plugin_is_placed_and_removed() {
    let w = World::new().with_their_red4ext();
    let before = snapshot(w.root());
    let plan = plan_and_install(&package(), &w.target(), &w.profile());
    assert_eq!(
        actions(&plan),
        vec![
            ("winmm.dll", GameAction::ShareLoader),
            ("${game_root}/red4ext/RED4ext.dll", GameAction::ShareLoader),
            (PLUGIN_REL, GameAction::Add),
        ]
    );
    assert_eq!(
        plan.game_files[0].existing_sha256.as_deref(),
        Some(sha(&theirs()).as_str())
    );
    assert_eq!(
        plan.game_files[1].existing_sha256.as_deref(),
        Some(sha(THEIR_CORE).as_str())
    );
    // Their files untouched; ours is the plugin alone.
    let mut after = snapshot(w.root());
    assert_eq!(
        after
            .remove("red4ext/plugins/AstraRED4/AstraRED4.dll")
            .as_deref(),
        Some(PLUGIN)
    );
    after.remove("red4ext/plugins/AstraRED4/");
    assert_eq!(after, before);

    w.play().unwrap();

    let r = uninstall(&w.profile(), &w.target()).unwrap();
    assert_eq!(r.removed, [PLUGIN_REL]);
    assert!(r.kept.is_empty() && r.warnings.is_empty(), "{r:?}");
    assert_eq!(snapshot(w.root()), before, "theirs exactly as it was");
}

#[test]
fn without_red4ext_ours_is_placed_and_removed() {
    let w = World::new();
    let plan = plan_and_install(&package(), &w.target(), &w.profile());
    assert_eq!(
        actions(&plan),
        vec![
            ("winmm.dll", GameAction::Add),
            ("${game_root}/red4ext/RED4ext.dll", GameAction::Add),
            (PLUGIN_REL, GameAction::Add),
        ]
    );
    assert_eq!(
        fs::read(w.root().join("bin/x64/winmm.dll")).unwrap(),
        ours()
    );
    assert_eq!(
        fs::read(w.root().join("red4ext/RED4ext.dll")).unwrap(),
        CORE
    );
    w.play().unwrap();
    let r = uninstall(&w.profile(), &w.target()).unwrap();
    assert_eq!(r.removed.len(), 3, "{r:?}");
    assert!(!w.root().join("bin/x64/winmm.dll").exists());
    assert!(!w.root().join("red4ext/RED4ext.dll").exists());
    assert!(!w.root().join("red4ext/plugins/AstraRED4").exists());
}

/// Not shared: a `winmm.dll` that is not RED4ext's loader (another loader of the player's), and
/// RED4ext's loader with no RED4ext beside it — both `foreign-loader`, as before 0.9.0. Nor for a
/// package whose own `winmm.dll` is not RED4ext's.
#[test]
fn only_a_whole_red4ext_is_shared() {
    let w = World::new().with_their_red4ext();
    write(
        &w.root().join("bin/x64/winmm.dll"),
        &pe_with_resource(&[("FileDescription", "Ultimate ASI Loader")]),
    );
    let e = plan_install(&package(), &w.target(), &w.profile()).unwrap_err();
    assert_eq!(
        (e.code, e.param("file")),
        (codes::FOREIGN_LOADER, Some("winmm.dll"))
    );

    let w = World::new().with_their_red4ext();
    fs::remove_file(w.root().join("red4ext/RED4ext.dll")).unwrap();
    let e = plan_install(&package(), &w.target(), &w.profile()).unwrap_err();
    assert_eq!(
        (e.code, e.param("file")),
        (codes::FOREIGN_LOADER, Some("winmm.dll"))
    );

    let w = World::new().with_their_red4ext();
    let not_red4ext = package_with(
        "astra.cyberpunk2077",
        "AstraRED4",
        &pe_with_resource(&[("FileDescription", "Something else")]),
    );
    let e = plan_install(&not_red4ext, &w.target(), &w.profile()).unwrap_err();
    assert_eq!(e.code, codes::FOREIGN_LOADER);
}

/// Play checks their RED4ext is still whole; gone, Play says the shared loader changed.
#[test]
fn play_needs_their_red4ext_still_there() {
    let w = World::new().with_their_red4ext();
    plan_and_install(&package(), &w.target(), &w.profile());
    // They updated RED4ext: still theirs, still RED4ext.
    write(&w.root().join("bin/x64/winmm.dll"), &loader("1.28.0"));
    write(&w.root().join("red4ext/RED4ext.dll"), b"MZ newer still");
    w.play().unwrap();
    // RED4ext itself gone, or its loader no longer RED4ext's: no longer the loader we share.
    for (rel, bytes) in [
        ("red4ext/RED4ext.dll", None),
        (
            "bin/x64/winmm.dll",
            Some(pe_with_resource(&[(
                "FileDescription",
                "Ultimate ASI Loader",
            )])),
        ),
    ] {
        let w = World::new().with_their_red4ext();
        plan_and_install(&package(), &w.target(), &w.profile());
        match bytes {
            Some(b) => write(&w.root().join(rel), &b),
            None => fs::remove_file(w.root().join(rel)).unwrap(),
        }
        let e = w.play().unwrap_err();
        assert_eq!(
            (e.code, e.param("file"), e.param("loader")),
            (
                codes::SHARED_LOADER_CHANGED,
                Some("winmm.dll"),
                Some("red4ext")
            ),
            "{rel}"
        );
        assert!(e.to_string().contains("RED4ext"), "{rel}");
    }
}

/// A RED4ext the player installs over ours is theirs from the next Play on: uninstall leaves it.
#[test]
fn a_red4ext_updated_over_ours_becomes_theirs() {
    let w = World::new();
    plan_and_install(&package(), &w.target(), &w.profile());
    write(&w.root().join("bin/x64/winmm.dll"), &theirs());
    write(&w.root().join("red4ext/RED4ext.dll"), THEIR_CORE);
    w.play().unwrap();
    let l = installed(&w.profile()).unwrap().unwrap();
    assert_eq!(l.game_files[0].action, GameAction::ShareLoader);
    assert_eq!(l.game_files[1].action, GameAction::ShareLoader);
    uninstall(&w.profile(), &w.target()).unwrap();
    assert_eq!(
        fs::read(w.root().join("bin/x64/winmm.dll")).unwrap(),
        theirs()
    );
    assert_eq!(
        fs::read(w.root().join("red4ext/RED4ext.dll")).unwrap(),
        THEIR_CORE
    );

    // Ours changed with no RED4ext of theirs in its place: Install again, as for any file.
    let w = World::new();
    plan_and_install(&package(), &w.target(), &w.profile());
    write(&w.root().join("red4ext/RED4ext.dll"), b"MZ corrupted");
    write(&w.root().join("bin/x64/winmm.dll"), b"MZ not a loader");
    let e = w.play().unwrap_err();
    assert_eq!(e.code, codes::NEEDS_REINSTALL);
}

/// The plugin's folder is claimed: one that exists and is not this integration's is
/// `game-folder-taken`; one the last uninstall could not remove stays this integration's.
#[test]
fn the_plugin_folder_is_claimed() {
    let w = World::new().with_their_red4ext();
    write(
        &w.root().join("red4ext/plugins/AstraRED4/AstraRED4.dll"),
        b"MZ someone's own build",
    );
    let e = plan_install(&package(), &w.target(), &w.profile()).unwrap_err();
    assert_eq!(
        (e.code, e.param("folder")),
        (
            codes::GAME_FOLDER_TAKEN,
            Some("${game_root}/red4ext/plugins/AstraRED4")
        )
    );

    let w = World::new().with_their_red4ext();
    plan_and_install(&package(), &w.target(), &w.profile());
    // An update plans over its own folder.
    plan_install(&package(), &w.target(), &w.profile()).unwrap();
    // Something the plugin wrote stays: so does the folder, still this integration's.
    write(
        &w.root().join("red4ext/plugins/AstraRED4/settings.json"),
        b"{}",
    );
    uninstall(&w.profile(), &w.target()).unwrap();
    assert!(
        w.root()
            .join("red4ext/plugins/AstraRED4/settings.json")
            .is_file()
    );
    let other = package_with("someone.else", "AstraRED4", &ours());
    let e = plan_install(&other, &w.target(), &w.profile()).unwrap_err();
    assert_eq!(e.code, codes::GAME_FOLDER_TAKEN);
    plan_and_install(&package(), &w.target(), &w.profile());
    assert!(
        !w.root()
            .join("red4ext/plugins/AstraRED4/.astra-launcher-left.holds")
            .exists(),
        "the ledger holds it again"
    );
}

/// Review F1: a RED4ext we placed that the player's own plugins load through now (they installed
/// ArchiveXL into `red4ext/plugins/`, or reinstalled the very same RED4ext and a plugin) stays —
/// both files, in `kept` — while our plugin goes. Without such a plugin both go (above).
#[test]
fn our_red4ext_stays_while_their_plugins_load_through_it() {
    let w = World::new();
    plan_and_install(&package(), &w.target(), &w.profile());
    write(
        &w.root().join("red4ext/plugins/ArchiveXL/ArchiveXL.dll"),
        b"MZ ArchiveXL",
    );
    let r = uninstall(&w.profile(), &w.target()).unwrap();
    assert_eq!(r.removed, [PLUGIN_REL]);
    assert_eq!(r.kept, ["${game_root}/red4ext/RED4ext.dll", "winmm.dll"]);
    for k in &r.kept {
        assert_eq!(
            r.kept_reasons.get(k).map(String::as_str),
            Some(astra_game_launcher::KEPT_SERVES_OTHER_PLUGINS)
        );
    }
    assert_eq!(
        fs::read(w.root().join("bin/x64/winmm.dll")).unwrap(),
        ours()
    );
    assert_eq!(
        fs::read(w.root().join("red4ext/RED4ext.dll")).unwrap(),
        CORE
    );
    assert!(!w.root().join("red4ext/plugins/AstraRED4").exists());
}

/// Review F1: never one without the other — the player put their own RED4ext.dll over ours and
/// left our loader: both stay, though no other plugin is there.
#[test]
fn half_a_red4ext_is_never_left_behind() {
    let w = World::new();
    plan_and_install(&package(), &w.target(), &w.profile());
    write(&w.root().join("red4ext/RED4ext.dll"), THEIR_CORE);
    let r = uninstall(&w.profile(), &w.target()).unwrap();
    assert_eq!(r.removed, [PLUGIN_REL]);
    assert!(w.root().join("bin/x64/winmm.dll").is_file());
    assert_eq!(
        fs::read(w.root().join("red4ext/RED4ext.dll")).unwrap(),
        THEIR_CORE
    );
}

/// Review F3: a package with RED4ext's loader but not RED4ext itself ships no RED4ext: nothing is
/// shared with the player's (`foreign-loader`, as before 0.9.0), and nothing is recorded as one.
#[test]
fn a_package_without_red4ext_itself_shares_nothing() {
    let w = World::new().with_their_red4ext();
    let m = format!(
        "schema = 1\n\n[integration]\nid = \"astra.half\"\nname = \"Half\"\nversion = \"1.0.0\"\nauthors = [\"t\"]\nlicense = \"MIT\"\n\n[target]\nexe = \"{EXE}\"\nplatforms = [\"windows-x64\"]\nanti_cheat = \"none\"\n\n[[game_files]]\nfrom = \"winmm.dll\"\nto = \"${{game}}/winmm.dll\"\n"
    );
    let ours = ours();
    let pkg = open(&zip(&[
        E::File("astra-gi.toml", m.as_bytes()),
        E::File("winmm.dll", &ours),
    ]))
    .unwrap();
    let e = plan_install(&pkg, &w.target(), &w.profile()).unwrap_err();
    assert_eq!(
        (e.code, e.param("file")),
        (codes::FOREIGN_LOADER, Some("winmm.dll"))
    );
    let w = World::new();
    let plan = plan_install(&pkg, &w.target(), &w.profile()).unwrap();
    assert_eq!(plan.game_files[0].loader, None);
}

/// Review S1: the plan records which files are RED4ext's, and the ledger keeps it (schema 7, so
/// a launcher that reads no such record refuses it) — also for a game whose program is at the
/// install folder's top, where no file is spelled `${game_root}/…`.
#[test]
fn red4ext_files_are_recorded_as_red4ext_s() {
    let w = World::new();
    let plan = plan_and_install(&package(), &w.target(), &w.profile());
    let loaders: Vec<_> = plan.game_files.iter().map(|g| g.loader).collect();
    use astra_game_launcher::KnownLoader::Red4ext;
    assert_eq!(loaders, [Some(Red4ext), Some(Red4ext), None]);

    let top = Tmp::new("top");
    write(&top.join("Game.exe"), &pe_with_options(X64, &[], b"game"));
    let m = manifest("astra.top", "AstraRED4").replace(EXE, "Game.exe");
    let pkg = open(&zip(&[
        E::File("astra-gi.toml", m.as_bytes()),
        E::File("winmm.dll", &ours()),
        E::File("red4ext/RED4ext.dll", CORE),
        E::File("AstraRED4/AstraRED4.dll", PLUGIN),
    ]))
    .unwrap();
    let profile = w.profiles.join("top");
    let plan = plan_and_install(
        &pkg,
        &target(top.path(), "Game.exe", None, Platform::Windows),
        &profile,
    );
    assert_eq!(plan.game_files[1].rel_path, "red4ext/RED4ext.dll");
    let l: serde_json::Value =
        serde_json::from_slice(&fs::read(profile.join("astra-launcher-ledger.json")).unwrap())
            .unwrap();
    assert_eq!(l["schema"], 7);
    assert_eq!(l["game_files"][0]["loader"], "red4ext");
}

/// Review F4: a plugin folder reached through a link at uninstall is left exactly as it is, and
/// nothing behind the link is removed or written.
#[cfg(unix)]
#[test]
fn a_linked_plugin_folder_is_never_acted_through() {
    let w = World::new();
    plan_and_install(&package(), &w.target(), &w.profile());
    let elsewhere = Tmp::new("elsewhere");
    fs::create_dir_all(elsewhere.join("AstraRED4/empty")).unwrap();
    fs::remove_dir_all(w.root().join("red4ext/plugins")).unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), w.root().join("red4ext/plugins")).unwrap();
    uninstall(&w.profile(), &w.target()).unwrap();
    assert!(elsewhere.join("AstraRED4/empty").is_dir());
    assert_eq!(
        fs::read_dir(elsewhere.join("AstraRED4")).unwrap().count(),
        1
    );
}

/// Review (a): a plugin folder that exists in another letter case is the same folder to Windows
/// and Wine: taken (holding a file; one holding only empty folders is unclaimed, review R1).
#[test]
fn a_plugin_folder_in_another_letter_case_is_taken() {
    let w = World::new().with_their_red4ext();
    write(
        &w.root().join("red4ext/plugins/astrared4/astrared4.dll"),
        b"MZ the player's",
    );
    let e = plan_install(&package(), &w.target(), &w.profile()).unwrap_err();
    assert_eq!(
        (e.code, e.param("folder")),
        (
            codes::GAME_FOLDER_TAKEN,
            Some("${game_root}/red4ext/plugins/AstraRED4")
        )
    );
}
