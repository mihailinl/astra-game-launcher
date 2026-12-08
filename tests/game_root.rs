// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `${game_root}` (0.9.0): the game's install folder, for files a game reads at its root (The
//! Witcher 3's `mods/`, RED4ext's `red4ext/plugins/`) while its program sits deeper
//! (`bin/x64/`). Placed and removed as `${game}`'s files are, through the same jail; one file
//! whichever placeholder names it; a ledger with one outside the program's folder is schema 7.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use astra_game_launcher::{
    GameAction, GameTarget, Platform, Provenance, codes, install, installed, plan_install,
    plan_install_in, uninstall,
};
use common::*;

const EXE: &str = "bin/x64/Game.exe";

/// A manifest of `game_files` (`(from, to)`), first-party unless the caller says otherwise.
fn manifest(id: &str, version: &str, game_files: &[(&str, &str)], extra: &str) -> String {
    let mut m = format!(
        "schema = 1\n\n[integration]\nid = \"{id}\"\nname = \"Root test\"\nversion = \"{version}\"\nauthors = [\"t\"]\nlicense = \"MIT\"\n\n[target]\nexe = \"{EXE}\"\nplatforms = [\"windows-x64\", \"linux-proton\"]\nanti_cheat = \"none\"\n"
    );
    for (from, to) in game_files {
        m += &format!("\n[[game_files]]\nfrom = \"{from}\"\nto = \"{to}\"\n");
    }
    m + extra
}

fn package(id: &str, version: &str, game_files: &[(&str, &str, &[u8])]) -> Vec<u8> {
    let names: Vec<(&str, &str)> = game_files.iter().map(|(f, t, _)| (*f, *t)).collect();
    let m = manifest(id, version, &names, "");
    let mut entries = vec![E::File("astra-gi.toml", m.as_bytes())];
    entries.extend(game_files.iter().map(|(f, _, b)| E::File(f, b)));
    zip(&entries)
}

struct World {
    game: Tmp,
    profiles: Tmp,
}

impl World {
    fn new() -> World {
        let game = Tmp::new("game-root");
        write(&game.join(EXE), &pe_with_options(X64, &[], b"game"));
        World {
            game,
            profiles: Tmp::new("profiles"),
        }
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
}

fn ledger_json(profile: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(profile.join("astra-launcher-ledger.json")).unwrap()).unwrap()
}

const MOD: &[u8] = b"a mod file";

/// A `${game_root}` file goes below the install folder (folders made on the way), the plan and the
/// ledger spell it `${game_root}/…` and name the folder, the ledger is schema 7, and uninstall
/// removes it — and only it.
#[test]
fn a_root_file_is_placed_at_the_root_and_removed_at_uninstall() {
    let w = World::new();
    write(&w.root().join("mods/modOther/x.txt"), b"theirs");
    let pkg = open(&package(
        "test.root",
        "1.0.0",
        &[("mod.txt", "${game_root}/mods/modAstra/content/mod.txt", MOD)],
    ))
    .unwrap();
    let plan = plan_and_install(&pkg, &w.target(), &w.profile());
    assert_eq!(
        plan.game_files[0].rel_path,
        "${game_root}/mods/modAstra/content/mod.txt"
    );
    assert_eq!(plan.game_files[0].action, GameAction::Add);
    assert_eq!(plan.game_root.as_deref(), Some(w.root()));
    assert_eq!(plan.game_dir, w.root().join("bin/x64"));
    assert_eq!(
        fs::read(w.root().join("mods/modAstra/content/mod.txt")).unwrap(),
        MOD
    );
    assert!(!w.root().join("bin/x64/mods").exists());
    let l = ledger_json(&w.profile());
    assert_eq!(l["schema"], 7);
    assert_eq!(
        l["game_files"][0]["rel"],
        "${game_root}/mods/modAstra/content/mod.txt"
    );

    let r = uninstall(&w.profile(), &w.target()).unwrap();
    assert_eq!(r.removed, ["${game_root}/mods/modAstra/content/mod.txt"]);
    assert!(!w.root().join("mods/modAstra/content/mod.txt").exists());
    // The folders it was in go with it (0.9.1), up to the first one that holds something.
    assert!(!w.root().join("mods/modAstra").exists());
    assert_eq!(
        fs::read(w.root().join("mods/modOther/x.txt")).unwrap(),
        b"theirs"
    );
    assert!(installed(&w.profile()).unwrap().is_none());
}

/// 0.9.1: the walk up from a removed `${game_root}` file stops at a folder with something else in
/// it, never removes `${game_root}` or the program's folder, and leaves `${game}` files' folders
/// as 0.8.0 did.
#[test]
fn emptied_folders_go_up_to_the_first_that_holds_something() {
    let w = World::new();
    write(&w.root().join("mods/keep/theirs.txt"), b"theirs");
    let pkg = open(&package(
        "test.root",
        "1.0.0",
        &[
            ("a.txt", "${game_root}/mods/keep/ours/deep/a.txt", MOD),
            ("b.txt", "${game_root}/lonely/one/b.txt", MOD),
            ("c.txt", "${game}/sub/c.txt", MOD),
        ],
    ))
    .unwrap();
    plan_and_install(&pkg, &w.target(), &w.profile());
    uninstall(&w.profile(), &w.target()).unwrap();
    assert!(!w.root().join("mods/keep/ours").exists());
    assert!(w.root().join("mods/keep/theirs.txt").exists());
    assert!(!w.root().join("lonely").exists());
    assert!(w.root().join("bin/x64").is_dir());
    assert!(w.root().is_dir());
    // `${game}`: as before, its folder stays.
    assert!(w.root().join("bin/x64/sub").is_dir());
}

/// A first-party file of the player's at a `${game_root}` path is backed up and put back, as one
/// beside the program is (the backup below `game-root/` in the profile's backups).
#[test]
fn a_players_root_file_is_replaced_and_restored() {
    let w = World::new();
    write(&w.root().join("mods/settings.ini"), b"players");
    let pkg = open(&package(
        "test.root",
        "1.0.0",
        &[("settings.ini", "${game_root}/mods/settings.ini", MOD)],
    ))
    .unwrap();
    let plan = plan_and_install(&pkg, &w.target(), &w.profile());
    assert_eq!(plan.game_files[0].action, GameAction::Replace);
    assert_eq!(fs::read(w.root().join("mods/settings.ini")).unwrap(), MOD);
    assert!(
        w.profile()
            .join("astra-launcher-backup/game-root/mods/settings.ini")
            .is_file()
    );
    let r = uninstall(&w.profile(), &w.target()).unwrap();
    assert_eq!(r.restored, ["${game_root}/mods/settings.ini"]);
    assert_eq!(
        fs::read(w.root().join("mods/settings.ini")).unwrap(),
        b"players"
    );
}

/// The program's folder must be inside the install folder: a link on the way out of it is refused
/// before anything is planned.
#[cfg(unix)]
#[test]
fn a_program_folder_outside_the_root_is_refused() {
    let w = World::new();
    let elsewhere = Tmp::new("elsewhere");
    write(
        &elsewhere.join("x64/Game.exe"),
        &pe_with_options(X64, &[], b"g"),
    );
    fs::remove_dir_all(w.root().join("bin")).unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), w.root().join("bin")).unwrap();
    let pkg = open(&package(
        "test.root",
        "1.0.0",
        &[("mod.txt", "${game_root}/mods/mod.txt", MOD)],
    ))
    .unwrap();
    let e = plan_install(&pkg, &w.target(), &w.profile()).unwrap_err();
    assert_eq!(
        (e.code, e.param("reason")),
        (codes::PATH_ESCAPES, Some("program-outside-game-root"))
    );
}

/// `..`, an absolute path, a placeholder inside the path, and a link on the way below the root are
/// refused; so is `${game_root}` anywhere but a `[[game_files]]` destination.
#[test]
fn a_root_path_keeps_to_the_jail() {
    for to in [
        "${game_root}/../x.txt",
        "${game_root}/a/../../x.txt",
        "${game_root}x/a.txt",
        "/etc/x.txt",
    ] {
        let e = open(&package("test.root", "1.0.0", &[("m.txt", to, MOD)])).unwrap_err();
        assert!(
            [codes::PATH_ESCAPES, codes::UNKNOWN_PLACEHOLDER].contains(&e.code),
            "{to}: {e}"
        );
    }
    let e = open(&package(
        "test.root",
        "1.0.0",
        &[("m.txt", "${game_root}/${game}/x.txt", MOD)],
    ))
    .unwrap_err();
    assert_eq!(e.code, codes::UNKNOWN_PLACEHOLDER);

    // Only a `[[game_files]]` destination: never a profile file, a launch argument or a value.
    let files = manifest(
        "test.root",
        "1.0.0",
        &[],
        "\n[[files]]\nfrom = \"m.txt\"\nto = \"${game_root}/m.txt\"\n",
    );
    let e = open(&zip(&[
        E::File("astra-gi.toml", files.as_bytes()),
        E::File("m.txt", MOD),
    ]))
    .unwrap_err();
    assert_eq!(
        (e.code, e.param("reason")),
        (codes::PATH_ESCAPES, Some("files-go-into-the-profile"))
    );
    let args = manifest(
        "test.root",
        "1.0.0",
        &[],
        "\n[launch]\nargs = [\"-root=${game_root}\"]\n",
    );
    let e = open(&zip(&[E::File("astra-gi.toml", args.as_bytes())])).unwrap_err();
    assert_eq!(
        (e.code, e.param("name"), e.param("reason")),
        (
            codes::UNKNOWN_PLACEHOLDER,
            Some("game_root"),
            Some("a-game-files-destination-only")
        )
    );

    #[cfg(unix)]
    {
        let w = World::new();
        let elsewhere = Tmp::new("link-target");
        std::os::unix::fs::symlink(elsewhere.path(), w.root().join("mods")).unwrap();
        let pkg = open(&package(
            "test.root",
            "1.0.0",
            &[("m.txt", "${game_root}/mods/m.txt", MOD)],
        ))
        .unwrap();
        let e = plan_install(&pkg, &w.target(), &w.profile()).unwrap_err();
        assert_eq!(e.code, codes::PATH_ESCAPES);
        assert!(fs::read_dir(elsewhere.path()).unwrap().next().is_none());
    }
}

/// A `${game_root}` path that is the program's folder's is the `${game}` file: planned, recorded
/// and compared by that one spelling — an update that names it the other way reuses the install's
/// own entry, the ledger stays schema 1 — and a package naming it both ways is refused.
#[test]
fn one_file_whichever_placeholder_names_it() {
    let w = World::new();
    let v1 = open(&package(
        "test.root",
        "1.0.0",
        &[("a.dll", "${game}/a.dll", b"MZ one")],
    ))
    .unwrap();
    plan_and_install(&v1, &w.target(), &w.profile());

    // The same file through `${game_root}`: the folder on the way is the program's, on disk.
    let v2 = open(&package(
        "test.root",
        "2.0.0",
        &[("a.dll", "${game_root}/bin/x64/a.dll", b"MZ two")],
    ))
    .unwrap();
    let plan = plan_install(&v2, &w.target(), &w.profile()).unwrap();
    assert_eq!(plan.game_files[0].rel_path, "a.dll");
    assert_eq!(plan.game_files[0].action, GameAction::Add);
    assert!(plan.game_root.is_none());
    install(
        &v2,
        &plan,
        &w.target(),
        ACCEPT,
        &astra_game_launcher::Ctx::silent(),
    )
    .unwrap();
    assert_eq!(fs::read(w.root().join("bin/x64/a.dll")).unwrap(), b"MZ two");
    let l = ledger_json(&w.profile());
    assert_eq!(l["schema"], 1);
    assert_eq!(l["game_files"].as_array().unwrap().len(), 1);
    assert_eq!(l["game_files"][0]["rel"], "a.dll");

    let both = open(&package(
        "test.root",
        "3.0.0",
        &[
            ("a.dll", "${game}/a.dll", b"MZ one"),
            ("b.dll", "${game_root}/bin/x64/A.dll", b"MZ two"),
        ],
    ))
    .unwrap();
    let e = plan_install(&both, &w.target(), &w.profile()).unwrap_err();
    assert_eq!(
        (e.code, e.param("key")),
        (codes::MANIFEST_INVALID, Some("game_files"))
    );
}

/// A package without a `${game_root}` file plans as launcher 0.8.0 did: no `game_root` in the plan's
/// JSON, every file spelled below the program's folder, the ledger at the schema it had.
#[test]
fn a_package_without_one_plans_as_before() {
    let w = World::new();
    let pkg = open(&package(
        "test.root",
        "1.0.0",
        &[("a.dll", "${game}/sub/a.dll", b"MZ one")],
    ))
    .unwrap();
    let plan = plan_and_install(&pkg, &w.target(), &w.profile());
    let json = serde_json::to_value(&plan).unwrap();
    assert!(json.get("game_root").is_none(), "{json}");
    assert_eq!(json["game_files"][0]["rel_path"], "sub/a.dll");
    assert_eq!(ledger_json(&w.profile())["schema"], 1);
}

/// A community integration keeps to the same folder rule from the root: directly in it, or below a
/// folder named after its id, never in another loader's folder or anyone else's.
#[test]
fn a_community_root_file_keeps_to_the_community_rule() {
    let w = World::new();
    let plan = |to: &str| {
        let pkg = open(&package("someone.mod", "1.0.0", &[("m.txt", to, MOD)])).unwrap();
        plan_install_in(
            &pkg,
            &w.target(),
            &w.profile(),
            &astra_game_launcher::EngineSet::empty(),
            Provenance::Community,
            None,
        )
    };
    plan("${game_root}/someone.mod/m.txt").unwrap();
    plan("${game_root}/m.txt").unwrap();
    for refused in [
        "${game_root}/red4ext/m.txt",
        "${game_root}/Mods/someone.mod/m.txt",
    ] {
        let e = plan(refused).unwrap_err();
        assert_eq!(
            (e.code, e.param("rule")),
            (codes::COMMUNITY_LIMIT, Some("game-file-folder")),
            "{refused}"
        );
    }
}

/// Launcher 0.3.1 (Astra 0.2.7) refuses the placeholder as it parses the manifest, and the ledger of
/// an install that placed a root file is schema 7, which it refuses as too new — never an uninstall
/// that would look for the file beside the program and leave it in the game.
#[test]
fn launchers_before_it_refuse_the_manifest_and_the_ledger() {
    let z = package(
        "test.root",
        "1.0.0",
        &[("mod.txt", "${game_root}/mods/mod.txt", MOD)],
    );
    let e = launcher_031::GiPackage::open(&z, &sha(&z)).unwrap_err();
    assert_eq!(
        (e.code, e.param("name")),
        (launcher_031::codes::UNKNOWN_PLACEHOLDER, Some("game_root"))
    );
    let w = World::new();
    plan_and_install(&open(&z).unwrap(), &w.target(), &w.profile());
    let e = launcher_031::installed(&w.profile()).unwrap_err();
    assert_eq!(
        (e.code, e.param("schema")),
        (launcher_031::codes::SCHEMA_TOO_NEW, Some("7"))
    );
}

/// Review F2: a community integration's own folder (`${game}/<id>/`, `${game_root}/<id>/`) must
/// be absent or already its own — its id may be a folder the game has (Cyberpunk's `r6`,
/// Palworld's `Pal`), which it never takes over. The install claims the folder; the last
/// uninstall removes it, or leaves a hold so that only this integration takes it back.
#[test]
fn a_community_folder_is_claimed_never_taken_over() {
    let community = |w: &World, id: &str, to: &str| {
        let pkg = open(&package(id, "1.0.0", &[("m.txt", to, MOD)])).unwrap();
        let plan = plan_install_in(
            &pkg,
            &w.target(),
            &w.profile(),
            &astra_game_launcher::EngineSet::empty(),
            Provenance::Community,
            None,
        )?;
        install(
            &pkg,
            &plan,
            &w.target(),
            ACCEPT,
            &astra_game_launcher::Ctx::silent(),
        )?;
        Ok::<_, astra_game_launcher::LauncherError>(plan)
    };
    // The game's own folders, by the ids a community integration chose.
    let w = World::new();
    write(&w.root().join("r6/scripts/game.reds"), b"the game's");
    write(&w.root().join("bin/x64/Pal/x.pak"), b"the game's");
    for (id, to, folder) in [
        ("r6", "${game_root}/r6/m.txt", "${game_root}/r6"),
        ("R6", "${game_root}/R6/m.txt", "${game_root}/R6"),
        ("pal", "${game}/pal/m.txt", "pal"),
    ] {
        let e = community(&w, id, to).unwrap_err();
        assert_eq!(
            (e.code, e.param("folder")),
            (codes::GAME_FOLDER_TAKEN, Some(folder)),
            "{id}"
        );
    }
    assert_eq!(
        fs::read(w.root().join("r6/scripts/game.reds")).unwrap(),
        b"the game's"
    );

    // Its own: created, and after an uninstall that could not remove it, still its own.
    let w = World::new();
    community(&w, "someone.mod", "${game_root}/someone.mod/m.txt").unwrap();
    write(
        &w.root().join("someone.mod/log.txt"),
        b"written while playing",
    );
    uninstall(&w.profile(), &w.target()).unwrap();
    assert!(w.root().join("someone.mod/log.txt").is_file());
    // Reinstalling it takes the folder back.
    community(&w, "someone.mod", "${game_root}/someone.mod/m.txt").unwrap();
    uninstall(&w.profile(), &w.target()).unwrap();
    fs::remove_file(w.root().join("someone.mod/log.txt")).unwrap();
    community(&w, "someone.mod", "${game_root}/someone.mod/m.txt").unwrap();
    uninstall(&w.profile(), &w.target()).unwrap();
    assert!(!w.root().join("someone.mod").exists(), "empty: removed");
}

/// Review R1: launcher 0.8.0's uninstall removed no folder, so a community integration's own
/// folder may be left empty (or holding only empty folders) by it. That is unclaimed, not
/// someone else's: a reinstall claims it. One with a file in it is still taken.
#[test]
fn an_empty_folder_an_older_uninstall_left_is_claimed() {
    let community = |w: &World| {
        let pkg = open(&package(
            "someone.mod",
            "1.0.0",
            &[("m.txt", "${game}/someone.mod/m.txt", MOD)],
        ))
        .unwrap();
        let plan = plan_install_in(
            &pkg,
            &w.target(),
            &w.profile(),
            &astra_game_launcher::EngineSet::empty(),
            Provenance::Community,
            None,
        )?;
        install(
            &pkg,
            &plan,
            &w.target(),
            ACCEPT,
            &astra_game_launcher::Ctx::silent(),
        )?;
        Ok::<_, astra_game_launcher::LauncherError>(())
    };
    for left in ["", "content/", "content/deeper/"] {
        let w = World::new();
        fs::create_dir_all(w.root().join("bin/x64/someone.mod").join(left)).unwrap();
        community(&w).unwrap();
        assert_eq!(
            fs::read(w.root().join("bin/x64/someone.mod/m.txt")).unwrap(),
            MOD
        );
    }
    let w = World::new();
    write(
        &w.root().join("bin/x64/someone.mod/content/x.txt"),
        b"someone's",
    );
    let e = community(&w).unwrap_err();
    assert_eq!(
        (e.code, e.param("folder")),
        (codes::GAME_FOLDER_TAKEN, Some("someone.mod"))
    );
}

/// Review R2: with our folder and the player's in another letter case both there (a
/// case-sensitive file system), the install and the uninstall act on ours, by its exact spelling,
/// and never touch theirs.
#[test]
fn the_exact_spelling_is_ours_beside_another_case() {
    let w = World::new();
    for theirs in ["Someone.Mod", "SOMEONE.MOD", "Someone.mod", "someone.MOD"] {
        write(
            &w.root().join(format!("bin/x64/{theirs}/theirs.txt")),
            b"theirs",
        );
    }
    if w.root().join("bin/x64/someone.mod").exists() {
        return; // a case-insensitive file system: one folder, the player's.
    }
    fs::create_dir_all(w.root().join("bin/x64/someone.mod")).unwrap();
    let before = snapshot(w.root());
    let pkg = open(&package(
        "someone.mod",
        "1.0.0",
        &[("m.txt", "${game}/someone.mod/m.txt", MOD)],
    ))
    .unwrap();
    let plan = plan_install_in(
        &pkg,
        &w.target(),
        &w.profile(),
        &astra_game_launcher::EngineSet::empty(),
        Provenance::Community,
        None,
    )
    .unwrap();
    install(
        &pkg,
        &plan,
        &w.target(),
        ACCEPT,
        &astra_game_launcher::Ctx::silent(),
    )
    .unwrap();
    uninstall(&w.profile(), &w.target()).unwrap();
    let mut after = snapshot(w.root());
    let mut before = before;
    before.remove("bin/x64/someone.mod/");
    after.remove("bin/x64/someone.mod/");
    assert_eq!(
        after, before,
        "the player's folders untouched, no hold written into them"
    );
}

/// 0.9.1: our claimed folder found in another letter case (an empty one an older uninstall
/// left) is written into, not copied beside in the package's spelling; the plan and the ledger
/// spell the on-disk folder. (Case-insensitive file systems have one folder: nothing to see.)
#[test]
fn a_claimed_folder_in_another_case_is_written_into() {
    let w = World::new();
    fs::create_dir_all(w.root().join("bin/x64/Someone.Mod/content")).unwrap();
    if w.root().join("bin/x64/someone.mod").exists() {
        return;
    }
    let pkg = open(&package(
        "someone.mod",
        "1.0.0",
        &[("m.txt", "${game}/someone.mod/m.txt", MOD)],
    ))
    .unwrap();
    let plan = plan_install_in(
        &pkg,
        &w.target(),
        &w.profile(),
        &astra_game_launcher::EngineSet::empty(),
        Provenance::Community,
        None,
    )
    .unwrap();
    assert_eq!(plan.game_files[0].rel_path, "Someone.Mod/m.txt");
    install(
        &pkg,
        &plan,
        &w.target(),
        ACCEPT,
        &astra_game_launcher::Ctx::silent(),
    )
    .unwrap();
    assert_eq!(
        fs::read(w.root().join("bin/x64/Someone.Mod/m.txt")).unwrap(),
        MOD
    );
    assert!(!w.root().join("bin/x64/someone.mod").exists());
    assert_eq!(
        ledger_json(&w.profile())["game_files"][0]["rel"],
        "Someone.Mod/m.txt"
    );
    uninstall(&w.profile(), &w.target()).unwrap();
    assert!(!w.root().join("bin/x64/someone.mod").exists());
}
