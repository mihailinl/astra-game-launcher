// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A newer foundation under an installed integration (`src/foundation.rs`): it takes the place of
//! the copy the integration brought, in the profile alone, only where the integration's own claim
//! lets it, and gives way again without a trace.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use astra_game_launcher::{
    EngineSet, GameTarget, GiPackage, LEDGER_FILE_NAME, LedgerState, Platform, codes, installed,
    place_foundation, restore_game_files, restore_own_foundation, uninstall,
};
use common::*;

const CLAIM: &str = "\n[integration.foundation]\nid = \"astra.base\"\nversion = \"0.11.7\"\nengine = \"unity-mono\"\n";
const FILES: &str =
    "\n[[files]]\nfrom = \"BepInEx/plugins/**\"\nto = \"${profile}/BepInEx/plugins/\"\n";

/// The runner's manifest as `id` at `version`, with what follows it.
fn manifest(id: &str, version: &str, more: &str) -> String {
    runner_manifest(&format!("{FILES}{more}"))
        .replacen("id = \"test.unity\"", &format!("id = \"{id}\""), 1)
        .replacen(
            "version = \"1.0.0\"",
            &format!("version = \"{version}\""),
            1,
        )
}

fn package(manifest: &str, plugins: &[(&str, &str)]) -> GiPackage {
    let mut entries = vec![
        E::File("astra-gi.toml", manifest.as_bytes()),
        E::File("winhttp.dll", WINHTTP),
        E::File("doorstop_config.ini", DOORSTOP_INI),
        E::File("BepInEx/core/BepInEx.Preloader.dll", PRELOADER),
        E::File("BepInEx/core/BepInEx.dll", CORE_DLL),
    ];
    entries.extend(plugins.iter().map(|(n, b)| E::File(n, b.as_bytes())));
    open(&zip(&entries)).unwrap()
}

/// The integration: the foundation 0.11.7 and a plugin of its own.
fn integration(claim: &str) -> GiPackage {
    package(
        &manifest("astra.somegame", "1.0.0", claim),
        &[
            ("BepInEx/plugins/Astra/Astra.Unity.dll", "foundation 0.11.7"),
            ("BepInEx/plugins/AstraGame/AstraGame.dll", "the game's own"),
        ],
    )
}

fn base(version: &str) -> GiPackage {
    package(
        &manifest("astra.base", version, ""),
        &[
            (
                "BepInEx/plugins/Astra/Astra.Unity.dll",
                &format!("foundation {version}"),
            ),
            ("BepInEx/plugins/Astra/Astra.New.dll", "new in it"),
        ],
    )
}

struct World {
    game: Tmp,
    profiles: Tmp,
}

impl World {
    fn new(pkg: &GiPackage) -> World {
        let game = Tmp::new("foundation-game");
        unity_game(game.path(), "Some Game");
        let w = World {
            game,
            profiles: Tmp::new("foundation-profiles"),
        };
        plan_and_install(pkg, &w.target(), &w.profile());
        w
    }
    fn profile(&self) -> PathBuf {
        self.profiles.join("p")
    }
    fn target(&self) -> GameTarget {
        target(self.game.path(), "Some Game.exe", None, Platform::Windows)
    }
    fn place(&self, base: &GiPackage) -> astra_game_launcher::Result<bool> {
        place_foundation(&self.profile(), &self.target(), base, &EngineSet::empty())
    }
    fn dll(&self) -> String {
        fs::read_to_string(self.profile().join("BepInEx/plugins/Astra/Astra.Unity.dll")).unwrap()
    }
    fn reason(&self, base: &GiPackage) -> String {
        let before = tree(&self.profile());
        let e = self.place(base).unwrap_err();
        assert_eq!(tree(&self.profile()), before, "a refusal changes nothing");
        assert_eq!(e.code, codes::FOUNDATION_REFUSED, "{e:?}");
        e.params["reason"].clone()
    }
}

/// Every file below `dir` but the lock, and the empty folders do not count.
fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(dir: &Path, at: &str, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let name = format!("{at}/{}", e.file_name().to_string_lossy());
            if e.path().is_dir() {
                walk(&e.path(), &name, out);
            } else if !name.ends_with(".lock") && !name.contains("-lock") {
                out.insert(name, fs::read(e.path()).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, "", &mut out);
    out
}

#[test]
fn a_newer_foundation_takes_the_copys_place_and_gives_way_again() {
    let w = World::new(&integration(CLAIM));
    let (game, profile) = (tree(w.game.path()), tree(&w.profile()));

    assert!(w.place(&base("0.12.0")).unwrap());
    assert_eq!(w.dll(), "foundation 0.12.0");
    assert_eq!(
        tree(w.game.path()),
        game,
        "the game's folder is not touched"
    );
    let own = w.profile().join("BepInEx/plugins/AstraGame/AstraGame.dll");
    assert_eq!(fs::read_to_string(own).unwrap(), "the game's own");
    let l = installed(&w.profile()).unwrap().unwrap();
    assert_eq!(l.state, LedgerState::Installed);
    let f = l.foundation.as_ref().unwrap();
    assert_eq!((f.version.as_str(), f.placing), ("0.12.0", false));
    for file in &l.files {
        let bytes = fs::read(w.profile().join(&file.rel)).unwrap();
        assert_eq!(sha(&bytes), file.sha256, "{}", file.rel);
    }
    assert!(!w.place(&base("0.12.0")).unwrap(), "it is there already");

    // Another one: what is kept is still the integration's own copy.
    assert!(w.place(&base("0.12.1")).unwrap());
    assert_eq!(w.dll(), "foundation 0.12.1");
    assert!(restore_own_foundation(&w.profile(), &w.target()).unwrap());
    assert_eq!(
        tree(&w.profile()),
        profile,
        "as the integration's install left it"
    );
    assert!(!restore_own_foundation(&w.profile(), &w.target()).unwrap());
}

#[test]
fn an_uninstall_and_a_restore_leave_nothing_of_it() {
    let w = World::new(&integration(CLAIM));
    w.place(&base("0.12.0")).unwrap();
    uninstall(&w.profile(), &w.target()).unwrap();
    assert_eq!(tree(&w.profile()), BTreeMap::new());

    let w = World::new(&integration(CLAIM));
    w.place(&base("0.12.0")).unwrap();
    restore_game_files(&w.profile(), &w.target()).unwrap();
    assert_eq!(installed(&w.profile()).unwrap().unwrap().foundation, None);
    uninstall(&w.profile(), &w.target()).unwrap();
    assert_eq!(tree(&w.profile()), BTreeMap::new());
}

#[test]
fn only_a_foundation_the_integration_asks_for_is_placed() {
    let w = World::new(&integration(CLAIM));
    for version in ["0.11.7", "0.11.6", "1.0.0", "0.12.0-rc.1"] {
        assert_eq!(w.reason(&base(version)), "version", "{version}");
    }
    let other = package(
        &manifest("astra.other", "0.12.0", ""),
        &[("BepInEx/plugins/Astra/Astra.Unity.dll", "x")],
    );
    assert_eq!(w.reason(&other), "another-foundation");
    // It is started another way than the integration starts it, or reads a setting nobody writes.
    let setting = "\n[[config_writes]]\nfile = \"${profile}/BepInEx/config/b.cfg\"\nsection = \"S\"\nset = { New = \"1\" }\n";
    let plugins = [("BepInEx/plugins/Astra/Astra.Unity.dll", "x")];
    let needs_more = package(&manifest("astra.base", "0.12.0", setting), &plugins);
    assert_eq!(w.reason(&needs_more), "loader");
    let env = manifest("astra.base", "0.12.0", "\n[launch.env]\nNEW = \"1\"\n");
    assert_eq!(w.reason(&package(&env, &plugins)), "loader");

    let w = World::new(&integration(""));
    assert_eq!(w.reason(&base("0.12.0")), "not-declared");
}

#[test]
fn a_foundation_with_another_loader_beside_the_game_is_refused() {
    let w = World::new(&integration(CLAIM));
    let m = manifest("astra.base", "0.12.0", "").replace(&sha(WINHTTP), &sha(b"another proxy"));
    let other = open(&zip(&[
        E::File("astra-gi.toml", m.as_bytes()),
        E::File("winhttp.dll", b"another proxy"),
        E::File("doorstop_config.ini", DOORSTOP_INI),
        E::File("BepInEx/core/BepInEx.Preloader.dll", PRELOADER),
        E::File("BepInEx/core/BepInEx.dll", CORE_DLL),
        E::File("BepInEx/plugins/Astra/Astra.Unity.dll", b"x"),
    ]))
    .unwrap();
    assert_eq!(w.reason(&other), "loader");
    // The file nobody pins in the manifest, by its bytes.
    let other = open(&zip(&[
        E::File(
            "astra-gi.toml",
            manifest("astra.base", "0.12.0", "").as_bytes(),
        ),
        E::File("winhttp.dll", WINHTTP),
        E::File("doorstop_config.ini", b"[General]\nenabled = true\n"),
        E::File("BepInEx/core/BepInEx.Preloader.dll", PRELOADER),
        E::File("BepInEx/core/BepInEx.dll", CORE_DLL),
        E::File("BepInEx/plugins/Astra/Astra.Unity.dll", b"x"),
    ]))
    .unwrap();
    assert_eq!(w.reason(&other), "loader");
}

#[test]
fn a_foundation_that_asks_for_more_than_the_person_agreed_to_is_refused() {
    let more = "\n[integration.capabilities]\ncompanion = [\"presentation\"]\n";
    let asks = package(
        &manifest("astra.base", "0.12.0", more),
        &[("BepInEx/plugins/Astra/Astra.Unity.dll", "x")],
    );
    let w = World::new(&integration(CLAIM));
    assert_eq!(w.reason(&asks), "capabilities");
    let w = World::new(&integration(&format!("{CLAIM}{more}")));
    assert!(w.place(&asks).unwrap());
}

#[test]
fn a_file_that_is_not_as_installed_is_never_replaced() {
    let w = World::new(&integration(CLAIM));
    write(
        &w.profile().join("BepInEx/plugins/Astra/Astra.Unity.dll"),
        b"edited",
    );
    assert_eq!(w.reason(&base("0.12.0")), "changed");

    let w = World::new(&integration(CLAIM));
    write(
        &w.profile().join("BepInEx/plugins/Astra/Astra.New.dll"),
        b"somebody's",
    );
    assert_eq!(w.reason(&base("0.12.0")), "changed");

    // The integration has a file in the foundation's folder that this foundation has not.
    let w = World::new(&package(
        &manifest("astra.somegame", "1.0.0", CLAIM),
        &[
            ("BepInEx/plugins/Astra/Astra.Unity.dll", "foundation 0.11.7"),
            ("BepInEx/plugins/Astra/Astra.Old.dll", "dropped since"),
        ],
    ));
    assert_eq!(w.reason(&base("0.12.0")), "layout");

    // In a folder below the foundation's too, and one placed before stays where it is.
    let old = "BepInEx/plugins/Astra/parts/Astra.Old.dll";
    let with_parts = |version: &str| {
        package(
            &manifest("astra.base", version, ""),
            &[
                ("BepInEx/plugins/Astra/Astra.Unity.dll", version),
                (old, "x"),
            ],
        )
    };
    let w = World::new(&package(
        &manifest("astra.somegame", "1.0.0", CLAIM),
        &[
            ("BepInEx/plugins/Astra/Astra.Unity.dll", "foundation 0.11.7"),
            (old, "in both"),
        ],
    ));
    assert!(w.place(&with_parts("0.12.0")).unwrap());
    assert_eq!(w.reason(&base("0.12.1")), "layout");
    assert_eq!(w.dll(), "0.12.0");
}

/// A file that cannot be replaced (another program holds it, the folder is read only) leaves the
/// integration on its own copy, playable: the way back does not write that file either.
#[cfg(unix)]
#[test]
fn a_file_that_cannot_be_written_leaves_the_own_copy_playable() {
    use std::os::unix::fs::PermissionsExt;
    let w = World::new(&integration(CLAIM));
    let before = tree(&w.profile());
    let folder = w.profile().join("BepInEx/plugins/Astra");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o555)).unwrap();
    let e = w.place(&base("0.12.0")).unwrap_err();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    assert_ne!(e.code, codes::FOUNDATION_REFUSED, "{e:?}");
    assert_eq!(w.dll(), "foundation 0.11.7");
    let l = installed(&w.profile()).unwrap().unwrap();
    assert_eq!((l.state, l.foundation), (LedgerState::Installed, None));
    assert_eq!(tree(&w.profile()), before);
}

#[test]
fn an_anti_cheat_the_game_gained_refuses_it() {
    let w = World::new(&integration(CLAIM));
    fs::create_dir_all(w.game.join("EasyAntiCheat")).unwrap();
    let before = tree(&w.profile());
    let e = w.place(&base("0.12.0")).unwrap_err();
    assert_eq!(e.code, codes::ANTI_CHEAT, "{e:?}");
    assert_eq!(tree(&w.profile()), before);
}

/// The ledger of a placing that stopped half way: every launcher takes it for an unfinished
/// install, and this one puts the integration's copy back.
fn interrupt(w: &World) {
    let at = w.profile().join(LEDGER_FILE_NAME);
    let mut l: serde_json::Value = serde_json::from_slice(&fs::read(&at).unwrap()).unwrap();
    l["state"] = "installing".into();
    l["foundation"]["placing"] = true.into();
    fs::write(&at, serde_json::to_vec_pretty(&l).unwrap()).unwrap();
    write(
        &w.profile().join("BepInEx/plugins/Astra/Astra.Unity.dll"),
        b"half a fi",
    );
}

#[test]
fn an_interrupted_placing_is_undone_before_the_next_play() {
    let w = World::new(&integration(CLAIM));
    let profile = tree(&w.profile());
    w.place(&base("0.12.0")).unwrap();
    interrupt(&w);
    // Whatever this Play then says of the game, the copy is back first.
    let _ = astra_game_launcher::prepare_launch(
        &w.profile(),
        &w.target(),
        &BTreeMap::new(),
        None,
        &EngineSet::empty(),
    );
    assert_eq!(w.dll(), "foundation 0.11.7");
    let l = installed(&w.profile()).unwrap().unwrap();
    assert_eq!((l.state, l.foundation), (LedgerState::Installed, None));

    w.place(&base("0.12.0")).unwrap();
    interrupt(&w);
    assert!(w.place(&base("0.12.1")).unwrap());
    assert_eq!(w.dll(), "foundation 0.12.1");
    restore_own_foundation(&w.profile(), &w.target()).unwrap();
    let mut now = tree(&w.profile());
    now.retain(|k, _| profile.contains_key(k) || k.contains("Astra"));
    assert_eq!(now, profile);
}

#[test]
fn a_copy_that_is_gone_or_changed_is_never_put_back() {
    let w = World::new(&integration(CLAIM));
    w.place(&base("0.12.0")).unwrap();
    let kept = w
        .profile()
        .join("astra-launcher-backup/foundation/BepInEx/plugins/Astra/Astra.Unity.dll");
    write(&kept, b"not it");
    let e = restore_own_foundation(&w.profile(), &w.target()).unwrap_err();
    assert_eq!(e.code, codes::NEEDS_REINSTALL);
    assert_eq!(
        w.dll(),
        "foundation 0.12.0",
        "and what is there still plays"
    );
}

#[test]
fn a_ledger_an_older_launcher_rewrote_is_told() {
    let w = World::new(&integration(CLAIM));
    w.place(&base("0.12.0")).unwrap();
    let at = w.profile().join(LEDGER_FILE_NAME);
    let mut l: serde_json::Value = serde_json::from_slice(&fs::read(&at).unwrap()).unwrap();
    l.as_object_mut().unwrap().remove("foundation");
    fs::write(&at, serde_json::to_vec_pretty(&l).unwrap()).unwrap();
    assert_eq!(w.reason(&base("0.12.1")), "unrecorded");
}
