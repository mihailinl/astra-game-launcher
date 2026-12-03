# Astra.Doorstop3Entry

An entry shim for a shared Doorstop **3** host. Doorstop 3 (Thunderstore's BepInExPack 5.4.2100,
which r2modman puts in Lethal Company) runs the first static method named `Main` of the target
assembly (`mono_method_desc_new("*:Main")`). BepInEx 5.4.23's `BepInEx.Preloader.dll` is built for
Doorstop 4: its entry is `Doorstop.Entrypoint.Start()`, so a v3 host pointed at it loads nothing.

The launcher writes this DLL beside the preloader in the profile (`<profile>/BepInEx/core/`) and
points the v3 `--doorstop-target` at it (`src/doorstop3_entry.rs`). `Main` loads the preloader from
its own folder and calls `Doorstop.Entrypoint.Start()`; an exception goes to
`<profile>/BepInEx/astra-doorstop3-entry.log`, never back into the host. It is never written into
the game folder, and uninstall removes it with the profile.

The committed `Astra.Doorstop3Entry.dll` is embedded in the launcher (`include_bytes!`) and must
equal a fresh build. Rebuild (needs `dotnet` 9 and network for the net35 reference package):

    scripts/build-doorstop3-entry.sh            # fails if the bytes differ, prints the sha256
    scripts/build-doorstop3-entry.sh --update   # after changing Entrypoint.cs: overwrite the DLL

Then put the printed sha256 into `ENTRY_SHA256` in `src/doorstop3_entry.rs`.

sha256: `895c1c2558a7a1ebdc5d30063b0a22c5521ec9686c45c6aabf038c9951c001e0`
