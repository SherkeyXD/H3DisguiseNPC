# H3DisguiseNPC

Enables the "Hero disguise" flag on HITMAN 3 outfit kits and makes Agent 47 use the NPC's actual character model while disguised. This includes female NPC outfits.

Ported from [H2DisguiseNPC](https://www.nexusmods.com/hitman2/mods/31) and rewritten for **Hitman 3**.

## How it works

The tool runs alongside `HITMAN3.exe` and never modifies game files:

1. Reads the RTTI/reflection metadata of the running `HITMAN3.exe` to locate the `ZGlobalOutfitKit`, `ZOutfitVariationCollection` and `ZCharsetCharacterType` vtables, plus the property offsets it needs (`m_bHeroDisguiseAvailable`, `m_aCharacters`, ...).
2. Scans private writable memory for `ZGlobalOutfitKit` instances and sets `m_bHeroDisguiseAvailable` to `true`.
3. Finds all `ZOutfitVariationCollection` instances. For each collection it copies the source entry at `m_aCharacters + 8` to the model slot at `m_aCharacters + 0x28`. This is the original H2DisguiseNPC model-swap trick: it makes 47 use the NPC character model instead of his own.
4. Re-applies the flags and model entries, and automatically rescans after a level change destroys and recreates the outfit objects.

All vtables and property offsets are resolved at runtime from the game's RTTI and reflection data, so small game updates normally only require running the tool again. Built-in profiles for `3.290.1.0` and `3.300.1.0` exist only as a fallback when metadata resolution fails.

Before writing a model entry, the tool checks that both the collection vtable and the source `ZCharsetCharacterType` vtable match. If a future update changes the object layout, it refuses the write instead of copying an invalid pointer.

### If an update moves the object pools

Outfit objects are normally in the game's low heap and the tool scans that window (about 64 MB) for speed. If a game update moves them elsewhere, run with:

```
H3DisguiseNPC.exe --full-scan
```

This scans all writable private memory and is much slower (roughly a minute or more), but requires no code changes. The default fast scan is what normally runs; `--full-scan` is the compatibility fallback.

## Usage

1. Start HITMAN 3 and enter a level.
2. Run `H3DisguiseNPC.exe` (or run it first; it waits for the game).
3. Keep the console window open. Disguise flags and NPC models are re-applied automatically.

Without arguments, real NPC disguises (guards, civilians, female NPCs, ...) and their character models are enabled; cinematic, debug and placeholder outfits are skipped.

```
H3DisguiseNPC.exe [--all] [--full-scan]

  --all        also enable cinematic, debug and placeholder outfits
  --full-scan  scan all writable private memory instead of the fast heap window
  -h, --help   show this help
```

Whether a disguise is available is visible in-game after knocking out the corresponding NPC (the disguise prompt appears). There is no wardrobe listing for these outfits.

## Build

```powershell
dotnet build -c Release
dotnet publish -c Release -r win-x64 -o ./publish
```

Publishing uses Native AOT and produces a single self-contained `H3DisguiseNPC.exe`.
