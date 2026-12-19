using System.Diagnostics;

namespace H3DisguiseNPC;

internal static class Program
{
    private static bool _enableAll;
    private static bool _fullScan;
    private static bool _showHelp;

    private static async Task<int> Main(string[] args)
    {
        if (!TryParseArguments(args, out string error))
        {
            Console.Error.WriteLine(error);
            Console.Error.WriteLine();
            PrintHelp();
            return 1;
        }

        if (_showHelp)
        {
            PrintHelp();
            return 0;
        }

        Console.Title = "HITMAN 3: Disguise & Play as NPC (Mod)";
        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine("HITMAN 3: Disguise & Play as NPC (Mod)");
        Console.WriteLine();
        Console.ResetColor();

        Process process = await WaitForGameAsync();

        try
        {
            using ProcessMemory memory = ProcessMemory.Open(process.Id);
            GameProfile profile = GameProfile.Resolve(memory);

            Console.WriteLine(
                $"Attached to HITMAN3.exe (PID {process.Id}), version {memory.FileVersion}."
            );

            if (!profile.ResolvedFromMetadata && profile.Warning is not null)
            {
                Console.WriteLine("Warning: " + profile.Warning);
            }

            Console.WriteLine($"ZGlobalOutfitKit vtable: 0x{profile.VtableAddress:X}");
            Console.WriteLine($"ZOutfitVariationCollection vtable: 0x{profile.CollectionVtableAddress:X}");
            Console.WriteLine($"ZCharsetCharacterType vtable: 0x{profile.CharacterTypeVtableAddress:X}");
            Console.WriteLine($"Hero disguise flag: +0x{profile.HeroDisguiseOffset:X}");
            Console.WriteLine($"Character array: +0x{profile.CharacterArrayOffset:X}");
            Console.WriteLine();

            List<OutfitKit> kits = await LoadKitsAsync(memory, profile, process);
            Apply(kits, announce: true);
            List<OutfitCollection> collections = LoadCollections(memory, profile);
            ApplyCollections(collections, announce: true);

            Console.WriteLine();
            Console.WriteLine(
                "Keep this window open. Disguise flags and NPC models are re-applied automatically."
            );
            Console.WriteLine();

            while (true)
            {
                await Task.Delay(3000);

                if (process.HasExited)
                {
                    Console.WriteLine("HITMAN3.exe has exited.");
                    return 0;
                }

                int invalid = Reapply(kits);
                if (invalid > kits.Count / 2)
                {
                    Console.WriteLine("Outfit objects changed; rescanning...");
                    kits = await LoadKitsAsync(memory, profile, process);
                    Apply(kits, announce: false);

                    collections = LoadCollections(memory, profile);
                    ApplyCollections(collections, announce: collections.Count > 0);
                }

                int invalidCollections = ApplyCollections(collections, announce: false);
                if (collections.Count == 0 || invalidCollections > collections.Count / 2)
                {
                    collections = LoadCollections(memory, profile);
                    ApplyCollections(collections, announce: collections.Count > 0);
                }
            }
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("Error: " + exception.Message);
            return 1;
        }
        finally
        {
            process.Dispose();
        }
    }

    private static async Task<List<OutfitKit>> LoadKitsAsync(
        ProcessMemory memory,
        GameProfile profile,
        Process process
    )
    {
        while (true)
        {
            if (process.HasExited)
            {
                throw new InvalidOperationException(
                    "HITMAN3.exe exited before any outfit kits were found."
                );
            }

            List<ulong> addresses = OutfitScanner.FindInstances(memory, profile, _fullScan);
            var kits = new List<OutfitKit>(addresses.Count);

            foreach (ulong address in addresses)
            {
                OutfitKit? kit = OutfitKit.TryRead(memory, profile, address);
                if (kit is not null)
                {
                    kits.Add(kit);
                }
            }

            if (kits.Count > 0)
            {
                return kits;
            }

            Console.WriteLine("No outfit kits found yet; retrying in 5 seconds...");
            await Task.Delay(5000);
        }
    }

    private static List<OutfitCollection> LoadCollections(
        ProcessMemory memory,
        GameProfile profile
    )
    {
        List<ulong> addresses = OutfitScanner.FindCollectionInstances(
            memory,
            profile,
            _fullScan
        );
        var collections = new List<OutfitCollection>(addresses.Count);

        foreach (ulong address in addresses)
        {
            OutfitCollection? collection = OutfitCollection.TryRead(
                memory,
                profile.CollectionVtableAddress,
                profile.CharacterTypeVtableAddress,
                profile.CharacterArrayOffset,
                address
            );
            if (collection is not null)
            {
                collections.Add(collection);
            }
        }

        return collections;
    }

    private static int ApplyCollections(
        List<OutfitCollection> collections,
        bool announce
    )
    {
        int invalid = 0;
        int changed = 0;

        foreach (OutfitCollection collection in collections)
        {
            if (!collection.ApplyModelPatch(out bool changedNow))
            {
                invalid++;
                continue;
            }

            if (changedNow)
            {
                changed++;
            }
        }

        if (announce)
        {
            Console.WriteLine(
                $"NPC models: {collections.Count} outfit collections, {changed} newly patched, {invalid} failed."
            );
        }
        else if (changed > 0)
        {
            Console.WriteLine($"Re-applied NPC models to {changed} outfit collection(s).");
        }

        return invalid;
    }

    private static void Apply(List<OutfitKit> kits, bool announce)
    {
        int eligible = 0;
        int already = 0;
        int enabled = 0;
        int failed = 0;
        int skipped = 0;

        foreach (OutfitKit kit in kits)
        {
            if (!ShouldEnable(kit))
            {
                skipped++;
                continue;
            }

            eligible++;

            if (kit.HeroDisguiseAvailable)
            {
                already++;
                continue;
            }

            if (kit.EnableHeroDisguise())
            {
                enabled++;
                if (announce)
                {
                    Console.WriteLine($"  [enabled] {kit.Name} ({kit.Title})");
                }
            }
            else
            {
                failed++;
            }
        }

        Console.WriteLine();
        Console.WriteLine(
            $"Outfits: {kits.Count} total, {eligible} eligible, {already} already enabled, "
                + $"{enabled} newly enabled, {failed} failed, {skipped} skipped."
        );

        if (skipped > 0 && !_enableAll)
        {
            Console.WriteLine(
                "Cinematic, debug and placeholder outfits were skipped; use --all to include them."
            );
        }
    }

    private static int Reapply(List<OutfitKit> kits)
    {
        int invalid = 0;
        int changed = 0;

        foreach (OutfitKit kit in kits)
        {
            if (!ShouldEnable(kit))
            {
                continue;
            }

            if (!kit.IsValid())
            {
                invalid++;
                continue;
            }

            if (!kit.HeroDisguiseAvailable && kit.EnableHeroDisguise())
            {
                changed++;
            }
        }

        if (changed > 0)
        {
            Console.WriteLine($"Re-enabled {changed} outfit(s).");
        }

        return invalid;
    }

    private static bool ShouldEnable(OutfitKit kit)
    {
        if (_enableAll)
        {
            return true;
        }

        if (kit.Name.Equals("Base", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (kit.Name.StartsWith("Debug_", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (kit.Name.StartsWith("Cinematic_", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (kit.Title.StartsWith("Cinematic_", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    private static async Task<Process> WaitForGameAsync()
    {
        bool launcherStarted = false;

        while (true)
        {
            Process[] matches = Process.GetProcessesByName("HITMAN3");
            if (matches.Length > 0)
            {
                return matches[0];
            }

            if (
                !launcherStarted
                && File.Exists("Launcher.exe")
                && !Utils.ProcessOpen("Launcher")
            )
            {
                try
                {
                    Process.Start(new ProcessStartInfo("Launcher.exe"));
                    launcherStarted = true;
                }
                catch
                {
                    // ignored
                }
            }

            Console.WriteLine("Waiting for HITMAN3.exe...");
            await Task.Delay(2000);
        }
    }

    private static bool TryParseArguments(string[] args, out string error)
    {
        error = string.Empty;

        foreach (string argument in args)
        {
            switch (argument)
            {
                case "--all":
                    _enableAll = true;
                    break;
                case "--full-scan":
                    _fullScan = true;
                    break;
                case "-h":
                case "--help":
                    _showHelp = true;
                    break;
                default:
                    error = $"Unknown argument: {argument}";
                    return false;
            }
        }

        return true;
    }

    private static void PrintHelp()
    {
        Console.WriteLine("H3DisguiseNPC - enables NPC disguises and NPC character models in HITMAN 3.");
        Console.WriteLine();
        Console.WriteLine("Usage: H3DisguiseNPC.exe [--all] [--full-scan]");
        Console.WriteLine();
        Console.WriteLine("  --all        also enable cinematic, debug and placeholder outfits");
        Console.WriteLine(
            "  --full-scan  scan all writable private memory instead of the fast heap window"
        );
        Console.WriteLine(
            "               (slower; use it if a game update moves the outfit object pools)"
        );
        Console.WriteLine("  -h, --help   show this help");
        Console.WriteLine();
        Console.WriteLine(
            "Without arguments, real NPC disguises (including female outfits) and their character models are enabled."
        );
    }
}
