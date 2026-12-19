namespace H3DisguiseNPC;

internal static class OutfitScanner
{
    private const int ChunkSize = 4 * 1024 * 1024;

    // Outfit kits and variation collections live in the game's low heap (around
    // 0x51xxxxxx). Scanning only this window keeps rescans fast even while a level
    // is loading, and avoids multi-second full-memory scans during level changes.
    private const ulong FastScanStart = 0x50000000;
    private const ulong FastScanEnd = 0x54000000;

    public static List<ulong> FindInstances(
        ProcessMemory memory,
        GameProfile profile,
        bool fullScan = false
    )
    {
        return ScanRange(
            memory,
            profile.VtableAddress,
            fullScan ? 0 : FastScanStart,
            fullScan ? ulong.MaxValue : FastScanEnd
        );
    }

    public static List<ulong> FindCollectionInstances(
        ProcessMemory memory,
        GameProfile profile,
        bool fullScan = false
    )
    {
        return ScanRange(
            memory,
            profile.CollectionVtableAddress,
            fullScan ? 0 : FastScanStart,
            fullScan ? ulong.MaxValue : FastScanEnd
        );
    }

    private static List<ulong> ScanRange(
        ProcessMemory memory,
        ulong vtableAddress,
        ulong rangeStart,
        ulong rangeEnd
    )
    {
        var instances = new List<ulong>();
        var buffer = new byte[ChunkSize];

        foreach (var region in memory.EnumerateWritablePrivateRegions())
        {
            ulong regionStart = region.Base;
            ulong regionEnd = region.Base + region.Size;

            if (regionEnd <= rangeStart || regionStart >= rangeEnd)
            {
                continue;
            }

            if (regionStart < rangeStart)
            {
                regionStart = rangeStart;
            }

            if (regionEnd > rangeEnd)
            {
                regionEnd = rangeEnd;
            }

            for (ulong offset = regionStart; offset < regionEnd; offset += (ulong)ChunkSize)
            {
                int size = (int)Math.Min((ulong)ChunkSize, regionEnd - offset);
                if (!memory.TryReadInto(offset, buffer, size))
                {
                    continue;
                }

                for (int i = 0; i + 8 <= size; i += 8)
                {
                    if (BitConverter.ToUInt64(buffer, i) == vtableAddress)
                    {
                        instances.Add(offset + (ulong)i);
                    }
                }
            }
        }

        return instances;
    }
}
