namespace H3DisguiseNPC;

internal sealed class OutfitCollection
{
    private const int SourceCharacterIndex = 1;
    private const int TargetCharacterIndex = 5;
    private const ulong MinimumUserAddress = 0x10000;
    private const ulong MaximumUserAddress = 0x00007FFFFFFFFFFF;

    private readonly ProcessMemory _memory;
    private readonly ulong _vtableAddress;
    private readonly ulong _characterTypeVtableAddress;
    private readonly int _charactersOffset;

    private OutfitCollection(
        ProcessMemory memory,
        ulong vtableAddress,
        ulong characterTypeVtableAddress,
        int charactersOffset,
        ulong address
    )
    {
        _memory = memory;
        _vtableAddress = vtableAddress;
        _characterTypeVtableAddress = characterTypeVtableAddress;
        _charactersOffset = charactersOffset;
        Address = address;
    }

    public ulong Address { get; }

    public static OutfitCollection? TryRead(
        ProcessMemory memory,
        ulong vtableAddress,
        ulong characterTypeVtableAddress,
        int charactersOffset,
        ulong address
    )
    {
        var collection = new OutfitCollection(
            memory,
            vtableAddress,
            characterTypeVtableAddress,
            charactersOffset,
            address
        );
        return collection.TryReadCharacters(out _, out _) ? collection : null;
    }

    public bool IsValid()
    {
        return TryReadCharacters(out _, out _);
    }

    public bool ApplyModelPatch(out bool changed)
    {
        changed = false;

        if (!TryReadCharacters(out ulong charactersAddress, out _))
        {
            return false;
        }

        byte[]? characterBytes = _memory.TryRead(
            charactersAddress,
            (TargetCharacterIndex + 1) * sizeof(ulong)
        );
        if (characterBytes is null)
        {
            return false;
        }

        ulong source = BitConverter.ToUInt64(
            characterBytes,
            SourceCharacterIndex * sizeof(ulong)
        );
        ulong target = BitConverter.ToUInt64(
            characterBytes,
            TargetCharacterIndex * sizeof(ulong)
        );

        if (!IsUserPointer(source))
        {
            return false;
        }

        // If the layout changes in a future game build, do not copy a random
        // pointer into the character array. The source must still look like the
        // ZCharsetCharacterType object we expect.
        byte[]? sourceHeader = _memory.TryRead(source, sizeof(ulong));
        if (
            sourceHeader is null
            || BitConverter.ToUInt64(sourceHeader, 0) != _characterTypeVtableAddress
        )
        {
            return false;
        }

        if (source == target)
        {
            return true;
        }

        if (
            !_memory.TryWriteUInt64(
                charactersAddress + (ulong)(TargetCharacterIndex * sizeof(ulong)),
                source
            )
        )
        {
            return false;
        }

        changed = true;
        return true;
    }

    private bool TryReadCharacters(out ulong charactersAddress, out int characterCount)
    {
        charactersAddress = 0;
        characterCount = 0;

        if (_charactersOffset <= 0 || _charactersOffset > 0x1000)
        {
            return false;
        }

        byte[]? header = _memory.TryRead(Address, _charactersOffset + 0x10);
        if (header is null || BitConverter.ToUInt64(header, 0) != _vtableAddress)
        {
            return false;
        }

        ulong charactersBegin = BitConverter.ToUInt64(header, _charactersOffset);
        ulong charactersEnd = BitConverter.ToUInt64(header, _charactersOffset + 8);

        if (!IsUserPointer(charactersBegin) || charactersEnd <= charactersBegin)
        {
            return false;
        }

        ulong byteCount = charactersEnd - charactersBegin;
        const int minimumCharacters = TargetCharacterIndex + 1;
        if (
            byteCount < (ulong)(minimumCharacters * sizeof(ulong))
            || byteCount > 0x1000
            || byteCount % sizeof(ulong) != 0
        )
        {
            return false;
        }

        charactersAddress = charactersBegin;
        characterCount = (int)(byteCount / sizeof(ulong));
        return true;
    }

    private static bool IsUserPointer(ulong address)
    {
        return address >= MinimumUserAddress && address <= MaximumUserAddress;
    }
}
