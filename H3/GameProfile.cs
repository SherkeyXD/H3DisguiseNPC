using System.Text;

namespace H3DisguiseNPC;

internal sealed class GameProfile
{
    private const int PropertyStride = 0x38;

    private const uint DefaultVtableRva = 0x1DDF558;
    private const int DefaultHeroDisguiseOffset = 0xA9;
    private const int DefaultCommonNameOffset = 0x50;
    private const int DefaultTitleOffset = 0x60;
    private const int DefaultFemaleOffset = 0xA8;
    private const int DefaultHitmanSuitOffset = 0x19E;
    private const uint DefaultCollectionVtableRva = 0x1DDF478;
    private const uint DefaultCharacterTypeVtableRva = 0x1DDFFD8;
    private const int DefaultCharacterArrayOffset = 0x18;

    private const uint VtableRva330 = 0x1DE89B0;
    private const uint CollectionVtableRva330 = 0x1DE7FD8;
    private const uint CharacterTypeVtableRva330 = 0x1DE8BE8;

    private GameProfile(
        ulong vtableAddress,
        int heroDisguiseOffset,
        int commonNameOffset,
        int titleOffset,
        int femaleOffset,
        int hitmanSuitOffset,
        ulong collectionVtableAddress,
        int characterArrayOffset,
        ulong characterTypeVtableAddress,
        bool resolvedFromMetadata,
        string? warning
    )
    {
        VtableAddress = vtableAddress;
        HeroDisguiseOffset = heroDisguiseOffset;
        CommonNameOffset = commonNameOffset;
        TitleOffset = titleOffset;
        FemaleOffset = femaleOffset;
        HitmanSuitOffset = hitmanSuitOffset;
        CollectionVtableAddress = collectionVtableAddress;
        CharacterArrayOffset = characterArrayOffset;
        CharacterTypeVtableAddress = characterTypeVtableAddress;
        ResolvedFromMetadata = resolvedFromMetadata;
        Warning = warning;
    }

    public ulong VtableAddress { get; }

    public ulong CollectionVtableAddress { get; }

    public int CharacterArrayOffset { get; }

    public ulong CharacterTypeVtableAddress { get; }

    public int HeroDisguiseOffset { get; }

    public int CommonNameOffset { get; }

    public int TitleOffset { get; }

    public int FemaleOffset { get; }

    public int HitmanSuitOffset { get; }

    public bool ResolvedFromMetadata { get; }

    public string? Warning { get; }

    public static GameProfile Resolve(ProcessMemory memory)
    {
        byte[] image = memory.ReadImage();

        bool outfitResolved = TryResolveFromImage(
            image,
            memory.ModuleBase,
            out uint vtableRva,
            out var offsets,
            out string outfitError
        );
        bool collectionResolved = TryResolveCollectionInfo(
            image,
            memory.ModuleBase,
            out uint collectionVtableRva,
            out int characterArrayOffset,
            out string collectionError
        );
        bool characterTypeResolved = TryResolveClassVtable(
            image,
            memory.ModuleBase,
            "ZCharsetCharacterType",
            out uint characterTypeVtableRva,
            out string characterTypeError
        );

        if (outfitResolved && collectionResolved && characterTypeResolved)
        {
            return new GameProfile(
                memory.ModuleBase + vtableRva,
                offsets["m_bHeroDisguiseAvailable"],
                offsets["m_sCommonName"],
                offsets["m_sTitle"],
                offsets["m_bIsFemale"],
                offsets.TryGetValue("m_bIsHitmanSuit", out int suit)
                    ? suit
                    : DefaultHitmanSuitOffset,
                memory.ModuleBase + collectionVtableRva,
                characterArrayOffset,
                memory.ModuleBase + characterTypeVtableRva,
                true,
                null
            );
        }

        var errors = new List<string>();
        if (!outfitResolved)
        {
            errors.Add(outfitError);
        }

        if (!collectionResolved)
        {
            errors.Add(collectionError);
        }

        if (!characterTypeResolved)
        {
            errors.Add(characterTypeError);
        }

        string error = string.Join("; ", errors);

        if (memory.FileVersion == "3.290.1.0")
        {
            return new GameProfile(
                memory.ModuleBase + DefaultVtableRva,
                DefaultHeroDisguiseOffset,
                DefaultCommonNameOffset,
                DefaultTitleOffset,
                DefaultFemaleOffset,
                DefaultHitmanSuitOffset,
                memory.ModuleBase + DefaultCollectionVtableRva,
                DefaultCharacterArrayOffset,
                memory.ModuleBase + DefaultCharacterTypeVtableRva,
                false,
                $"metadata resolution failed ({error}); using the built-in 3.290.1.0 offsets"
            );
        }

        if (memory.FileVersion == "3.300.1.0")
        {
            return new GameProfile(
                memory.ModuleBase + VtableRva330,
                DefaultHeroDisguiseOffset,
                DefaultCommonNameOffset,
                DefaultTitleOffset,
                DefaultFemaleOffset,
                DefaultHitmanSuitOffset,
                memory.ModuleBase + CollectionVtableRva330,
                DefaultCharacterArrayOffset,
                memory.ModuleBase + CharacterTypeVtableRva330,
                false,
                $"metadata resolution failed ({error}); using the built-in 3.300.1.0 offsets"
            );
        }

        throw new InvalidOperationException(
            $"Unsupported HITMAN 3 build '{memory.FileVersion}': {error}"
        );
    }

    private static bool TryResolveFromImage(
        byte[] image,
        ulong moduleBase,
        out uint vtableRva,
        out Dictionary<string, int> offsets,
        out string error
    )
    {
        offsets = new Dictionary<string, int>(StringComparer.Ordinal);
        if (
            !TryResolveClassVtable(
                image,
                moduleBase,
                "ZGlobalOutfitKit",
                out vtableRva,
                out error
            )
        )
        {
            return false;
        }

        int propertyNameRva = FindAsciiString(image, "m_bHeroDisguiseAvailable");
        if (propertyNameRva < 0)
        {
            error = "m_bHeroDisguiseAvailable property name not found";
            return false;
        }

        ulong propertyNameAddress = moduleBase + (ulong)propertyNameRva;
        int descriptorRva = -1;

        for (int i = 0; i + PropertyStride <= image.Length; i += 8)
        {
            if (BitConverter.ToUInt64(image, i) != propertyNameAddress)
            {
                continue;
            }

            if (!TryReadProperty(image, i, moduleBase, out string name, out _, out _))
            {
                continue;
            }

            if (name != "m_bHeroDisguiseAvailable")
            {
                continue;
            }

            descriptorRva = i;
            break;
        }

        if (descriptorRva < 0)
        {
            error = "m_bHeroDisguiseAvailable property descriptor not found";
            return false;
        }

        int start = descriptorRva;
        while (
            TryReadProperty(
                image,
                start - PropertyStride,
                moduleBase,
                out _,
                out _,
                out _
            )
        )
        {
            start -= PropertyStride;
        }

        int end = descriptorRva;
        while (
            TryReadProperty(
                image,
                end + PropertyStride,
                moduleBase,
                out _,
                out _,
                out _
            )
        )
        {
            end += PropertyStride;
        }

        for (int rva = start; rva <= end; rva += PropertyStride)
        {
            if (
                TryReadProperty(
                    image,
                    rva,
                    moduleBase,
                    out string propertyName,
                    out int propertyOffset,
                    out _
                )
            )
            {
                offsets[propertyName] = propertyOffset;
            }
        }

        string[] required =
        {
            "m_bHeroDisguiseAvailable",
            "m_sCommonName",
            "m_sTitle",
            "m_bIsFemale",
        };

        foreach (string requiredName in required)
        {
            if (!offsets.ContainsKey(requiredName))
            {
                error = $"property '{requiredName}' missing from the ZGlobalOutfitKit table";
                return false;
            }
        }

        if (offsets["m_bHeroDisguiseAvailable"] > 0x1000)
        {
            error = "m_bHeroDisguiseAvailable offset is out of range";
            return false;
        }

        return true;
    }

    private static bool TryResolveCollectionInfo(
        byte[] image,
        ulong moduleBase,
        out uint vtableRva,
        out int characterArrayOffset,
        out string error
    )
    {
        characterArrayOffset = 0;

        if (
            !TryResolveClassVtable(
                image,
                moduleBase,
                "ZOutfitVariationCollection",
                out vtableRva,
                out error
            )
        )
        {
            return false;
        }

        if (
            !TryFindPropertyOffset(
                image,
                moduleBase,
                "m_aCharacters",
                out characterArrayOffset,
                out error
            )
        )
        {
            return false;
        }

        if (characterArrayOffset <= 0 || characterArrayOffset > 0x1000)
        {
            error = "m_aCharacters offset is out of range";
            characterArrayOffset = 0;
            return false;
        }

        return true;
    }

    private static bool TryResolveClassVtable(
        byte[] image,
        ulong moduleBase,
        string className,
        out uint vtableRva,
        out string error
    )
    {
        vtableRva = 0;
        error = string.Empty;

        string decoratedName = ".?AV" + className + "@@";
        int nameRva = FindAsciiString(image, decoratedName);
        if (nameRva < 0x10)
        {
            error = $"{className} RTTI type name not found";
            return false;
        }

        int typeDescriptorRva = nameRva - 0x10;
        int locatorRva = -1;

        for (int i = 0; i + 0x18 <= image.Length; i += 4)
        {
            if (BitConverter.ToUInt32(image, i) != 1)
            {
                continue;
            }

            if (BitConverter.ToUInt32(image, i + 0x0C) != (uint)typeDescriptorRva)
            {
                continue;
            }

            if (BitConverter.ToUInt32(image, i + 0x14) != (uint)i)
            {
                continue;
            }

            locatorRva = i;
            break;
        }

        if (locatorRva < 0)
        {
            error = $"{className} RTTI complete object locator not found";
            return false;
        }

        ulong locatorAddress = moduleBase + (ulong)locatorRva;
        int candidateVtableRva = -1;

        for (int i = 0; i + 8 <= image.Length; i += 8)
        {
            if (BitConverter.ToUInt64(image, i) != locatorAddress)
            {
                continue;
            }

            int candidate = i + 8;
            if (candidate + 8 > image.Length)
            {
                continue;
            }

            ulong firstFunction = BitConverter.ToUInt64(image, candidate);
            if (
                firstFunction < moduleBase
                || firstFunction >= moduleBase + (ulong)image.Length
            )
            {
                continue;
            }

            candidateVtableRva = candidate;
            break;
        }

        if (candidateVtableRva < 0)
        {
            error = $"{className} vtable not found";
            return false;
        }

        vtableRva = (uint)candidateVtableRva;
        return true;
    }

    private static bool TryFindPropertyOffset(
        byte[] image,
        ulong moduleBase,
        string propertyName,
        out int offset,
        out string error
    )
    {
        offset = 0;
        error = string.Empty;

        int propertyNameRva = FindAsciiString(image, propertyName);
        if (propertyNameRva < 0)
        {
            error = $"{propertyName} property name not found";
            return false;
        }

        ulong propertyNameAddress = moduleBase + (ulong)propertyNameRva;

        for (int i = 0; i + PropertyStride <= image.Length; i += 8)
        {
            if (BitConverter.ToUInt64(image, i) != propertyNameAddress)
            {
                continue;
            }

            if (
                !TryReadProperty(
                    image,
                    i,
                    moduleBase,
                    out string name,
                    out int candidate,
                    out _
                )
            )
            {
                continue;
            }

            if (name != propertyName)
            {
                continue;
            }

            offset = candidate;
            return true;
        }

        error = $"{propertyName} property descriptor not found";
        return false;
    }

    private static bool TryReadProperty(
        byte[] image,
        int rva,
        ulong moduleBase,
        out string name,
        out int offset,
        out ulong typeAddress
    )
    {
        name = string.Empty;
        offset = 0;
        typeAddress = 0;

        if (rva < 0 || rva > image.Length - PropertyStride)
        {
            return false;
        }

        ulong nameAddress = BitConverter.ToUInt64(image, rva);
        typeAddress = BitConverter.ToUInt64(image, rva + 0x10);

        if (typeAddress < moduleBase || typeAddress >= moduleBase + (ulong)image.Length)
        {
            return false;
        }

        offset = (int)BitConverter.ToUInt64(image, rva + 0x18);
        if (offset <= 0 || offset > 0x1000)
        {
            return false;
        }

        string? candidate = ReadNameAt(image, nameAddress, moduleBase);
        if (string.IsNullOrEmpty(candidate))
        {
            return false;
        }

        name = candidate;
        return true;
    }

    private static string? ReadNameAt(byte[] image, ulong address, ulong moduleBase)
    {
        if (address < moduleBase)
        {
            return null;
        }

        ulong relative = address - moduleBase;
        if (relative >= (ulong)image.Length)
        {
            return null;
        }

        int start = (int)relative;
        int end = start;
        while (end < image.Length && image[end] != 0 && end - start <= 128)
        {
            end++;
        }

        if (end == start)
        {
            return null;
        }

        for (int i = start; i < end; i++)
        {
            byte value = image[i];
            if (value < 0x20 || value > 0x7E)
            {
                return null;
            }
        }

        return Encoding.ASCII.GetString(image, start, end - start);
    }

    private static int FindAsciiString(byte[] image, string value)
    {
        byte[] needle = Encoding.ASCII.GetBytes(value);
        int start = 0;

        while (start <= image.Length - needle.Length)
        {
            int found = image.AsSpan(start).IndexOf(needle);
            if (found < 0)
            {
                return -1;
            }

            found += start;
            int after = found + needle.Length;
            if (after >= image.Length || image[after] == 0)
            {
                return found;
            }

            start = found + 1;
        }

        return -1;
    }
}
