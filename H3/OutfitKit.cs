using System.Text;

namespace H3DisguiseNPC;

internal sealed class OutfitKit
{
    private const int KitHeaderSize = 0x210;
    private const ulong MinimumUserAddress = 0x10000;
    private const ulong MaximumUserAddress = 0x00007FFFFFFFFFFF;

    private readonly ProcessMemory _memory;
    private readonly GameProfile _profile;

    private OutfitKit(
        ProcessMemory memory,
        GameProfile profile,
        ulong address,
        string name,
        string title,
        bool isFemale,
        bool isHitmanSuit
    )
    {
        _memory = memory;
        _profile = profile;
        Address = address;
        Name = name;
        Title = title;
        IsFemale = isFemale;
        IsHitmanSuit = isHitmanSuit;
    }

    public ulong Address { get; }

    public string Name { get; }

    public string Title { get; }

    public bool IsFemale { get; }

    public bool IsHitmanSuit { get; }

    public bool HeroDisguiseAvailable
    {
        get
        {
            byte[]? value = _memory.TryRead(Address + (ulong)_profile.HeroDisguiseOffset, 1);
            return value is not null && value[0] != 0;
        }
    }

    public static OutfitKit? TryRead(ProcessMemory memory, GameProfile profile, ulong address)
    {
        byte[]? header = memory.TryRead(address, KitHeaderSize);
        if (header is null || BitConverter.ToUInt64(header, 0) != profile.VtableAddress)
        {
            return null;
        }

        string name = ReadZString(memory, address, profile.CommonNameOffset) ?? string.Empty;
        string title = ReadZString(memory, address, profile.TitleOffset) ?? string.Empty;
        bool female = header[profile.FemaleOffset] != 0;
        bool hitmanSuit =
            profile.HitmanSuitOffset >= 0
            && profile.HitmanSuitOffset < header.Length
            && header[profile.HitmanSuitOffset] != 0;

        return new OutfitKit(memory, profile, address, name, title, female, hitmanSuit);
    }

    public bool IsValid()
    {
        byte[]? header = _memory.TryRead(Address, 8);
        return header is not null && BitConverter.ToUInt64(header, 0) == _profile.VtableAddress;
    }

    public bool EnableHeroDisguise()
    {
        return _memory.TryWriteByte(Address + (ulong)_profile.HeroDisguiseOffset, 1);
    }

    private static string? ReadZString(ProcessMemory memory, ulong kitAddress, int fieldOffset)
    {
        if (fieldOffset < 0)
        {
            return null;
        }

        byte[]? pointerBytes = memory.TryRead(kitAddress + (ulong)fieldOffset + 8, 8);
        if (pointerBytes is null)
        {
            return null;
        }

        ulong pointer = BitConverter.ToUInt64(pointerBytes, 0);
        if (pointer < MinimumUserAddress || pointer > MaximumUserAddress)
        {
            return null;
        }

        byte[]? text = memory.TryRead(pointer, 256);
        if (text is null)
        {
            return null;
        }

        int end = Array.IndexOf(text, (byte)0);
        if (end < 0)
        {
            end = text.Length;
        }

        return Encoding.UTF8.GetString(text, 0, end);
    }
}
