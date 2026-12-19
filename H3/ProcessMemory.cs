using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace H3DisguiseNPC;

internal sealed class ProcessMemory : IDisposable
{
    private const uint ProcessVmOperation = 0x0008;
    private const uint ProcessVmRead = 0x0010;
    private const uint ProcessVmWrite = 0x0020;
    private const uint ProcessQueryInformation = 0x0400;

    private const uint MemCommit = 0x1000;
    private const uint MemPrivate = 0x20000;
    private const uint PageGuard = 0x100;

    private IntPtr _handle;

    private ProcessMemory(IntPtr handle, ulong moduleBase, uint moduleSize, string fileVersion)
    {
        _handle = handle;
        ModuleBase = moduleBase;
        ModuleSize = moduleSize;
        FileVersion = fileVersion;
    }

    public ulong ModuleBase { get; }

    public uint ModuleSize { get; }

    public string FileVersion { get; }

    public static ProcessMemory Open(int processId)
    {
        using var process = Process.GetProcessById(processId);
        var mainModule = process.MainModule
            ?? throw new InvalidOperationException("Could not read the HITMAN3.exe main module.");

        var moduleBase = (ulong)mainModule.BaseAddress.ToInt64();
        var moduleSize = (uint)mainModule.ModuleMemorySize;
        var fileVersion = mainModule.FileVersionInfo.FileVersion ?? string.Empty;

        var handle = OpenProcess(
            ProcessVmOperation | ProcessVmRead | ProcessVmWrite | ProcessQueryInformation,
            false,
            processId
        );

        if (handle == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcess failed.");
        }

        return new ProcessMemory(handle, moduleBase, moduleSize, fileVersion);
    }

    public byte[] ReadImage()
    {
        var image = new byte[(int)ModuleSize];
        const int chunkSize = 4 * 1024 * 1024;
        var chunk = new byte[chunkSize];

        for (int offset = 0; offset < image.Length; offset += chunkSize)
        {
            int size = Math.Min(chunkSize, image.Length - offset);
            if (TryReadInto(ModuleBase + (ulong)offset, chunk, size))
            {
                Buffer.BlockCopy(chunk, 0, image, offset, size);
            }
        }

        return image;
    }

    public byte[]? TryRead(ulong address, int size)
    {
        var buffer = new byte[size];
        return TryReadInto(address, buffer, size) ? buffer : null;
    }

    public bool TryReadInto(ulong address, byte[] buffer, int size)
    {
        if (size <= 0 || size > buffer.Length)
        {
            return false;
        }

        return ReadProcessMemory(
                _handle,
                (IntPtr)(long)address,
                ref buffer[0],
                (IntPtr)size,
                out var bytesRead
            )
            && (long)bytesRead == size;
    }

    public bool TryWriteByte(ulong address, byte value)
    {
        var buffer = new[] { value };
        return WriteProcessMemory(
                _handle,
                (IntPtr)(long)address,
                buffer,
                (IntPtr)1,
                out var bytesWritten
            )
            && (long)bytesWritten == 1;
    }

    public bool TryWriteUInt64(ulong address, ulong value)
    {
        var buffer = BitConverter.GetBytes(value);
        return WriteProcessMemory(
                _handle,
                (IntPtr)(long)address,
                buffer,
                (IntPtr)8,
                out var bytesWritten
            )
            && (long)bytesWritten == 8;
    }

    public IEnumerable<(ulong Base, ulong Size)> EnumerateWritablePrivateRegions()
    {
        ulong address = 0;
        int structureSize = Marshal.SizeOf<MemoryBasicInformation>();

        while (
            VirtualQueryEx(
                _handle,
                (IntPtr)(long)address,
                out var info,
                (IntPtr)structureSize
            ) != IntPtr.Zero
        )
        {
            if (info.State == MemCommit && info.Type == MemPrivate)
            {
                uint protection = info.Protect & 0xFF;
                bool readable =
                    protection is 0x04u or 0x08u or 0x40u or 0x80u
                    && (info.Protect & PageGuard) == 0;

                if (readable)
                {
                    yield return ((ulong)info.BaseAddress, (ulong)info.RegionSize);
                }
            }

            ulong next = (ulong)info.BaseAddress + (ulong)info.RegionSize;
            if (next <= address)
            {
                yield break;
            }

            address = next;
        }
    }

    public void Dispose()
    {
        if (_handle != IntPtr.Zero)
        {
            CloseHandle(_handle);
            _handle = IntPtr.Zero;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryBasicInformation
    {
        public ulong BaseAddress;
        public ulong AllocationBase;
        public uint AllocationProtect;
        public uint Alignment1;
        public ulong RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
        public uint Alignment2;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(
        IntPtr process,
        IntPtr baseAddress,
        ref byte buffer,
        IntPtr size,
        out IntPtr bytesRead
    );

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(
        IntPtr process,
        IntPtr baseAddress,
        byte[] buffer,
        IntPtr size,
        out IntPtr bytesWritten
    );

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualQueryEx(
        IntPtr process,
        IntPtr address,
        out MemoryBasicInformation buffer,
        IntPtr length
    );

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
}
