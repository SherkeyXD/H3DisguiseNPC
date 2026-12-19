using System.Diagnostics;

namespace H3DisguiseNPC;

internal static class Utils
{
    public static Process GetProcess(string processName)
    {
        return Process.GetProcessesByName(processName)[0];
    }

    public static bool ProcessOpen(string processName)
    {
        return Process.GetProcessesByName(processName).Length != 0;
    }
}
