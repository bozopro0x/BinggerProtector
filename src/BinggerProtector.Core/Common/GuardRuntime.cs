using System;
using System.Diagnostics;

namespace BinggerProtector.Core.Common
{
    public static class GuardTrap
    {
        public static void Trip(string reason = null)
        {
            try { CryptoEngine.ScrubAllMemory(trimWorkingSet: true); } catch { }
            try { Environment.FailFast(reason ?? "BP-GUARD"); }
            catch
            {
                try { Process.GetCurrentProcess().Kill(); } catch { }
            }
        }
    }
}
