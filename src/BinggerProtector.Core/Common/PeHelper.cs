using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace BinggerProtector.Core.Common
{
    public static class PeUtils
    {
        public const uint PageReadOnly = 0x02;
        public const uint PageReadWrite = 0x04;

        public static ulong Fnv1a64(byte[] data)
        {
            ulong hash = 0xCBF29CE484222325UL;
            if (data == null) return hash;
            for (int i = 0; i < data.Length; i++)
            {
                hash ^= data[i];
                hash *= 0x100000001B3UL;
            }
            return hash;
        }

        public static IntPtr GetImageBase()
        {
            try
            {
                return Process.GetCurrentProcess().MainModule?.BaseAddress ?? IntPtr.Zero;
            }
            catch
            {
                return GetModuleHandle(null);
            }
        }

        public static bool HasValidHeaders(IntPtr imageBase)
        {
            if (imageBase == IntPtr.Zero) return false;
            try
            {
                ushort mz = (ushort)Marshal.ReadInt16(imageBase);
                if (mz != 0x5A4D) return false;
                int ntOffset = Marshal.ReadInt32(imageBase, 0x3C);
                if (ntOffset <= 0 || ntOffset > 0x1000) return false;
                uint peSig = (uint)Marshal.ReadInt32(imageBase, ntOffset);
                return peSig == 0x00004550;
            }
            catch
            {
                return false;
            }
        }

        public static int GetNtOffset(IntPtr imageBase)
        {
            if (imageBase == IntPtr.Zero) return 0;
            try { return Marshal.ReadInt32(imageBase, 0x3C); }
            catch { return 0; }
        }

        public static bool Protect(IntPtr address, uint size, uint newProtect, out uint oldProtect)
        {
            return VirtualProtect(address, (UIntPtr)size, newProtect, out oldProtect);
        }

        public static bool IsModuleMappedManually(IntPtr moduleBase, string path)
        {
            return moduleBase == IntPtr.Zero || !HasValidHeaders(moduleBase);
        }

        public static void SanitizeHeaders(IntPtr imageBase, bool wipeDosStub)
        {
            if (!HasValidHeaders(imageBase)) return;
            int ntOffset = GetNtOffset(imageBase);
            if (!Protect(imageBase, 0x1000, PageReadWrite, out uint oldProt)) return;
            try
            {
                if (wipeDosStub && ntOffset > 0x40)
                {
                    for (int i = 0x40; i < ntOffset; i++)
                        Marshal.WriteByte(imageBase, i, 0);
                }
                Marshal.WriteInt16(imageBase, 0, 0);
                Marshal.WriteInt32(imageBase, ntOffset, 0);
            }
            finally
            {
                Protect(imageBase, 0x1000, oldProt, out _);
            }
        }

        public static void SanitizePrivatePeHeaders(bool wipeDosStub)
        {
            IntPtr baseAddr = GetImageBase();
            if (baseAddr != IntPtr.Zero)
                SanitizeHeaders(baseAddr, wipeDosStub);
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr GetModuleHandle(string lpModuleName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualProtect(IntPtr lpAddress, UIntPtr dwSize, uint flNewProtect, out uint lpflOldProtect);
    }
}
