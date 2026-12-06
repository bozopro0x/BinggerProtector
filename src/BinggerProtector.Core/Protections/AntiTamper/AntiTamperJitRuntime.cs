using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace BinggerProtector.Core.Protections.AntiTamper
{

    internal static class AntiTamperJitRuntime
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr LoadLibraryW(string lpLibFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        [DllImport("kernel32.dll")]
        private static extern bool IsDebuggerPresent();

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int FnInstallJitHookEx(IntPtr entries, uint count, IntPtr keyShares32, ulong mvidHash);

        private static bool _initialized;

        private static ulong _shardA;
        private static ulong _shardB;
        private static ulong _shardC;
        private static ulong _shardD;

        public static void Initialize()
        {
            if (_initialized)
                return;
            _initialized = true;

            if (Debugger.IsAttached || IsDebuggerPresent())
                HardKill();

            string p1 = Environment.GetEnvironmentVariable("COR_ENABLE_PROFILING");
            string p2 = Environment.GetEnvironmentVariable("CORECLR_ENABLE_PROFILING");
            if (p1 == "1" || p2 == "1")
                HardKill();

            Assembly asm = typeof(AntiTamperJitRuntime).Assembly;
            Module mod = typeof(AntiTamperJitRuntime).Module;

            byte[] mvidBytes = mod.ModuleVersionId.ToByteArray();
            ulong mvidHash = ComputeFnv1a64(mvidBytes);

            ulong shardMix = ((_shardA ^ _shardB) + 2UL * (_shardA & _shardB)) ^ (_shardC + _shardD);
            string vaultResName = DeriveResName(mvidHash ^ shardMix ^ 0x5641554C545F4944UL);
            string dllResName = DeriveResName(mvidHash ^ shardMix ^ (IntPtr.Size == 8 ? 0x5836345F484F4F4BUL : 0x5838365F484F4F4BUL));

            byte[] kek = DeriveAssemblyKek(mvidBytes, asm.GetName().Name ?? string.Empty);

            byte[] vaultBytes = ReadAndXorStream(asm, vaultResName, kek, 0xA1);
            if (vaultBytes == null || vaultBytes.Length < 4 + 32 + 32)
            {
                Array.Clear(kek, 0, kek.Length);
                return;
            }

            byte[] keyShares32 = null;
            byte[] dllBytes = null;
            try
            {
                using (var ms = new MemoryStream(vaultBytes))
                using (var br = new BinaryReader(ms))
                {
                    byte[] expectedX64Sha = br.ReadBytes(32);
                    byte[] expectedX86Sha = br.ReadBytes(32);
                    uint count = br.ReadUInt32();
                    if (count == 0)
                        return;

                    keyShares32 = DeriveKeyShares(mvidBytes, kek);

                    dllBytes = ReadAndXorStream(asm, dllResName, kek, IntPtr.Size == 8 ? (byte)0x64 : (byte)0x86);
                    if (dllBytes == null || dllBytes.Length == 0)
                        return;

                    byte[] expectedSha = IntPtr.Size == 8 ? expectedX64Sha : expectedX86Sha;
                    byte[] actualSha;
                    using (var sha = SHA256.Create())
                    {
                        actualSha = sha.ComputeHash(dllBytes);
                    }
                    if (!FixedTimeEquals(actualSha, expectedSha))
                        HardKill();

                    string tempDll = Path.Combine(
                        Path.GetTempPath(),
                        "ujh_" + Guid.NewGuid().ToString("N").Substring(0, 12) + ".dll");

                    File.WriteAllBytes(tempDll, dllBytes);
                    Array.Clear(dllBytes, 0, dllBytes.Length);

                    IntPtr hMod = IntPtr.Zero;
                    using (var fs = new FileStream(tempDll, FileMode.Open, FileAccess.Read, FileShare.Read))
                    {
                        using (var sha = SHA256.Create())
                        {
                            byte[] diskSha = sha.ComputeHash(fs);
                            if (!FixedTimeEquals(diskSha, expectedSha))
                                HardKill();
                        }
                        hMod = LoadLibraryW(tempDll);
                    }

                    if (hMod == IntPtr.Zero)
                        HardKill();

                    IntPtr pInstall = GetProcAddress(hMod, "InstallJitHookEx");
                    if (pInstall == IntPtr.Zero && IntPtr.Size == 4)
                        pInstall = GetProcAddress(hMod, "_InstallJitHookEx@20");
                    if (pInstall == IntPtr.Zero)
                        HardKill();

                    int entrySize = IntPtr.Size == 8 ? 40 : 32;
                    IntPtr entriesPtr = Marshal.AllocHGlobal((int)(count * entrySize));
                    IntPtr sharesPtr = Marshal.AllocHGlobal(32);
                    Marshal.Copy(keyShares32, 0, sharesPtr, 32);
                    Array.Clear(keyShares32, 0, keyShares32.Length);

                    uint validCount = 0;
                    for (uint i = 0; i < count; i++)
                    {
                        uint token = br.ReadUInt32();
                        uint maxStack = br.ReadUInt32();
                        ulong authTag = br.ReadUInt64();
                        uint ilLen = br.ReadUInt32();
                        byte[] encIL = br.ReadBytes((int)ilLen);

                        IntPtr ftn = IntPtr.Zero;
                        try
                        {
                            MethodBase mb = mod.ResolveMethod((int)token);
                            if (mb != null)
                                ftn = mb.MethodHandle.Value;
                        }
                        catch
                        {
                            ftn = IntPtr.Zero;
                        }

                        if (ftn == IntPtr.Zero || encIL == null || encIL.Length == 0)
                        {
                            if (encIL != null) Array.Clear(encIL, 0, encIL.Length);
                            continue;
                        }

                        IntPtr ilPtr = Marshal.AllocHGlobal(encIL.Length);
                        Marshal.Copy(encIL, 0, ilPtr, encIL.Length);
                        Array.Clear(encIL, 0, encIL.Length);

                        IntPtr rowPtr = IntPtr.Add(entriesPtr, (int)(validCount * entrySize));
                        if (IntPtr.Size == 8)
                        {
                            Marshal.WriteIntPtr(rowPtr, 0, ftn);
                            Marshal.WriteIntPtr(rowPtr, 8, ilPtr);
                            Marshal.WriteInt32(rowPtr, 16, (int)ilLen);
                            Marshal.WriteInt32(rowPtr, 20, (int)maxStack);
                            Marshal.WriteInt32(rowPtr, 24, (int)token);
                            Marshal.WriteInt32(rowPtr, 28, 0);
                            Marshal.WriteInt64(rowPtr, 32, unchecked((long)authTag));
                        }
                        else
                        {
                            Marshal.WriteIntPtr(rowPtr, 0, ftn);
                            Marshal.WriteIntPtr(rowPtr, 4, ilPtr);
                            Marshal.WriteInt32(rowPtr, 8, (int)ilLen);
                            Marshal.WriteInt32(rowPtr, 12, (int)maxStack);
                            Marshal.WriteInt32(rowPtr, 16, (int)token);
                            Marshal.WriteInt32(rowPtr, 20, 0);
                            Marshal.WriteInt64(rowPtr, 24, unchecked((long)authTag));
                        }
                        validCount++;
                    }

                    if (validCount > 0)
                    {
                        var fn = (FnInstallJitHookEx)Marshal.GetDelegateForFunctionPointer(pInstall, typeof(FnInstallJitHookEx));
                        int rc = fn(entriesPtr, validCount, sharesPtr, mvidHash);
                        ZeroNativePtr(sharesPtr, 32);
                        Marshal.FreeHGlobal(sharesPtr);
                        for (uint j = 0; j < validCount; j++)
                        {
                            IntPtr rowPtr = IntPtr.Add(entriesPtr, (int)(j * entrySize));
                            IntPtr ilPtr = Marshal.ReadIntPtr(rowPtr, IntPtr.Size);
                            int len = Marshal.ReadInt32(rowPtr, IntPtr.Size * 2);
                            if (ilPtr != IntPtr.Zero)
                            {
                                ZeroNativePtr(ilPtr, len);
                                Marshal.FreeHGlobal(ilPtr);
                            }
                        }
                        ZeroNativePtr(entriesPtr, (int)(count * entrySize));
                        Marshal.FreeHGlobal(entriesPtr);
                        if (rc < 0)
                            HardKill();
                    }
                    else
                    {
                        ZeroNativePtr(sharesPtr, 32);
                        Marshal.FreeHGlobal(sharesPtr);
                        Marshal.FreeHGlobal(entriesPtr);
                    }
                }
            }
            finally
            {
                if (kek != null) Array.Clear(kek, 0, kek.Length);
                if (vaultBytes != null) Array.Clear(vaultBytes, 0, vaultBytes.Length);
                if (keyShares32 != null) Array.Clear(keyShares32, 0, keyShares32.Length);
                if (dllBytes != null) Array.Clear(dllBytes, 0, dllBytes.Length);
            }
        }

        private static void ZeroNativePtr(IntPtr ptr, int length)
        {
            if (ptr == IntPtr.Zero || length <= 0) return;
            for (int i = 0; i < length; i++)
                Marshal.WriteByte(ptr, i, 0);
        }

        private static string DeriveResName(ulong seed)
        {
            ulong x = seed ^ 0x9E3779B97F4A7C15UL;
            x ^= x >> 30; x *= 0xBF58476D1CE4E5B9UL;
            x ^= x >> 27; x *= 0x94D049BB133111EBUL;
            x ^= x >> 31;
            return "__u_" + x.ToString("x16");
        }

        private static ulong ComputeFnv1a64(byte[] data)
        {
            ulong h = 0xCBF29CE484222325UL;
            for (int i = 0; i < data.Length; i++)
            {
                h ^= data[i];
                h *= 0x100000001B3UL;
            }
            return h;
        }

        private static byte[] DeriveAssemblyKek(byte[] mvidBytes, string asmName)
        {
            using (var sha = SHA256.Create())
            {
                byte[] nameBytes = Encoding.UTF8.GetBytes(asmName);
                byte[] combined = new byte[mvidBytes.Length + nameBytes.Length + 32];
                Buffer.BlockCopy(mvidBytes, 0, combined, 0, mvidBytes.Length);
                Buffer.BlockCopy(nameBytes, 0, combined, mvidBytes.Length, nameBytes.Length);
                int off = mvidBytes.Length + nameBytes.Length;
                ulong t0 = ((_shardA ^ _shardB) + 2UL * (_shardA & _shardB)) ^ 0x554C54494A495432UL;
                ulong t1 = (_shardB ^ _shardC) + 0x9E3779B97F4A7C15UL;
                ulong t2 = (_shardC ^ _shardD) * 0xBF58476D1CE4E5B9UL;
                ulong t3 = (_shardD + _shardA) ^ 0x94D049BB133111EBUL;
                WriteU64(combined, off + 0, t0);
                WriteU64(combined, off + 8, t1);
                WriteU64(combined, off + 16, t2);
                WriteU64(combined, off + 24, t3);
                return sha.ComputeHash(combined);
            }
        }

        private static byte[] DeriveKeyShares(byte[] mvidBytes, byte[] kek)
        {
            byte[] buf = new byte[mvidBytes.Length + kek.Length + 32];
            Buffer.BlockCopy(mvidBytes, 0, buf, 0, mvidBytes.Length);
            Buffer.BlockCopy(kek, 0, buf, mvidBytes.Length, kek.Length);
            int off = mvidBytes.Length + kek.Length;
            WriteU64(buf, off + 0, _shardA);
            WriteU64(buf, off + 8, _shardB);
            WriteU64(buf, off + 16, _shardC);
            WriteU64(buf, off + 24, _shardD);
            using (var sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(buf);
                for (int i = 0; i < 8; i++)
                {
                    h[i] ^= (byte)(_shardA >> (i * 8));
                    h[8 + i] ^= (byte)(_shardB >> (i * 8));
                    h[16 + i] ^= (byte)(_shardC >> (i * 8));
                    h[24 + i] ^= (byte)(_shardD >> (i * 8));
                }
                return h;
            }
        }

        private static void WriteU64(byte[] dst, int offset, ulong val)
        {
            for (int i = 0; i < 8; i++)
                dst[offset + i] = (byte)(val >> (i * 8));
        }

        private static byte[] ReadAndXorStream(Assembly asm, string resName, byte[] kek, byte domain)
        {
            using (Stream s = asm.GetManifestResourceStream(resName))
            {
                if (s == null)
                    return null;
                byte[] buf = new byte[s.Length];
                int offset = 0;
                while (offset < buf.Length)
                {
                    int read = s.Read(buf, offset, buf.Length - offset);
                    if (read <= 0) break;
                    offset += read;
                }

                ulong state = ((ulong)domain * 0x9E3779B97F4A7C15UL) ^ ComputeFnv1a64(kek);
                if (state == 0) state = 0xCAFEBABE12345678UL;
                for (int i = 0; i < buf.Length; i++)
                {
                    state ^= state >> 12;
                    state ^= state << 25;
                    state ^= state >> 27;
                    ulong k = state * 0x2545F4914F6CDD1DUL;
                    buf[i] ^= (byte)(k ^ kek[i & 31]);
                }
                return buf;
            }
        }

        private static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length)
                return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
                diff |= a[i] ^ b[i];
            return diff == 0;
        }

        private static void HardKill()
        {
            try { TerminateProcess(GetCurrentProcess(), 0xDEAD0001u); } catch { }
            Environment.Exit(unchecked((int)0xDEAD0001));
        }
    }
}
