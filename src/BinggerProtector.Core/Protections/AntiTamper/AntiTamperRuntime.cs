using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using BinggerProtector.Core.Common;

namespace BinggerProtector.Core.Protections.AntiTamper
{

    public static class AntiTamperRuntime
    {

        public const ulong TrailerMagic = 0x363250425A4F4231UL;
        public const int TrailerSize = 40;

        private static IntPtr _imageBase;
        private static int _mode;
        private static ulong _expectedMvidHash;
        private static byte[] _baselineFileHash;
        private static string _modulePath;
        private static bool _armed;

        private static MethodBase[] _trackedMethods;
        private static uint[] _expectedNormalizedHashes;
        private static uint[] _runtimeRawIlHashes;
        private static Guid _expectedMvid;
        private static int _rollingCursor;
        private static int _pulseCounter;
        private static int _pulseBusy;

        private static readonly string[] ShiftedTokens =
        {
            "gh7grw", "gqole", "gqvs|", "lops|", "3kduprq|",
            "kduprq|", "prqr1fhflo", "dvpuhvroyhu", "mlwgxpshu", "phjdgxpshu"
        };

        private static string DecodeShift(string s)
        {
            var chars = new char[s.Length];
            for (int i = 0; i < s.Length; i++)
                chars[i] = (char)(s[i] - 3);
            return new string(chars);
        }

        [DllImport("psapi.dll", SetLastError = true)]
        private static extern bool EnumProcessModulesEx(
            IntPtr hProcess,
            IntPtr lphModule,
            int cb,
            out int lpcbNeeded,
            int dwFilterFlag);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetModuleFileNameW(
            IntPtr hModule,
            StringBuilder lpFilename,
            uint nSize);

        public static void Initialize(int mode, long expectedMvidHash, MethodBase[] methods, uint[] normalizedHashes)
        {
            try
            {
                _mode = mode;
                _expectedMvidHash = (ulong)expectedMvidHash;
                _imageBase = PeUtils.GetImageBase();

                Module manifest = typeof(AntiTamperRuntime).Module;
                if ((mode & 1) != 0 && _expectedMvidHash != 0)
                {
                    Guid actualGuid = manifest.ModuleVersionId;
                    ulong actualMvid = PeUtils.Fnv1a64(actualGuid.ToByteArray());
                    if (actualMvid != _expectedMvidHash)
                        GuardTrap.Trip("antitamper:mvid");
                    _expectedMvid = actualGuid;
                }

                if ((mode & 2) != 0)
                {
                    CaptureAndVerifyDiskImage(manifest);
                }

                if ((mode & 4) != 0 && methods != null && normalizedHashes != null && methods.Length == normalizedHashes.Length)
                {
                    _trackedMethods = methods;
                    _expectedNormalizedHashes = normalizedHashes;
                    _runtimeRawIlHashes = new uint[methods.Length];

                    for (int i = 0; i < methods.Length; i++)
                    {
                        MethodBase mb = methods[i];
                        if (mb == null)
                            continue;

                        if (IsJitStubIl(mb))
                            continue;

                        uint norm = ComputeMethodNormalizedHash(mb, out uint rawHash);
                        if (normalizedHashes[i] != 0 && norm != 0 && norm != normalizedHashes[i])
                            GuardTrap.Trip("antitamper:il-disk-patch");

                        _runtimeRawIlHashes[i] = rawHash;
                    }
                }

                if ((mode & 8) != 0)
                {
                    if (DetectInjectedModules())
                        GuardTrap.Trip("antitamper:injection");
                }

                _armed = true;

                if ((mode & 16) != 0)
                {
                    StartWatcher();
                }
            }
            catch
            {
                GuardTrap.Trip("antitamper:init");
            }
        }

        public static void Pulse()
        {
            if (!_armed)
                return;

            if (Interlocked.CompareExchange(ref _pulseBusy, 1, 0) != 0)
                return;

            try
            {
                if ((_mode & 1) != 0 && _expectedMvid != Guid.Empty)
                {
                    if (typeof(AntiTamperRuntime).Module.ModuleVersionId != _expectedMvid)
                        GuardTrap.Trip("antitamper:mvid-pulse");
                }

                if ((_mode & 4) != 0 && _trackedMethods != null && _trackedMethods.Length > 0)
                {
                    int hit = Interlocked.Increment(ref _pulseCounter);
                    if (hit <= 64 || (hit & 63) == 0)
                        VerifyMethodSlice(3);
                }
            }
            catch
            {
                GuardTrap.Trip("antitamper:pulse");
            }
            finally
            {
                Interlocked.Exchange(ref _pulseBusy, 0);
            }
        }

        private static void VerifyMethodSlice(int count)
        {
            MethodBase[] methods = _trackedMethods;
            uint[] normExpected = _expectedNormalizedHashes;
            uint[] rawExpected = _runtimeRawIlHashes;
            if (methods == null || methods.Length == 0 || normExpected == null || rawExpected == null)
                return;

            int len = Math.Min(methods.Length, Math.Min(normExpected.Length, rawExpected.Length));
            if (len == 0)
                return;
            if (count > len)
                count = len;

            int start = Interlocked.Add(ref _rollingCursor, count);
            for (int i = 0; i < count; i++)
            {
                int idx = (int)((uint)(start + i) % (uint)len);
                MethodBase mb = methods[idx];
                if (mb == null)
                    continue;

                if (IsJitStubIl(mb))
                    continue;

                uint norm = ComputeMethodNormalizedHash(mb, out uint raw);
                if (normExpected[idx] != 0 && norm != 0 && norm != normExpected[idx])
                    GuardTrap.Trip("antitamper:il-norm");
                if (rawExpected[idx] != 0 && raw != 0 && raw != rawExpected[idx])
                    GuardTrap.Trip("antitamper:il-raw");
            }
        }

        private static bool IsJitStubIl(MethodBase mb)
        {
            try
            {
                System.Reflection.MethodBody body = mb?.GetMethodBody();
                byte[] il = body?.GetILAsByteArray();
                return il != null && il.Length == 2 && il[0] == 0x14 && il[1] == 0x7A;
            }
            catch
            {
                return false;
            }
        }

        private static void CaptureAndVerifyDiskImage(Module manifest)
        {
            try
            {
                string path = manifest.FullyQualifiedName;
                if (string.IsNullOrEmpty(path) || path[0] == '<')
                    return;

                if (!File.Exists(path))
                    GuardTrap.Trip("antitamper:disk-missing");

                _modulePath = path;
                byte[] fileBytes = ReadAllBytesShared(path);
                if (fileBytes == null || fileBytes.Length < 128)
                    GuardTrap.Trip("antitamper:disk-invalid");

                if (HasSignedTrailer(fileBytes))
                {
                    int payloadLen = fileBytes.Length - TrailerSize;
                    byte[] computed = ComputeKeyedFileDigest(fileBytes, payloadLen);
                    for (int i = 0; i < 32; i++)
                    {
                        if (computed[i] != fileBytes[payloadLen + 8 + i])
                            GuardTrap.Trip("antitamper:trailer");
                    }
                }

                _baselineFileHash = CryptoEngine.Sha256(fileBytes);
            }
            catch
            {
                GuardTrap.Trip("antitamper:disk-verify");
            }
        }

        private static bool VerifyDiskImageUnchanged()
        {
            if (string.IsNullOrEmpty(_modulePath) || _baselineFileHash == null)
                return true;

            try
            {
                if (!File.Exists(_modulePath))
                    return false;

                byte[] current = ReadAllBytesShared(_modulePath);
                if (current == null || current.Length == 0)
                    return false;

                byte[] digest = CryptoEngine.Sha256(current);
                return CryptoEngine.FixedTimeEquals(digest, _baselineFileHash);
            }
            catch
            {
                return false;
            }
        }

        public static bool HasSignedTrailer(byte[] fileBytes)
        {
            if (fileBytes == null || fileBytes.Length <= TrailerSize)
                return false;

            int offset = fileBytes.Length - TrailerSize;
            ulong magic = 0;
            for (int i = 0; i < 8; i++)
                magic |= ((ulong)fileBytes[offset + i]) << (i * 8);

            return magic == TrailerMagic;
        }

        public static byte[] ComputeKeyedFileDigest(byte[] fileBytes, int payloadLength)
        {
            var payload = new byte[payloadLength];
            Buffer.BlockCopy(fileBytes, 0, payload, 0, payloadLength);
            byte[] rawHash = CryptoEngine.Sha256(payload);
            string info = DecodeShift("ElqjjhuSurwhfwru1Wudlohu1y5");
            byte[] domain = Encoding.ASCII.GetBytes(info);
            return HkdfSha256.Derive(rawHash, domain, info, 32);
        }

        private static byte[] ReadAllBytesShared(string path)
        {
            for (int attempt = 0; attempt < 4; attempt++)
            {
                try
                {
                    using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        int len = (int)fs.Length;
                        var buffer = new byte[len];
                        int pos = 0;
                        while (pos < len)
                        {
                            int read = fs.Read(buffer, pos, len - pos);
                            if (read <= 0)
                                break;
                            pos += read;
                        }
                        return buffer;
                    }
                }
                catch (IOException) when (attempt < 3)
                {
                    Thread.Sleep(50);
                }
            }
            return File.ReadAllBytes(path);
        }

        public static uint ComputeMethodNormalizedHash(MethodBase method, out uint rawHash)
        {
            rawHash = 0;
            if (method == null)
                return 0;

            try
            {
                System.Reflection.MethodBody body = method.GetMethodBody();
                if (body == null)
                    return 0;

                byte[] il = body.GetILAsByteArray();
                if (il == null || il.Length == 0)
                    return 0;

                rawHash = (uint)PeUtils.Fnv1a64(il) ^ (uint)(il.Length << 16);
                if (rawHash == 0)
                    rawHash = 1;

                return ComputeNormalizedIlBytesHash(il);
            }
            catch
            {
                return 0;
            }
        }

        public static uint ComputeNormalizedIlBytesHash(byte[] il)
        {
            if (il == null || il.Length == 0)
                return 0;

            uint hash = 2166136261u;
            int i = 0;
            int len = il.Length;

            while (i < len)
            {
                byte op = il[i++];
                if (op == 0xFE)
                {
                    if (i >= len)
                        break;
                    byte b2 = il[i++];
                    hash = (hash ^ 0xFEu) * 16777619u;
                    hash = (hash ^ b2) * 16777619u;

                    if (b2 >= 0x09 && b2 <= 0x0E)
                        i += 2;
                    else if (b2 == 0x12 || b2 == 0x19)
                        i += 1;
                    else if (b2 == 0x06 || b2 == 0x07 || b2 == 0x15 || b2 == 0x16 || b2 == 0x1C)
                        i += 4;
                    continue;
                }

                byte normOp = op;
                if (op >= 0x2B && op <= 0x37)
                    normOp = (byte)(op + 0x0D);
                else if (op == 0xDE)
                    normOp = 0xDD;

                hash = (hash ^ normOp) * 16777619u;

                if (op == 0x1F)
                {
                    if (i < len)
                    {
                        int val = (sbyte)il[i];
                        hash = HashInt32(hash, val);
                    }
                    i += 1;
                }
                else if (op == 0x20)
                {
                    if (i + 4 <= len)
                    {
                        int val = il[i] | (il[i + 1] << 8) | (il[i + 2] << 16) | (il[i + 3] << 24);
                        hash = HashInt32(hash, val);
                    }
                    i += 4;
                }
                else if (op == 0x45)
                {
                    if (i + 4 > len)
                        break;
                    uint count = (uint)(il[i] | (il[i + 1] << 8) | (il[i + 2] << 16) | (il[i + 3] << 24));
                    i += 4;
                    hash = HashInt32(hash, (int)count);
                    if (count > 0x10000)
                        break;
                    i += (int)(count * 4);
                }
                else
                {
                    i += GetSingleByteOperandSize(op);
                }
            }

            return hash == 0 ? 1u : hash;
        }

        private static uint HashInt32(uint hash, int value)
        {
            unchecked
            {
                uint v = (uint)value;
                hash = (hash ^ (v & 0xFF)) * 16777619u;
                hash = (hash ^ ((v >> 8) & 0xFF)) * 16777619u;
                hash = (hash ^ ((v >> 16) & 0xFF)) * 16777619u;
                hash = (hash ^ ((v >> 24) & 0xFF)) * 16777619u;
                return hash;
            }
        }

        private static int GetSingleByteOperandSize(byte op)
        {

            if ((op >= 0x0E && op <= 0x13) || (op >= 0x2B && op <= 0x37) || op == 0xDE)
                return 1;

            if (op == 0x21 || op == 0x23)
                return 8;

            if (op == 0x22 || (op >= 0x27 && op <= 0x29) || (op >= 0x38 && op <= 0x44) ||
                (op >= 0x6F && op <= 0x75) || op == 0x79 || (op >= 0x7B && op <= 0x81) ||
                op == 0x8C || op == 0x8D || op == 0x8F || (op >= 0xA3 && op <= 0xA5) ||
                op == 0xC2 || op == 0xC6 || op == 0xD0 || op == 0xDD)
            {
                return 4;
            }

            return 0;
        }

        private static bool DetectInjectedModules()
        {
            try
            {
                Assembly[] assemblies = AppDomain.CurrentDomain.GetAssemblies();
                for (int i = 0; i < assemblies.Length; i++)
                {
                    string fullName;
                    try
                    {
                        fullName = assemblies[i]?.GetName().Name;
                    }
                    catch
                    {
                        fullName = null;
                    }

                    if (string.IsNullOrEmpty(fullName))
                        continue;

                    for (int j = 0; j < ShiftedTokens.Length; j++)
                    {
                        if (fullName.IndexOf(DecodeShift(ShiftedTokens[j]), StringComparison.OrdinalIgnoreCase) >= 0)
                            return true;
                    }
                }
            }
            catch
            {
            }

            try
            {
                IntPtr processHandle = Process.GetCurrentProcess().Handle;
                if (!EnumProcessModulesEx(processHandle, IntPtr.Zero, 0, out int needed, 3))
                    return false;

                int capacity = needed + 4096;
                IntPtr block = Marshal.AllocHGlobal(capacity);
                try
                {
                    if (!EnumProcessModulesEx(processHandle, block, capacity, out needed, 3))
                        return false;

                    int count = Math.Min(needed / IntPtr.Size, capacity / IntPtr.Size);
                    var sb = new StringBuilder(520);
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr mod = Marshal.ReadIntPtr(block, i * IntPtr.Size);

                        if (mod == IntPtr.Zero || mod == _imageBase)
                            continue;

                        sb.Length = 0;
                        uint len = GetModuleFileNameW(mod, sb, (uint)sb.Capacity);
                        if (len == 0)
                            continue;

                        string path = sb.ToString(0, (int)len);
                        if (PeUtils.IsModuleMappedManually(mod, path))
                            return true;
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(block);
                }
            }
            catch
            {
            }

            return false;
        }

        private static void StartWatcher()
        {
            var thread = new Thread(WatchLoop)
            {
                IsBackground = true,
                Name = ".NET GC Companion"
            };
            thread.Start();
        }

        private static int NextJitterMs(int maxExclusive)
        {
            byte[] buf = CryptoEngine.RandomBytes(4);
            uint val = BitConverter.ToUInt32(buf, 0);
            return (int)(val % (uint)maxExclusive);
        }

        private static void WatchLoop()
        {
            while (true)
            {
                try
                {
                    Thread.Sleep(2200 + NextJitterMs(900));
                    if (!_armed)
                        return;

                    Pulse();

                    if ((_mode & 2) != 0 && !VerifyDiskImageUnchanged())
                        GuardTrap.Trip("antitamper:disk-modified");

                    if ((_mode & 8) != 0 && DetectInjectedModules())
                        GuardTrap.Trip("antitamper:injected-module");
                }
                catch
                {
                }
            }
        }
    }
}
