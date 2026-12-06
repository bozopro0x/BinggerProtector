using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using BinggerProtector.Core.Common;

namespace BinggerProtector.Core.Protections.AntiDump
{

    public static class AntiDumpRuntime
    {
        private static IntPtr _imageBase;

        private static string DecodeGuardTag(string s)
        {
            var c = new char[s.Length];
            for (int i = 0; i < s.Length; i++)
                c[i] = unchecked((char)(s[i] - 3));
            return new string(c);
        }
        private static int _ntOffset;
        private static int _sectionOffset;
        private static int _sectionCount;
        private static int _metadataWiped;
        private static bool _armed;

        private static ulong _sectionHash;
        private static uint _metadataSampleHash;
        private static int _metadataRva;
        private static int _metadataSize;
        private static int _mode;
        private static int _lastSweepTick;
        private static int _lastMemScrubTick;
        private static int _pulseBusy;

        [StructLayout(LayoutKind.Sequential)]
        private struct EXPLICIT_ACCESS_W
        {
            public uint grfAccessPermissions;
            public uint grfAccessMode;
            public uint grfInheritance;
            public IntPtr pMultipleTrustee;
            public uint MultipleTrusteeOperation;
            public uint TrusteeForm;
            public uint TrusteeType;
            public IntPtr ptstrName;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SID_IDENTIFIER_AUTHORITY
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
            public byte[] Value;
        }

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern bool SetProcessMitigationPolicy(int mitigationPolicy, ref uint lpBuffer, int dwLength);

        [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern bool AllocateAndInitializeSid(
            ref SID_IDENTIFIER_AUTHORITY pIdentifierAuthority,
            byte nSubAuthorityCount,
            uint nSubAuthority0, uint nSubAuthority1, uint nSubAuthority2, uint nSubAuthority3,
            uint nSubAuthority4, uint nSubAuthority5, uint nSubAuthority6, uint nSubAuthority7,
            out IntPtr pSid);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern IntPtr FreeSid(IntPtr pSid);

        [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern uint GetSecurityInfo(
            IntPtr handle, int objectType, uint securityInfo,
            out IntPtr ppsidOwner, out IntPtr ppsidGroup, out IntPtr ppDacl, out IntPtr ppSacl,
            out IntPtr ppSecurityDescriptor);

        [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern uint SetSecurityInfo(
            IntPtr handle, int objectType, uint securityInfo,
            IntPtr psidOwner, IntPtr psidGroup, IntPtr pDacl, IntPtr pSacl);

        [DllImport("advapi32.dll", EntryPoint = "SetEntriesInAclW", SetLastError = true, ExactSpelling = true)]
        private static extern uint SetEntriesInAclW(
            int cCountOfExplicitEntries, ref EXPLICIT_ACCESS_W pListOfExplicitEntries,
            IntPtr oldAcl, out IntPtr newAcl);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);

        private static void HardenProcessDacl()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                return;
            IntPtr everyoneSid = IntPtr.Zero;
            IntPtr pSd = IntPtr.Zero;
            IntPtr pNewDacl = IntPtr.Zero;
            try
            {
                var worldAuth = new SID_IDENTIFIER_AUTHORITY { Value = new byte[6] };
                worldAuth.Value[5] = 1;
                if (!AllocateAndInitializeSid(ref worldAuth, 1, 0u, 0, 0, 0, 0, 0, 0, 0, out everyoneSid) || everyoneSid == IntPtr.Zero)
                    return;

                const int SE_KERNEL_OBJECT = 6;
                const uint DACL_SECURITY_INFORMATION = 0x00000004u;
                if (GetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                        out _, out _, out IntPtr pOldDacl, out _, out pSd) != 0)
                    return;

                var ea = new EXPLICIT_ACCESS_W
                {

                    grfAccessPermissions = 0x0002u | 0x0008u | 0x0010u | 0x0020u | 0x0800u,
                    grfAccessMode = 3u,
                    grfInheritance = 0u,
                    pMultipleTrustee = IntPtr.Zero,
                    MultipleTrusteeOperation = 0u,
                    TrusteeForm = 0u,
                    TrusteeType = 5u,
                    ptstrName = everyoneSid
                };

                if (SetEntriesInAclW(1, ref ea, pOldDacl, out pNewDacl) == 0 && pNewDacl != IntPtr.Zero)
                    SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, IntPtr.Zero, IntPtr.Zero, pNewDacl, IntPtr.Zero);
            }
            catch
            {
            }
            finally
            {
                if (pNewDacl != IntPtr.Zero) try { LocalFree(pNewDacl); } catch { }
                if (pSd != IntPtr.Zero) try { LocalFree(pSd); } catch { }
                if (everyoneSid != IntPtr.Zero) try { FreeSid(everyoneSid); } catch { }
            }
        }

        private static void ApplySafeProcessMitigations()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                return;
            try
            {
                uint extOff = 1u;
                SetProcessMitigationPolicy(6, ref extOff, sizeof(uint));
            }
            catch { }
            try
            {
                uint imgFlags = 0x00000001u | 0x00000002u;
                SetProcessMitigationPolicy(10, ref imgFlags, sizeof(uint));
            }
            catch { }
        }

        private static readonly string[] DumpTools =
        {
            "megadumper", "extremedumper", "extreme dumper", "scylla", "scylla_x64", "scylla_x86",
            "processhacker", "process hacker", "systeminformer", "system informer", "dnspy", "dnspy-x86", "ilspy",
            "dotpeek", "justdecompile", "de4dot", "dumpmask", "pebear", "lordpe",
            "x64dbg", "x32dbg", "ollydbg", "windbg", "ida64", "ida",
            "cheatengine", "cheat engine", "httpdebuggerui", "fiddler", "apimonitor"
        };

        public static void Initialize(int mode)
        {
            try
            {
                _mode = mode;

                HardenProcessDacl();
                ApplySafeProcessMitigations();

                if ((mode & 4) != 0 && DetectDumpTool())
                    GuardTrap.Trip(DecodeGuardTag("dqwlgxps=wrro"));

                _imageBase = PeUtils.GetImageBase();
                if (_imageBase != IntPtr.Zero && PeUtils.HasValidHeaders(_imageBase))
                {
                    CaptureLayout();
                    if (_sectionOffset != 0)
                    {
                        if ((mode & 8) != 0)
                            PeUtils.SanitizeHeaders(_imageBase, (mode & 1) != 0);
                        _sectionHash = HashSectionTable();
                    }
                }

                if ((mode & 8) != 0)
                    PeUtils.SanitizePrivatePeHeaders((mode & 1) != 0);

                Volatile.Write(ref _lastMemScrubTick, Environment.TickCount);

                if ((mode & 2) != 0 && _metadataRva != 0)
                    StartWipeThread();
                if ((mode & 4) != 0)
                    StartWatcher();
                else
                    StartMemoryScrubWatcher();

                _armed = true;
            }
            catch
            {
            }
        }

        public static void Pulse()
        {
            if (!_armed || Interlocked.CompareExchange(ref _pulseBusy, 1, 0) != 0)
                return;

            try
            {
                if (_imageBase != IntPtr.Zero)
                {
                    if (_sectionHash != 0 && HashSectionTable() != _sectionHash)
                        GuardTrap.Trip(DecodeGuardTag("dqwlgxps=vhfwlrq0wdeoh"));

                    if (_metadataSampleHash != 0 && _metadataWiped == 0 && _metadataSize > 0)
                    {
                        int sample = Math.Min(_metadataSize, 0x2000);
                        uint current = HashRange(_imageBase + _metadataRva, sample);
                        if (current != _metadataSampleHash)
                            GuardTrap.Trip(DecodeGuardTag("dqwlgxps=phwdgdwd"));
                    }
                }

                if ((_mode & 4) != 0)
                {
                    int now = Environment.TickCount;
                    if (unchecked(now - Volatile.Read(ref _lastSweepTick)) >= 1500)
                    {
                        Volatile.Write(ref _lastSweepTick, now);
                        if (DetectDumpTool())
                            GuardTrap.Trip(DecodeGuardTag("dqwlgxps=wrro"));
                        if ((_mode & 8) != 0)
                            PeUtils.SanitizePrivatePeHeaders((_mode & 1) != 0);
                    }
                }
            }
            catch
            {
            }
            finally
            {
                Interlocked.Exchange(ref _pulseBusy, 0);
            }
        }

        public static bool Sweep()
        {
            Pulse();
            return false;
        }

        private static void CaptureLayout()
        {
            _ntOffset = PeUtils.GetNtOffset(_imageBase);
            if (_ntOffset == 0)
                return;

            _sectionCount = (ushort)Marshal.ReadInt16(_imageBase, _ntOffset + 6);
            ushort optionalHeaderSize = (ushort)Marshal.ReadInt16(_imageBase, _ntOffset + 0x14);
            _sectionOffset = _ntOffset + 0x18 + optionalHeaderSize;

            int dataDirectory = GetClrDirectoryOffset(_ntOffset);
            _metadataRva = Marshal.ReadInt32(_imageBase, dataDirectory);
            _metadataSize = Marshal.ReadInt32(_imageBase, dataDirectory + 4);

            if (_metadataRva > 0 && _metadataSize > 0x10 && _metadataSize < 0x40000000)
            {
                int sample = Math.Min(_metadataSize, 0x2000);
                _metadataSampleHash = HashRange(_imageBase + _metadataRva, sample);
            }
            else
            {
                _metadataRva = 0;
                _metadataSize = 0;
            }
        }

        private static int GetClrDirectoryOffset(int ntOffset)
        {
            ushort magic = (ushort)Marshal.ReadInt16(_imageBase, ntOffset + 0x18);
            int optionalHeader = ntOffset + 0x18;
            int dataDirectoryStart = optionalHeader + (magic == 0x20B ? 112 : 96);
            return dataDirectoryStart + 14 * 8;
        }

        private static ulong HashSectionTable()
        {
            if (_imageBase == IntPtr.Zero || _sectionOffset == 0 || _sectionCount <= 0)
                return 0;
            int length = _sectionCount * 40;
            if (length > 0x4000)
                length = 0x4000;

            ulong hash = 14695981039346656037UL;
            for (int i = 0; i < length; i++)
            {
                hash ^= Marshal.ReadByte(_imageBase, _sectionOffset + i);
                hash *= 1099511628211UL;
            }
            return hash;
        }

        private static uint HashRange(IntPtr address, int length)
        {
            if (length <= 0)
                return 0;

            try
            {
                ulong hash = 14695981039346656037UL;
                for (int i = 0; i < length; i++)
                {
                    hash ^= Marshal.ReadByte(address, i);
                    hash *= 1099511628211UL;
                }
                return (uint)hash;
            }
            catch
            {
                return 0;
            }
        }

        private static void StartWatcher()
        {
            var thread = new Thread(WatchLoop);
            thread.IsBackground = true;
            thread.Name = ".NET TP Worker";
            thread.Start();
        }

        private static void StartMemoryScrubWatcher()
        {
            var thread = new Thread(MemoryScrubLoop);
            thread.IsBackground = true;
            thread.Name = ".NET GC Trim Worker";
            thread.Start();
        }

        private static void MemoryScrubLoop()
        {
            var jitter = new Random(Environment.TickCount ^ 0x3A19B4C7);
            while (true)
            {
                try
                {
                    Thread.Sleep(4200 + jitter.Next(0, 1800));
                    if (!_armed)
                        continue;
                    CryptoEngine.ScrubAllMemory(trimWorkingSet: true);
                }
                catch
                {
                }
            }
        }

        private static void WatchLoop()
        {
            var jitter = new Random(Environment.TickCount ^ 0x5F3759DF);
            int sweepCount = 0;
            while (true)
            {
                try
                {
                    Thread.Sleep(550 + jitter.Next(0, 350));
                    if (!_armed)
                        return;
                    if (_imageBase != IntPtr.Zero)
                    {
                        if (_sectionHash != 0 && HashSectionTable() != _sectionHash)
                            GuardTrap.Trip(DecodeGuardTag("dqwlgxps=vhfwlrq0wdeoh"));
                    }
                    if (DetectDumpTool())
                        GuardTrap.Trip(DecodeGuardTag("dqwlgxps=wrro"));
                    if ((_mode & 8) != 0 && (sweepCount % 4) == 0)
                        PeUtils.SanitizePrivatePeHeaders((_mode & 1) != 0);
                    int now = Environment.TickCount;
                    if (unchecked(now - Volatile.Read(ref _lastMemScrubTick)) >= 4500)
                    {
                        Volatile.Write(ref _lastMemScrubTick, now);
                        CryptoEngine.ScrubAllMemory(trimWorkingSet: true);
                    }
                    sweepCount++;
                }
                catch
                {
                }
            }
        }

        private static bool DetectDumpTool()
        {
            try
            {
                Process[] processes = Process.GetProcesses();
                for (int i = 0; i < processes.Length; i++)
                {
                    try
                    {
                        string name = processes[i].ProcessName;
                        if (string.IsNullOrEmpty(name))
                            continue;

                        for (int j = 0; j < DumpTools.Length; j++)
                        {
                            string tok = DumpTools[j];
                            if (tok.Length >= 4
                                ? name.IndexOf(tok, StringComparison.OrdinalIgnoreCase) >= 0
                                : string.Equals(name, tok, StringComparison.OrdinalIgnoreCase))
                                return true;
                        }
                    }
                    catch
                    {
                    }
                    finally
                    {
                        processes[i].Dispose();
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        private static void StartWipeThread()
        {
            var thread = new Thread(WipeMetadataLoop);
            thread.IsBackground = true;
            thread.Name = ".NET Finalizer Watch";
            thread.Start();
        }

        private static void WipeMetadataLoop()
        {
            try
            {
                Thread.Sleep(4000 + new Random(Environment.TickCount).Next(0, 1500));
                if (!_armed || _metadataRva == 0)
                    return;

                int dataDirectory = GetClrDirectoryOffset(_ntOffset);
                uint old;
                if (!PeUtils.Protect(_imageBase + dataDirectory, 8, PeUtils.PageReadWrite, out old))
                    return;
                Marshal.WriteInt32(_imageBase, dataDirectory, 0);
                Marshal.WriteInt32(_imageBase, dataDirectory + 4, 0);
                uint ignored;
                PeUtils.Protect(_imageBase + dataDirectory, 8, old == 0 ? PeUtils.PageReadOnly : old, out ignored);
                _metadataWiped = 1;
            }
            catch
            {
            }
        }
    }
}
