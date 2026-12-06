using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace BinggerProtector.Core.Runtime
{

    internal static class AntiDebugRuntime
    {
        #region Win32 & NTAPI Declarations (x86 / x64 Safe)

        private const int PROCESS_BASIC_INFORMATION_CLASS = 0;
        private const int PROCESS_DEBUG_PORT = 7;
        private const int PROCESS_DEBUG_OBJECT_HANDLE = 30;
        private const int PROCESS_DEBUG_FLAGS = 31;
        private const int SYSTEM_KERNEL_DEBUGGER_INFO = 35;
        private const int THREAD_HIDE_FROM_DEBUGGER = 17;

        private const uint STATUS_INFO_LENGTH_MISMATCH = 0xC0000004;
        private const uint THREAD_GET_CONTEXT = 0x0008;
        private const uint THREAD_SET_CONTEXT = 0x0010;
        private const uint THREAD_QUERY_INFORMATION = 0x0040;
        private const uint PAGE_EXECUTE_READWRITE = 0x40;

        private const uint CONTEXT_DEBUG_REGISTERS_X86 = 0x00010010;
        private const uint CONTEXT_DEBUG_REGISTERS_X64 = 0x00100010;

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_BASIC_INFORMATION
        {
            public IntPtr ExitStatus;
            public IntPtr PebBaseAddress;
            public IntPtr AffinityMask;
            public IntPtr BasePriority;
            public IntPtr UniqueProcessId;
            public IntPtr InheritedFromUniqueProcessId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SYSTEM_KERNEL_DEBUGGER_INFORMATION
        {
            [MarshalAs(UnmanagedType.U1)]
            public bool KernelDebuggerEnabled;
            [MarshalAs(UnmanagedType.U1)]
            public bool KernelDebuggerNotPresent;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CONTEXT86
        {
            public uint ContextFlags;
            public uint Dr0;
            public uint Dr1;
            public uint Dr2;
            public uint Dr3;
            public uint Dr6;
            public uint Dr7;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 688)]
            public byte[] ExtendedPadding;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 16)]
        private struct CONTEXT64
        {
            public ulong P1Home, P2Home, P3Home, P4Home, P5Home, P6Home;
            public uint ContextFlags;
            public uint MxCsr;
            public ushort SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;
            public uint EFlags;
            public ulong Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 1120)]
            public byte[] ExtendedPadding;
        }

        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int NtQueryInformationProcess(
            IntPtr processHandle,
            int processInformationClass,
            ref PROCESS_BASIC_INFORMATION processInformation,
            int processInformationLength,
            out int returnLength);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int NtQueryInformationProcess(
            IntPtr processHandle,
            int processInformationClass,
            out IntPtr processInformation,
            int processInformationLength,
            out int returnLength);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int NtQueryInformationProcess(
            IntPtr processHandle,
            int processInformationClass,
            out uint processInformation,
            int processInformationLength,
            out int returnLength);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern uint NtSetInformationThread(
            IntPtr threadHandle,
            int threadInformationClass,
            IntPtr threadInformation,
            int threadInformationLength);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int NtQueryInformationThread(
            IntPtr threadHandle,
            int threadInformationClass,
            out byte threadInformation,
            int threadInformationLength,
            out int returnLength);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int NtQuerySystemInformation(
            int systemInformationClass,
            ref SYSTEM_KERNEL_DEBUGGER_INFORMATION systemInformation,
            int systemInformationLength,
            out int returnLength);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int NtClose(IntPtr handle);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr GetCurrentThread();

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint GetCurrentThreadId();

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint GetCurrentProcessId();

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr OpenThread(uint dwDesiredAccess, bool bInheritHandle, uint dwThreadId);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool IsDebuggerPresent();

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool CheckRemoteDebuggerPresent(IntPtr hProcess, out bool pbDebuggerPresent);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr GetModuleHandle(string lpModuleName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool VirtualProtect(IntPtr lpAddress, UIntPtr dwSize, uint flNewProtect, out uint lpflOldProtect);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool QueryPerformanceCounter(out long lpPerformanceCount);

        [DllImport("kernel32.dll", ExactSpelling = true, EntryPoint = "GetThreadContext", SetLastError = true)]
        private static extern bool GetThreadContext86(IntPtr hThread, ref CONTEXT86 lpContext);

        [DllImport("kernel32.dll", ExactSpelling = true, EntryPoint = "GetThreadContext", SetLastError = true)]
        private static extern bool GetThreadContext64(IntPtr hThread, ref CONTEXT64 lpContext);

        [DllImport("user32.dll", ExactSpelling = true)]
        private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll", ExactSpelling = true)]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetWindowTextW")]
        private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetClassNameW")]
        private static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        [DllImport("user32.dll", ExactSpelling = true)]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        #endregion

        #region Internal State & Watchdog Heartbeats

        private static int _initialized;
        private static long _lastHeartbeatPrimary;
        private static long _lastHeartbeatSecondary;
        private static uint _mainThreadId;
        private static int _lastDeepPulseTick;
        private static int _pulseBusy;

        private static readonly string[] HostileProcessTokens =
        {
            "dnspy", "ilspy", "de4dot", "x64dbg", "x32dbg", "ollydbg", "windbg",
            "processhacker", "systeminformer", "cheatengine", "megadumper", "extreme dumper",
            "extremedumper", "scylla", "titanhide", "sharpod", "ida", "ida64", "idag",
            "idaw", "idaq", "ghidra", "radare2", "cutter", "apimonitor", "dotpeek",
            "justdecompile", "httpdebugger", "fiddler", "wireshark", "charles", "snoop"
        };

        private static readonly string[] HostileWindowClasses =
        {
            "OLLYDBG", "Zeta Debugger", "Rock Debugger", "ObsidianGUI",
            "WinDbgFrameClass", "ProcessHacker"
        };

        private static readonly string[] ProfilerEnvVars =
        {
            "COR_ENABLE_PROFILING",
            "COR_PROFILER",
            "COR_PROFILER_PATH",
            "CORECLR_ENABLE_PROFILING",
            "CORECLR_PROFILER",
            "CORECLR_PROFILER_PATH",
            "DOTNET_EnableEventPipe",
            "COMPLUS_ProfAPI_ProfilerCompatibilitySetting"
        };

        private static readonly string[] HostileLoadedModules =
        {
            "scyllahide", "hooklibraryx64", "hooklibraryx86", "titanhide",
            "sharpod", "frida-agent", "frida-gadget", "clrprofiler",
            "dnprofiler", "harmony", "sbieDll"
        };

        #endregion

        #region Entry Points (Module Initializer + Distributed Pulse Check)

        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static void Initialize()
        {
            if (Interlocked.CompareExchange(ref _initialized, 1, 0) != 0)
            {
                if (Volatile.Read(ref _initialized) == 2)
                    PulseCheck();
                return;
            }

            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
            {
                Volatile.Write(ref _initialized, 2);
                return;
            }

            _mainThreadId = GetCurrentThreadId();
            QueryPerformanceCounter(out long initQpc);
            Interlocked.Exchange(ref _lastHeartbeatPrimary, initQpc);
            Interlocked.Exchange(ref _lastHeartbeatSecondary, initQpc);
            Volatile.Write(ref _initialized, 2);

            if (HideAndVerifyThread(GetCurrentThread()))
                TerminateHostile("nt-thread-hide-hooked");

            if (ExecuteFullSweep())
                TerminateHostile("initial-sweep-detected");

            StartWatchdogThread(".NET Tiered Compilation Worker", PrimaryWatchdogLoop);
            StartWatchdogThread(".NET Finalizer Watch", SecondaryWatchdogLoop);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void PulseCheck()
        {
            if (Interlocked.CompareExchange(ref _pulseBusy, 1, 0) != 0)
                return;

            try
            {
                int state = Volatile.Read(ref _initialized);
                if (state == 0)
                {
                    Initialize();
                    state = Volatile.Read(ref _initialized);
                }
                if (state != 2)
                    return;

                if (Debugger.IsAttached || Debugger.IsLogging() || CheckKUserSharedData())
                    TerminateHostile("pulse-hit");

                int tickNow = Environment.TickCount;
                if (unchecked(tickNow - Volatile.Read(ref _lastDeepPulseTick)) < 250)
                    return;
                Volatile.Write(ref _lastDeepPulseTick, tickNow);

                if (CheckPebFlags() || CheckHardwareBreakpoints(0))
                    TerminateHostile("pulse-hit");

                if (QueryPerformanceCounter(out long now) && QueryPerformanceFrequencySafe(out long freq) && freq > 0)
                {
                    long primary = Interlocked.Read(ref _lastHeartbeatPrimary);
                    long secondary = Interlocked.Read(ref _lastHeartbeatSecondary);
                    long maxAllowedDelta = freq * 8;

                    if ((primary > 0 && (now - primary) > maxAllowedDelta) ||
                        (secondary > 0 && (now - secondary) > maxAllowedDelta))
                    {
                        TerminateHostile("watchdog-thread-suspended");
                    }
                }
            }
            finally
            {
                Interlocked.Exchange(ref _pulseBusy, 0);
            }
        }

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool QueryPerformanceFrequency(out long lpFrequency);

        private static bool QueryPerformanceFrequencySafe(out long freq)
        {
            try
            {
                return QueryPerformanceFrequency(out freq);
            }
            catch
            {
                freq = 0;
                return false;
            }
        }

        #endregion

        #region Watchdog Loops (Mutual Heartbeat Monitoring)

        private static void StartWatchdogThread(string disguisedName, ThreadStart start)
        {
            var thread = new Thread(start)
            {
                IsBackground = true,
                Name = disguisedName,
                Priority = ThreadPriority.BelowNormal
            };
            thread.Start();
        }

        private static void PrimaryWatchdogLoop()
        {
            HideAndVerifyThread(GetCurrentThread());
            var rng = new Random( unchecked((int)DateTime.UtcNow.Ticks ^ 0x5F3759DF) );

            while (true)
            {
                QueryPerformanceCounter(out long now);
                Interlocked.Exchange(ref _lastHeartbeatPrimary, now);

                if (CheckManagedAndEnvProfilers() ||
                    CheckKUserSharedData() ||
                    CheckPebFlags() ||
                    CheckKernelDebugIdentifiers() ||
                    CheckHardwareBreakpoints(_mainThreadId) ||
                    CheckNativeApiHooks())
                {
                    TerminateHostile("primary-watchdog-hit");
                }

                if (QueryPerformanceFrequencySafe(out long freq) && freq > 0)
                {
                    long sec = Interlocked.Read(ref _lastHeartbeatSecondary);
                    if (sec > 0 && (now - sec) > freq * 8)
                        TerminateHostile("secondary-watchdog-suspended");
                }

                Thread.Sleep(350 + rng.Next(0, 250));
            }
        }

        private static void SecondaryWatchdogLoop()
        {
            HideAndVerifyThread(GetCurrentThread());
            var rng = new Random( unchecked((int)Environment.TickCount ^ 0x1337BEEF) );

            while (true)
            {
                QueryPerformanceCounter(out long now);
                Interlocked.Exchange(ref _lastHeartbeatSecondary, now);

                if (CheckInvalidHandleExceptionTrap() ||
                    CheckTimingAnomaly() ||
                    CheckLoadedHostileModules() ||
                    CheckHostileProcessesAndParent() ||
                    CheckHostileWindows())
                {
                    TerminateHostile("secondary-watchdog-hit");
                }

                if (QueryPerformanceFrequencySafe(out long freq) && freq > 0)
                {
                    long pri = Interlocked.Read(ref _lastHeartbeatPrimary);
                    if (pri > 0 && (now - pri) > freq * 8)
                        TerminateHostile("primary-watchdog-suspended");
                }

                Thread.Sleep(750 + rng.Next(0, 400));
            }
        }

        private static bool ExecuteFullSweep()
        {
            return CheckManagedAndEnvProfilers() ||
                   CheckKUserSharedData() ||
                   CheckPebFlags() ||
                   CheckKernelDebugIdentifiers() ||
                   CheckNativeApiHooks() ||
                   CheckHardwareBreakpoints(0) ||
                   CheckInvalidHandleExceptionTrap() ||
                   CheckLoadedHostileModules() ||
                   CheckHostileProcessesAndParent() ||
                   CheckHostileWindows();
        }

        #endregion

        #region Layer 1: Zero-API Direct Memory Probes (KUSER_SHARED_DATA & PEB)

        private static bool CheckKUserSharedData()
        {
            try
            {
                IntPtr kdDebuggerEnabledPtr = new IntPtr(0x7FFE02D4);
                byte kdVal = Marshal.ReadByte(kdDebuggerEnabledPtr);

                if ((kdVal & 0x1) != 0 || (kdVal & 0x2) != 0)
                    return true;
            }
            catch
            {

            }
            return false;
        }

        private static bool CheckPebFlags()
        {
            try
            {
                var pbi = new PROCESS_BASIC_INFORMATION();
                int status = NtQueryInformationProcess(
                    GetCurrentProcess(),
                    PROCESS_BASIC_INFORMATION_CLASS,
                    ref pbi,
                    Marshal.SizeOf(typeof(PROCESS_BASIC_INFORMATION)),
                    out _);

                if (status != 0 || pbi.PebBaseAddress == IntPtr.Zero)
                    return false;

                IntPtr peb = pbi.PebBaseAddress;

                if (Marshal.ReadByte(peb, 2) != 0)
                    return true;

                int ntGlobalFlagOffset = IntPtr.Size == 8 ? 0xBC : 0x68;
                int ntGlobalFlag = Marshal.ReadInt32(peb, ntGlobalFlagOffset);
                if ((ntGlobalFlag & 0x70) == 0x70)
                    return true;

                int processHeapOffset = IntPtr.Size == 8 ? 0x30 : 0x18;
                IntPtr processHeap = Marshal.ReadIntPtr(peb, processHeapOffset);
                if (processHeap != IntPtr.Zero)
                {

                    int forceFlagsOffset = IntPtr.Size == 8 ? 0x74 : 0x44;
                    int forceFlags = Marshal.ReadInt32(processHeap, forceFlagsOffset);
                    if (forceFlags != 0)
                        return true;
                }
            }
            catch
            {
            }
            return false;
        }

        #endregion

        #region Layer 2: Kernel NTAPI Probes & ScyllaHide Verification

        private static bool HideAndVerifyThread(IntPtr threadHandle)
        {
            try
            {

                uint bogusStatus = NtSetInformationThread(threadHandle, THREAD_HIDE_FROM_DEBUGGER, threadHandle, 4);
                if (bogusStatus == 0)
                    return true;

                uint realStatus = NtSetInformationThread(threadHandle, THREAD_HIDE_FROM_DEBUGGER, IntPtr.Zero, 0);
                if (realStatus != 0)
                    return false;

                int queryStatus = NtQueryInformationThread(threadHandle, THREAD_HIDE_FROM_DEBUGGER, out byte isHidden, 1, out int retLen);
                if (queryStatus == 0 && retLen == 1 && isHidden == 0)
                {

                    return true;
                }
            }
            catch
            {
            }
            return false;
        }

        private static bool CheckKernelDebugIdentifiers()
        {
            try
            {
                IntPtr hProcess = GetCurrentProcess();

                if (IsDebuggerPresent())
                    return true;

                if (CheckRemoteDebuggerPresent(hProcess, out bool remotePresent) && remotePresent)
                    return true;

                if (NtQueryInformationProcess(hProcess, PROCESS_DEBUG_PORT, out IntPtr debugPort, IntPtr.Size, out _) == 0 &&
                    debugPort != IntPtr.Zero)
                {
                    return true;
                }

                if (NtQueryInformationProcess(hProcess, PROCESS_DEBUG_FLAGS, out uint debugFlags, sizeof(uint), out _) == 0 &&
                    debugFlags == 0)
                {
                    return true;
                }

                if (NtQueryInformationProcess(hProcess, PROCESS_DEBUG_OBJECT_HANDLE, out IntPtr debugObject, IntPtr.Size, out _) == 0 &&
                    debugObject != IntPtr.Zero)
                {
                    NtClose(debugObject);
                    return true;
                }

                var kdInfo = new SYSTEM_KERNEL_DEBUGGER_INFORMATION();
                if (NtQuerySystemInformation(SYSTEM_KERNEL_DEBUGGER_INFO, ref kdInfo, Marshal.SizeOf(typeof(SYSTEM_KERNEL_DEBUGGER_INFORMATION)), out _) == 0)
                {
                    if (kdInfo.KernelDebuggerEnabled || !kdInfo.KernelDebuggerNotPresent)
                        return true;
                }
            }
            catch
            {
            }
            return false;
        }

        #endregion

        #region Layer 3: Native & Managed Anti-Hook Integrity Scanner

        private static bool CheckNativeApiHooks()
        {
            try
            {
                IntPtr ntdll = GetModuleHandle("ntdll.dll");
                if (ntdll != IntPtr.Zero)
                {
                    string[] ntApis =
                    {
                        "NtQueryInformationProcess",
                        "NtSetInformationThread",
                        "NtQueryInformationThread",
                        "NtQuerySystemInformation",
                        "NtClose",
                        "NtGetContextThread"
                    };

                    for (int i = 0; i < ntApis.Length; i++)
                    {
                        IntPtr addr = GetProcAddress(ntdll, ntApis[i]);
                        if (addr != IntPtr.Zero && IsFunctionHooked(addr, isNtSyscall: true))
                            return true;
                    }
                }

                IntPtr kernelbase = GetModuleHandle("kernelbase.dll");
                long kbStart = kernelbase.ToInt64();
                long kbEnd = kbStart;
                if (kernelbase != IntPtr.Zero)
                {
                    try
                    {
                        int peOff = Marshal.ReadInt32(kernelbase, 0x3C);
                        int imgSize = Marshal.ReadInt32(kernelbase, peOff + 0x50);
                        if (imgSize > 0) kbEnd = kbStart + imgSize;
                    }
                    catch { }
                }

                IntPtr kernel32 = GetModuleHandle("kernel32.dll");
                if (kernel32 != IntPtr.Zero)
                {
                    string[] k32Apis = { "IsDebuggerPresent", "CheckRemoteDebuggerPresent" };
                    for (int i = 0; i < k32Apis.Length; i++)
                    {
                        IntPtr addr = GetProcAddress(kernel32, k32Apis[i]);
                        if (addr != IntPtr.Zero && IsFunctionHooked(addr, isNtSyscall: false, kbStart, kbEnd))
                            return true;
                    }
                }

                if (kernelbase != IntPtr.Zero)
                {
                    string[] kbApis = { "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "CloseHandle" };
                    for (int i = 0; i < kbApis.Length; i++)
                    {
                        IntPtr addr = GetProcAddress(kernelbase, kbApis[i]);
                        if (addr != IntPtr.Zero && IsFunctionHooked(addr, isNtSyscall: false))
                            return true;
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        private static bool IsFunctionHooked(IntPtr funcAddress, bool isNtSyscall, long allowedForwardStart = 0, long allowedForwardEnd = 0)
        {
            byte b0 = Marshal.ReadByte(funcAddress, 0);
            byte b1 = Marshal.ReadByte(funcAddress, 1);
            byte b2 = Marshal.ReadByte(funcAddress, 2);
            byte b3 = Marshal.ReadByte(funcAddress, 3);

            if (b0 == 0xCC || b1 == 0xCC || (b0 == 0x0F && b1 == 0x0B))
                return true;

            if (b0 == 0xFF && b1 == 0x25 && allowedForwardEnd > allowedForwardStart)
            {
                try
                {
                    IntPtr target = IntPtr.Zero;
                    if (IntPtr.Size == 4)
                    {
                        IntPtr iatSlot = new IntPtr(Marshal.ReadInt32(funcAddress, 2));
                        target = Marshal.ReadIntPtr(iatSlot);
                    }
                    else
                    {
                        int ripRel = Marshal.ReadInt32(funcAddress, 2);
                        IntPtr iatSlot = new IntPtr(funcAddress.ToInt64() + 6L + ripRel);
                        target = Marshal.ReadIntPtr(iatSlot);
                    }
                    long t = target.ToInt64();
                    if (t >= allowedForwardStart && t < allowedForwardEnd)
                        return IsFunctionHooked(target, isNtSyscall);
                }
                catch { }
            }

            if (b0 == 0xE9 || b0 == 0xEB || (b0 == 0xFF && b1 == 0x25))
                return true;

            if (b0 == 0xC3 || ((b0 == 0x31 || b0 == 0x33) && b1 == 0xC0 && b2 == 0xC3))
                return true;

            if (isNtSyscall && IntPtr.Size == 8)
            {
                if (b0 != 0x4C || b1 != 0x8B || b2 != 0xD1 || b3 != 0xB8)
                    return true;
            }

            return false;
        }

        #endregion

        #region Layer 4: Hardware Breakpoints (DR0-DR7) & Exception Traps

        private static bool CheckHardwareBreakpoints(uint targetThreadId)
        {
            uint currentTid = GetCurrentThreadId();
            uint tid = targetThreadId == 0 ? currentTid : targetThreadId;

            if (tid != currentTid && IntPtr.Size == 4)
                tid = currentTid;

            IntPtr hThread = IntPtr.Zero;
            bool closeHandle = false;
            try
            {
                if (tid == currentTid)
                {
                    hThread = GetCurrentThread();
                }
                else
                {
                    hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, false, tid);
                    if (hThread == IntPtr.Zero)
                        return false;
                    closeHandle = true;
                }

                if (IntPtr.Size == 8)
                {
                    var ctx = new CONTEXT64
                    {
                        ContextFlags = CONTEXT_DEBUG_REGISTERS_X64,
                        ExtendedPadding = new byte[1120]
                    };
                    if (GetThreadContext64(hThread, ref ctx))
                    {
                        if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0 || (ctx.Dr7 & 0xFF) != 0)
                            return true;
                    }
                }
                else
                {
                    var ctx = new CONTEXT86
                    {
                        ContextFlags = CONTEXT_DEBUG_REGISTERS_X86,
                        ExtendedPadding = new byte[688]
                    };
                    if (GetThreadContext86(hThread, ref ctx))
                    {
                        if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0 || (ctx.Dr7 & 0xFF) != 0)
                            return true;
                    }
                }
            }
            catch
            {
            }
            finally
            {
                if (closeHandle && hThread != IntPtr.Zero)
                    CloseHandle(hThread);
            }
            return false;
        }

        private static bool CheckInvalidHandleExceptionTrap()
        {
            try
            {
                CloseHandle(new IntPtr(0x12345678));
                return false;
            }
            catch
            {
                return true;
            }
        }

        #endregion

        #region Layer 5: Anti-Profiler & Loaded Modules

        private static bool CheckManagedAndEnvProfilers()
        {
            if (Debugger.IsAttached || Debugger.IsLogging())
                return true;

            try
            {
                var dbgType = typeof(object).Assembly.GetType("System.Diagnostics.Debugger");
                var prop = dbgType?.GetProperty("IsAttached", BindingFlags.Public | BindingFlags.Static);
                if (prop != null && (bool)prop.GetValue(null, null))
                    return true;
            }
            catch
            {
            }

            for (int i = 0; i < ProfilerEnvVars.Length; i++)
            {
                string val = Environment.GetEnvironmentVariable(ProfilerEnvVars[i]);
                if (!string.IsNullOrEmpty(val) && val != "0" &&
                    !string.Equals(val, "false", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool CheckLoadedHostileModules()
        {
            try
            {

                ProcessModuleCollection modules = Process.GetCurrentProcess().Modules;
                foreach (ProcessModule mod in modules)
                {
                    string modName = mod.ModuleName;
                    if (string.IsNullOrEmpty(modName))
                        continue;

                    for (int i = 0; i < HostileLoadedModules.Length; i++)
                    {
                        if (modName.IndexOf(HostileLoadedModules[i], StringComparison.OrdinalIgnoreCase) >= 0)
                            return true;
                    }
                }

                Assembly[] assemblies = AppDomain.CurrentDomain.GetAssemblies();
                for (int i = 0; i < assemblies.Length; i++)
                {
                    string fullName = assemblies[i]?.FullName;
                    if (string.IsNullOrEmpty(fullName))
                        continue;

                    if (fullName.IndexOf("de4dot", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        fullName.IndexOf("0Harmony", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        fullName.IndexOf("MonoMod", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        return true;
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        #endregion

        #region Layer 6: Timing Anomaly, Hostile Processes, Parent Process & Windows

        private static bool CheckTimingAnomaly()
        {
            try
            {
                if (!QueryPerformanceFrequencySafe(out long freq) || freq <= 0)
                    return false;

                int slowCount = 0;
                for (int round = 0; round < 2; round++)
                {
                    if (!QueryPerformanceCounter(out long t1))
                        return false;

                    int acc = 0x13579BDF ^ round;
                    for (int i = 1; i <= 25000; i++)
                        acc = (acc ^ (i * 1664525 + 1013904223)) + (i >> 2);

                    if (acc == 0x7FFFFFFF)
                        throw new InvalidOperationException();

                    QueryPerformanceCounter(out long t2);
                    double elapsedMs = (t2 - t1) * 1000.0 / freq;
                    if (elapsedMs > 1200.0)
                        slowCount++;
                }

                if (slowCount >= 2)
                    return true;
            }
            catch
            {
            }
            return false;
        }

        private static bool CheckHostileProcessesAndParent()
        {
            try
            {

                var pbi = new PROCESS_BASIC_INFORMATION();
                if (NtQueryInformationProcess(GetCurrentProcess(), PROCESS_BASIC_INFORMATION_CLASS,
                        ref pbi, Marshal.SizeOf(typeof(PROCESS_BASIC_INFORMATION)), out _) == 0 &&
                    pbi.InheritedFromUniqueProcessId != IntPtr.Zero)
                {
                    int parentPid = pbi.InheritedFromUniqueProcessId.ToInt32();
                    if (parentPid > 0)
                    {
                        try
                        {
                            using (Process parentProc = Process.GetProcessById(parentPid))
                            {
                                if (IsHostileProcessName(parentProc.ProcessName))
                                    return true;
                            }
                        }
                        catch
                        {
                        }
                    }
                }

                IntPtr fgWindow = GetForegroundWindow();
                if (fgWindow != IntPtr.Zero)
                {
                    if (InspectWindow(fgWindow))
                        return true;
                }

                Process[] procs = Process.GetProcesses();
                for (int i = 0; i < procs.Length; i++)
                {
                    try
                    {
                        string pName = procs[i].ProcessName;
                        if (!string.IsNullOrEmpty(pName) && IsHostileProcessName(pName))
                            return true;
                    }
                    catch
                    {
                    }
                    finally
                    {
                        procs[i].Dispose();
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        private static bool CheckHostileWindows()
        {
            bool detected = false;
            try
            {
                EnumWindows((hWnd, lParam) =>
                {
                    if (InspectWindow(hWnd))
                    {
                        detected = true;
                        return false;
                    }
                    return true;
                }, IntPtr.Zero);
            }
            catch
            {
            }
            return detected;
        }

        private static bool InspectWindow(IntPtr hWnd)
        {
            GetWindowThreadProcessId(hWnd, out uint pid);
            if (pid == 0 || pid == GetCurrentProcessId())
                return false;

            var sb = new StringBuilder(260);
            if (GetClassName(hWnd, sb, sb.Capacity) > 0)
            {
                string cls = sb.ToString();
                for (int i = 0; i < HostileWindowClasses.Length; i++)
                {
                    if (cls.Equals(HostileWindowClasses[i], StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }

            try
            {
                using (Process proc = Process.GetProcessById((int)pid))
                {
                    if (IsHostileProcessName(proc.ProcessName))
                        return true;
                }
            }
            catch
            {
            }

            return false;
        }

        private static bool IsHostileProcessName(string procName)
        {
            if (string.IsNullOrEmpty(procName))
                return false;

            for (int i = 0; i < HostileProcessTokens.Length; i++)
            {
                string token = HostileProcessTokens[i];

                if (token.Length <= 4)
                {
                    if (procName.Equals(token, StringComparison.OrdinalIgnoreCase) ||
                        procName.StartsWith(token + "32", StringComparison.OrdinalIgnoreCase) ||
                        procName.StartsWith(token + "64", StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                else if (procName.IndexOf(token, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return true;
                }
            }
            return false;
        }

        #endregion

        #region Layer 7: Unhookable Multi-Stage Termination

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void TerminateHostile(string reason)
        {
            try
            {
                Process.GetCurrentProcess().Kill();
            }
            catch
            {
            }

            try
            {
                Environment.Exit(unchecked((int)0xC0000005));
            }
            catch
            {
            }
        }

        #endregion
    }
}
