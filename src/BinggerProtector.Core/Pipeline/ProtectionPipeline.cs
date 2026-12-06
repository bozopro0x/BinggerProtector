using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using BinggerProtector.Core.Protections.AntiDebug;
using BinggerProtector.Core.Protections.AntiDump;
using BinggerProtector.Core.Protections.AntiTamper;
using BinggerProtector.Core.Common;
using BinggerProtector.Core.Protections.ControlFlow;
using BinggerProtector.Core.Protections.ReferenceProxy;
using BinggerProtector.Core.Protections.Renaming;
using BinggerProtector.Core.Protections.StringEncryption;
using dnlib.DotNet;
using dnlib.DotNet.Writer;

namespace BinggerProtector.Core.Pipeline
{
    public enum ProtectionPreset
    {
        Standard,
        Balanced,
        Maximum,
        Custom
    }

    public sealed class ProtectionProfile
    {
        public bool EnableAntiDebug { get; set; } = true;
        public bool EnableAntiDump { get; set; } = true;
        public bool EnableAntiTamper { get; set; } = true;
        public bool EnableAntiTamperJit { get; set; } = false;
        public bool EnableControlFlow { get; set; } = true;
        public bool EnableStringEncryption { get; set; } = true;
        public bool EnableReferenceProxy { get; set; } = true;
        public bool EnableRenaming { get; set; } = true;

        public static ProtectionProfile FromPreset(ProtectionPreset preset)
        {
            switch (preset)
            {
                case ProtectionPreset.Standard:
                    return new ProtectionProfile
                    {
                        EnableAntiDebug = false,
                        EnableAntiDump = false,
                        EnableAntiTamper = false,
                        EnableAntiTamperJit = false,
                        EnableControlFlow = true,
                        EnableStringEncryption = true,
                        EnableReferenceProxy = false,
                        EnableRenaming = true
                    };
                case ProtectionPreset.Maximum:
                    return new ProtectionProfile
                    {
                        EnableAntiDebug = true,
                        EnableAntiDump = true,
                        EnableAntiTamper = true,
                        EnableAntiTamperJit = false,
                        EnableControlFlow = true,
                        EnableStringEncryption = true,
                        EnableReferenceProxy = true,
                        EnableRenaming = true
                    };
                default:
                    return new ProtectionProfile
                    {
                        EnableAntiDebug = true,
                        EnableAntiDump = false,
                        EnableAntiTamper = true,
                        EnableAntiTamperJit = false,
                        EnableControlFlow = true,
                        EnableStringEncryption = true,
                        EnableReferenceProxy = true,
                        EnableRenaming = true
                    };
            }
        }
    }

    public sealed class AssemblySummary
    {
        public bool IsValid { get; set; }
        public string FilePath { get; set; } = string.Empty;
        public string FileName { get; set; } = string.Empty;
        public long FileSizeBytes { get; set; }
        public string RuntimeVersion { get; set; } = string.Empty;
        public string Architecture { get; set; } = string.Empty;
        public int TypeCount { get; set; }
        public int MethodCount { get; set; }
        public string Error { get; set; } = string.Empty;
    }

    public sealed class ProtectionEvent
    {
        public int Percent { get; set; }
        public string Stage { get; set; } = string.Empty;
        public string Message { get; set; } = string.Empty;
    }

    public sealed class ProtectionResult
    {
        public bool Success { get; set; }
        public string OutputPath { get; set; } = string.Empty;
        public long InputBytes { get; set; }
        public long OutputBytes { get; set; }
        public TimeSpan Elapsed { get; set; }
        public int PassesApplied { get; set; }
        public string Error { get; set; } = string.Empty;
    }

    public static class ProtectionPipeline
    {
        public static AssemblySummary Inspect(string path)
        {
            var summary = new AssemblySummary { FilePath = path ?? string.Empty };
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                summary.Error = "File does not exist.";
                return summary;
            }

            try
            {
                var fi = new FileInfo(path);
                summary.FileName = fi.Name;
                summary.FileSizeBytes = fi.Length;

                using (ModuleDefMD mod = ModuleDefMD.Load(path))
                {
                    summary.IsValid = true;
                    summary.RuntimeVersion = mod.RuntimeVersion ?? "Unknown";
                    summary.Architecture = mod.Machine == dnlib.PE.Machine.AMD64 ? "x64" : (mod.Is32BitRequired ? "x86" : "AnyCPU");
                    summary.TypeCount = mod.Types.Count;
                    summary.MethodCount = mod.Types.Sum(t => t.Methods.Count);
                }
            }
            catch (Exception ex)
            {
                summary.Error = ex.Message;
            }
            return summary;
        }

        public static string DefaultOutputPath(string inputPath)
        {
            if (string.IsNullOrWhiteSpace(inputPath)) return string.Empty;
            string dir = Path.GetDirectoryName(inputPath) ?? string.Empty;
            string name = Path.GetFileNameWithoutExtension(inputPath);
            string ext = Path.GetExtension(inputPath);
            return Path.Combine(dir, name + "_protected" + ext);
        }

        public static ProtectionResult Run(
            string inputPath,
            string outputPath,
            ProtectionProfile profile,
            IProgress<ProtectionEvent> progress = null)
        {
            var sw = Stopwatch.StartNew();
            var result = new ProtectionResult { OutputPath = outputPath };

            if (string.IsNullOrWhiteSpace(inputPath) || !File.Exists(inputPath))
            {
                result.Error = "Input assembly not found.";
                return result;
            }

            if (string.IsNullOrWhiteSpace(outputPath))
                outputPath = DefaultOutputPath(inputPath);

            result.OutputPath = outputPath;
            result.InputBytes = new FileInfo(inputPath).Length;

            try
            {
                progress?.Report(new ProtectionEvent { Percent = 5, Stage = "Load", Message = "Loading .NET module metadata..." });
                using (ModuleDefMD module = ModuleDefMD.Load(inputPath))
                {
                    int passes = 0;

                    if (profile.EnableRenaming)
                    {
                        progress?.Report(new ProtectionEvent { Percent = 18, Stage = "Renaming", Message = "Renaming types, methods, fields, and properties..." });
                        RenamingPass.Execute(module, new RenamingOptions());
                        passes++;
                    }

                    if (profile.EnableStringEncryption)
                    {
                        progress?.Report(new ProtectionEvent { Percent = 32, Stage = "Strings", Message = "Encrypting string literals with ChaCha20-Poly1305..." });
                        StringEncryptionPass.Execute(module, new StringEncryptionOptions());
                        passes++;
                    }

                    if (profile.EnableReferenceProxy)
                    {
                        progress?.Report(new ProtectionEvent { Percent = 46, Stage = "RefProxy", Message = "Generating call-site proxy stubs..." });
                        ReferenceProxyPass.Execute(module, new ReferenceProxyOptions());
                        passes++;
                    }

                    if (profile.EnableControlFlow)
                    {
                        progress?.Report(new ProtectionEvent { Percent = 60, Stage = "ControlFlow", Message = "Flattening control flow and injecting MBA predicates..." });
                        ControlFlowPass.Execute(module, new ControlFlowOptions());
                        passes++;
                    }

                    if (profile.EnableAntiDebug)
                    {
                        progress?.Report(new ProtectionEvent { Percent = 72, Stage = "AntiDebug", Message = "Injecting debugger detection probes..." });
                        AntiDebugPass.Execute(module, new AntiDebugOptions());
                        passes++;
                    }

                    if (profile.EnableAntiDump)
                    {
                        progress?.Report(new ProtectionEvent { Percent = 82, Stage = "AntiDump", Message = "Injecting PE header sanitization guard..." });
                        AntiDumpPass.Execute(module, new AntiDumpOptions());
                        passes++;
                    }

                    if (profile.EnableAntiTamper)
                    {
                        progress?.Report(new ProtectionEvent { Percent = 90, Stage = "AntiTamper", Message = "Encrypting method bodies and sealing integrity..." });
                        AntiTamperPass.Execute(module, new AntiTamperOptions());
                        passes++;
                    }

                    progress?.Report(new ProtectionEvent { Percent = 95, Stage = "Write", Message = "Writing protected PE assembly..." });
                    IlInjector.NormalizeModuleRefs(module);
                    string outDir = Path.GetDirectoryName(outputPath);
                    if (!string.IsNullOrEmpty(outDir))
                        Directory.CreateDirectory(outDir);

                    var writerOpts = new ModuleWriterOptions(module)
                    {
                        Logger = DummyLogger.NoThrowInstance
                    };
                    writerOpts.MetadataOptions.Flags |= MetadataFlags.PreserveAllMethodRids;
                    module.Write(outputPath, writerOpts);

                    if (profile.EnableAntiTamper)
                        AntiTamperPass.SignFile(outputPath);

                    result.PassesApplied = passes;
                    result.OutputBytes = new FileInfo(outputPath).Length;
                    result.Success = true;
                }
            }
            catch (Exception ex)
            {
                result.Error = ex.Message;
            }
            finally
            {
                sw.Stop();
                result.Elapsed = sw.Elapsed;
                progress?.Report(new ProtectionEvent
                {
                    Percent = 100,
                    Stage = result.Success ? "Done" : "Failed",
                    Message = result.Success
                        ? $"Completed {result.PassesApplied} passes in {result.Elapsed.TotalMilliseconds:F0} ms."
                        : $"Failed: {result.Error}"
                });
            }

            return result;
        }
    }
}
