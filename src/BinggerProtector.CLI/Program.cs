using System;
using System.IO;
using BinggerProtector.Core.Pipeline;

namespace BinggerProtector.CLI
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            if (args.Length == 0 || Array.Exists(args, a => a == "-h" || a == "--help"))
            {
                PrintUsage();
                return 0;
            }

            string inputPath = null;
            string outputPath = null;
            var preset = ProtectionPreset.Balanced;
            bool inspectOnly = false;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if ((arg == "-i" || arg == "--in") && i + 1 < args.Length)
                    inputPath = args[++i];
                else if ((arg == "-o" || arg == "--out") && i + 1 < args.Length)
                    outputPath = args[++i];
                else if (arg == "--inspect" && i + 1 < args.Length)
                {
                    inputPath = args[++i];
                    inspectOnly = true;
                }
                else if (arg == "--preset" && i + 1 < args.Length)
                {
                    string p = args[++i].ToLowerInvariant();
                    if (p == "standard") preset = ProtectionPreset.Standard;
                    else if (p == "maximum" || p == "max") preset = ProtectionPreset.Maximum;
                    else preset = ProtectionPreset.Balanced;
                }
                else if (inputPath == null && File.Exists(arg))
                {
                    inputPath = arg;
                }
            }

            if (string.IsNullOrWhiteSpace(inputPath))
            {
                Console.Error.WriteLine("[BinggerProtector] Error: No input assembly specified.");
                return 1;
            }

            AssemblySummary summary = ProtectionPipeline.Inspect(inputPath);
            if (!summary.IsValid)
            {
                Console.Error.WriteLine($"[BinggerProtector] Invalid .NET assembly: {summary.Error}");
                return 1;
            }

            Console.WriteLine($"[BinggerProtector | BOZO]");
            Console.WriteLine($"  Target   : {summary.FileName} ({summary.FileSizeBytes:N0} bytes)");
            Console.WriteLine($"  Runtime  : {summary.RuntimeVersion} ({summary.Architecture})");
            Console.WriteLine($"  Metadata : {summary.TypeCount} types, {summary.MethodCount} methods");

            if (inspectOnly)
                return 0;

            if (string.IsNullOrWhiteSpace(outputPath))
                outputPath = ProtectionPipeline.DefaultOutputPath(inputPath);

            ProtectionProfile profile = ProtectionProfile.FromPreset(preset);
            var progress = new Progress<ProtectionEvent>(ev =>
            {
                Console.WriteLine($"  [{ev.Percent,3}%] {ev.Stage,-12} {ev.Message}");
            });

            ProtectionResult res = ProtectionPipeline.Run(inputPath, outputPath, profile, progress);
            if (!res.Success)
            {
                Console.Error.WriteLine($"[BinggerProtector] Failed: {res.Error}");
                return 1;
            }

            Console.WriteLine($"  Output   : {res.OutputPath} ({res.OutputBytes:N0} bytes)");
            return 0;
        }

        private static void PrintUsage()
        {
            Console.WriteLine("BinggerProtector CLI v1.0.0 - Copyright (c) 2026 BOZO (Apache-2.0)");
            Console.WriteLine("Usage:");
            Console.WriteLine("  BinggerProtector.CLI --inspect <assembly.exe|dll>");
            Console.WriteLine("  BinggerProtector.CLI --in <input> [--out <output>] [--preset standard|balanced|maximum]");
        }
    }
}
