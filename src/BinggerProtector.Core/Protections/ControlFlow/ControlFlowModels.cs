using System;
using System.Collections.Generic;
using System.Text;
using BinggerProtector.Core.Common;

namespace BinggerProtector.Core.Protections.ControlFlow
{
    public enum ControlFlowProfile
    {
        Basic = 0,
        Balanced = 1,
        High = 2,
        Maximum = 3,
        Custom = 4
    }

    public enum DispatcherTopology
    {
        None = 0,
        ModSwitch = 1,
        AffineXorSwitch = 2,
        BitMixedBinaryTree = 3,
        HybridSplitSwitch = 4
    }

    public enum MethodSkipReason
    {
        None = 0,
        ExcludedByToken = 1,
        NoBodyOrEmpty = 2,
        BelowMinInstructions = 3,
        AboveMaxInstructions = 4,
        ExceptionHandlerDisabled = 5,
        ExceptionHandlerUnsupported = 6,
        ConstructorOrGenericSkipped = 7,
        AsyncOrIteratorSkipped = 8,
        NoSplitBlocksAvailable = 9,
        ExpansionBudgetExceeded = 10,
        VerificationFailedRollback = 11,
        TransformErrorRollback = 12,
        RandomlySkippedByIntensity = 13,
        UninitializedLocalsUnsafe = 14
    }

    public enum MethodTransformStatus
    {
        Transformed = 0,
        Skipped = 1,
        Reverted = 2,
        Failed = 3
    }

    public sealed class ControlFlowOptions
    {
        public double Intensity { get; set; } = 0.75;
        public bool EnableMbaTransitions { get; set; } = true;
        public bool EnableOpaquePredicates { get; set; } = true;
        public bool EnableDecoyBlocks { get; set; } = true;
        public bool EnablePrologueConfusion { get; set; } = true;
        public bool TransformExceptionHandlerMethods { get; set; } = false;
        public int MaxMethodInstructions { get; set; } = 1500;
        public bool AddDecoyAttributes { get; set; } = true;
        public HashSet<uint> ExcludedMethodTokens { get; set; }
        public HashSet<dnlib.DotNet.MethodDef> ExcludedMethods { get; set; }
        public bool OnlyStealthRuntimes { get; set; }

        public ControlFlowProfile Profile { get; set; } = ControlFlowProfile.Custom;
        public int? DeterministicSeed { get; set; }
        public double MaxInstructionExpansionFactor { get; set; } = 18.0;
        public int MaxPostTransformInstructions { get; set; } = 8000;
        public int MbaTreeDepth { get; set; } = 1;
        public bool EnableDispatcherDiversity { get; set; } = true;
        public bool EnableRuntimeSalt { get; set; } = true;
        public bool EnforceStrictVerifier { get; set; } = true;
        public int MinSplitInstructions { get; set; } = 4;
        public bool ProtectConstructors { get; set; } = true;
        public bool ProtectGenericMethods { get; set; } = true;
        public bool ProtectAsyncAndIteratorStateMachines { get; set; } = true;
        public bool EnableBranchlessConditionals { get; set; } = true;
        public bool EnableStateIntegrityGuard { get; set; } = true;
        public bool EnableOutOfLineMixers { get; set; } = true;

        public static ControlFlowOptions FromProfile(ControlFlowProfile profile)
        {
            return new ControlFlowOptions { Profile = profile };
        }
    }

    public sealed class EffectiveControlFlowSettings
    {
        public ControlFlowProfile EffectiveProfile { get; private set; }
        public double Intensity { get; private set; }
        public bool EnableMbaTransitions { get; private set; }
        public bool EnableOpaquePredicates { get; private set; }
        public bool EnableDecoyBlocks { get; private set; }
        public bool EnablePrologueConfusion { get; private set; }
        public bool TransformExceptionHandlerMethods { get; private set; }
        public int MaxMethodInstructions { get; private set; }
        public bool AddDecoyAttributes { get; private set; }
        public HashSet<uint> ExcludedMethodTokens { get; private set; }
        public HashSet<dnlib.DotNet.MethodDef> ExcludedMethods { get; private set; }
        public bool OnlyStealthRuntimes { get; private set; }
        public int? DeterministicSeed { get; private set; }
        public double MaxInstructionExpansionFactor { get; private set; }
        public int MaxPostTransformInstructions { get; private set; }
        public int MbaTreeDepth { get; private set; }
        public int MbaTermsPerConstant { get; private set; }
        public bool EnableDispatcherDiversity { get; private set; }
        public bool EnableRuntimeSalt { get; private set; }
        public bool EnforceStrictVerifier { get; private set; }
        public int MinSplitInstructions { get; private set; }
        public int MaxStraightLineBlockInstructions { get; private set; }
        public bool ProtectConstructors { get; private set; }
        public bool ProtectGenericMethods { get; private set; }
        public bool ProtectAsyncAndIteratorStateMachines { get; private set; }
        public bool EnableBranchlessConditionals { get; private set; }
        public bool EnableStateIntegrityGuard { get; private set; }
        public bool EnableOutOfLineMixers { get; private set; }

        public static EffectiveControlFlowSettings Resolve(ControlFlowOptions options)
        {
            if (options == null)
                options = new ControlFlowOptions();

            var s = new EffectiveControlFlowSettings
            {
                EffectiveProfile = options.Profile,
                AddDecoyAttributes = options.AddDecoyAttributes,
                ExcludedMethodTokens = options.ExcludedMethodTokens ?? new HashSet<uint>(),
                ExcludedMethods = options.ExcludedMethods,
                OnlyStealthRuntimes = options.OnlyStealthRuntimes,
                DeterministicSeed = options.DeterministicSeed,
                EnableRuntimeSalt = options.EnableRuntimeSalt,
                EnforceStrictVerifier = options.EnforceStrictVerifier,
                ProtectConstructors = options.ProtectConstructors,
                ProtectGenericMethods = options.ProtectGenericMethods,
                ProtectAsyncAndIteratorStateMachines = options.ProtectAsyncAndIteratorStateMachines
            };

            double clampedIntensity = Math.Max(0.0, Math.Min(1.0, options.Intensity));

            switch (options.Profile)
            {
                case ControlFlowProfile.Basic:
                    s.Intensity = clampedIntensity < 0.01 ? 0.0 : Math.Min(clampedIntensity, 0.50);
                    s.EnableMbaTransitions = false;
                    s.EnableOpaquePredicates = true;
                    s.EnableDecoyBlocks = false;
                    s.EnablePrologueConfusion = false;
                    s.TransformExceptionHandlerMethods = options.TransformExceptionHandlerMethods;
                    s.MaxMethodInstructions = Math.Min(options.MaxMethodInstructions, 800);
                    s.MaxInstructionExpansionFactor = Math.Min(options.MaxInstructionExpansionFactor, 6.0);
                    s.MaxPostTransformInstructions = Math.Min(options.MaxPostTransformInstructions, 3500);
                    s.MbaTreeDepth = 1;
                    s.MbaTermsPerConstant = 2;
                    s.EnableDispatcherDiversity = options.EnableDispatcherDiversity;
                    s.MinSplitInstructions = Math.Max(4, options.MinSplitInstructions);
                    s.MaxStraightLineBlockInstructions = 0;
                    s.EnableBranchlessConditionals = false;
                    s.EnableStateIntegrityGuard = false;
                    s.EnableOutOfLineMixers = false;
                    break;

                case ControlFlowProfile.Balanced:
                    s.Intensity = clampedIntensity;
                    s.EnableMbaTransitions = true;
                    s.EnableOpaquePredicates = true;
                    s.EnableDecoyBlocks = true;
                    s.EnablePrologueConfusion = true;
                    s.TransformExceptionHandlerMethods = options.TransformExceptionHandlerMethods;
                    s.MaxMethodInstructions = options.MaxMethodInstructions;
                    s.MaxInstructionExpansionFactor = Math.Max(4.0, Math.Min(options.MaxInstructionExpansionFactor, 18.0));
                    s.MaxPostTransformInstructions = options.MaxPostTransformInstructions;
                    s.MbaTreeDepth = 1;
                    s.MbaTermsPerConstant = 2;
                    s.EnableDispatcherDiversity = true;
                    s.MinSplitInstructions = Math.Max(3, options.MinSplitInstructions);
                    s.MaxStraightLineBlockInstructions = 16;
                    s.EnableBranchlessConditionals = true;
                    s.EnableStateIntegrityGuard = false;
                    s.EnableOutOfLineMixers = false;
                    break;

                case ControlFlowProfile.High:
                    s.Intensity = Math.Max(clampedIntensity, 0.85);
                    s.EnableMbaTransitions = true;
                    s.EnableOpaquePredicates = true;
                    s.EnableDecoyBlocks = true;
                    s.EnablePrologueConfusion = true;
                    s.TransformExceptionHandlerMethods = true;
                    s.MaxMethodInstructions = Math.Max(options.MaxMethodInstructions, 2000);
                    s.MaxInstructionExpansionFactor = Math.Max(options.MaxInstructionExpansionFactor, 18.0);
                    s.MaxPostTransformInstructions = Math.Max(options.MaxPostTransformInstructions, 12000);
                    s.MbaTreeDepth = 2;
                    s.MbaTermsPerConstant = 4;
                    s.EnableDispatcherDiversity = true;
                    s.MinSplitInstructions = 2;
                    s.MaxStraightLineBlockInstructions = 8;
                    s.EnableBranchlessConditionals = true;
                    s.EnableStateIntegrityGuard = true;
                    s.EnableOutOfLineMixers = options.EnableRuntimeSalt;
                    break;

                case ControlFlowProfile.Maximum:
                    s.Intensity = 1.0;
                    s.EnableMbaTransitions = true;
                    s.EnableOpaquePredicates = true;
                    s.EnableDecoyBlocks = true;
                    s.EnablePrologueConfusion = true;
                    s.TransformExceptionHandlerMethods = true;
                    s.MaxMethodInstructions = Math.Max(options.MaxMethodInstructions, 3000);
                    s.MaxInstructionExpansionFactor = Math.Max(options.MaxInstructionExpansionFactor, 24.0);
                    s.MaxPostTransformInstructions = Math.Max(options.MaxPostTransformInstructions, 16000);
                    s.MbaTreeDepth = 3;
                    s.MbaTermsPerConstant = 5;
                    s.EnableDispatcherDiversity = true;
                    s.MinSplitInstructions = 2;
                    s.MaxStraightLineBlockInstructions = 6;
                    s.EnableBranchlessConditionals = true;
                    s.EnableStateIntegrityGuard = true;
                    s.EnableOutOfLineMixers = options.EnableRuntimeSalt;
                    break;

                case ControlFlowProfile.Custom:
                default:
                    s.EffectiveProfile = ControlFlowProfile.Custom;
                    s.Intensity = clampedIntensity;
                    s.EnableMbaTransitions = options.EnableMbaTransitions;
                    s.EnableOpaquePredicates = options.EnableOpaquePredicates;
                    s.EnableDecoyBlocks = options.EnableDecoyBlocks;
                    s.EnablePrologueConfusion = options.EnablePrologueConfusion;
                    s.TransformExceptionHandlerMethods = options.TransformExceptionHandlerMethods;
                    s.MaxMethodInstructions = Math.Max(1, options.MaxMethodInstructions);
                    s.MaxInstructionExpansionFactor = Math.Max(2.0, options.MaxInstructionExpansionFactor);
                    s.MaxPostTransformInstructions = Math.Max(64, options.MaxPostTransformInstructions);
                    s.MbaTreeDepth = Math.Max(1, Math.Min(3, options.MbaTreeDepth));
                    s.MbaTermsPerConstant = s.MbaTreeDepth >= 3 ? 5 : (s.MbaTreeDepth == 2 ? 3 : 1);
                    s.EnableDispatcherDiversity = options.EnableDispatcherDiversity;
                    s.MinSplitInstructions = Math.Max(2, options.MinSplitInstructions);
                    s.MaxStraightLineBlockInstructions = 16;
                    s.EnableBranchlessConditionals = options.EnableBranchlessConditionals;
                    s.EnableStateIntegrityGuard = options.EnableStateIntegrityGuard;
                    s.EnableOutOfLineMixers = options.EnableOutOfLineMixers && options.EnableRuntimeSalt;
                    break;
            }

            return s;
        }
    }

    public sealed class BlockFeatureSummary
    {
        public int InstructionCount { get; set; }
        public int BasicBlockCount { get; set; }
        public int SplitBlockCount { get; set; }
        public int ConditionalBranchCount { get; set; }
        public int UnconditionalBranchCount { get; set; }
        public int SwitchCount { get; set; }
        public int LoopBackEdgeCount { get; set; }
        public int ExceptionHandlerCount { get; set; }
        public int MaxEhNestingDepth { get; set; }
        public int OriginalMaxStack { get; set; }
        public int LocalCount { get; set; }
    }

    public sealed class MethodTransformRecord
    {
        public uint MethodToken { get; set; }
        public string FullName { get; set; }
        public MethodTransformStatus Status { get; set; }
        public MethodSkipReason SkipReason { get; set; }
        public string Detail { get; set; }
        public int OriginalInstructionCount { get; set; }
        public int TransformedInstructionCount { get; set; }
        public double ExpansionFactor => OriginalInstructionCount > 0
            ? (double)TransformedInstructionCount / OriginalInstructionCount
            : 1.0;
        public int BasicBlockCount { get; set; }
        public int LoopBackEdgeCount { get; set; }
        public int SwitchCount { get; set; }
        public int ExceptionHandlerCount { get; set; }
        public DispatcherTopology SelectedTopology { get; set; }
        public bool RollbackTriggered { get; set; }
        public bool VerifierPassed { get; set; }
    }

    public sealed class TransformationMetrics
    {
        private readonly List<MethodTransformRecord> _records = new List<MethodTransformRecord>();
        private readonly Dictionary<MethodSkipReason, int> _skipCounts = new Dictionary<MethodSkipReason, int>();
        private readonly Dictionary<DispatcherTopology, int> _topologyCounts = new Dictionary<DispatcherTopology, int>();

        public int TotalMethods { get; private set; }
        public int TransformedMethods { get; private set; }
        public int SkippedMethods { get; private set; }
        public int RevertedMethods { get; private set; }
        public int FailedMethods { get; private set; }
        public double CoveragePercent => TotalMethods == 0 ? 0.0 : (TransformedMethods * 100.0) / TotalMethods;
        public IReadOnlyList<MethodTransformRecord> Records => _records;
        public IReadOnlyDictionary<MethodSkipReason, int> SkipReasonCounts => _skipCounts;
        public IReadOnlyDictionary<DispatcherTopology, int> TopologyCounts => _topologyCounts;

        public void AddRecord(MethodTransformRecord record)
        {
            if (record == null)
                return;

            _records.Add(record);
            TotalMethods++;

            switch (record.Status)
            {
                case MethodTransformStatus.Transformed:
                    TransformedMethods++;
                    Increment(_topologyCounts, record.SelectedTopology);
                    break;
                case MethodTransformStatus.Skipped:
                    SkippedMethods++;
                    Increment(_skipCounts, record.SkipReason);
                    break;
                case MethodTransformStatus.Reverted:
                    RevertedMethods++;
                    Increment(_skipCounts, record.SkipReason);
                    break;
                case MethodTransformStatus.Failed:
                    FailedMethods++;
                    Increment(_skipCounts, record.SkipReason);
                    break;
            }
        }

        private static void Increment<TKey>(Dictionary<TKey, int> map, TKey key)
        {
            if (map.TryGetValue(key, out int existing))
                map[key] = existing + 1;
            else
                map[key] = 1;
        }

        public string FormatSummary()
        {
            var sb = new StringBuilder();
            sb.AppendFormat("Total={0}, Transformed={1} ({2:F1}%), Skipped={3}, Reverted={4}, Failed={5}",
                TotalMethods, TransformedMethods, CoveragePercent, SkippedMethods, RevertedMethods, FailedMethods);
            if (_topologyCounts.Count > 0)
            {
                sb.Append(" | Topologies=[");
                bool first = true;
                foreach (var kv in _topologyCounts)
                {
                    if (!first) sb.Append(", ");
                    sb.AppendFormat("{0}:{1}", kv.Key, kv.Value);
                    first = false;
                }
                sb.Append(']');
            }
            if (_skipCounts.Count > 0)
            {
                sb.Append(" | Skips=[");
                bool first = true;
                foreach (var kv in _skipCounts)
                {
                    if (!first) sb.Append(", ");
                    sb.AppendFormat("{0}:{1}", kv.Key, kv.Value);
                    first = false;
                }
                sb.Append(']');
            }
            return sb.ToString();
        }
    }

    public sealed class ControlFlowExecutionReport
    {
        public ControlFlowProfile EffectiveProfile { get; set; }
        public int? DeterministicSeed { get; set; }
        public bool RuntimeSaltInjected { get; set; }
        public long ElapsedMilliseconds { get; set; }
        public TransformationMetrics Metrics { get; set; }
    }

    public sealed class ControlFlowRng : Random
    {
        private readonly bool _deterministic;
        private readonly SecureRng _csprng;
        private ulong _state;

        public ControlFlowRng(int? deterministicSeed)
            : base(0)
        {
            if (deterministicSeed.HasValue)
            {
                _deterministic = true;
                ulong s = unchecked((ulong)(long)deterministicSeed.Value);
                _state = s ^ 0x9E3779B97F4A7C15UL;
                if (_state == 0)
                    _state = 0xD1B54A32D192ED03UL;
            }
            else
            {
                _deterministic = false;
                _csprng = new SecureRng();
            }
        }

        private ulong NextUInt64Deterministic()
        {
            _state += 0x9E3779B97F4A7C15UL;
            ulong z = _state;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
            return z ^ (z >> 31);
        }

        public uint NextUInt32()
        {
            if (_deterministic)
                return (uint)(NextUInt64Deterministic() >> 32);

            byte[] b = new byte[4];
            _csprng.NextBytes(b);
            return (uint)(b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24));
        }

        public uint NextOddUInt32()
        {
            return NextUInt32() | 1u;
        }

        public uint NextEvenUInt32()
        {
            return NextUInt32() & ~1u;
        }

        public uint NextNonZeroEvenUInt32()
        {
            uint v = NextEvenUInt32();
            return v == 0u ? 2u : v;
        }

        public override int Next()
        {
            return (int)(NextUInt32() & 0x7FFFFFFFu);
        }

        public override int Next(int maxValue)
        {
            if (maxValue < 0)
                throw new ArgumentOutOfRangeException(nameof(maxValue));
            if (maxValue <= 1)
                return 0;

            uint range = (uint)maxValue;
            uint limit = uint.MaxValue - (uint.MaxValue % range);
            uint v;
            do
            {
                v = NextUInt32();
            } while (v >= limit);
            return (int)(v % range);
        }

        public override int Next(int minValue, int maxValue)
        {
            if (minValue > maxValue)
                throw new ArgumentOutOfRangeException(nameof(minValue));
            long diff = (long)maxValue - minValue;
            if (diff <= 1)
                return minValue;
            return (int)(minValue + (long)Next((int)Math.Min(diff, int.MaxValue)));
        }

        public override double NextDouble()
        {
            if (_deterministic)
                return (NextUInt64Deterministic() >> 11) * (1.0 / (1UL << 53));
            return _csprng.NextDouble();
        }

        protected override double Sample() => NextDouble();

        public override void NextBytes(byte[] buffer)
        {
            if (buffer == null)
                throw new ArgumentNullException(nameof(buffer));
            if (!_deterministic)
            {
                _csprng.NextBytes(buffer);
                return;
            }
            int i = 0;
            while (i < buffer.Length)
            {
                uint v = NextUInt32();
                for (int k = 0; k < 4 && i < buffer.Length; k++)
                    buffer[i++] = (byte)((v >> (8 * k)) & 0xFF);
            }
        }

        public void Shuffle<T>(IList<T> items)
        {
            if (items == null)
                return;
            for (int i = items.Count - 1; i > 0; i--)
            {
                int j = Next(i + 1);
                T tmp = items[i];
                items[i] = items[j];
                items[j] = tmp;
            }
        }
    }
}
