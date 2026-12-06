using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Protections.ControlFlow
{

    public sealed class CubicPermutation
    {
        public uint A0 { get; }
        public uint A1 { get; }
        public uint A2 { get; }
        public uint A3 { get; }

        public CubicPermutation(uint a0, uint a1, uint a2, uint a3)
        {
            if (!IsValidRivestCubic(a1, a2, a3))
                throw new ArgumentException("Cubic permutation over Z/2^32Z requires a1 odd, a2 even, and a3 even.");

            A0 = a0;
            A1 = a1;
            A2 = a2;
            A3 = a3;
        }

        public static bool IsValidRivestCubic(uint a1, uint a2, uint a3)
        {
            return (a1 & 1u) == 1u && (a2 & 1u) == 0u && (a3 & 1u) == 0u;
        }

        public static CubicPermutation Generate(ControlFlowRng rng)
        {
            if (rng == null)
                rng = new ControlFlowRng(null);
            return new CubicPermutation(
                rng.NextUInt32(),
                rng.NextOddUInt32(),
                rng.NextNonZeroEvenUInt32(),
                rng.NextNonZeroEvenUInt32());
        }

        public uint Evaluate(uint x)
        {
            return unchecked(A0 + x * (A1 + x * (A2 + x * A3)));
        }

        public uint Invert(uint y)
        {
            uint x = 0u;
            for (int bit = 0; bit < 32; bit++)
            {
                uint cur = Evaluate(x);
                if (((cur ^ y) & (1u << bit)) != 0u)
                    x |= 1u << bit;
            }
            return x;
        }

        public void EmitEvaluate(
            IList<Instruction> target,
            Local inputLocal,
            Local scratchLocal,
            ControlFlowRng rng,
            bool useMbaConstants,
            int mbaDepth,
            int mbaTerms)
        {
            if (target == null) throw new ArgumentNullException(nameof(target));
            if (inputLocal == null) throw new ArgumentNullException(nameof(inputLocal));
            if (rng == null) rng = new ControlFlowRng(null);

            int form = rng.Next(3);
            if (form == 0)
            {

                EmitConst(target, A3, inputLocal, scratchLocal, rng, useMbaConstants, mbaDepth, mbaTerms);
                target.Add(Instruction.Create(OpCodes.Ldloc, inputLocal));
                target.Add(Instruction.Create(OpCodes.Mul));
                EmitConst(target, A2, inputLocal, scratchLocal, rng, false, 1, 1);
                target.Add(Instruction.Create(OpCodes.Add));
                target.Add(Instruction.Create(OpCodes.Ldloc, inputLocal));
                target.Add(Instruction.Create(OpCodes.Mul));
                EmitConst(target, A1, inputLocal, scratchLocal, rng, false, 1, 1);
                target.Add(Instruction.Create(OpCodes.Add));
                target.Add(Instruction.Create(OpCodes.Ldloc, inputLocal));
                target.Add(Instruction.Create(OpCodes.Mul));
                EmitConst(target, A0, inputLocal, scratchLocal, rng, useMbaConstants, mbaDepth, mbaTerms);
                target.Add(Instruction.Create(OpCodes.Add));
            }
            else if (form == 1)
            {

                EmitConst(target, A0, inputLocal, scratchLocal, rng, useMbaConstants, mbaDepth, mbaTerms);
                target.Add(Instruction.Create(OpCodes.Ldloc, inputLocal));
                EmitConst(target, A1, inputLocal, scratchLocal, rng, false, 1, 1);
                target.Add(Instruction.Create(OpCodes.Mul));
                target.Add(Instruction.Create(OpCodes.Add));

                target.Add(Instruction.Create(OpCodes.Ldloc, inputLocal));
                target.Add(Instruction.Create(OpCodes.Dup));
                target.Add(Instruction.Create(OpCodes.Mul));

                EmitConst(target, A2, inputLocal, scratchLocal, rng, false, 1, 1);
                target.Add(Instruction.Create(OpCodes.Ldloc, inputLocal));
                EmitConst(target, A3, inputLocal, scratchLocal, rng, false, 1, 1);
                target.Add(Instruction.Create(OpCodes.Mul));
                target.Add(Instruction.Create(OpCodes.Add));

                target.Add(Instruction.Create(OpCodes.Mul));
                target.Add(Instruction.Create(OpCodes.Add));
            }
            else
            {

                EmitConst(target, A0, inputLocal, scratchLocal, rng, useMbaConstants, mbaDepth, mbaTerms);
                target.Add(Instruction.Create(OpCodes.Ldloc, inputLocal));

                EmitConst(target, A1, inputLocal, scratchLocal, rng, false, 1, 1);
                target.Add(Instruction.Create(OpCodes.Ldloc, inputLocal));
                EmitConst(target, A2, inputLocal, scratchLocal, rng, false, 1, 1);
                target.Add(Instruction.Create(OpCodes.Mul));
                target.Add(Instruction.Create(OpCodes.Add));

                target.Add(Instruction.Create(OpCodes.Ldloc, inputLocal));
                target.Add(Instruction.Create(OpCodes.Dup));
                target.Add(Instruction.Create(OpCodes.Mul));
                EmitConst(target, A3, inputLocal, scratchLocal, rng, false, 1, 1);
                target.Add(Instruction.Create(OpCodes.Mul));

                target.Add(Instruction.Create(OpCodes.Add));
                target.Add(Instruction.Create(OpCodes.Mul));
                target.Add(Instruction.Create(OpCodes.Add));
            }
        }

        private static void EmitConst(
            IList<Instruction> target,
            uint value,
            Local xLocal,
            Local yLocal,
            ControlFlowRng rng,
            bool useMba,
            int depth,
            int terms)
        {
            if (useMba)
            {
                MbaExpressionEngine.EmitLoadEncodedConstant(target, unchecked((int)value), xLocal, yLocal, rng, depth, terms);
            }
            else
            {
                target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)value)));
            }
        }
    }

    public sealed class DispatchPlan
    {
        public DispatcherTopology Topology { get; set; }
        public uint[] RawStateKeys { get; set; }
        public uint[] DecodedKeys { get; set; }
        public int[] SlotPermutation { get; set; }
        public CubicPermutation Cubic { get; set; }
        public bool UseCubicDecode { get; set; }
        public uint AffineMul { get; set; }
        public uint AffineAdd { get; set; }
        public uint SaltXorConst { get; set; }
        public FieldDef RuntimeSaltField { get; set; }
        public uint RuntimeSaltValue { get; set; }
        public bool EnableGuard { get; set; }
        public uint GuardMul { get; set; }
        public uint GuardXor { get; set; }
        public int HierarchicalBucketCount { get; set; }
        public int[] HierarchicalBucketCounts { get; set; }
        public uint[] HierarchicalBucketMasks { get; set; }
    }

    public enum StateTransitionStyle
    {
        Direct = 0,
        XorDelta = 1,
        AdditiveDelta = 2,
        AffineDelta = 3
    }

    public static class StateEncodingEngine
    {
        public static DispatcherTopology SelectTopology(
            int blockCount,
            EffectiveControlFlowSettings settings,
            ControlFlowRng rng)
        {
            if (!settings.EnableDispatcherDiversity)
                return DispatcherTopology.ModSwitch;

            int roll = rng.Next(100);
            if (blockCount >= 8 && settings.EffectiveProfile >= ControlFlowProfile.High && roll < 30)
                return DispatcherTopology.HybridSplitSwitch;

            if (blockCount <= 12 && roll < 38)
                return DispatcherTopology.BitMixedBinaryTree;

            if (roll < 72)
                return DispatcherTopology.AffineXorSwitch;

            return DispatcherTopology.ModSwitch;
        }

        public static DispatchPlan CreateDispatchPlan(
            int blockCount,
            DispatcherTopology topology,
            EffectiveControlFlowSettings settings,
            ControlFlowRng rng,
            FieldDef runtimeSaltField,
            uint runtimeSaltValue,
            bool enableGuard = false,
            bool allowCubic = true)
        {
            if (blockCount < 1)
                throw new ArgumentOutOfRangeException(nameof(blockCount));

            var plan = new DispatchPlan
            {
                Topology = topology,
                RawStateKeys = new uint[blockCount],
                DecodedKeys = new uint[blockCount],
                SlotPermutation = new int[blockCount],
                RuntimeSaltField = runtimeSaltField,
                RuntimeSaltValue = runtimeSaltField != null ? runtimeSaltValue : 0u,
                SaltXorConst = rng.NextUInt32(),
                EnableGuard = enableGuard,
                GuardMul = enableGuard ? rng.NextOddUInt32() : 1u,
                GuardXor = enableGuard ? rng.NextUInt32() : 0u
            };

            for (int i = 0; i < blockCount; i++)
                plan.SlotPermutation[i] = i;
            rng.Shuffle(plan.SlotPermutation);

            plan.UseCubicDecode = allowCubic &&
                                  topology != DispatcherTopology.ModSwitch &&
                                  (settings.EffectiveProfile >= ControlFlowProfile.Balanced || rng.Next(2) == 0);
            if (plan.UseCubicDecode)
                plan.Cubic = CubicPermutation.Generate(rng);

            plan.AffineMul = topology == DispatcherTopology.AffineXorSwitch
                ? rng.NextOddUInt32()
                : 1u;
            plan.AffineAdd = topology == DispatcherTopology.AffineXorSwitch
                ? rng.NextUInt32()
                : 0u;

            uint combinedSalt = plan.SaltXorConst ^ plan.RuntimeSaltValue;
            var usedDecoded = new HashSet<uint>();

            if (topology == DispatcherTopology.BitMixedBinaryTree)
            {

                uint step = Math.Max(16u, (uint)(0xFFFFFF00u / (uint)(blockCount + 1)));
                var orderedRanks = new uint[blockCount];
                uint cursor = (uint)rng.Next(1, (int)Math.Min(step / 2u + 1u, int.MaxValue));
                for (int i = 0; i < blockCount; i++)
                {
                    uint jitter = step > 4u ? (uint)rng.Next((int)Math.Min(step - 2u, int.MaxValue)) : 1u;
                    orderedRanks[i] = unchecked(cursor + jitter);
                    cursor = unchecked(cursor + step);
                    if (i > 0 && orderedRanks[i] <= orderedRanks[i - 1])
                        orderedRanks[i] = unchecked(orderedRanks[i - 1] + 1u);
                }

                for (int i = 0; i < blockCount; i++)
                {
                    int rankSlot = plan.SlotPermutation[i];
                    uint decoded = orderedRanks[rankSlot];
                    plan.DecodedKeys[i] = decoded;
                    plan.RawStateKeys[i] = EncodeRawFromDecoded(decoded, plan, combinedSalt);
                }
            }
            else if (topology == DispatcherTopology.HybridSplitSwitch && blockCount >= 2)
            {
                int bucketCount = blockCount >= 16
                    ? (rng.Next(2) == 0 ? 3 : 4)
                    : (blockCount >= 9 ? 3 : 2);
                if (bucketCount > blockCount)
                    bucketCount = 2;

                var bucketCounts = new int[bucketCount];
                int baseSize = blockCount / bucketCount;
                int rem = blockCount % bucketCount;
                for (int b = 0; b < bucketCount; b++)
                    bucketCounts[b] = baseSize + (b < rem ? 1 : 0);

                if (bucketCount >= 2 && bucketCounts[0] >= 3 && bucketCounts[1] >= 2 && rng.Next(2) == 1)
                {
                    bucketCounts[0]--;
                    bucketCounts[1]++;
                }

                var bucketOffsets = new int[bucketCount];
                var bucketMasks = new uint[bucketCount];
                int acc = 0;
                for (int b = 0; b < bucketCount; b++)
                {
                    bucketOffsets[b] = acc;
                    acc += bucketCounts[b];
                    bucketMasks[b] = rng.NextUInt32() & 0x3FFFFFFFu;
                }

                plan.HierarchicalBucketCount = bucketCount;
                plan.HierarchicalBucketCounts = bucketCounts;
                plan.HierarchicalBucketMasks = bucketMasks;

                for (int i = 0; i < blockCount; i++)
                {
                    int pSlot = plan.SlotPermutation[i];
                    int bIdx = 0;
                    while (bIdx + 1 < bucketCount && pSlot >= bucketOffsets[bIdx + 1])
                        bIdx++;

                    int localMod = bucketCounts[bIdx];
                    int localSlot = pSlot - bucketOffsets[bIdx];

                    uint decoded;
                    do
                    {
                        decoded = GenerateHierarchicalBucketKey(localMod, localSlot, bIdx, bucketMasks[bIdx], rng);
                    } while (!usedDecoded.Add(decoded));

                    plan.DecodedKeys[i] = decoded;
                    plan.RawStateKeys[i] = EncodeRawFromDecoded(decoded, plan, combinedSalt);
                }
            }
            else
            {
                for (int i = 0; i < blockCount; i++)
                {
                    int slot = plan.SlotPermutation[i];
                    uint decoded;
                    do
                    {
                        decoded = GenerateAligned32BitKey(blockCount, slot, rng);
                    } while (!usedDecoded.Add(decoded));

                    plan.DecodedKeys[i] = decoded;
                    plan.RawStateKeys[i] = EncodeRawFromDecoded(decoded, plan, combinedSalt);
                }
            }

            return plan;
        }

        private static uint EncodeRawFromDecoded(uint decoded, DispatchPlan plan, uint combinedSalt)
        {

            uint preSalt = decoded ^ combinedSalt;
            uint affineInv = MbaExpressionEngine.ModInverse32(plan.AffineMul);
            uint preCubic = unchecked((preSalt - plan.AffineAdd) * affineInv);
            return plan.UseCubicDecode ? plan.Cubic.Invert(preCubic) : preCubic;
        }

        private static uint GenerateAligned32BitKey(int count, int slot, ControlFlowRng rng)
        {
            uint m = (uint)count;
            uint r = rng.NextUInt32();
            uint aligned = r - (r % m);
            if ((ulong)aligned + (uint)slot > uint.MaxValue)
                aligned -= m;
            return aligned + (uint)slot;
        }

        private static uint GenerateHierarchicalBucketKey(int count, int slot, int bucketTag, uint mask30, ControlFlowRng rng)
        {
            uint m = (uint)count;
            uint r = rng.NextUInt32() & 0x3FF00000u;
            uint aligned = r - (r % m) + (uint)slot;
            if (aligned >= 0x40000000u)
                aligned -= m;
            uint low30 = (aligned ^ mask30) & 0x3FFFFFFFu;
            return ((uint)(bucketTag & 3) << 30) | low30;
        }

        public static Instruction EmitDispatcher(
            IList<Instruction> target,
            DispatchPlan plan,
            Instruction[] blockStartTargets,
            Local stateLocal,
            Local scratchLocal,
            Local guardLocal,
            ControlFlowRng rng,
            bool useMba,
            int mbaDepth,
            int mbaTerms)
        {
            if (target == null) throw new ArgumentNullException(nameof(target));
            if (plan == null) throw new ArgumentNullException(nameof(plan));
            if (blockStartTargets == null || blockStartTargets.Length == 0)
                throw new ArgumentException("Block targets required.");

            int dispatchStartIndex = target.Count;

            if (plan.UseCubicDecode)
            {
                plan.Cubic.EmitEvaluate(target, stateLocal, scratchLocal, rng, useMba, Math.Min(2, mbaDepth), Math.Max(1, mbaTerms - 1));
            }
            else
            {
                target.Add(Instruction.Create(OpCodes.Ldloc, stateLocal));
            }

            if (plan.AffineMul != 1u)
            {
                EmitConstMaybeMba(target, plan.AffineMul, stateLocal, scratchLocal, rng, false, mbaDepth, mbaTerms);
                target.Add(Instruction.Create(OpCodes.Mul));
            }
            if (plan.AffineAdd != 0u)
            {
                EmitConstMaybeMba(target, plan.AffineAdd, stateLocal, scratchLocal, rng, false, mbaDepth, mbaTerms);
                target.Add(Instruction.Create(OpCodes.Add));
            }

            EmitConstMaybeMba(target, plan.SaltXorConst, stateLocal, scratchLocal, rng, useMba, 1, 2);
            target.Add(Instruction.Create(OpCodes.Xor));

            if (plan.RuntimeSaltField != null)
            {
                target.Add(Instruction.Create(OpCodes.Ldsfld, plan.RuntimeSaltField));
                target.Add(Instruction.Create(OpCodes.Xor));
            }

            if (plan.EnableGuard && guardLocal != null)
            {
                EmitExpectedGuardOnStack(target, stateLocal, plan);
                target.Add(Instruction.Create(OpCodes.Ldloc, guardLocal));
                target.Add(Instruction.Create(OpCodes.Xor));
                target.Add(Instruction.Create(OpCodes.Xor));
            }

            Instruction dispatchEntry = target[dispatchStartIndex];
            Instruction fallbackTarget = blockStartTargets[0];

            switch (plan.Topology)
            {
                case DispatcherTopology.BitMixedBinaryTree:
                {
                    target.Add(Instruction.Create(OpCodes.Stloc, scratchLocal));

                    var sorted = new (uint Key, Instruction Target)[blockStartTargets.Length];
                    for (int i = 0; i < blockStartTargets.Length; i++)
                        sorted[plan.SlotPermutation[i]] = (plan.DecodedKeys[i], blockStartTargets[i]);

                    EmitBinarySearchTree(target, sorted, 0, sorted.Length - 1, scratchLocal, fallbackTarget, rng);
                    break;
                }

                case DispatcherTopology.HybridSplitSwitch:
                {
                    int n = blockStartTargets.Length;
                    int bucketCount = plan.HierarchicalBucketCount;
                    var bucketCounts = plan.HierarchicalBucketCounts;
                    var bucketMasks = plan.HierarchicalBucketMasks;

                    var bucketTargets = new Instruction[bucketCount][];
                    var bucketOffsets = new int[bucketCount];
                    int off = 0;
                    for (int b = 0; b < bucketCount; b++)
                    {
                        bucketTargets[b] = new Instruction[bucketCounts[b]];
                        bucketOffsets[b] = off;
                        off += bucketCounts[b];
                    }

                    for (int i = 0; i < n; i++)
                    {
                        int pSlot = plan.SlotPermutation[i];
                        int bIdx = 0;
                        while (bIdx + 1 < bucketCount && pSlot >= bucketOffsets[bIdx + 1])
                            bIdx++;
                        bucketTargets[bIdx][pSlot - bucketOffsets[bIdx]] = blockStartTargets[i];
                    }

                    target.Add(Instruction.Create(OpCodes.Stloc, scratchLocal));

                    var bucketHeads = new Instruction[bucketCount];
                    for (int b = 0; b < bucketCount; b++)
                        bucketHeads[b] = Instruction.Create(OpCodes.Ldloc, scratchLocal);

                    target.Add(Instruction.Create(OpCodes.Ldloc, scratchLocal));
                    target.Add(OpCodes.Ldc_I4.ToInstruction(30));
                    target.Add(Instruction.Create(OpCodes.Shr_Un));
                    target.Add(Instruction.Create(OpCodes.Switch, bucketHeads));
                    target.Add(Instruction.Create(OpCodes.Br, fallbackTarget));

                    for (int b = 0; b < bucketCount; b++)
                    {
                        target.Add(bucketHeads[b]);
                        target.Add(OpCodes.Ldc_I4.ToInstruction(0x3FFFFFFF));
                        target.Add(Instruction.Create(OpCodes.And));
                        target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)bucketMasks[b])));
                        target.Add(Instruction.Create(OpCodes.Xor));
                        target.Add(OpCodes.Ldc_I4.ToInstruction(bucketCounts[b]));
                        target.Add(Instruction.Create(OpCodes.Rem_Un));
                        target.Add(Instruction.Create(OpCodes.Switch, bucketTargets[b]));
                        target.Add(Instruction.Create(OpCodes.Br, fallbackTarget));
                    }
                    break;
                }

                case DispatcherTopology.ModSwitch:
                case DispatcherTopology.AffineXorSwitch:
                default:
                {
                    var switchTargets = new Instruction[blockStartTargets.Length];
                    for (int i = 0; i < blockStartTargets.Length; i++)
                        switchTargets[plan.SlotPermutation[i]] = blockStartTargets[i];

                    target.Add(OpCodes.Ldc_I4.ToInstruction(blockStartTargets.Length));
                    target.Add(Instruction.Create(OpCodes.Rem_Un));
                    target.Add(Instruction.Create(OpCodes.Switch, switchTargets));
                    target.Add(Instruction.Create(OpCodes.Br, fallbackTarget));
                    break;
                }
            }

            return dispatchEntry;
        }

        private static void EmitBinarySearchTree(
            IList<Instruction> target,
            (uint Key, Instruction Target)[] sorted,
            int lo,
            int hi,
            Local keyLocal,
            Instruction fallback,
            ControlFlowRng rng)
        {
            if (lo > hi)
            {
                target.Add(Instruction.Create(OpCodes.Br, fallback));
                return;
            }
            if (lo == hi)
            {
                target.Add(Instruction.Create(OpCodes.Br, sorted[lo].Target));
                return;
            }

            int mid = lo + (hi - lo + 1) / 2;
            uint pivotKey = sorted[mid].Key;

            Instruction rightNodeFirst = Instruction.Create(OpCodes.Nop);
            bool flipSide = rng.Next(2) == 1;

            if (!flipSide)
            {
                target.Add(Instruction.Create(OpCodes.Ldloc, keyLocal));
                target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)pivotKey)));
                target.Add(Instruction.Create(OpCodes.Bge_Un, rightNodeFirst));
                EmitBinarySearchTree(target, sorted, lo, mid - 1, keyLocal, fallback, rng);
                target.Add(rightNodeFirst);
                EmitBinarySearchTree(target, sorted, mid, hi, keyLocal, fallback, rng);
            }
            else
            {
                Instruction leftNodeFirst = Instruction.Create(OpCodes.Nop);
                target.Add(Instruction.Create(OpCodes.Ldloc, keyLocal));
                target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)pivotKey)));
                target.Add(Instruction.Create(OpCodes.Blt_Un, leftNodeFirst));
                EmitBinarySearchTree(target, sorted, mid, hi, keyLocal, fallback, rng);
                target.Add(leftNodeFirst);
                EmitBinarySearchTree(target, sorted, lo, mid - 1, keyLocal, fallback, rng);
            }
        }

        public static void EmitStateUpdate(
            IList<Instruction> target,
            uint nextRawKey,
            uint? currentGuaranteedRawKey,
            Local stateLocal,
            Local scratchLocal,
            ControlFlowRng rng,
            bool enableMba,
            int mbaDepth,
            int mbaTerms,
            Local guardLocal = null,
            DispatchPlan plan = null,
            Local boolConfuseLocal = null,
            RuntimeSaltManager saltManager = null,
            bool allowOutOfLineMix = false)
        {
            if (target == null) throw new ArgumentNullException(nameof(target));
            if (stateLocal == null) throw new ArgumentNullException(nameof(stateLocal));
            if (rng == null) rng = new ControlFlowRng(null);

            StateTransitionStyle style = currentGuaranteedRawKey.HasValue
                ? (StateTransitionStyle)rng.Next(4)
                : StateTransitionStyle.Direct;

            switch (style)
            {
                case StateTransitionStyle.XorDelta:
                {
                    uint delta = nextRawKey ^ currentGuaranteedRawKey.Value;
                    target.Add(Instruction.Create(OpCodes.Ldloc, stateLocal));
                    EmitMaskedConst(target, delta, stateLocal, scratchLocal, rng, enableMba, Math.Min(2, mbaDepth), mbaTerms, saltManager, allowOutOfLineMix);
                    target.Add(Instruction.Create(OpCodes.Xor));
                    break;
                }

                case StateTransitionStyle.AdditiveDelta:
                {
                    uint delta = unchecked(nextRawKey - currentGuaranteedRawKey.Value);
                    target.Add(Instruction.Create(OpCodes.Ldloc, stateLocal));
                    EmitMaskedConst(target, delta, stateLocal, scratchLocal, rng, enableMba, Math.Min(2, mbaDepth), mbaTerms, saltManager, allowOutOfLineMix);
                    target.Add(Instruction.Create(OpCodes.Add));
                    break;
                }

                case StateTransitionStyle.AffineDelta:
                {
                    uint mul = rng.NextOddUInt32();
                    uint bias = unchecked(nextRawKey - currentGuaranteedRawKey.Value * mul);
                    target.Add(Instruction.Create(OpCodes.Ldloc, stateLocal));
                    target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)mul)));
                    target.Add(Instruction.Create(OpCodes.Mul));
                    EmitMaskedConst(target, bias, stateLocal, scratchLocal, rng, enableMba, Math.Min(2, mbaDepth), mbaTerms, saltManager, allowOutOfLineMix);
                    target.Add(Instruction.Create(OpCodes.Add));
                    break;
                }

                case StateTransitionStyle.Direct:
                default:
                {
                    EmitMaskedConst(target, nextRawKey, stateLocal, scratchLocal, rng, enableMba, mbaDepth, mbaTerms, saltManager, allowOutOfLineMix);
                    break;
                }
            }

            if (boolConfuseLocal != null && rng.Next(2) == 0)
            {
                EmitBooleanConfusionZero(target, boolConfuseLocal, rng);
                target.Add(Instruction.Create(OpCodes.Xor));
            }

            target.Add(Instruction.Create(OpCodes.Stloc, stateLocal));
            EmitGuardSync(target, stateLocal, guardLocal, plan);
        }

        public static void EmitBranchlessConditionalStateUpdate(
            IList<Instruction> blockList,
            Instruction condBranchTail,
            uint trueRawKey,
            uint falseRawKey,
            uint? currentGuaranteedRawKey,
            Local stateLocal,
            Local scratchLocal,
            Local guardLocal,
            Local boolConfuseLocal,
            DispatchPlan plan,
            RuntimeSaltManager saltManager,
            ControlFlowRng rng,
            bool enableMba,
            int mbaDepth,
            int mbaTerms,
            bool useOutOfLineMixers)
        {
            if (blockList == null) throw new ArgumentNullException(nameof(blockList));
            if (condBranchTail == null) throw new ArgumentNullException(nameof(condBranchTail));

            bool invertBit = rng.Next(2) == 1;
            Instruction lTruePush = invertBit ? OpCodes.Ldc_I4_0.ToInstruction() : OpCodes.Ldc_I4_1.ToInstruction();
            Instruction lFalsePush = invertBit ? OpCodes.Ldc_I4_1.ToInstruction() : OpCodes.Ldc_I4_0.ToInstruction();
            Instruction lJoin = OpCodes.Nop.ToInstruction();

            condBranchTail.Operand = lTruePush;
            blockList.Add(lFalsePush);
            blockList.Add(Instruction.Create(OpCodes.Br, lJoin));
            blockList.Add(lTruePush);
            blockList.Add(lJoin);

            uint key0 = invertBit ? trueRawKey : falseRawKey;
            uint key1 = invertBit ? falseRawKey : trueRawKey;

            int muxStyle = (saltManager != null && useOutOfLineMixers && rng.Next(3) == 0)
                ? 2
                : rng.Next(2);

            if (muxStyle == 1)
            {

                uint delta = unchecked(key1 - key0);
                EmitConstMaybeMba(blockList, delta, stateLocal, scratchLocal, rng, enableMba, 1, Math.Min(2, mbaTerms));
                blockList.Add(Instruction.Create(OpCodes.Mul));

                if (currentGuaranteedRawKey.HasValue)
                {
                    uint affMul = rng.NextOddUInt32();
                    uint affBias = unchecked(key0 - currentGuaranteedRawKey.Value * affMul);
                    blockList.Add(Instruction.Create(OpCodes.Ldloc, stateLocal));
                    blockList.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)affMul)));
                    blockList.Add(Instruction.Create(OpCodes.Mul));
                    EmitConstMaybeMba(blockList, affBias, stateLocal, scratchLocal, rng, enableMba, 1, Math.Min(2, mbaTerms));
                    blockList.Add(Instruction.Create(OpCodes.Add));
                }
                else
                {
                    EmitConstMaybeMba(blockList, key0, stateLocal, scratchLocal, rng, enableMba, Math.Min(2, mbaDepth), mbaTerms);
                }
                blockList.Add(Instruction.Create(OpCodes.Add));
            }
            else if (muxStyle == 2)
            {

                int mixA = rng.Next();
                int mixB = rng.Next();
                MethodDef mixMethod = saltManager.GetMixSeedMethodAndMarkUsed();
                uint mixOut = saltManager.EvaluateMixSeed(mixA, mixB);

                blockList.Add(Instruction.Create(OpCodes.Neg));
                EmitConstMaybeMba(blockList, key1 ^ key0, stateLocal, scratchLocal, rng, enableMba, 1, Math.Min(2, mbaTerms));
                blockList.Add(Instruction.Create(OpCodes.And));
                EmitConstMaybeMba(blockList, key0 ^ mixOut, stateLocal, scratchLocal, rng, enableMba, 1, Math.Min(2, mbaTerms));
                blockList.Add(Instruction.Create(OpCodes.Xor));
                blockList.Add(OpCodes.Ldc_I4.ToInstruction(mixA));
                blockList.Add(OpCodes.Ldc_I4.ToInstruction(mixB));
                blockList.Add(Instruction.Create(OpCodes.Call, mixMethod));
                blockList.Add(Instruction.Create(OpCodes.Xor));
            }
            else
            {

                blockList.Add(Instruction.Create(OpCodes.Neg));
                EmitConstMaybeMba(blockList, key1 ^ key0, stateLocal, scratchLocal, rng, enableMba, 1, Math.Min(2, mbaTerms));
                blockList.Add(Instruction.Create(OpCodes.And));

                if (currentGuaranteedRawKey.HasValue)
                {
                    blockList.Add(Instruction.Create(OpCodes.Ldloc, stateLocal));
                    EmitConstMaybeMba(blockList, key0 ^ currentGuaranteedRawKey.Value, stateLocal, scratchLocal, rng, enableMba, 1, Math.Min(2, mbaTerms));
                    blockList.Add(Instruction.Create(OpCodes.Xor));
                }
                else
                {
                    EmitConstMaybeMba(blockList, key0, stateLocal, scratchLocal, rng, enableMba, Math.Min(2, mbaDepth), mbaTerms);
                }
                blockList.Add(Instruction.Create(OpCodes.Xor));
            }

            if (boolConfuseLocal != null)
            {
                EmitBooleanConfusionZero(blockList, boolConfuseLocal, rng);
                blockList.Add(Instruction.Create(OpCodes.Xor));
            }

            blockList.Add(Instruction.Create(OpCodes.Stloc, stateLocal));
            EmitGuardSync(blockList, stateLocal, guardLocal, plan);
        }

        public static void EmitGuardSync(
            IList<Instruction> target,
            Local stateLocal,
            Local guardLocal,
            DispatchPlan plan)
        {
            if (target == null || stateLocal == null || guardLocal == null || plan == null || !plan.EnableGuard)
                return;

            EmitExpectedGuardOnStack(target, stateLocal, plan);
            target.Add(Instruction.Create(OpCodes.Stloc, guardLocal));
        }

        private static void EmitExpectedGuardOnStack(
            IList<Instruction> target,
            Local stateLocal,
            DispatchPlan plan)
        {
            target.Add(Instruction.Create(OpCodes.Ldloc, stateLocal));
            target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)plan.GuardMul)));
            target.Add(Instruction.Create(OpCodes.Mul));
            target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)plan.GuardXor)));
            target.Add(Instruction.Create(OpCodes.Xor));
            if (plan.RuntimeSaltField != null)
            {
                target.Add(Instruction.Create(OpCodes.Ldsfld, plan.RuntimeSaltField));
                target.Add(Instruction.Create(OpCodes.Xor));
            }
        }

        private static void EmitBooleanConfusionZero(
            IList<Instruction> target,
            Local boolVar,
            ControlFlowRng rng)
        {
            int shift = rng.Next(1, 29);

            target.Add(Instruction.Create(OpCodes.Ldloc, boolVar));
            target.Add(Instruction.Create(OpCodes.Dup));
            target.Add(OpCodes.Ldc_I4.ToInstruction(shift));
            target.Add(Instruction.Create(OpCodes.Shl));
            target.Add(Instruction.Create(OpCodes.Xor));
            target.Add(Instruction.Create(OpCodes.Dup));
            target.Add(OpCodes.Ldc_I4_1.ToInstruction());
            target.Add(Instruction.Create(OpCodes.Add));
            target.Add(Instruction.Create(OpCodes.Mul));
            target.Add(OpCodes.Ldc_I4_1.ToInstruction());
            target.Add(Instruction.Create(OpCodes.And));
        }

        private static void EmitMaskedConst(
            IList<Instruction> target,
            uint value,
            Local xLocal,
            Local yLocal,
            ControlFlowRng rng,
            bool enableMba,
            int mbaDepth,
            int mbaTerms,
            RuntimeSaltManager saltManager,
            bool allowOutOfLineMix)
        {
            if (allowOutOfLineMix && saltManager != null && rng.Next(4) == 0)
            {
                int mixA = rng.Next();
                int mixB = rng.Next();
                MethodDef mixMethod = saltManager.GetMixSeedMethodAndMarkUsed();
                uint mixOut = saltManager.EvaluateMixSeed(mixA, mixB);
                uint residual = value ^ mixOut;

                EmitConstMaybeMba(target, residual, xLocal, yLocal, rng, enableMba, 1, 1);
                target.Add(OpCodes.Ldc_I4.ToInstruction(mixA));
                target.Add(OpCodes.Ldc_I4.ToInstruction(mixB));
                target.Add(Instruction.Create(OpCodes.Call, mixMethod));
                target.Add(Instruction.Create(OpCodes.Xor));
                return;
            }

            EmitConstMaybeMba(target, value, xLocal, yLocal, rng, enableMba, mbaDepth, mbaTerms);
        }

        private static void EmitConstMaybeMba(
            IList<Instruction> target,
            uint value,
            Local xLocal,
            Local yLocal,
            ControlFlowRng rng,
            bool enableMba,
            int mbaDepth,
            int mbaTerms)
        {
            if (enableMba)
                MbaExpressionEngine.EmitLoadEncodedConstant(target, unchecked((int)value), xLocal, yLocal, rng, mbaDepth, mbaTerms);
            else
                target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)value)));
        }
    }
}
