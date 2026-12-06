using System;
using System.Collections.Generic;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Protections.ControlFlow
{
    public enum OpaquePredicateKind
    {
        Qnr7x2Minus1NeqY2 = 0,
        OddSquareMod8 = 1,
        ThreeX2Plus2Mod8Neq0 = 2,
        SumTwoSquaresMod4Neq3 = 3,
        FourConsecutiveMod8Eq0 = 4,
        Qnr2x2Plus3NeqY2 = 5,
        Qnr5x2Plus2NeqY2 = 6,
        Qnr7x2Plus3NeqY2 = 7
    }

    public static class OpaquePredicateEngine
    {
        public const int PredicateKindCount = 8;

        public static bool EvaluateInvariant(OpaquePredicateKind kind, uint x, uint y, int zeroId = 0)
        {
            uint z = MbaExpressionEngine.BuildZeroIdentity(zeroId, false).Evaluate(x, y);
            switch (kind)
            {
                case OpaquePredicateKind.Qnr7x2Minus1NeqY2:

                    return unchecked(7u * x * x - 1u + z) != unchecked(y * y);

                case OpaquePredicateKind.OddSquareMod8:
                    return unchecked(((x | 1u) * (x | 1u) + z) & 7u) == 1u;

                case OpaquePredicateKind.ThreeX2Plus2Mod8Neq0:

                    return unchecked((3u * x * x + 2u + z) & 7u) != 0u;

                case OpaquePredicateKind.SumTwoSquaresMod4Neq3:

                    return unchecked((x * x + y * y + z) & 3u) != 3u;

                case OpaquePredicateKind.FourConsecutiveMod8Eq0:

                    return unchecked((x * (x + 1u) * (x + 2u) * (x + 3u) + z) & 7u) == 0u;

                case OpaquePredicateKind.Qnr2x2Plus3NeqY2:

                    return unchecked(2u * x * x + 3u + z) != unchecked(y * y);

                case OpaquePredicateKind.Qnr5x2Plus2NeqY2:

                    return unchecked(5u * x * x + 2u + z) != unchecked(y * y);

                case OpaquePredicateKind.Qnr7x2Plus3NeqY2:

                    return unchecked(7u * x * x + 3u + z) != unchecked(y * y);

                default:
                    throw new ArgumentOutOfRangeException(nameof(kind));
            }
        }

        public static void EmitOpaqueGuardedJump(
            IList<Instruction> instructions,
            Instruction realTarget,
            Local xLocal,
            Local yLocal,
            Local stateLocal,
            Instruction dispatchTarget,
            ControlFlowRng rng,
            bool enableMbaPerturbation,
            int poisonStateConst)
        {
            if (instructions == null) throw new ArgumentNullException(nameof(instructions));
            if (realTarget == null) throw new ArgumentNullException(nameof(realTarget));
            if (xLocal == null) throw new ArgumentNullException(nameof(xLocal));

            Local primary = xLocal;
            Local secondary = yLocal ?? xLocal;
            if (rng == null)
                rng = new ControlFlowRng(null);

            var kind = (OpaquePredicateKind)rng.Next(PredicateKindCount);
            bool invertPolarity = rng.Next(2) == 1;
            int zeroId = rng.Next(MbaExpressionEngine.ZeroIdentityCount);
            bool includeZero = enableMbaPerturbation && yLocal != null && !ReferenceEquals(xLocal, yLocal);

            Instruction fakeBranch = OpCodes.Ldc_I4.ToInstruction(poisonStateConst);

            EmitComparisonOperands(instructions, kind, primary, secondary, includeZero ? zeroId : -1, out bool branchIfNotEqual);

            if (!invertPolarity)
            {

                instructions.Add(Instruction.Create(branchIfNotEqual ? OpCodes.Bne_Un : OpCodes.Beq, realTarget));
                if (stateLocal != null && dispatchTarget != null)
                {
                    instructions.Add(fakeBranch);
                    instructions.Add(Instruction.Create(OpCodes.Stloc, stateLocal));
                    instructions.Add(Instruction.Create(OpCodes.Br, dispatchTarget));
                }
                else
                {
                    instructions.Add(Instruction.Create(OpCodes.Br, realTarget));
                }
            }
            else
            {

                if (stateLocal != null && dispatchTarget != null)
                {
                    instructions.Add(Instruction.Create(branchIfNotEqual ? OpCodes.Beq : OpCodes.Bne_Un, fakeBranch));
                    instructions.Add(Instruction.Create(OpCodes.Br, realTarget));
                    instructions.Add(fakeBranch);
                    instructions.Add(Instruction.Create(OpCodes.Stloc, stateLocal));
                    instructions.Add(Instruction.Create(OpCodes.Br, dispatchTarget));
                }
                else
                {
                    instructions.Add(Instruction.Create(branchIfNotEqual ? OpCodes.Beq : OpCodes.Bne_Un, realTarget));
                    instructions.Add(Instruction.Create(OpCodes.Br, realTarget));
                }
            }
        }

        private static void EmitComparisonOperands(
            IList<Instruction> target,
            OpaquePredicateKind kind,
            Local xLocal,
            Local yLocal,
            int zeroId,
            out bool branchIfNotEqual)
        {
            switch (kind)
            {
                case OpaquePredicateKind.Qnr7x2Minus1NeqY2:

                    EmitSquare(target, xLocal);
                    target.Add(OpCodes.Ldc_I4_7.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Mul));
                    target.Add(OpCodes.Ldc_I4_1.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Sub));
                    MaybeAddZero(target, zeroId, xLocal, yLocal);

                    EmitSquare(target, yLocal);
                    branchIfNotEqual = true;
                    break;

                case OpaquePredicateKind.OddSquareMod8:

                    target.Add(Instruction.Create(OpCodes.Ldloc, xLocal));
                    target.Add(OpCodes.Ldc_I4_1.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Or));
                    target.Add(Instruction.Create(OpCodes.Dup));
                    target.Add(Instruction.Create(OpCodes.Mul));
                    MaybeAddZero(target, zeroId, xLocal, yLocal);
                    target.Add(OpCodes.Ldc_I4_7.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.And));

                    target.Add(OpCodes.Ldc_I4_1.ToInstruction());
                    branchIfNotEqual = false;
                    break;

                case OpaquePredicateKind.ThreeX2Plus2Mod8Neq0:

                    EmitSquare(target, xLocal);
                    target.Add(OpCodes.Ldc_I4_3.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Mul));
                    target.Add(OpCodes.Ldc_I4_2.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Add));
                    MaybeAddZero(target, zeroId, xLocal, yLocal);
                    target.Add(OpCodes.Ldc_I4_7.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.And));

                    target.Add(OpCodes.Ldc_I4_0.ToInstruction());
                    branchIfNotEqual = true;
                    break;

                case OpaquePredicateKind.SumTwoSquaresMod4Neq3:

                    EmitSquare(target, xLocal);
                    EmitSquare(target, yLocal);
                    target.Add(Instruction.Create(OpCodes.Add));
                    MaybeAddZero(target, zeroId, xLocal, yLocal);
                    target.Add(OpCodes.Ldc_I4_3.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.And));

                    target.Add(OpCodes.Ldc_I4_3.ToInstruction());
                    branchIfNotEqual = true;
                    break;

                case OpaquePredicateKind.FourConsecutiveMod8Eq0:

                    target.Add(Instruction.Create(OpCodes.Ldloc, xLocal));
                    target.Add(Instruction.Create(OpCodes.Ldloc, xLocal));
                    target.Add(OpCodes.Ldc_I4_1.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Add));
                    target.Add(Instruction.Create(OpCodes.Mul));
                    target.Add(Instruction.Create(OpCodes.Ldloc, xLocal));
                    target.Add(OpCodes.Ldc_I4_2.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Add));
                    target.Add(Instruction.Create(OpCodes.Mul));
                    target.Add(Instruction.Create(OpCodes.Ldloc, xLocal));
                    target.Add(OpCodes.Ldc_I4_3.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Add));
                    target.Add(Instruction.Create(OpCodes.Mul));
                    MaybeAddZero(target, zeroId, xLocal, yLocal);
                    target.Add(OpCodes.Ldc_I4_7.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.And));

                    target.Add(OpCodes.Ldc_I4_0.ToInstruction());
                    branchIfNotEqual = false;
                    break;

                case OpaquePredicateKind.Qnr2x2Plus3NeqY2:

                    EmitSquare(target, xLocal);
                    target.Add(OpCodes.Ldc_I4_2.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Mul));
                    target.Add(OpCodes.Ldc_I4_3.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Add));
                    MaybeAddZero(target, zeroId, xLocal, yLocal);
                    EmitSquare(target, yLocal);
                    branchIfNotEqual = true;
                    break;

                case OpaquePredicateKind.Qnr5x2Plus2NeqY2:

                    EmitSquare(target, xLocal);
                    target.Add(OpCodes.Ldc_I4_5.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Mul));
                    target.Add(OpCodes.Ldc_I4_2.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Add));
                    MaybeAddZero(target, zeroId, xLocal, yLocal);
                    EmitSquare(target, yLocal);
                    branchIfNotEqual = true;
                    break;

                case OpaquePredicateKind.Qnr7x2Plus3NeqY2:
                default:

                    EmitSquare(target, xLocal);
                    target.Add(OpCodes.Ldc_I4_7.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Mul));
                    target.Add(OpCodes.Ldc_I4_3.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Add));
                    MaybeAddZero(target, zeroId, xLocal, yLocal);
                    EmitSquare(target, yLocal);
                    branchIfNotEqual = true;
                    break;
            }
        }

        private static void EmitSquare(IList<Instruction> target, Local local)
        {
            target.Add(Instruction.Create(OpCodes.Ldloc, local));
            target.Add(Instruction.Create(OpCodes.Dup));
            target.Add(Instruction.Create(OpCodes.Mul));
        }

        private static void MaybeAddZero(IList<Instruction> target, int zeroId, Local xLocal, Local yLocal)
        {
            if (zeroId < 0)
                return;
            MbaExpressionEngine.BuildZeroIdentity(zeroId, false).Emit(target, xLocal, yLocal);
            target.Add(Instruction.Create(OpCodes.Add));
        }
    }
}
