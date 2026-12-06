using System;
using System.Collections.Generic;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Protections.ControlFlow
{
    public enum MbaUnaryOp
    {
        Not = 0,
        Neg = 1,
        Shl1 = 2
    }

    public enum MbaBinaryOp
    {
        Add = 0,
        Sub = 1,
        Mul = 2,
        Xor = 3,
        And = 4,
        Or = 5
    }

    public abstract class MbaNode
    {
        public abstract uint Evaluate(uint x, uint y);
        public abstract void Emit(IList<Instruction> target, Local xLocal, Local yLocal);
        public abstract int NodeCount();
        public abstract bool TryConstantFold(out uint value);
        public abstract int MaxEvalStackDepth();
    }

    public sealed class MbaConstNode : MbaNode
    {
        public uint Value { get; }

        public MbaConstNode(uint value)
        {
            Value = value;
        }

        public override uint Evaluate(uint x, uint y) => Value;

        public override void Emit(IList<Instruction> target, Local xLocal, Local yLocal)
        {
            target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)Value)));
        }

        public override int NodeCount() => 1;
        public override bool TryConstantFold(out uint value)
        {
            value = Value;
            return true;
        }

        public override int MaxEvalStackDepth() => 1;
    }

    public sealed class MbaVarNode : MbaNode
    {
        public int VarIndex { get; }

        public MbaVarNode(int varIndex)
        {
            if (varIndex != 0 && varIndex != 1)
                throw new ArgumentOutOfRangeException(nameof(varIndex));
            VarIndex = varIndex;
        }

        public override uint Evaluate(uint x, uint y) => VarIndex == 0 ? x : y;

        public override void Emit(IList<Instruction> target, Local xLocal, Local yLocal)
        {
            Local loc = VarIndex == 0 ? xLocal : (yLocal ?? xLocal);
            target.Add(Instruction.Create(OpCodes.Ldloc, loc));
        }

        public override int NodeCount() => 1;

        public override bool TryConstantFold(out uint value)
        {
            value = 0u;
            return false;
        }

        public override int MaxEvalStackDepth() => 1;
    }

    public sealed class MbaUnaryNode : MbaNode
    {
        public MbaUnaryOp Op { get; }
        public MbaNode Inner { get; }

        public MbaUnaryNode(MbaUnaryOp op, MbaNode inner)
        {
            Op = op;
            Inner = inner ?? throw new ArgumentNullException(nameof(inner));
        }

        public override uint Evaluate(uint x, uint y)
        {
            uint v = Inner.Evaluate(x, y);
            switch (Op)
            {
                case MbaUnaryOp.Not: return ~v;
                case MbaUnaryOp.Neg: return unchecked(0u - v);
                case MbaUnaryOp.Shl1: return v << 1;
                default: throw new InvalidOperationException();
            }
        }

        public override void Emit(IList<Instruction> target, Local xLocal, Local yLocal)
        {
            Inner.Emit(target, xLocal, yLocal);
            switch (Op)
            {
                case MbaUnaryOp.Not:
                    target.Add(Instruction.Create(OpCodes.Not));
                    break;
                case MbaUnaryOp.Neg:
                    target.Add(Instruction.Create(OpCodes.Neg));
                    break;
                case MbaUnaryOp.Shl1:
                    target.Add(OpCodes.Ldc_I4_1.ToInstruction());
                    target.Add(Instruction.Create(OpCodes.Shl));
                    break;
            }
        }

        public override int NodeCount() => 1 + Inner.NodeCount();

        public override bool TryConstantFold(out uint value)
        {
            if (!Inner.TryConstantFold(out uint v))
            {
                value = 0u;
                return false;
            }
            switch (Op)
            {
                case MbaUnaryOp.Not: value = ~v; return true;
                case MbaUnaryOp.Neg: value = unchecked(0u - v); return true;
                case MbaUnaryOp.Shl1: value = v << 1; return true;
                default: value = 0u; return false;
            }
        }

        public override int MaxEvalStackDepth()
        {
            int innerDepth = Inner.MaxEvalStackDepth();
            return Op == MbaUnaryOp.Shl1 ? Math.Max(innerDepth, 2) : innerDepth;
        }
    }

    public sealed class MbaBinaryNode : MbaNode
    {
        public MbaBinaryOp Op { get; }
        public MbaNode Left { get; }
        public MbaNode Right { get; }

        public MbaBinaryNode(MbaBinaryOp op, MbaNode left, MbaNode right)
        {
            Op = op;
            Left = left ?? throw new ArgumentNullException(nameof(left));
            Right = right ?? throw new ArgumentNullException(nameof(right));
        }

        public override uint Evaluate(uint x, uint y)
        {
            uint a = Left.Evaluate(x, y);
            uint b = Right.Evaluate(x, y);
            switch (Op)
            {
                case MbaBinaryOp.Add: return unchecked(a + b);
                case MbaBinaryOp.Sub: return unchecked(a - b);
                case MbaBinaryOp.Mul: return unchecked(a * b);
                case MbaBinaryOp.Xor: return a ^ b;
                case MbaBinaryOp.And: return a & b;
                case MbaBinaryOp.Or:  return a | b;
                default: throw new InvalidOperationException();
            }
        }

        public override void Emit(IList<Instruction> target, Local xLocal, Local yLocal)
        {
            Left.Emit(target, xLocal, yLocal);
            Right.Emit(target, xLocal, yLocal);
            switch (Op)
            {
                case MbaBinaryOp.Add: target.Add(Instruction.Create(OpCodes.Add)); break;
                case MbaBinaryOp.Sub: target.Add(Instruction.Create(OpCodes.Sub)); break;
                case MbaBinaryOp.Mul: target.Add(Instruction.Create(OpCodes.Mul)); break;
                case MbaBinaryOp.Xor: target.Add(Instruction.Create(OpCodes.Xor)); break;
                case MbaBinaryOp.And: target.Add(Instruction.Create(OpCodes.And)); break;
                case MbaBinaryOp.Or:  target.Add(Instruction.Create(OpCodes.Or));  break;
            }
        }

        public override int NodeCount() => 1 + Left.NodeCount() + Right.NodeCount();

        public override bool TryConstantFold(out uint value)
        {
            if (Left.TryConstantFold(out uint a) && Right.TryConstantFold(out uint b))
            {
                switch (Op)
                {
                    case MbaBinaryOp.Add: value = unchecked(a + b); return true;
                    case MbaBinaryOp.Sub: value = unchecked(a - b); return true;
                    case MbaBinaryOp.Mul: value = unchecked(a * b); return true;
                    case MbaBinaryOp.Xor: value = a ^ b; return true;
                    case MbaBinaryOp.And: value = a & b; return true;
                    case MbaBinaryOp.Or:  value = a | b; return true;
                }
            }
            value = 0u;
            return false;
        }

        public override int MaxEvalStackDepth()
        {
            int ld = Left.MaxEvalStackDepth();
            int rd = Right.MaxEvalStackDepth();
            return Math.Max(ld, 1 + rd);
        }
    }

    public static class MbaExpressionEngine
    {
        public const int ZeroIdentityCount = 8;

        public static uint ModInverse32(uint a)
        {
            if ((a & 1u) == 0u)
                throw new ArgumentException("Modular inverse modulo 2^32 exists only for odd integers.", nameof(a));

            uint x = a;
            for (int i = 0; i < 5; i++)
                x = unchecked(x * (2u - unchecked(a * x)));
            return x;
        }

        private enum BasisTerm
        {
            NotAnd = 0,
            NotXor = 1,
            NotOr = 2,
            NotX = 3,
            NotY = 4,
            And = 5,
            Xor = 6,
            Or = 7,
            X = 8,
            Y = 9,
            AndNotY = 10,
            NotXAndY = 11
        }

        public static MbaNode BuildZeroIdentity(int id, bool swapVars = false)
        {
            var vx = new MbaVarNode(swapVars ? 1 : 0);
            var vy = new MbaVarNode(swapVars ? 0 : 1);

            switch (Math.Abs(id) % ZeroIdentityCount)
            {
                case 0:

                    return Sub(
                        Add(Xor(vx, vy), Shl1(And(vx, vy))),
                        Add(vx, vy));

                case 1:

                    return Sub(
                        Add(Or(vx, vy), And(vx, vy)),
                        Add(vx, vy));

                case 2:

                    return Sub(
                        Sub(Or(vx, vy), Xor(vx, vy)),
                        And(vx, vy));

                case 3:

                    return Sub(
                        Sub(Xor(vx, vy), Shl1(And(vx, Not(vy)))),
                        Sub(vy, vx));

                case 4:

                    return Sub(
                        Sub(Shl1(And(Not(vx), vy)), Xor(vx, vy)),
                        Sub(vy, vx));

                case 5:

                    return Sub(
                        Add(And(vx, vy), And(vx, Not(vy))),
                        vx);

                case 6:

                    return Sub(
                        Sub(Or(vx, vy), And(Not(vx), vy)),
                        vx);

                default:

                    return Sub(
                        Sub(Shl1(Or(vx, vy)), Add(vx, vy)),
                        Xor(vx, vy));
            }
        }

        public static MbaNode BuildLinearConstantMba(uint target, ControlFlowRng rng, int termBudget = 3)
        {
            if (rng == null)
                rng = new ControlFlowRng(null);

            int[] coeffs = new int[12];
            uint negT = unchecked(0u - target);

            int pair = rng.Next(5);
            int negTint = unchecked((int)negT);
            switch (pair)
            {
                case 0:
                    coeffs[(int)BasisTerm.NotAnd] += negTint;
                    coeffs[(int)BasisTerm.And] += negTint;
                    break;
                case 1:
                    coeffs[(int)BasisTerm.NotXor] += negTint;
                    coeffs[(int)BasisTerm.Xor] += negTint;
                    break;
                case 2:
                    coeffs[(int)BasisTerm.NotOr] += negTint;
                    coeffs[(int)BasisTerm.Or] += negTint;
                    break;
                case 3:
                    coeffs[(int)BasisTerm.NotX] += negTint;
                    coeffs[(int)BasisTerm.X] += negTint;
                    break;
                default:
                    coeffs[(int)BasisTerm.NotY] += negTint;
                    coeffs[(int)BasisTerm.Y] += negTint;
                    break;
            }

            int nullSteps = Math.Max(1, Math.Min(4, termBudget));
            for (int i = 0; i < nullSteps; i++)
            {
                int k = unchecked((int)rng.NextOddUInt32());
                int nul = rng.Next(6);
                switch (nul)
                {
                    case 0:

                        coeffs[(int)BasisTerm.Xor] = unchecked(coeffs[(int)BasisTerm.Xor] + k);
                        coeffs[(int)BasisTerm.And] = unchecked(coeffs[(int)BasisTerm.And] + k * 2);
                        coeffs[(int)BasisTerm.X] = unchecked(coeffs[(int)BasisTerm.X] - k);
                        coeffs[(int)BasisTerm.Y] = unchecked(coeffs[(int)BasisTerm.Y] - k);
                        break;
                    case 1:

                        coeffs[(int)BasisTerm.Or] = unchecked(coeffs[(int)BasisTerm.Or] + k);
                        coeffs[(int)BasisTerm.And] = unchecked(coeffs[(int)BasisTerm.And] + k);
                        coeffs[(int)BasisTerm.X] = unchecked(coeffs[(int)BasisTerm.X] - k);
                        coeffs[(int)BasisTerm.Y] = unchecked(coeffs[(int)BasisTerm.Y] - k);
                        break;
                    case 2:

                        coeffs[(int)BasisTerm.Or] = unchecked(coeffs[(int)BasisTerm.Or] + k);
                        coeffs[(int)BasisTerm.Xor] = unchecked(coeffs[(int)BasisTerm.Xor] - k);
                        coeffs[(int)BasisTerm.And] = unchecked(coeffs[(int)BasisTerm.And] - k);
                        break;
                    case 3:

                        coeffs[(int)BasisTerm.AndNotY] = unchecked(coeffs[(int)BasisTerm.AndNotY] + k);
                        coeffs[(int)BasisTerm.And] = unchecked(coeffs[(int)BasisTerm.And] + k);
                        coeffs[(int)BasisTerm.X] = unchecked(coeffs[(int)BasisTerm.X] - k);
                        break;
                    case 4:

                        coeffs[(int)BasisTerm.NotXAndY] = unchecked(coeffs[(int)BasisTerm.NotXAndY] + k);
                        coeffs[(int)BasisTerm.And] = unchecked(coeffs[(int)BasisTerm.And] + k);
                        coeffs[(int)BasisTerm.Y] = unchecked(coeffs[(int)BasisTerm.Y] - k);
                        break;
                    default:

                        coeffs[(int)BasisTerm.Or] = unchecked(coeffs[(int)BasisTerm.Or] + k * 2);
                        coeffs[(int)BasisTerm.X] = unchecked(coeffs[(int)BasisTerm.X] - k);
                        coeffs[(int)BasisTerm.Y] = unchecked(coeffs[(int)BasisTerm.Y] - k);
                        coeffs[(int)BasisTerm.Xor] = unchecked(coeffs[(int)BasisTerm.Xor] - k);
                        break;
                }
            }

            var activeTerms = new List<(BasisTerm Term, int Coeff)>();
            for (int t = 0; t < coeffs.Length; t++)
            {
                if (coeffs[t] != 0)
                    activeTerms.Add(((BasisTerm)t, coeffs[t]));
            }

            if (activeTerms.Count == 0)
                return Add(Const(target), BuildZeroIdentity(rng.Next(ZeroIdentityCount), rng.Next(2) == 1));

            rng.Shuffle(activeTerms);

            MbaNode acc = null;
            foreach (var entry in activeTerms)
            {
                MbaNode basis = BuildBasisNode(entry.Term);
                MbaNode weighted;
                if (entry.Coeff == 1)
                    weighted = basis;
                else if (entry.Coeff == -1)
                    weighted = Neg(basis);
                else
                    weighted = Mul(Const(unchecked((uint)entry.Coeff)), basis);

                acc = acc == null ? weighted : Add(acc, weighted);
            }

            return acc;
        }

        public static MbaNode BuildConstantExpression(uint target, ControlFlowRng rng, int depth = 2, int termBudget = 3)
        {
            if (rng == null)
                rng = new ControlFlowRng(null);

            depth = Math.Max(1, Math.Min(3, depth));

            if (depth == 1)
            {
                if (rng.Next(2) == 0)
                    return BuildLinearConstantMba(target, rng, Math.Max(1, termBudget));

                uint mask = rng.NextUInt32();
                uint masked = target ^ mask;
                MbaNode zeroA = BuildZeroIdentity(rng.Next(ZeroIdentityCount), rng.Next(2) == 1);
                return Xor(Add(Const(masked), zeroA), Const(mask));
            }

            uint a = rng.NextOddUInt32();
            uint aInv = ModInverse32(a);
            uint b = rng.NextUInt32();
            uint encoded = unchecked((target - b) * aInv);

            MbaNode innerCore = BuildLinearConstantMba(encoded, rng, termBudget);
            if (depth == 2)
            {
                int variant = rng.Next(3);
                switch (variant)
                {
                    case 0:
                        return Add(Mul(innerCore, Const(a)), Const(b));
                    case 1:
                        return Add(Mul(Add(innerCore, BuildZeroIdentity(rng.Next(ZeroIdentityCount), true)), Const(a)), Const(b));
                    default:
                    {
                        uint xKey = rng.NextUInt32();
                        MbaNode maskedTarget = BuildLinearConstantMba(target ^ xKey, rng, Math.Max(2, termBudget - 1));
                        return Xor(maskedTarget, Add(Const(xKey), BuildZeroIdentity(rng.Next(ZeroIdentityCount), rng.Next(2) == 1)));
                    }
                }
            }

            uint split = rng.NextUInt32();
            uint partLeft = unchecked(encoded - split);
            MbaNode leftNode = BuildLinearConstantMba(partLeft, rng, Math.Max(2, termBudget - 1));
            MbaNode rightNode = Xor(Const(split ^ b), Add(Const(b), BuildZeroIdentity(rng.Next(ZeroIdentityCount), true)));
            MbaNode sumNode = Add(leftNode, rightNode);
            MbaNode affine = Add(Mul(sumNode, Const(a)), Const(b));
            return Add(affine, BuildZeroIdentity(rng.Next(ZeroIdentityCount), rng.Next(2) == 1));
        }

        public static void EmitLoadEncodedConstant(
            IList<Instruction> instructions,
            int value,
            Local xLocal,
            Local yLocal,
            ControlFlowRng rng,
            int depth = 2,
            int termBudget = 3)
        {
            if (instructions == null)
                throw new ArgumentNullException(nameof(instructions));
            if (rng == null)
                rng = new ControlFlowRng(null);

            if (xLocal == null && yLocal == null)
            {
                EmitPureConstantSplit(instructions, unchecked((uint)value), rng);
                return;
            }

            Local primary = xLocal ?? yLocal;
            Local secondary = yLocal ?? xLocal;
            MbaNode expr = BuildConstantExpression(unchecked((uint)value), rng, depth, termBudget);
            expr.Emit(instructions, primary, secondary);
        }

        private static void EmitPureConstantSplit(IList<Instruction> instructions, uint target, ControlFlowRng rng)
        {
            uint a = rng.NextOddUInt32();
            uint aInv = ModInverse32(a);
            uint b = rng.NextUInt32();
            uint encoded = unchecked((target - b) * aInv);
            uint k = rng.NextUInt32();

            instructions.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)(encoded ^ k))));
            instructions.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)k)));
            instructions.Add(Instruction.Create(OpCodes.Xor));
            instructions.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)a)));
            instructions.Add(Instruction.Create(OpCodes.Mul));
            instructions.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)b)));
            instructions.Add(Instruction.Create(OpCodes.Add));
        }

        private static MbaNode BuildBasisNode(BasisTerm term)
        {
            var vx = new MbaVarNode(0);
            var vy = new MbaVarNode(1);
            switch (term)
            {
                case BasisTerm.NotAnd: return Not(And(vx, vy));
                case BasisTerm.NotXor: return Not(Xor(vx, vy));
                case BasisTerm.NotOr: return Not(Or(vx, vy));
                case BasisTerm.NotX: return Not(vx);
                case BasisTerm.NotY: return Not(vy);
                case BasisTerm.And: return And(vx, vy);
                case BasisTerm.Xor: return Xor(vx, vy);
                case BasisTerm.Or: return Or(vx, vy);
                case BasisTerm.X: return vx;
                case BasisTerm.Y: return vy;
                case BasisTerm.AndNotY: return And(vx, Not(vy));
                case BasisTerm.NotXAndY: return And(Not(vx), vy);
                default: return vx;
            }
        }

        public static MbaNode Const(uint v) => new MbaConstNode(v);
        public static MbaNode Not(MbaNode a) => new MbaUnaryNode(MbaUnaryOp.Not, a);
        public static MbaNode Neg(MbaNode a) => new MbaUnaryNode(MbaUnaryOp.Neg, a);
        public static MbaNode Shl1(MbaNode a) => new MbaUnaryNode(MbaUnaryOp.Shl1, a);
        public static MbaNode Add(MbaNode l, MbaNode r) => new MbaBinaryNode(MbaBinaryOp.Add, l, r);
        public static MbaNode Sub(MbaNode l, MbaNode r) => new MbaBinaryNode(MbaBinaryOp.Sub, l, r);
        public static MbaNode Mul(MbaNode l, MbaNode r) => new MbaBinaryNode(MbaBinaryOp.Mul, l, r);
        public static MbaNode Xor(MbaNode l, MbaNode r) => new MbaBinaryNode(MbaBinaryOp.Xor, l, r);
        public static MbaNode And(MbaNode l, MbaNode r) => new MbaBinaryNode(MbaBinaryOp.And, l, r);
        public static MbaNode Or(MbaNode l, MbaNode r) => new MbaBinaryNode(MbaBinaryOp.Or, l, r);
    }
}
