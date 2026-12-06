using System;
using System.Collections.Generic;
using BinggerProtector.Core.Common;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using dnlib.DotNet.Pdb;

namespace BinggerProtector.Core.Protections.ControlFlow
{

    public sealed class CilBodySnapshot
    {
        private readonly struct SavedInstruction
        {
            public readonly Instruction Instr;
            public readonly OpCode OpCode;
            public readonly object Operand;
            public readonly SequencePoint SeqPoint;

            public SavedInstruction(Instruction instr)
            {
                Instr = instr;
                OpCode = instr.OpCode;
                Operand = instr.Operand is Instruction[] arr ? arr.Clone() : instr.Operand;
                SeqPoint = instr.SequencePoint;
            }

            public void Restore()
            {
                Instr.OpCode = OpCode;
                Instr.Operand = Operand is Instruction[] arr ? arr.Clone() : Operand;
                Instr.SequencePoint = SeqPoint;
            }
        }

        private readonly struct SavedLocal
        {
            public readonly Local Var;
            public readonly TypeSig Type;
            public readonly string Name;

            public SavedLocal(Local local)
            {
                Var = local;
                Type = local.Type;
                Name = local.Name;
            }

            public void Restore()
            {
                Var.Type = Type;
                Var.Name = Name;
            }
        }

        private readonly struct SavedHandler
        {
            public readonly ExceptionHandler Eh;
            public readonly ExceptionHandlerType HandlerType;
            public readonly Instruction TryStart;
            public readonly Instruction TryEnd;
            public readonly Instruction FilterStart;
            public readonly Instruction HandlerStart;
            public readonly Instruction HandlerEnd;
            public readonly ITypeDefOrRef CatchType;

            public SavedHandler(ExceptionHandler eh)
            {
                Eh = eh;
                HandlerType = eh.HandlerType;
                TryStart = eh.TryStart;
                TryEnd = eh.TryEnd;
                FilterStart = eh.FilterStart;
                HandlerStart = eh.HandlerStart;
                HandlerEnd = eh.HandlerEnd;
                CatchType = eh.CatchType;
            }

            public void Restore()
            {
                Eh.HandlerType = HandlerType;
                Eh.TryStart = TryStart;
                Eh.TryEnd = TryEnd;
                Eh.FilterStart = FilterStart;
                Eh.HandlerStart = HandlerStart;
                Eh.HandlerEnd = HandlerEnd;
                Eh.CatchType = CatchType;
            }
        }

        private readonly bool _initLocals;
        private readonly bool _keepOldMaxStack;
        private readonly ushort _maxStack;
        private readonly List<SavedInstruction> _instructions;
        private readonly List<SavedLocal> _locals;
        private readonly List<SavedHandler> _handlers;

        private CilBodySnapshot(CilBody body)
        {
            _initLocals = body.InitLocals;
            _keepOldMaxStack = body.KeepOldMaxStack;
            _maxStack = body.MaxStack;

            _instructions = new List<SavedInstruction>(body.Instructions.Count);
            foreach (var instr in body.Instructions)
                _instructions.Add(new SavedInstruction(instr));

            _locals = new List<SavedLocal>(body.Variables.Count);
            foreach (var local in body.Variables)
                _locals.Add(new SavedLocal(local));

            _handlers = new List<SavedHandler>(body.ExceptionHandlers.Count);
            foreach (var eh in body.ExceptionHandlers)
                _handlers.Add(new SavedHandler(eh));
        }

        public static CilBodySnapshot Capture(CilBody body)
        {
            if (body == null)
                throw new ArgumentNullException(nameof(body));
            return new CilBodySnapshot(body);
        }

        public void Restore(CilBody body)
        {
            if (body == null)
                throw new ArgumentNullException(nameof(body));

            body.InitLocals = _initLocals;
            body.KeepOldMaxStack = _keepOldMaxStack;
            body.MaxStack = _maxStack;

            body.Variables.Clear();
            for (int i = 0; i < _locals.Count; i++)
            {
                _locals[i].Restore();
                body.Variables.Add(_locals[i].Var);
            }

            body.Instructions.Clear();
            for (int i = 0; i < _instructions.Count; i++)
            {
                _instructions[i].Restore();
                body.Instructions.Add(_instructions[i].Instr);
            }

            body.ExceptionHandlers.Clear();
            for (int i = 0; i < _handlers.Count; i++)
            {
                _handlers[i].Restore();
                body.ExceptionHandlers.Add(_handlers[i].Eh);
            }
        }
    }

    public sealed class RuntimeSaltManager
    {
        private readonly ModuleDef _module;
        private readonly FieldDefUser _saltField;
        private readonly MethodDefUser _mixMethod;
        private readonly TypeDefUser _holderType;
        private readonly uint _saltValue;
        private readonly uint _mixMul1;
        private readonly uint _mixMul2;
        private readonly uint _mixAdd;
        private readonly int _mixRot;
        private bool _referenced;
        private bool _mixReferenced;

        public uint SaltValue => _saltValue;

        public RuntimeSaltManager(ModuleDef module, ControlFlowRng rng)
        {
            _module = module ?? throw new ArgumentNullException(nameof(module));
            if (rng == null)
                rng = new ControlFlowRng(null);

            _saltValue = rng.NextUInt32();
            if (_saltValue == 0u)
                _saltValue = rng.NextOddUInt32();

            _mixMul1 = rng.NextOddUInt32();
            _mixMul2 = rng.NextOddUInt32();
            _mixAdd = rng.NextUInt32();
            _mixRot = rng.Next(5, 28);

            string typeNs = string.Empty;
            string typeName = NamePool.RandomAscii(rng, 10);
            _holderType = new TypeDefUser(
                typeNs,
                typeName,
                module.CorLibTypes.Object.TypeDefOrRef);
            _holderType.Attributes = TypeAttributes.NotPublic | TypeAttributes.Sealed | TypeAttributes.BeforeFieldInit;

            string fieldName = NamePool.RandomAscii(rng, 9);
            _saltField = new FieldDefUser(
                fieldName,
                new FieldSig(module.CorLibTypes.Int32),
                FieldAttributes.Assembly | FieldAttributes.Static | FieldAttributes.InitOnly);
            _holderType.Fields.Add(_saltField);

            string mixName = NamePool.RandomAscii(rng, 10);
            _mixMethod = new MethodDefUser(
                mixName,
                MethodSig.CreateStatic(module.CorLibTypes.Int32, module.CorLibTypes.Int32, module.CorLibTypes.Int32),
                MethodImplAttributes.IL | MethodImplAttributes.Managed | MethodImplAttributes.NoInlining,
                MethodAttributes.Assembly | MethodAttributes.Static | MethodAttributes.HideBySig);
        }

        public FieldDef GetSaltFieldAndMarkUsed()
        {
            _referenced = true;
            return _saltField;
        }

        public MethodDef GetMixSeedMethodAndMarkUsed()
        {
            _referenced = true;
            _mixReferenced = true;
            return _mixMethod;
        }

        public uint EvaluateMixSeed(int a, int b)
        {
            uint t = unchecked(((uint)a * _mixMul1 + (uint)b) ^ _saltValue);
            t ^= (t << _mixRot) | (t >> (32 - _mixRot));
            return unchecked(t * _mixMul2 + (((uint)b ^ ((uint)a << 5)) + _mixAdd));
        }

        public bool CommitIfUsed(int transformedCount, ControlFlowRng rng)
        {
            if (transformedCount <= 0 || !_referenced)
                return false;

            if (rng == null)
                rng = new ControlFlowRng(null);

            var cctorSig = MethodSig.CreateStatic(_module.CorLibTypes.Void);
            var cctor = new MethodDefUser(
                ".cctor",
                cctorSig,
                MethodImplAttributes.IL | MethodImplAttributes.Managed,
                MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.HideBySig |
                MethodAttributes.SpecialName | MethodAttributes.RTSpecialName);

            var body = new CilBody { InitLocals = true };
            var xLoc = new Local(_module.CorLibTypes.Int32);
            var yLoc = new Local(_module.CorLibTypes.Int32);
            body.Variables.Add(xLoc);
            body.Variables.Add(yLoc);

            uint x0 = rng.NextUInt32();
            uint x1 = rng.NextUInt32();
            uint mul = rng.NextOddUInt32();
            uint targetPreXor = _saltValue ^ x1;
            uint bias = unchecked(targetPreXor - x0 * mul);

            var tickGetter = _module.Import(typeof(Environment).GetProperty("TickCount").GetGetMethod());
            var tLoc = new Local(_module.CorLibTypes.Int32);
            body.Variables.Add(tLoc);

            var instrs = body.Instructions;
            instrs.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)x0)));
            instrs.Add(Instruction.Create(OpCodes.Stloc, xLoc));
            instrs.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)x1)));
            instrs.Add(Instruction.Create(OpCodes.Stloc, yLoc));

            instrs.Add(Instruction.Create(OpCodes.Call, tickGetter));
            instrs.Add(OpCodes.Ldc_I4_1.ToInstruction());
            instrs.Add(Instruction.Create(OpCodes.Or));
            instrs.Add(Instruction.Create(OpCodes.Dup));
            instrs.Add(Instruction.Create(OpCodes.Mul));
            instrs.Add(OpCodes.Ldc_I4_7.ToInstruction());
            instrs.Add(Instruction.Create(OpCodes.And));
            instrs.Add(OpCodes.Ldc_I4_1.ToInstruction());
            instrs.Add(Instruction.Create(OpCodes.Sub));
            instrs.Add(Instruction.Create(OpCodes.Stloc, tLoc));

            instrs.Add(Instruction.Create(OpCodes.Ldloc, xLoc));
            instrs.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)mul)));
            instrs.Add(Instruction.Create(OpCodes.Mul));
            instrs.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)bias)));
            instrs.Add(Instruction.Create(OpCodes.Add));
            instrs.Add(Instruction.Create(OpCodes.Ldloc, yLoc));
            instrs.Add(Instruction.Create(OpCodes.Xor));

            MbaNode zeroNoise = MbaExpressionEngine.BuildZeroIdentity(
                rng.Next(MbaExpressionEngine.ZeroIdentityCount),
                rng.Next(2) == 1);
            zeroNoise.Emit(instrs, xLoc, yLoc);
            instrs.Add(Instruction.Create(OpCodes.Add));
            instrs.Add(Instruction.Create(OpCodes.Ldloc, tLoc));
            instrs.Add(Instruction.Create(OpCodes.Add));

            instrs.Add(Instruction.Create(OpCodes.Stsfld, _saltField));
            instrs.Add(Instruction.Create(OpCodes.Ret));

            body.MaxStack = 8;
            cctor.Body = body;
            _holderType.Methods.Add(cctor);
            if (_mixReferenced)
            {
                BuildMixSeedBody();
                _holderType.Methods.Add(_mixMethod);
            }
            _module.Types.Add(_holderType);
            return true;
        }

        private void BuildMixSeedBody()
        {
            var body = new CilBody { InitLocals = true, MaxStack = 8 };
            var tLoc = new Local(_module.CorLibTypes.UInt32);
            body.Variables.Add(tLoc);

            var ins = body.Instructions;

            ins.Add(Instruction.Create(OpCodes.Ldarg_0));
            ins.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)_mixMul1)));
            ins.Add(Instruction.Create(OpCodes.Mul));
            ins.Add(Instruction.Create(OpCodes.Ldarg_1));
            ins.Add(Instruction.Create(OpCodes.Add));
            ins.Add(Instruction.Create(OpCodes.Ldsfld, _saltField));
            ins.Add(Instruction.Create(OpCodes.Xor));
            ins.Add(Instruction.Create(OpCodes.Stloc, tLoc));

            ins.Add(Instruction.Create(OpCodes.Ldloc, tLoc));
            ins.Add(Instruction.Create(OpCodes.Ldloc, tLoc));
            ins.Add(OpCodes.Ldc_I4.ToInstruction(_mixRot));
            ins.Add(Instruction.Create(OpCodes.Shl));
            ins.Add(Instruction.Create(OpCodes.Ldloc, tLoc));
            ins.Add(OpCodes.Ldc_I4.ToInstruction(32 - _mixRot));
            ins.Add(Instruction.Create(OpCodes.Shr_Un));
            ins.Add(Instruction.Create(OpCodes.Or));
            ins.Add(Instruction.Create(OpCodes.Xor));
            ins.Add(Instruction.Create(OpCodes.Stloc, tLoc));

            ins.Add(Instruction.Create(OpCodes.Ldloc, tLoc));
            ins.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)_mixMul2)));
            ins.Add(Instruction.Create(OpCodes.Mul));
            ins.Add(Instruction.Create(OpCodes.Ldarg_1));
            ins.Add(Instruction.Create(OpCodes.Ldarg_0));
            ins.Add(OpCodes.Ldc_I4_5.ToInstruction());
            ins.Add(Instruction.Create(OpCodes.Shl));
            ins.Add(Instruction.Create(OpCodes.Xor));
            ins.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)_mixAdd)));
            ins.Add(Instruction.Create(OpCodes.Add));
            ins.Add(Instruction.Create(OpCodes.Add));
            ins.Add(Instruction.Create(OpCodes.Ret));

            _mixMethod.Body = body;
        }
    }
}
