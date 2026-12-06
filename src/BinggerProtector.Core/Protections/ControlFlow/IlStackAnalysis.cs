using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Protections.ControlFlow
{
    public enum StackValueCategory
    {
        Unknown = 0,
        Int32 = 1,
        Int64 = 2,
        NativeInt = 3,
        Float = 4,
        ObjRef = 5,
        ByRef = 6,
        ValueType = 7
    }

    public sealed class IlStackAnalysisResult
    {
        private readonly Dictionary<Instruction, int> _beforeDepth = new Dictionary<Instruction, int>();
        private readonly Dictionary<Instruction, int> _afterDepth = new Dictionary<Instruction, int>();

        public bool IsValid { get; internal set; }
        public string ErrorMessage { get; internal set; }
        public int ComputedMaxStack { get; internal set; }
        public int ReachableInstructionCount { get; internal set; }
        public int VerifiedDeadIslandInstructions { get; internal set; }

        internal void SetDepth(Instruction instr, int before, int after)
        {
            _beforeDepth[instr] = before;
            _afterDepth[instr] = after;
        }

        public bool TryGetBeforeStack(Instruction instr, out int depth)
        {
            return _beforeDepth.TryGetValue(instr, out depth);
        }

        public bool TryGetAfterStack(Instruction instr, out int depth)
        {
            return _afterDepth.TryGetValue(instr, out depth);
        }
    }

    public static class ExceptionRegionValidator
    {
        public static bool ValidateRegions(
            CilBody body,
            Dictionary<Instruction, int> indexMap,
            out string error)
        {
            error = null;
            if (body == null)
            {
                error = "Body is null.";
                return false;
            }
            if (!body.HasExceptionHandlers)
                return true;

            int n = body.Instructions.Count;
            var spans = new List<(int Start, int End, ExceptionHandler Eh, string Kind)>();

            foreach (var eh in body.ExceptionHandlers)
            {
                if (eh.TryStart == null || eh.HandlerStart == null)
                {
                    error = "ExceptionHandler missing TryStart or HandlerStart.";
                    return false;
                }
                if (!indexMap.TryGetValue(eh.TryStart, out int ts) || !indexMap.TryGetValue(eh.HandlerStart, out int hs))
                {
                    error = "ExceptionHandler start pointer is not in body.Instructions.";
                    return false;
                }

                int te = n;
                if (eh.TryEnd != null)
                {
                    if (!indexMap.TryGetValue(eh.TryEnd, out te))
                    {
                        error = "ExceptionHandler TryEnd is not in body.Instructions.";
                        return false;
                    }
                }

                int he = n;
                if (eh.HandlerEnd != null)
                {
                    if (!indexMap.TryGetValue(eh.HandlerEnd, out he))
                    {
                        error = "ExceptionHandler HandlerEnd is not in body.Instructions.";
                        return false;
                    }
                }

                if (ts < 0 || ts >= te || te > n)
                {
                    error = $"Invalid Try span [{ts}, {te}).";
                    return false;
                }
                if (hs < 0 || hs >= he || he > n)
                {
                    error = $"Invalid Handler span [{hs}, {he}).";
                    return false;
                }
                if (te > hs)
                {
                    error = $"Try span [{ts}, {te}) overlaps or follows Handler start {hs}.";
                    return false;
                }

                if (eh.HandlerType == ExceptionHandlerType.Catch && eh.CatchType == null)
                {
                    error = "Catch handler has null CatchType.";
                    return false;
                }

                if (eh.HandlerType == ExceptionHandlerType.Filter)
                {
                    if (eh.FilterStart == null || !indexMap.TryGetValue(eh.FilterStart, out int fs))
                    {
                        error = "Filter handler missing valid FilterStart.";
                        return false;
                    }
                    if (fs < te || fs >= hs)
                    {
                        error = $"Invalid Filter span [{fs}, {hs}) relative to TryEnd={te}.";
                        return false;
                    }
                    spans.Add((fs, hs, eh, "Filter"));
                }

                spans.Add((ts, te, eh, "Try"));
                spans.Add((hs, he, eh, "Handler"));
            }

            for (int i = 0; i < spans.Count; i++)
            {
                for (int j = i + 1; j < spans.Count; j++)
                {
                    var a = spans[i];
                    var b = spans[j];
                    if (a.End <= b.Start || b.End <= a.Start)
                        continue;
                    if (a.Start == b.Start && a.End == b.End && a.Kind == "Try" && b.Kind == "Try")
                        continue;
                    bool aContainsB = a.Start <= b.Start && a.End >= b.End;
                    bool bContainsA = b.Start <= a.Start && b.End >= a.End;
                    if (!aContainsB && !bContainsA)
                    {
                        error = $"Partially overlapping EH regions [{a.Start},{a.End}) and [{b.Start},{b.End}).";
                        return false;
                    }
                }
            }

            var instrs = body.Instructions;
            for (int i = 0; i < n; i++)
            {
                Instruction instr = instrs[i];
                Code code = instr.OpCode.Code;

                if (code == Code.Endfinally)
                {
                    if (!IsInsideHandlerKind(i, spans, ExceptionHandlerType.Finally) &&
                        !IsInsideHandlerKind(i, spans, ExceptionHandlerType.Fault))
                    {
                        error = $"endfinally at IL index {i} outside finally/fault.";
                        return false;
                    }
                }
                else if (code == Code.Endfilter)
                {
                    if (!IsInsideFilter(i, spans))
                    {
                        error = $"endfilter at IL index {i} outside filter.";
                        return false;
                    }
                }
                else if (code == Code.Rethrow)
                {
                    if (!IsInsideHandlerKind(i, spans, ExceptionHandlerType.Catch))
                    {
                        error = $"rethrow at IL index {i} outside catch.";
                        return false;
                    }
                }
                else if (code == Code.Leave || code == Code.Leave_S)
                {
                    if (IsInsideFilter(i, spans) ||
                        IsInnermostFinallyOrFault(i, spans))
                    {
                        error = $"Illegal leave instruction at IL index {i} inside finally/fault/filter.";
                        return false;
                    }
                    if (!(instr.Operand is Instruction target) || !indexMap.TryGetValue(target, out int targetIdx))
                    {
                        error = $"leave at IL index {i} has invalid target.";
                        return false;
                    }
                    if (!IsLegalLeaveTarget(i, targetIdx, spans))
                    {
                        error = $"leave at IL index {i} branches illegally into protected region {targetIdx}.";
                        return false;
                    }
                }
                else if (instr.OpCode.FlowControl == FlowControl.Branch || instr.OpCode.FlowControl == FlowControl.Cond_Branch)
                {
                    if (instr.Operand is Instruction bTarget)
                    {
                        if (!indexMap.TryGetValue(bTarget, out int tIdx) || !IsLegalBranchTarget(i, tIdx, spans))
                        {
                            error = $"Branch at IL index {i} crosses EH region boundary illegally.";
                            return false;
                        }
                    }
                    else if (instr.Operand is Instruction[] swTargets)
                    {
                        foreach (var sw in swTargets)
                        {
                            if (sw == null || !indexMap.TryGetValue(sw, out int swIdx) || !IsLegalBranchTarget(i, swIdx, spans))
                            {
                                error = $"Switch at IL index {i} crosses EH region boundary illegally.";
                                return false;
                            }
                        }
                    }
                }
            }

            return true;
        }

        private static bool IsInsideHandlerKind(
            int idx,
            List<(int Start, int End, ExceptionHandler Eh, string Kind)> spans,
            ExceptionHandlerType kind)
        {
            foreach (var s in spans)
            {
                if (s.Kind == "Handler" && s.Eh.HandlerType == kind && idx >= s.Start && idx < s.End)
                    return true;
            }
            return false;
        }

        private static bool IsInnermostFinallyOrFault(
            int idx,
            List<(int Start, int End, ExceptionHandler Eh, string Kind)> spans)
        {
            int bestSpanLen = int.MaxValue;
            ExceptionHandlerType? bestType = null;
            string bestKind = null;
            foreach (var s in spans)
            {
                if (idx >= s.Start && idx < s.End)
                {
                    int len = s.End - s.Start;
                    if (len < bestSpanLen)
                    {
                        bestSpanLen = len;
                        bestType = s.Eh.HandlerType;
                        bestKind = s.Kind;
                    }
                }
            }
            return bestKind == "Handler" && (bestType == ExceptionHandlerType.Finally || bestType == ExceptionHandlerType.Fault);
        }

        private static bool IsInsideFilter(int idx, List<(int Start, int End, ExceptionHandler Eh, string Kind)> spans)
        {
            foreach (var s in spans)
            {
                if (s.Kind == "Filter" && idx >= s.Start && idx < s.End)
                    return true;
            }
            return false;
        }

        private static bool IsLegalBranchTarget(
            int src,
            int dst,
            List<(int Start, int End, ExceptionHandler Eh, string Kind)> spans)
        {
            foreach (var s in spans)
            {
                bool srcIn = src >= s.Start && src < s.End;
                bool dstIn = dst >= s.Start && dst < s.End;
                if (srcIn && !dstIn)
                    return false;
                if (!srcIn && dstIn)
                {

                    if (s.Kind != "Try" || dst != s.Start)
                        return false;
                }
            }
            return true;
        }

        private static bool IsLegalLeaveTarget(
            int src,
            int dst,
            List<(int Start, int End, ExceptionHandler Eh, string Kind)> spans)
        {
            foreach (var s in spans)
            {
                bool srcIn = src >= s.Start && src < s.End;
                bool dstIn = dst >= s.Start && dst < s.End;
                if (!srcIn && dstIn)
                {

                    if (s.Kind != "Try" || dst != s.Start)
                        return false;
                }
            }
            return true;
        }
    }

    public static class IlStackAnalysis
    {
        public static IlStackAnalysisResult Analyze(MethodDef method, bool verifyDeadIslands = true)
        {
            var res = new IlStackAnalysisResult { IsValid = false };
            if (method == null || !method.HasBody || method.Body.Instructions.Count == 0)
            {
                res.ErrorMessage = "Method has no IL body.";
                return res;
            }

            CilBody body = method.Body;
            var instrs = body.Instructions;
            int n = instrs.Count;

            var indexMap = new Dictionary<Instruction, int>(n);
            for (int i = 0; i < n; i++)
                indexMap[instrs[i]] = i;

            if (!ExceptionRegionValidator.ValidateRegions(body, indexMap, out string ehErr))
            {
                res.ErrorMessage = ehErr;
                return res;
            }

            int argCount = (method.HasThis ? 1 : 0) + (method.MethodSig?.Params.Count ?? 0);
            int localCount = body.Variables.Count;
            bool hasReturn = method.HasReturnType;

            var entryStacks = new StackValueCategory[n][];
            var queue = new Queue<int>();

            bool EnqueueState(int idx, StackValueCategory[] incoming)
            {
                if (idx < 0 || idx >= n)
                    return false;
                if (entryStacks[idx] == null)
                {
                    entryStacks[idx] = CloneStack(incoming);
                    queue.Enqueue(idx);
                    return true;
                }
                if (!MergeStacks(entryStacks[idx], incoming, out string _, out bool changed))
                    return false;
                if (changed)
                    queue.Enqueue(idx);
                return true;
            }

            EnqueueState(0, Array.Empty<StackValueCategory>());

            if (body.HasExceptionHandlers)
            {
                foreach (var eh in body.ExceptionHandlers)
                {
                    if (!indexMap.TryGetValue(eh.TryStart, out int ts) || !indexMap.TryGetValue(eh.HandlerStart, out int hs))
                    {
                        res.ErrorMessage = "EH start pointer missing.";
                        return res;
                    }

                    var handlerStack = (eh.HandlerType == ExceptionHandlerType.Catch || eh.HandlerType == ExceptionHandlerType.Filter)
                        ? new[] { StackValueCategory.ObjRef }
                        : Array.Empty<StackValueCategory>();

                    if (!EnqueueState(hs, handlerStack))
                    {
                        res.ErrorMessage = $"EH HandlerStart stack merge mismatch at IL index {hs}.";
                        return res;
                    }

                    if (eh.HandlerType == ExceptionHandlerType.Filter && eh.FilterStart != null)
                    {
                        int fs = indexMap[eh.FilterStart];
                        if (!EnqueueState(fs, new[] { StackValueCategory.ObjRef }))
                        {
                            res.ErrorMessage = $"EH FilterStart stack merge mismatch at IL index {fs}.";
                            return res;
                        }
                    }
                }
            }

            int maxObservedStack = 0;

            bool ProcessWorklist(ref int visitedCounter)
            {
                while (queue.Count > 0)
                {
                    int idx = queue.Dequeue();
                    visitedCounter++;
                    Instruction instr = instrs[idx];
                    StackValueCategory[] inStack = entryStacks[idx];
                    if (inStack.Length > maxObservedStack)
                        maxObservedStack = inStack.Length;

                    if (!ValidateAndStepInstruction(
                        instr, idx, hasReturn, argCount, localCount, body, indexMap, inStack,
                        out StackValueCategory[] outStack, out string stepErr))
                    {
                        res.ErrorMessage = stepErr;
                        return false;
                    }

                    if (outStack.Length > maxObservedStack)
                        maxObservedStack = outStack.Length;

                    res.SetDepth(instr, inStack.Length, outStack.Length);

                    Code code = instr.OpCode.Code;
                    FlowControl fc = instr.OpCode.FlowControl;

                    if (fc == FlowControl.Return || fc == FlowControl.Throw ||
                        code == Code.Endfinally || code == Code.Endfilter ||
                        code == Code.Rethrow || code == Code.Jmp)
                    {
                        continue;
                    }

                    if (code == Code.Leave || code == Code.Leave_S)
                    {
                        if (!(instr.Operand is Instruction lTarget) || !indexMap.TryGetValue(lTarget, out int lIdx))
                        {
                            res.ErrorMessage = $"Invalid leave target at IL index {idx}.";
                            return false;
                        }
                        if (!EnqueueState(lIdx, Array.Empty<StackValueCategory>()))
                        {
                            res.ErrorMessage = $"Stack mismatch at leave target IL index {lIdx}.";
                            return false;
                        }
                        continue;
                    }

                    if (fc == FlowControl.Branch)
                    {
                        if (!(instr.Operand is Instruction bTarget) || !indexMap.TryGetValue(bTarget, out int bIdx))
                        {
                            res.ErrorMessage = $"Invalid branch target at IL index {idx}.";
                            return false;
                        }
                        if (!EnqueueState(bIdx, outStack))
                        {
                            res.ErrorMessage = $"Stack mismatch at branch target IL index {bIdx} from {idx}.";
                            return false;
                        }
                        continue;
                    }

                    if (fc == FlowControl.Cond_Branch)
                    {
                        if (code == Code.Switch)
                        {
                            if (!(instr.Operand is Instruction[] swTargets))
                            {
                                res.ErrorMessage = $"Switch without targets at IL index {idx}.";
                                return false;
                            }
                            foreach (var sw in swTargets)
                            {
                                if (sw == null || !indexMap.TryGetValue(sw, out int swIdx))
                                {
                                    res.ErrorMessage = $"Invalid switch target at IL index {idx}.";
                                    return false;
                                }
                                if (!EnqueueState(swIdx, outStack))
                                {
                                    res.ErrorMessage = $"Stack mismatch at switch target IL index {swIdx} from {idx}.";
                                    return false;
                                }
                            }
                        }
                        else
                        {
                            if (!(instr.Operand is Instruction cTarget) || !indexMap.TryGetValue(cTarget, out int cIdx))
                            {
                                res.ErrorMessage = $"Invalid conditional branch target at IL index {idx}.";
                                return false;
                            }
                            if (!EnqueueState(cIdx, outStack))
                            {
                                res.ErrorMessage = $"Stack mismatch at cond branch target IL index {cIdx} from {idx}.";
                                return false;
                            }
                        }

                        if (idx + 1 >= n)
                        {
                            res.ErrorMessage = $"Conditional branch at end of method IL index {idx}.";
                            return false;
                        }
                        if (!EnqueueState(idx + 1, outStack))
                        {
                            res.ErrorMessage = $"Stack mismatch on conditional fallthrough to IL index {idx + 1}.";
                            return false;
                        }
                        continue;
                    }

                    if (idx + 1 >= n)
                    {
                        res.ErrorMessage = $"Fallthrough past end of method body at IL index {idx} ({instr.OpCode}).";
                        return false;
                    }
                    if (!EnqueueState(idx + 1, outStack))
                    {
                        res.ErrorMessage = $"Stack mismatch on fallthrough to IL index {idx + 1} from {idx}.";
                        return false;
                    }
                }
                return true;
            }

            int reachableCount = 0;
            if (!ProcessWorklist(ref reachableCount))
                return res;
            res.ReachableInstructionCount = reachableCount;

            int deadCount = 0;
            if (verifyDeadIslands)
            {
                for (int i = 0; i < n; i++)
                {
                    if (entryStacks[i] == null)
                    {
                        EnqueueState(i, Array.Empty<StackValueCategory>());
                        if (!ProcessWorklist(ref deadCount))
                            return res;
                    }
                }
            }

            res.VerifiedDeadIslandInstructions = deadCount;
            res.ComputedMaxStack = Math.Max(1, Math.Max(maxObservedStack, 8));
            res.IsValid = true;
            return res;
        }

        private static bool ValidateAndStepInstruction(
            Instruction instr,
            int idx,
            bool hasReturn,
            int argCount,
            int localCount,
            CilBody body,
            Dictionary<Instruction, int> indexMap,
            StackValueCategory[] inStack,
            out StackValueCategory[] outStack,
            out string error)
        {
            error = null;
            outStack = null;
            Code code = instr.OpCode.Code;

            if (!ValidateOperandBounds(instr, idx, argCount, localCount, body, indexMap, out error))
                return false;

            if (code == Code.Ret)
            {
                int expected = hasReturn ? 1 : 0;
                if (inStack.Length != expected)
                {
                    error = $"ret at IL index {idx} expected stack={expected} but found {inStack.Length}.";
                    return false;
                }
                outStack = Array.Empty<StackValueCategory>();
                return true;
            }

            if (code == Code.Leave || code == Code.Leave_S)
            {
                outStack = Array.Empty<StackValueCategory>();
                return true;
            }

            if (code == Code.Endfinally)
            {
                if (inStack.Length != 0)
                {
                    error = $"endfinally at IL index {idx} expected stack=0 but found {inStack.Length}.";
                    return false;
                }
                outStack = Array.Empty<StackValueCategory>();
                return true;
            }

            if (code == Code.Endfilter)
            {
                if (inStack.Length != 1)
                {
                    error = $"endfilter at IL index {idx} expected stack=1 but found {inStack.Length}.";
                    return false;
                }
                outStack = Array.Empty<StackValueCategory>();
                return true;
            }

            if (code == Code.Throw)
            {
                if (inStack.Length < 1)
                {
                    error = $"throw at IL index {idx} underflow.";
                    return false;
                }
                outStack = Array.Empty<StackValueCategory>();
                return true;
            }

            if (code == Code.Rethrow)
            {
                outStack = Array.Empty<StackValueCategory>();
                return true;
            }

            if (code == Code.Dup)
            {
                if (inStack.Length < 1)
                {
                    error = $"dup at IL index {idx} stack underflow.";
                    return false;
                }
                outStack = new StackValueCategory[inStack.Length + 1];
                Array.Copy(inStack, outStack, inStack.Length);
                outStack[inStack.Length] = inStack[inStack.Length - 1];
                return true;
            }

            instr.CalculateStackUsage(hasReturn, out int pushes, out int pops);

            if (inStack.Length < pops)
            {
                error = $"Stack underflow at IL index {idx} ({instr.OpCode}): depth={inStack.Length}, pops={pops}.";
                return false;
            }

            int afterPop = inStack.Length - pops;
            outStack = new StackValueCategory[afterPop + pushes];
            if (afterPop > 0)
                Array.Copy(inStack, outStack, afterPop);

            if (pushes == 1)
                outStack[afterPop] = InferPushCategory(instr, inStack, body);
            else
            {
                for (int k = 0; k < pushes; k++)
                    outStack[afterPop + k] = StackValueCategory.Unknown;
            }

            return true;
        }

        private static bool ValidateOperandBounds(
            Instruction instr,
            int idx,
            int argCount,
            int localCount,
            CilBody body,
            Dictionary<Instruction, int> indexMap,
            out string error)
        {
            error = null;
            Code code = instr.OpCode.Code;

            switch (code)
            {
                case Code.Ldloc_0: if (localCount <= 0) { error = $"Invalid ldloc.0 at {idx}."; return false; } break;
                case Code.Ldloc_1: if (localCount <= 1) { error = $"Invalid ldloc.1 at {idx}."; return false; } break;
                case Code.Ldloc_2: if (localCount <= 2) { error = $"Invalid ldloc.2 at {idx}."; return false; } break;
                case Code.Ldloc_3: if (localCount <= 3) { error = $"Invalid ldloc.3 at {idx}."; return false; } break;
                case Code.Stloc_0: if (localCount <= 0) { error = $"Invalid stloc.0 at {idx}."; return false; } break;
                case Code.Stloc_1: if (localCount <= 1) { error = $"Invalid stloc.1 at {idx}."; return false; } break;
                case Code.Stloc_2: if (localCount <= 2) { error = $"Invalid stloc.2 at {idx}."; return false; } break;
                case Code.Stloc_3: if (localCount <= 3) { error = $"Invalid stloc.3 at {idx}."; return false; } break;

                case Code.Ldloc:
                case Code.Ldloc_S:
                case Code.Stloc:
                case Code.Stloc_S:
                case Code.Ldloca:
                case Code.Ldloca_S:
                    if (!(instr.Operand is Local loc) || !body.Variables.Contains(loc))
                    {
                        error = $"Local operand missing from body.Variables at IL index {idx}.";
                        return false;
                    }
                    break;

                case Code.Ldarg_0: if (argCount <= 0) { error = $"Invalid ldarg.0 at {idx}."; return false; } break;
                case Code.Ldarg_1: if (argCount <= 1) { error = $"Invalid ldarg.1 at {idx}."; return false; } break;
                case Code.Ldarg_2: if (argCount <= 2) { error = $"Invalid ldarg.2 at {idx}."; return false; } break;
                case Code.Ldarg_3: if (argCount <= 3) { error = $"Invalid ldarg.3 at {idx}."; return false; } break;
            }

            if (instr.Operand is Instruction target && !indexMap.ContainsKey(target))
            {
                error = $"Branch target not found in body.Instructions at IL index {idx}.";
                return false;
            }
            if (instr.Operand is Instruction[] targets)
            {
                foreach (var t in targets)
                {
                    if (t == null || !indexMap.ContainsKey(t))
                    {
                        error = $"Switch target not found in body.Instructions at IL index {idx}.";
                        return false;
                    }
                }
            }

            return true;
        }

        private static StackValueCategory InferPushCategory(Instruction instr, StackValueCategory[] inStack, CilBody body)
        {
            switch (instr.OpCode.Code)
            {
                case Code.Ldc_I4:
                case Code.Ldc_I4_S:
                case Code.Ldc_I4_M1:
                case Code.Ldc_I4_0:
                case Code.Ldc_I4_1:
                case Code.Ldc_I4_2:
                case Code.Ldc_I4_3:
                case Code.Ldc_I4_4:
                case Code.Ldc_I4_5:
                case Code.Ldc_I4_6:
                case Code.Ldc_I4_7:
                case Code.Ldc_I4_8:
                case Code.Ceq:
                case Code.Cgt:
                case Code.Cgt_Un:
                case Code.Clt:
                case Code.Clt_Un:
                case Code.Conv_I1:
                case Code.Conv_U1:
                case Code.Conv_I2:
                case Code.Conv_U2:
                case Code.Conv_I4:
                case Code.Conv_U4:
                case Code.Sizeof:
                case Code.Ldlen:
                    return StackValueCategory.Int32;

                case Code.Ldc_I8:
                case Code.Conv_I8:
                case Code.Conv_U8:
                    return StackValueCategory.Int64;

                case Code.Conv_I:
                case Code.Conv_U:
                case Code.Localloc:
                    return StackValueCategory.NativeInt;

                case Code.Ldc_R4:
                case Code.Ldc_R8:
                case Code.Conv_R4:
                case Code.Conv_R8:
                case Code.Conv_R_Un:
                    return StackValueCategory.Float;

                case Code.Ldnull:
                case Code.Ldstr:
                case Code.Newarr:
                case Code.Castclass:
                case Code.Isinst:
                case Code.Box:
                    return StackValueCategory.ObjRef;

                case Code.Newobj:
                    if (instr.Operand is IMethod ctor && ctor.DeclaringType is TypeDef td)
                        return td.IsValueType ? StackValueCategory.ValueType : StackValueCategory.ObjRef;
                    return StackValueCategory.Unknown;

                case Code.Ldloca:
                case Code.Ldloca_S:
                case Code.Ldarga:
                case Code.Ldarga_S:
                case Code.Ldflda:
                case Code.Ldsflda:
                case Code.Ldelema:
                    return StackValueCategory.ByRef;

                case Code.Ldloc:
                case Code.Ldloc_S:
                    if (instr.Operand is Local l) return CategoryFromTypeSig(l.Type);
                    return StackValueCategory.Unknown;
                case Code.Ldloc_0: return body.Variables.Count > 0 ? CategoryFromTypeSig(body.Variables[0].Type) : StackValueCategory.Unknown;
                case Code.Ldloc_1: return body.Variables.Count > 1 ? CategoryFromTypeSig(body.Variables[1].Type) : StackValueCategory.Unknown;
                case Code.Ldloc_2: return body.Variables.Count > 2 ? CategoryFromTypeSig(body.Variables[2].Type) : StackValueCategory.Unknown;
                case Code.Ldloc_3: return body.Variables.Count > 3 ? CategoryFromTypeSig(body.Variables[3].Type) : StackValueCategory.Unknown;

                case Code.Ldsfld:
                case Code.Ldfld:
                    if (instr.Operand is IField fld && fld.FieldSig != null)
                        return CategoryFromTypeSig(fld.FieldSig.Type);
                    return StackValueCategory.Unknown;

                case Code.Call:
                case Code.Callvirt:
                    if (instr.Operand is IMethod m && m.MethodSig != null)
                        return CategoryFromTypeSig(m.MethodSig.RetType);
                    return StackValueCategory.Unknown;

                case Code.Add:
                case Code.Sub:
                case Code.Mul:
                case Code.Div:
                case Code.Div_Un:
                case Code.Rem:
                case Code.Rem_Un:
                case Code.And:
                case Code.Or:
                case Code.Xor:
                case Code.Shl:
                case Code.Shr:
                case Code.Shr_Un:
                    if (inStack.Length >= 2)
                    {
                        var a = inStack[inStack.Length - 2];
                        var b = inStack[inStack.Length - 1];
                        if (a == b) return a;
                        if (a == StackValueCategory.NativeInt || b == StackValueCategory.NativeInt)
                            return StackValueCategory.NativeInt;
                    }
                    return StackValueCategory.Unknown;

                case Code.Neg:
                case Code.Not:
                    return inStack.Length >= 1 ? inStack[inStack.Length - 1] : StackValueCategory.Unknown;

                default:
                    return StackValueCategory.Unknown;
            }
        }

        private static StackValueCategory CategoryFromTypeSig(TypeSig sig)
        {
            if (sig == null)
                return StackValueCategory.Unknown;

            sig = sig.RemovePinnedAndModifiers();
            switch (sig.ElementType)
            {
                case ElementType.Boolean:
                case ElementType.Char:
                case ElementType.I1:
                case ElementType.U1:
                case ElementType.I2:
                case ElementType.U2:
                case ElementType.I4:
                case ElementType.U4:
                    return StackValueCategory.Int32;

                case ElementType.I8:
                case ElementType.U8:
                    return StackValueCategory.Int64;

                case ElementType.I:
                case ElementType.U:
                case ElementType.Ptr:
                case ElementType.FnPtr:
                    return StackValueCategory.NativeInt;

                case ElementType.R4:
                case ElementType.R8:
                    return StackValueCategory.Float;

                case ElementType.ByRef:
                    return StackValueCategory.ByRef;

                case ElementType.ValueType:

                    return StackValueCategory.Unknown;

                case ElementType.Class:
                case ElementType.Object:
                case ElementType.String:
                case ElementType.Array:
                case ElementType.SZArray:
                    return StackValueCategory.ObjRef;

                default:
                    return StackValueCategory.Unknown;
            }
        }

        private static StackValueCategory[] CloneStack(StackValueCategory[] s)
        {
            if (s.Length == 0)
                return Array.Empty<StackValueCategory>();
            var copy = new StackValueCategory[s.Length];
            Array.Copy(s, copy, s.Length);
            return copy;
        }

        private static bool MergeStacks(
            StackValueCategory[] target,
            StackValueCategory[] incoming,
            out string error,
            out bool changed)
        {
            changed = false;
            error = null;
            if (target.Length != incoming.Length)
            {
                error = $"Stack height mismatch: {target.Length} vs {incoming.Length}.";
                return false;
            }

            for (int i = 0; i < target.Length; i++)
            {
                var a = target[i];
                var b = incoming[i];
                if (a == b)
                    continue;
                if (a == StackValueCategory.Unknown)
                {
                    target[i] = b;
                    changed = true;
                    continue;
                }
                if (b == StackValueCategory.Unknown)
                    continue;

                if ((a == StackValueCategory.Int32 && b == StackValueCategory.NativeInt) ||
                    (a == StackValueCategory.NativeInt && b == StackValueCategory.Int32))
                {
                    if (target[i] != StackValueCategory.NativeInt)
                    {
                        target[i] = StackValueCategory.NativeInt;
                        changed = true;
                    }
                    continue;
                }

                error = $"Incompatible stack slot {i} categories: {a} vs {b}.";
                return false;
            }

            return true;
        }
    }

    public static class ControlFlowVerifier
    {
        public static bool VerifyAndComputeMaxStack(MethodDef method, bool verifyDeadIslands, out int maxStack, out string error)
        {
            maxStack = 8;
            IlStackAnalysisResult res = IlStackAnalysis.Analyze(method, verifyDeadIslands);
            if (!res.IsValid)
            {
                error = res.ErrorMessage;
                return false;
            }

            if (method.HasBody && method.Body != null)
            {
                if (!dnlib.DotNet.Writer.MaxStackCalculator.GetMaxStack(
                    method.Body.Instructions,
                    method.Body.ExceptionHandlers,
                    out uint dnlibMaxStack))
                {
                    error = "dnlib MaxStackCalculator rejected transformed body.";
                    return false;
                }
                maxStack = Math.Max(res.ComputedMaxStack, (int)Math.Min(ushort.MaxValue, dnlibMaxStack));
            }
            else
            {
                maxStack = res.ComputedMaxStack;
            }

            error = null;
            return true;
        }
    }
}
