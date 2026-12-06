using System;
using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Protections.ControlFlow
{
    public enum ScopeType
    {
        Method = 0,
        Try = 1,
        Handler = 2,
        Filter = 3
    }

    public abstract class BlockBase
    {
        public ScopeBlock Parent { get; internal set; }
    }

    public sealed class InstrBlock : BlockBase
    {
        public List<Instruction> Instructions { get; } = new List<Instruction>();
    }

    public sealed class ScopeBlock : BlockBase
    {
        public ScopeType Type { get; }
        public List<ExceptionHandler> AssociatedHandlers { get; } = new List<ExceptionHandler>();
        public List<BlockBase> Children { get; } = new List<BlockBase>();

        public ScopeBlock(ScopeType type)
        {
            Type = type;
        }

        public ExceptionHandler PrimaryHandler => AssociatedHandlers.Count > 0 ? AssociatedHandlers[0] : null;

        public Instruction TryGetFirstInstruction()
        {
            foreach (var child in Children)
            {
                if (child is InstrBlock ib)
                {
                    if (ib.Instructions.Count > 0)
                        return ib.Instructions[0];
                }
                else if (child is ScopeBlock sb)
                {
                    Instruction found = sb.TryGetFirstInstruction();
                    if (found != null)
                        return found;
                }
            }
            return null;
        }

        public bool CommitToBody(CilBody body)
        {
            if (body == null)
                throw new ArgumentNullException(nameof(body));

            var emitted = new List<Instruction>();
            var spans = new List<(ScopeBlock Scope, int StartIndex, int ExclusiveEndIndex)>();

            CollectInstructions(this, emitted, spans);
            if (emitted.Count == 0)
                return false;

            foreach (var span in spans)
            {
                if (span.StartIndex >= span.ExclusiveEndIndex)
                    return false;

                Instruction startInstr = emitted[span.StartIndex];
                Instruction exclusiveEndInstr = span.ExclusiveEndIndex < emitted.Count
                    ? emitted[span.ExclusiveEndIndex]
                    : null;

                if (span.Scope.Type == ScopeType.Try)
                {
                    foreach (var eh in span.Scope.AssociatedHandlers)
                    {
                        eh.TryStart = startInstr;
                        eh.TryEnd = exclusiveEndInstr;
                    }
                }
                else if (span.Scope.Type == ScopeType.Filter && span.Scope.PrimaryHandler != null)
                {
                    span.Scope.PrimaryHandler.FilterStart = startInstr;
                }
                else if (span.Scope.Type == ScopeType.Handler && span.Scope.PrimaryHandler != null)
                {
                    span.Scope.PrimaryHandler.HandlerStart = startInstr;
                    span.Scope.PrimaryHandler.HandlerEnd = exclusiveEndInstr;
                }
            }

            body.Instructions.Clear();
            foreach (var instr in emitted)
                body.Instructions.Add(instr);

            return true;
        }

        private static void CollectInstructions(
            ScopeBlock scope,
            List<Instruction> emitted,
            List<(ScopeBlock Scope, int StartIndex, int ExclusiveEndIndex)> spans)
        {
            int startIdx = emitted.Count;
            foreach (var child in scope.Children)
            {
                if (child is InstrBlock ib)
                {
                    foreach (var instr in ib.Instructions)
                        emitted.Add(instr);
                }
                else if (child is ScopeBlock childScope)
                {
                    CollectInstructions(childScope, emitted, spans);
                }
            }
            int endIdx = emitted.Count;
            if (scope.Type != ScopeType.Method)
                spans.Add((scope, startIdx, endIdx));
        }
    }

    public sealed class StatementBlock
    {
        public int Id { get; set; }
        public List<Instruction> Instructions { get; } = new List<Instruction>();
        public Instruction Entry => Instructions[0];
        public Instruction Tail => Instructions[Instructions.Count - 1];
        public HashSet<Instruction> InternalInstructionSet { get; } = new HashSet<Instruction>();
        public List<int> Successors { get; } = new List<int>();
        public List<int> Predecessors { get; } = new List<int>();
        public bool HasExternalIncomingEdge { get; set; }
    }

    public sealed class BlockCfgResult
    {
        public List<StatementBlock> Statements { get; } = new List<StatementBlock>();
        public Dictionary<Instruction, int> EntryToBlockIndex { get; } = new Dictionary<Instruction, int>();
        public int ConditionalBranchCount { get; set; }
        public int UnconditionalBranchCount { get; set; }
        public int SwitchCount { get; set; }
        public int LoopBackEdgeCount { get; set; }
    }

    public static class ControlFlowAnalyzer
    {
        private sealed class ScopeEvent
        {
            public ScopeType Type;
            public int StartIdx;
            public int EndIdx;
            public List<ExceptionHandler> Handlers;
            public ScopeBlock BuiltScope;
        }

        public static ScopeBlock ParseScopes(CilBody body)
        {
            if (body == null || body.Instructions.Count == 0)
                return null;

            var instrList = body.Instructions;
            int n = instrList.Count;
            var indexMap = new Dictionary<Instruction, int>(n);
            for (int i = 0; i < n; i++)
                indexMap[instrList[i]] = i;

            var root = new ScopeBlock(ScopeType.Method);
            if (!body.HasExceptionHandlers)
            {
                var block = new InstrBlock { Parent = root };
                block.Instructions.AddRange(instrList);
                root.Children.Add(block);
                return root;
            }

            if (!ExceptionRegionValidator.ValidateRegions(body, indexMap, out _))
                return null;

            var openEvents = new Dictionary<int, List<ScopeEvent>>();
            var closeEvents = new Dictionary<int, List<ScopeEvent>>();
            var tryGroups = new Dictionary<(int Start, int End), ScopeEvent>();

            foreach (var eh in body.ExceptionHandlers)
            {
                int ts = indexMap[eh.TryStart];
                int te = eh.TryEnd != null ? indexMap[eh.TryEnd] : n;
                var tryKey = (ts, te);
                if (!tryGroups.TryGetValue(tryKey, out ScopeEvent tryEv))
                {
                    tryEv = new ScopeEvent
                    {
                        Type = ScopeType.Try,
                        StartIdx = ts,
                        EndIdx = te,
                        Handlers = new List<ExceptionHandler>()
                    };
                    tryGroups[tryKey] = tryEv;
                    AddEvent(openEvents, ts, tryEv);
                    AddEvent(closeEvents, te, tryEv);
                }
                tryEv.Handlers.Add(eh);

                if (eh.HandlerType == ExceptionHandlerType.Filter && eh.FilterStart != null)
                {
                    int fs = indexMap[eh.FilterStart];
                    int fe = indexMap[eh.HandlerStart];
                    var filterEv = new ScopeEvent
                    {
                        Type = ScopeType.Filter,
                        StartIdx = fs,
                        EndIdx = fe,
                        Handlers = new List<ExceptionHandler> { eh }
                    };
                    AddEvent(openEvents, fs, filterEv);
                    AddEvent(closeEvents, fe, filterEv);
                }

                int hs = indexMap[eh.HandlerStart];
                int he = eh.HandlerEnd != null ? indexMap[eh.HandlerEnd] : n;
                var handlerEv = new ScopeEvent
                {
                    Type = ScopeType.Handler,
                    StartIdx = hs,
                    EndIdx = he,
                    Handlers = new List<ExceptionHandler> { eh }
                };
                AddEvent(openEvents, hs, handlerEv);
                AddEvent(closeEvents, he, handlerEv);
            }

            var scopeStack = new Stack<ScopeEvent>();
            var activeInstrBlocks = new Stack<InstrBlock>();
            var rootEvent = new ScopeEvent { Type = ScopeType.Method, StartIdx = 0, EndIdx = n, BuiltScope = root };
            scopeStack.Push(rootEvent);

            for (int i = 0; i <= n; i++)
            {

                if (closeEvents.TryGetValue(i, out List<ScopeEvent> toClose))
                {

                    var remaining = new HashSet<ScopeEvent>(toClose);
                    while (remaining.Count > 0)
                    {
                        if (scopeStack.Count <= 1)
                            return null;
                        ScopeEvent top = scopeStack.Peek();
                        if (!remaining.Remove(top))
                            return null;
                        scopeStack.Pop();
                    }
                }

                if (i == n)
                    break;

                if (openEvents.TryGetValue(i, out List<ScopeEvent> toOpen))
                {
                    toOpen.Sort((a, b) =>
                    {
                        int spanCmp = (b.EndIdx - b.StartIdx).CompareTo(a.EndIdx - a.StartIdx);
                        if (spanCmp != 0) return spanCmp;
                        return ((int)a.Type).CompareTo((int)b.Type);
                    });

                    foreach (var ev in toOpen)
                    {
                        var childScope = new ScopeBlock(ev.Type)
                        {
                            Parent = scopeStack.Peek().BuiltScope
                        };
                        childScope.AssociatedHandlers.AddRange(ev.Handlers);
                        ev.BuiltScope = childScope;
                        scopeStack.Peek().BuiltScope.Children.Add(childScope);
                        scopeStack.Push(ev);
                    }
                }

                ScopeBlock currentScope = scopeStack.Peek().BuiltScope;
                InstrBlock ib;
                if (currentScope.Children.Count > 0 && currentScope.Children[currentScope.Children.Count - 1] is InstrBlock tailIb)
                {
                    ib = tailIb;
                }
                else
                {
                    ib = new InstrBlock { Parent = currentScope };
                    currentScope.Children.Add(ib);
                }

                ib.Instructions.Add(instrList[i]);
            }

            if (scopeStack.Count != 1)
                return null;

            return root;
        }

        private static void AddEvent(Dictionary<int, List<ScopeEvent>> map, int index, ScopeEvent ev)
        {
            if (!map.TryGetValue(index, out List<ScopeEvent> list))
            {
                list = new List<ScopeEvent>();
                map[index] = list;
            }
            list.Add(ev);
        }

        public static BlockCfgResult AnalyzeInstrBlock(
            InstrBlock block,
            CilBody fullBody,
            IlStackAnalysisResult stackAnalysis,
            int maxStraightLineChunk = 0)
        {
            var result = new BlockCfgResult();
            if (block == null || block.Instructions.Count == 0)
                return result;

            var blockInstrSet = new HashSet<Instruction>(block.Instructions);

            var splitTargets = CollectAllBranchTargets(fullBody);

            var externallyTargeted = new HashSet<Instruction>();
            foreach (var instr in fullBody.Instructions)
            {
                if (blockInstrSet.Contains(instr))
                    continue;

                if (instr.Operand is Instruction target && blockInstrSet.Contains(target))
                    externallyTargeted.Add(target);
                else if (instr.Operand is Instruction[] targets)
                {
                    foreach (var t in targets)
                    {
                        if (t != null && blockInstrSet.Contains(t))
                            externallyTargeted.Add(t);
                    }
                }
            }

            if (fullBody.HasExceptionHandlers)
            {
                foreach (var eh in fullBody.ExceptionHandlers)
                {
                    if (eh.TryStart != null && blockInstrSet.Contains(eh.TryStart))
                        externallyTargeted.Add(eh.TryStart);
                    if (eh.HandlerStart != null && blockInstrSet.Contains(eh.HandlerStart))
                        externallyTargeted.Add(eh.HandlerStart);
                    if (eh.FilterStart != null && blockInstrSet.Contains(eh.FilterStart))
                        externallyTargeted.Add(eh.FilterStart);
                }
            }

            if (fullBody.Instructions.Count > 0 && blockInstrSet.Contains(fullBody.Instructions[0]))
                externallyTargeted.Add(fullBody.Instructions[0]);

            int blockCount = block.Instructions.Count;
            var blockPos = new Dictionary<Instruction, int>(blockCount);
            for (int i = 0; i < blockCount; i++)
                blockPos[block.Instructions[i]] = i;

            var spanDiff = new int[blockCount + 1];
            if (stackAnalysis != null)
            {
                for (int i = 0; i < blockCount; i++)
                {
                    Instruction src = block.Instructions[i];
                    if (src.Operand is Instruction dst && blockPos.TryGetValue(dst, out int dstIdx))
                    {
                        if (stackAnalysis.TryGetBeforeStack(dst, out int dstStack) && dstStack != 0)
                        {
                            int lo = Math.Min(i, dstIdx) + 1;
                            int hi = Math.Max(i, dstIdx);
                            if (lo <= hi)
                            {
                                spanDiff[lo]++;
                                spanDiff[Math.Min(blockCount, hi + 1)]--;
                            }
                        }
                    }
                    else if (src.Operand is Instruction[] targets)
                    {
                        foreach (var t in targets)
                        {
                            if (t != null && blockPos.TryGetValue(t, out int swDst) &&
                                stackAnalysis.TryGetBeforeStack(t, out int swStack) && swStack != 0)
                            {
                                int lo = Math.Min(i, swDst) + 1;
                                int hi = Math.Max(i, swDst);
                                if (lo <= hi)
                                {
                                    spanDiff[lo]++;
                                    spanDiff[Math.Min(blockCount, hi + 1)]--;
                                }
                            }
                        }
                    }
                }
            }

            var insideNonZeroSpan = new bool[blockCount];
            int activeSpan = 0;
            for (int i = 0; i < blockCount; i++)
            {
                activeSpan += spanDiff[i];
                insideNonZeroSpan[i] = activeSpan > 0;
            }

            var current = new StatementBlock { Id = 0 };
            bool prevWasPrefix = false;

            for (int i = 0; i < block.Instructions.Count; i++)
            {
                Instruction instr = block.Instructions[i];
                bool isPrefix = instr.OpCode.OpCodeType == OpCodeType.Prefix;

                if (i > 0 && current.Instructions.Count > 0 && !prevWasPrefix && !insideNonZeroSpan[i])
                {
                    bool hasZeroBeforeStack = stackAnalysis != null &&
                                              stackAnalysis.TryGetBeforeStack(instr, out int bStack) &&
                                              bStack == 0;
                    bool prevEndedBlock = IsBlockTerminator(block.Instructions[i - 1]);
                    bool isBranchTarget = splitTargets.Contains(instr);
                    int effectiveChunk = maxStraightLineChunk <= 0
                        ? 0
                        : (blockCount <= 10
                            ? Math.Min(maxStraightLineChunk, 2)
                            : (blockCount <= 20 ? Math.Min(maxStraightLineChunk, 4) : maxStraightLineChunk));
                    bool allowTailSplit = maxStraightLineChunk > 0 && blockCount <= 12 && result.Statements.Count == 0;
                    int minRemaining = allowTailSplit ? 1 : 2;
                    bool shouldStraightLineSplit = effectiveChunk > 0 &&
                                                   current.Instructions.Count >= effectiveChunk &&
                                                   result.Statements.Count < 32 &&
                                                   (blockCount - i) >= minRemaining &&
                                                   (allowTailSplit || !IsBlockTerminator(instr));

                    if (hasZeroBeforeStack && (prevEndedBlock || isBranchTarget || shouldStraightLineSplit))
                    {
                        result.Statements.Add(current);
                        current = new StatementBlock { Id = result.Statements.Count };
                    }
                }

                current.Instructions.Add(instr);
                current.InternalInstructionSet.Add(instr);

                if (instr.OpCode.FlowControl == FlowControl.Cond_Branch)
                {
                    if (instr.OpCode.Code == Code.Switch)
                        result.SwitchCount++;
                    else
                        result.ConditionalBranchCount++;
                }
                else if (instr.OpCode.FlowControl == FlowControl.Branch)
                {
                    result.UnconditionalBranchCount++;
                }

                prevWasPrefix = isPrefix;
            }

            if (current.Instructions.Count > 0)
                result.Statements.Add(current);

            var instrToStmtIndex = new Dictionary<Instruction, int>();
            for (int i = 0; i < result.Statements.Count; i++)
            {
                var st = result.Statements[i];
                if (stackAnalysis == null ||
                    !stackAnalysis.TryGetBeforeStack(st.Entry, out int entryStack) ||
                    entryStack == 0)
                {
                    result.EntryToBlockIndex[st.Entry] = i;
                }

                if (externallyTargeted.Contains(st.Entry))
                    st.HasExternalIncomingEdge = true;

                foreach (var stInstr in st.Instructions)
                    instrToStmtIndex[stInstr] = i;
            }

            foreach (var src in fullBody.Instructions)
            {
                if (src.Operand is Instruction directTarget)
                {
                    MarkDirectBypassIfNeeded(src, directTarget, blockInstrSet, instrToStmtIndex, result);
                }
                else if (src.Operand is Instruction[] swTargets)
                {
                    foreach (var swt in swTargets)
                    {
                        if (swt != null)
                            MarkDirectBypassIfNeeded(src, swt, blockInstrSet, instrToStmtIndex, result);
                    }
                }
            }

            for (int i = 0; i < result.Statements.Count; i++)
            {
                var st = result.Statements[i];
                Instruction tail = st.Tail;

                if (tail.Operand is Instruction target && result.EntryToBlockIndex.TryGetValue(target, out int dstIdx))
                {
                    AddEdge(result.Statements, i, dstIdx);
                }
                else if (tail.Operand is Instruction[] swTargets)
                {
                    foreach (var swt in swTargets)
                    {
                        if (swt != null && result.EntryToBlockIndex.TryGetValue(swt, out int swDst))
                            AddEdge(result.Statements, i, swDst);
                    }
                }

                if (i + 1 < result.Statements.Count && CanFallThrough(tail))
                    AddEdge(result.Statements, i, i + 1);
            }

            result.LoopBackEdgeCount = CountDfsBackEdges(result.Statements);
            return result;
        }

        private static void MarkDirectBypassIfNeeded(
            Instruction src,
            Instruction dst,
            HashSet<Instruction> blockInstrSet,
            Dictionary<Instruction, int> instrToStmtIndex,
            BlockCfgResult result)
        {
            if (dst == null || !instrToStmtIndex.TryGetValue(dst, out int dstIdx))
                return;

            var dstStmt = result.Statements[dstIdx];
            if (!blockInstrSet.Contains(src))
            {
                dstStmt.HasExternalIncomingEdge = true;
                return;
            }

            if (!result.EntryToBlockIndex.ContainsKey(dst))
            {
                dstStmt.HasExternalIncomingEdge = true;
                return;
            }

            if (!ReferenceEquals(dst, dstStmt.Entry))
            {
                if (!instrToStmtIndex.TryGetValue(src, out int srcIdx) || srcIdx != dstIdx)
                    dstStmt.HasExternalIncomingEdge = true;
                return;
            }

            if (instrToStmtIndex.TryGetValue(src, out int sameBlockSrcIdx) &&
                !ReferenceEquals(src, result.Statements[sameBlockSrcIdx].Tail))
            {
                dstStmt.HasExternalIncomingEdge = true;
            }
        }

        public static BlockFeatureSummary SummarizeMethod(CilBody body, IlStackAnalysisResult stackAnalysis)
        {
            var summary = new BlockFeatureSummary
            {
                InstructionCount = body.Instructions.Count,
                ExceptionHandlerCount = body.HasExceptionHandlers ? body.ExceptionHandlers.Count : 0,
                OriginalMaxStack = body.MaxStack,
                LocalCount = body.Variables.Count
            };

            ScopeBlock root = ParseScopes(body);
            if (root == null)
                return summary;

            summary.MaxEhNestingDepth = ComputeMaxScopeDepth(root, 0);
            AccumulateFeatures(root, body, stackAnalysis, summary);
            return summary;
        }

        private static void AccumulateFeatures(ScopeBlock scope, CilBody body, IlStackAnalysisResult stackAnalysis, BlockFeatureSummary summary)
        {
            foreach (var child in scope.Children)
            {
                if (child is InstrBlock ib)
                {
                    var cfg = AnalyzeInstrBlock(ib, body, stackAnalysis);
                    summary.BasicBlockCount += cfg.Statements.Count;
                    if (cfg.Statements.Count >= 2)
                        summary.SplitBlockCount += cfg.Statements.Count;
                    summary.ConditionalBranchCount += cfg.ConditionalBranchCount;
                    summary.UnconditionalBranchCount += cfg.UnconditionalBranchCount;
                    summary.SwitchCount += cfg.SwitchCount;
                    summary.LoopBackEdgeCount += cfg.LoopBackEdgeCount;
                }
                else if (child is ScopeBlock childScope)
                {
                    AccumulateFeatures(childScope, body, stackAnalysis, summary);
                }
            }
        }

        private static int ComputeMaxScopeDepth(ScopeBlock scope, int depth)
        {
            int max = depth;
            foreach (var child in scope.Children)
            {
                if (child is ScopeBlock sb)
                {
                    int childDepth = ComputeMaxScopeDepth(sb, depth + 1);
                    if (childDepth > max) max = childDepth;
                }
            }
            return max;
        }

        private static HashSet<Instruction> CollectAllBranchTargets(CilBody body)
        {
            var set = new HashSet<Instruction>();
            foreach (var instr in body.Instructions)
            {
                if (instr.Operand is Instruction target)
                    set.Add(target);
                else if (instr.Operand is Instruction[] targets)
                {
                    foreach (var t in targets)
                    {
                        if (t != null) set.Add(t);
                    }
                }
            }
            if (body.HasExceptionHandlers)
            {
                foreach (var eh in body.ExceptionHandlers)
                {
                    if (eh.TryStart != null) set.Add(eh.TryStart);
                    if (eh.TryEnd != null) set.Add(eh.TryEnd);
                    if (eh.HandlerStart != null) set.Add(eh.HandlerStart);
                    if (eh.HandlerEnd != null) set.Add(eh.HandlerEnd);
                    if (eh.FilterStart != null) set.Add(eh.FilterStart);
                }
            }
            return set;
        }

        public static bool CanFallThrough(Instruction tail)
        {
            switch (tail.OpCode.FlowControl)
            {
                case FlowControl.Branch:
                case FlowControl.Return:
                case FlowControl.Throw:
                    return false;
                default:
                    return true;
            }
        }

        public static bool IsBlockTerminator(Instruction instr)
        {
            switch (instr.OpCode.FlowControl)
            {
                case FlowControl.Branch:
                case FlowControl.Cond_Branch:
                case FlowControl.Return:
                case FlowControl.Throw:
                    return true;
                default:
                    return instr.OpCode.Code == Code.Endfinally ||
                           instr.OpCode.Code == Code.Endfilter ||
                           instr.OpCode.Code == Code.Rethrow;
            }
        }

        private static void AddEdge(List<StatementBlock> blocks, int src, int dst)
        {
            if (!blocks[src].Successors.Contains(dst))
                blocks[src].Successors.Add(dst);
            if (!blocks[dst].Predecessors.Contains(src))
                blocks[dst].Predecessors.Add(src);
        }

        private static int CountDfsBackEdges(List<StatementBlock> blocks)
        {
            int n = blocks.Count;
            if (n == 0) return 0;

            var state = new byte[n];
            int backEdges = 0;

            for (int root = 0; root < n; root++)
            {
                if (state[root] != 0) continue;
                var dfs = new Stack<(int Node, int NextChild)>();
                state[root] = 1;
                dfs.Push((root, 0));

                while (dfs.Count > 0)
                {
                    var top = dfs.Pop();
                    var succ = blocks[top.Node].Successors;
                    if (top.NextChild < succ.Count)
                    {
                        dfs.Push((top.Node, top.NextChild + 1));
                        int dst = succ[top.NextChild];
                        if (state[dst] == 1)
                            backEdges++;
                        else if (state[dst] == 0)
                        {
                            state[dst] = 1;
                            dfs.Push((dst, 0));
                        }
                    }
                    else
                    {
                        state[top.Node] = 2;
                    }
                }
            }
            return backEdges;
        }
    }
}
