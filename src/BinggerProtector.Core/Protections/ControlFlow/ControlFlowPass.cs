using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using BinggerProtector.Core.Common;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Protections.ControlFlow
{
    public static class ControlFlowPass
    {
        public static int Execute(ModuleDef module, ControlFlowOptions options = null)
        {
            ControlFlowExecutionReport report = ExecuteDetailed(module, options);
            return report.Metrics.TransformedMethods;
        }

        public static ControlFlowExecutionReport ExecuteDetailed(ModuleDef module, ControlFlowOptions options = null)
        {
            if (module == null)
                throw new ArgumentNullException(nameof(module));

            var sw = Stopwatch.StartNew();
            EffectiveControlFlowSettings settings = EffectiveControlFlowSettings.Resolve(options);
            var rng = new ControlFlowRng(settings.DeterministicSeed);
            var metrics = new TransformationMetrics();

            RuntimeSaltManager saltManager = settings.EnableRuntimeSalt
                ? new RuntimeSaltManager(module, rng)
                : null;

            var candidateMethods = new List<MethodDef>();
            foreach (TypeDef type in module.GetTypes())
            {
                if (type.IsGlobalModuleType)
                    continue;
                if (settings.OnlyStealthRuntimes && !NamePool.IsStealthType(type))
                    continue;
                foreach (MethodDef method in type.Methods)
                    candidateMethods.Add(method);
            }

            foreach (MethodDef method in candidateMethods)
            {
                MethodTransformRecord record = ProcessMethod(method, module, settings, rng, saltManager);
                metrics.AddRecord(record);
            }

            bool saltInjected = saltManager != null && saltManager.CommitIfUsed(metrics.TransformedMethods, rng);

            sw.Stop();
            return new ControlFlowExecutionReport
            {
                EffectiveProfile = settings.EffectiveProfile,
                DeterministicSeed = settings.DeterministicSeed,
                RuntimeSaltInjected = saltInjected,
                ElapsedMilliseconds = sw.ElapsedMilliseconds,
                Metrics = metrics
            };
        }

        private static MethodTransformRecord ProcessMethod(
            MethodDef method,
            ModuleDef module,
            EffectiveControlFlowSettings settings,
            ControlFlowRng rng,
            RuntimeSaltManager saltManager)
        {
            var record = new MethodTransformRecord
            {
                MethodToken = method.MDToken.Raw,
                FullName = method.FullName,
                OriginalInstructionCount = method.HasBody && method.Body != null ? method.Body.Instructions.Count : 0,
                TransformedInstructionCount = method.HasBody && method.Body != null ? method.Body.Instructions.Count : 0,
                ExceptionHandlerCount = method.HasBody && method.Body != null && method.Body.HasExceptionHandlers
                    ? method.Body.ExceptionHandlers.Count
                    : 0,
                SelectedTopology = DispatcherTopology.None
            };

            if (!CheckMethodEligibility(method, settings, rng, out MethodSkipReason skipReason, out string skipDetail))
            {
                record.Status = MethodTransformStatus.Skipped;
                record.SkipReason = skipReason;
                record.Detail = skipDetail;
                record.VerifierPassed = true;
                return record;
            }

            CilBody body = method.Body;
            CilBodySnapshot snapshot = CilBodySnapshot.Capture(body);

            try
            {

                body.SimplifyBranches();
                body.SimplifyMacros(method.Parameters);

                IlStackAnalysisResult preStack = IlStackAnalysis.Analyze(method, verifyDeadIslands: true);
                if (!preStack.IsValid)
                {
                    snapshot.Restore(body);
                    record.Status = MethodTransformStatus.Skipped;
                    record.SkipReason = MethodSkipReason.ExceptionHandlerUnsupported;
                    record.Detail = "Pre-check failed: " + preStack.ErrorMessage;
                    record.RollbackTriggered = true;
                    return record;
                }

                BlockFeatureSummary features = ControlFlowAnalyzer.SummarizeMethod(body, preStack);
                record.BasicBlockCount = features.BasicBlockCount;
                record.LoopBackEdgeCount = features.LoopBackEdgeCount;
                record.SwitchCount = features.SwitchCount;

                ScopeBlock rootScope = ControlFlowAnalyzer.ParseScopes(body);
                if (rootScope == null)
                {
                    snapshot.Restore(body);
                    record.Status = MethodTransformStatus.Skipped;
                    record.SkipReason = MethodSkipReason.ExceptionHandlerUnsupported;
                    record.Detail = "Unable to build valid EH scope tree.";
                    record.RollbackTriggered = true;
                    return record;
                }

                var stateLocal = new Local(module.CorLibTypes.Int32);
                var scratchLocal = new Local(module.CorLibTypes.Int32);
                Local guardLocal = settings.EnableStateIntegrityGuard ? new Local(module.CorLibTypes.Int32) : null;
                Local boolConfuseLocal = settings.EnableBranchlessConditionals ? new Local(module.CorLibTypes.Boolean) : null;
                bool localsAdded = false;

                Local EnsureLocalsAndInitPrologue()
                {
                    if (!localsAdded)
                    {
                        body.Variables.Add(stateLocal);
                        body.Variables.Add(scratchLocal);
                        if (guardLocal != null)
                            body.Variables.Add(guardLocal);
                        if (boolConfuseLocal != null)
                            body.Variables.Add(boolConfuseLocal);
                        localsAdded = true;
                    }
                    return stateLocal;
                }

                AdaptParamsForMethod(features, settings, out int effMbaDepth, out int effMbaTerms, out int effDecoys, out bool allowOpaque);

                HashSet<Instruction> preCtorInstrs = null;
                if (method.IsConstructor && !method.IsStatic && method.DeclaringType != null && !method.DeclaringType.IsValueType)
                {
                    if (!TryFindInstanceCtorPreBarrier(method, body, out preCtorInstrs))
                    {
                        snapshot.Restore(body);
                        record.Status = MethodTransformStatus.Skipped;
                        record.SkipReason = MethodSkipReason.ConstructorOrGenericSkipped;
                        record.Detail = "Instance constructor lacks clean base/this initialization barrier.";
                        return record;
                    }
                    effDecoys = 0;
                }

                int flattenedScopes = 0;
                DispatcherTopology lastTopology = DispatcherTopology.None;
                int currentInstrEstimate = body.Instructions.Count;

                FlattenScopeRecursive(
                    rootScope,
                    rootScope,
                    body,
                    preStack,
                    settings,
                    rng,
                    saltManager,
                    EnsureLocalsAndInitPrologue,
                    stateLocal,
                    scratchLocal,
                    guardLocal,
                    boolConfuseLocal,
                    effMbaDepth,
                    effMbaTerms,
                    effDecoys,
                    allowOpaque,
                    preCtorInstrs,
                    ref currentInstrEstimate,
                    ref flattenedScopes,
                    ref lastTopology);

                if (flattenedScopes == 0)
                {
                    snapshot.Restore(body);
                    record.Status = MethodTransformStatus.Skipped;
                    record.SkipReason = MethodSkipReason.NoSplitBlocksAvailable;
                    record.Detail = "No eligible stack-0 multi-block sections to flatten.";
                    return record;
                }

                InjectMethodPrologueLocals(rootScope, stateLocal, scratchLocal, guardLocal, boolConfuseLocal, saltManager, rng);

                if (!rootScope.CommitToBody(body))
                {
                    snapshot.Restore(body);
                    record.Status = MethodTransformStatus.Reverted;
                    record.SkipReason = MethodSkipReason.TransformErrorRollback;
                    record.Detail = "CommitToBody returned false; rolled back.";
                    record.RollbackTriggered = true;
                    return record;
                }

                body.OptimizeBranches();
                body.OptimizeMacros();
                body.UpdateInstructionOffsets();

                int postCount = body.Instructions.Count;
                double expansion = record.OriginalInstructionCount > 0
                    ? (double)postCount / record.OriginalInstructionCount
                    : 1.0;

                if (postCount > settings.MaxPostTransformInstructions || expansion > settings.MaxInstructionExpansionFactor)
                {
                    snapshot.Restore(body);
                    record.Status = MethodTransformStatus.Skipped;
                    record.SkipReason = MethodSkipReason.ExpansionBudgetExceeded;
                    record.Detail = string.Format("Expansion {0} IL ({1:F2}x) exceeded cap.", postCount, expansion);
                    record.RollbackTriggered = true;
                    return record;
                }

                bool verified = ControlFlowVerifier.VerifyAndComputeMaxStack(
                    method,
                    verifyDeadIslands: true,
                    out int computedMaxStack,
                    out string verifyError);

                if (!verified && settings.EnforceStrictVerifier)
                {
                    snapshot.Restore(body);
                    record.Status = MethodTransformStatus.Reverted;
                    record.SkipReason = MethodSkipReason.VerificationFailedRollback;
                    record.Detail = "Post-transform IL verify failed: " + verifyError;
                    record.RollbackTriggered = true;
                    return record;
                }

                body.MaxStack = (ushort)Math.Min(ushort.MaxValue, Math.Max(8, computedMaxStack));
                body.KeepOldMaxStack = false;
                body.InitLocals = true;

                record.Status = MethodTransformStatus.Transformed;
                record.SkipReason = MethodSkipReason.None;
                record.SelectedTopology = lastTopology;
                record.TransformedInstructionCount = body.Instructions.Count;
                record.VerifierPassed = verified;
                record.Detail = verified ? "Verified" : ("VerifierWarning: " + verifyError);
                return record;
            }
            catch (Exception ex)
            {
                snapshot.Restore(body);
                record.Status = MethodTransformStatus.Reverted;
                record.SkipReason = MethodSkipReason.TransformErrorRollback;
                record.Detail = ex.GetType().Name + ": " + ex.Message;
                record.RollbackTriggered = true;
                return record;
            }
        }

        private static bool CheckMethodEligibility(
            MethodDef method,
            EffectiveControlFlowSettings settings,
            ControlFlowRng rng,
            out MethodSkipReason reason,
            out string detail)
        {
            reason = MethodSkipReason.None;
            detail = null;

            if (settings.ExcludedMethodTokens.Contains(method.MDToken.Raw) ||
                (settings.ExcludedMethods != null && settings.ExcludedMethods.Contains(method)))
            {
                reason = MethodSkipReason.ExcludedByToken;
                detail = "Excluded via token filter.";
                return false;
            }

            if (!method.HasBody || method.Body == null || method.Body.Instructions.Count == 0)
            {
                reason = MethodSkipReason.NoBodyOrEmpty;
                detail = "No IL body.";
                return false;
            }

            CilBody body = method.Body;
            if (body.Instructions.Count < 4)
            {
                reason = MethodSkipReason.BelowMinInstructions;
                detail = "Fewer than 4 instructions.";
                return false;
            }

            if (body.Instructions.Count > settings.MaxMethodInstructions)
            {
                reason = MethodSkipReason.AboveMaxInstructions;
                detail = $"Exceeds MaxMethodInstructions ({body.Instructions.Count} > {settings.MaxMethodInstructions}).";
                return false;
            }

            if (!settings.ProtectConstructors && method.IsConstructor)
            {
                reason = MethodSkipReason.ConstructorOrGenericSkipped;
                detail = "Constructor protection disabled.";
                return false;
            }

            if (!settings.ProtectGenericMethods &&
                (method.HasGenericParameters || (method.DeclaringType != null && method.DeclaringType.HasGenericParameters)))
            {
                reason = MethodSkipReason.ConstructorOrGenericSkipped;
                detail = "Generic method protection disabled.";
                return false;
            }

            if (!settings.ProtectAsyncAndIteratorStateMachines && IsStateMachineMoveNext(method))
            {
                reason = MethodSkipReason.AsyncOrIteratorSkipped;
                detail = "Async/Iterator MoveNext skipped.";
                return false;
            }

            if (body.HasExceptionHandlers && !settings.TransformExceptionHandlerMethods)
            {
                reason = MethodSkipReason.ExceptionHandlerDisabled;
                detail = "Method has EH and TransformExceptionHandlerMethods=false.";
                return false;
            }

            if (!body.InitLocals && body.Variables.Count > 0)
            {
                reason = MethodSkipReason.UninitializedLocalsUnsafe;
                detail = "InitLocals is false with existing locals (SkipLocalsInit / unsafe).";
                return false;
            }

            if (settings.Intensity <= 0.0 || (settings.Intensity < 1.0 && rng.NextDouble() > settings.Intensity))
            {
                reason = MethodSkipReason.RandomlySkippedByIntensity;
                detail = "Skipped by intensity sampling.";
                return false;
            }

            return true;
        }

        private static bool IsStateMachineMoveNext(MethodDef method)
        {
            if (method.Name != "MoveNext" || method.DeclaringType == null)
                return false;
            foreach (var iface in method.DeclaringType.Interfaces)
            {
                string fn = iface.Interface?.FullName;
                if (fn == "System.Runtime.CompilerServices.IAsyncStateMachine" ||
                    fn == "System.Collections.IEnumerator")
                    return true;
            }
            return false;
        }

        private static void AdaptParamsForMethod(
            BlockFeatureSummary features,
            EffectiveControlFlowSettings settings,
            out int mbaDepth,
            out int mbaTerms,
            out int decoyCount,
            out bool allowOpaque)
        {
            mbaDepth = settings.MbaTreeDepth;
            mbaTerms = settings.MbaTermsPerConstant;
            allowOpaque = settings.EnableOpaquePredicates;
            decoyCount = settings.EnableDecoyBlocks
                ? ((settings.EffectiveProfile == ControlFlowProfile.High || settings.EffectiveProfile == ControlFlowProfile.Maximum) ? 2 : 1)
                : 0;

            int budget = Math.Min(
                settings.MaxPostTransformInstructions,
                (int)(features.InstructionCount * settings.MaxInstructionExpansionFactor));

            if ((settings.EffectiveProfile <= ControlFlowProfile.Balanced || settings.EffectiveProfile == ControlFlowProfile.Custom) &&
                (features.LoopBackEdgeCount > 0 || features.InstructionCount < 60))
            {
                mbaDepth = 1;
                mbaTerms = 1;
                decoyCount = features.InstructionCount < 35 ? 0 : Math.Min(decoyCount, 1);
            }

            int blockCount = Math.Max(1, features.SplitBlockCount);
            int projectedWithCurrent =
                features.InstructionCount +
                blockCount * (mbaDepth * mbaTerms * 14 + (allowOpaque ? 18 : 8)) +
                (features.ExceptionHandlerCount + 1) * 40 +
                decoyCount * 24;

            if (projectedWithCurrent > budget)
            {
                mbaDepth = 1;
                mbaTerms = 1;
                decoyCount = features.InstructionCount > 500 || features.InstructionCount < 45 ? 0 : Math.Min(decoyCount, 1);
            }
        }

        private static void FlattenScopeRecursive(
            ScopeBlock rootScope,
            ScopeBlock scope,
            CilBody fullBody,
            IlStackAnalysisResult stackAnalysis,
            EffectiveControlFlowSettings settings,
            ControlFlowRng rng,
            RuntimeSaltManager saltManager,
            Func<Local> ensureLocals,
            Local stateLocal,
            Local scratchLocal,
            Local guardLocal,
            Local boolConfuseLocal,
            int mbaDepth,
            int mbaTerms,
            int decoyCount,
            bool allowOpaque,
            HashSet<Instruction> preCtorInstrs,
            ref int currentInstrEstimate,
            ref int flattenedScopes,
            ref DispatcherTopology lastTopology)
        {

            if (scope.Type == ScopeType.Filter)
                return;

            if (scope.Type == ScopeType.Handler && scope.PrimaryHandler != null)
            {
                var ht = scope.PrimaryHandler.HandlerType;
                if ((ht == ExceptionHandlerType.Fault || ht == ExceptionHandlerType.Finally) &&
                    settings.EffectiveProfile < ControlFlowProfile.Balanced)
                    return;
            }

            for (int c = 0; c < scope.Children.Count; c++)
            {
                if (scope.Children[c] is ScopeBlock childScope)
                {
                    FlattenScopeRecursive(
                        rootScope,
                        childScope,
                        fullBody,
                        stackAnalysis,
                        settings,
                        rng,
                        saltManager,
                        ensureLocals,
                        stateLocal,
                        scratchLocal,
                        guardLocal,
                        boolConfuseLocal,
                        mbaDepth,
                        mbaTerms,
                        decoyCount,
                        allowOpaque,
                        preCtorInstrs,
                        ref currentInstrEstimate,
                        ref flattenedScopes,
                        ref lastTopology);
                }
            }

            for (int c = 0; c < scope.Children.Count; c++)
            {
                if (!(scope.Children[c] is InstrBlock ib))
                    continue;

                if (c + 1 < scope.Children.Count && ib.Instructions.Count > 0)
                {
                    Instruction tail = ib.Instructions[ib.Instructions.Count - 1];
                    if (ControlFlowAnalyzer.CanFallThrough(tail))
                    {
                        Instruction nextStart = null;
                        if (scope.Children[c + 1] is ScopeBlock nextSb)
                            nextStart = nextSb.TryGetFirstInstruction();
                        else if (scope.Children[c + 1] is InstrBlock nextIb && nextIb.Instructions.Count > 0)
                            nextStart = nextIb.Instructions[0];

                        if (nextStart != null)
                        {
                            var brInstr = Instruction.Create(OpCodes.Br, nextStart);
                            ib.Instructions.Add(brInstr);
                            stackAnalysis?.SetDepth(brInstr, 0, 0);
                        }
                    }
                }

                List<Instruction> leadingPrefix = null;
                InstrBlock targetIb = ib;
                if (preCtorInstrs != null && preCtorInstrs.Count > 0 && ib.Instructions.Count > 0)
                {
                    int lastPreIdx = -1;
                    for (int k = 0; k < ib.Instructions.Count; k++)
                    {
                        if (preCtorInstrs.Contains(ib.Instructions[k]))
                            lastPreIdx = k;
                    }

                    if (lastPreIdx >= 0)
                    {
                        if (lastPreIdx >= ib.Instructions.Count - 1)
                            continue;

                        Instruction barrier = ib.Instructions[lastPreIdx];
                        if (stackAnalysis == null ||
                            !stackAnalysis.TryGetAfterStack(barrier, out int afterBarrierStack) ||
                            afterBarrierStack != 0)
                        {
                            continue;
                        }

                        leadingPrefix = ib.Instructions.GetRange(0, lastPreIdx + 1);
                        targetIb = new InstrBlock { Parent = scope };
                        targetIb.Instructions.AddRange(ib.Instructions.GetRange(lastPreIdx + 1, ib.Instructions.Count - (lastPreIdx + 1)));
                    }
                }

                if (!TryEnsureZeroEntryBlock(ref targetIb, fullBody, stackAnalysis, scope, ref leadingPrefix))
                    continue;

                if (targetIb.Instructions.Count < settings.MinSplitInstructions)
                    continue;

                BlockCfgResult cfg = ControlFlowAnalyzer.AnalyzeInstrBlock(
                    targetIb,
                    fullBody,
                    stackAnalysis,
                    settings.MaxStraightLineBlockInstructions);
                if (cfg.Statements.Count < 2)
                    continue;

                int maxBudget = Math.Min(
                    settings.MaxPostTransformInstructions,
                    Math.Max(256, (int)(fullBody.Instructions.Count * settings.MaxInstructionExpansionFactor)));
                if (currentInstrEstimate >= maxBudget)
                    continue;

                int blockOrigCount = cfg.Statements.Sum(s => s.Instructions.Count);
                bool compactBlock = blockOrigCount <= 18;
                bool tinyBlock = blockOrigCount <= 10;
                int blockMbaDepth = (compactBlock || cfg.Statements.Count >= 18) ? 1 : mbaDepth;
                int blockMbaTerms = (compactBlock || cfg.Statements.Count >= 18) ? 1 : (cfg.Statements.Count >= 12 ? Math.Min(mbaTerms, 2) : mbaTerms);
                int blockDecoys = compactBlock ? 0 : (cfg.Statements.Count >= 20 ? Math.Min(decoyCount, 1) : decoyCount);
                bool blockAllowOpaque = tinyBlock ? false : allowOpaque;
                bool blockAllowMixers = settings.EnableOutOfLineMixers && !compactBlock;

                ensureLocals();
                bool ok = RewriteInstrBlockFlattened(
                    rootScope,
                    targetIb,
                    cfg,
                    fullBody,
                    leadingPrefix == null && scope.Type == ScopeType.Try && c == 0,
                    settings,
                    rng,
                    saltManager,
                    stateLocal,
                    scratchLocal,
                    guardLocal,
                    boolConfuseLocal,
                    blockMbaDepth,
                    blockMbaTerms,
                    blockDecoys,
                    blockAllowOpaque,
                    blockAllowMixers,
                    tinyBlock,
                    out DispatcherTopology usedTopology);

                if (ok)
                {
                    if (leadingPrefix != null)
                    {
                        ib.Instructions.Clear();
                        ib.Instructions.AddRange(leadingPrefix);
                        ib.Instructions.AddRange(targetIb.Instructions);
                    }

                    flattenedScopes++;
                    lastTopology = usedTopology;
                    currentInstrEstimate += Math.Max(0, targetIb.Instructions.Count - cfg.Statements.Sum(s => s.Instructions.Count));
                }
            }
        }

        private static bool TryFindInstanceCtorPreBarrier(
            MethodDef ctorMethod,
            CilBody body,
            out HashSet<Instruction> preCtorInstrs)
        {
            preCtorInstrs = null;
            if (body == null || body.Instructions.Count == 0)
                return false;

            string selfTypeName = ctorMethod.DeclaringType?.FullName;
            string baseTypeName = ctorMethod.DeclaringType?.BaseType?.FullName;
            int barrierIdx = -1;

            for (int i = 0; i < body.Instructions.Count; i++)
            {
                Instruction ins = body.Instructions[i];
                if (ins.OpCode.Code != Code.Call)
                    continue;

                if (!(ins.Operand is IMethod callee) || callee.Name != ".ctor")
                    continue;

                string dt = callee.DeclaringType?.ScopeType?.FullName ?? callee.DeclaringType?.FullName;
                if (dt == selfTypeName || dt == baseTypeName || dt == "System.Object")
                    barrierIdx = i;
            }

            if (barrierIdx < 0)
                return false;

            var preSet = new HashSet<Instruction>();
            for (int i = 0; i <= barrierIdx; i++)
                preSet.Add(body.Instructions[i]);

            for (int i = 0; i < body.Instructions.Count; i++)
            {
                bool srcPre = i <= barrierIdx;
                Instruction ins = body.Instructions[i];

                if (ins.Operand is Instruction dst)
                {
                    bool dstPre = preSet.Contains(dst);
                    if (srcPre != dstPre)
                        return false;
                }
                else if (ins.Operand is Instruction[] arr)
                {
                    foreach (var sw in arr)
                    {
                        if (sw == null) continue;
                        if (srcPre != preSet.Contains(sw))
                            return false;
                    }
                }
            }

            preCtorInstrs = preSet;
            return true;
        }

        private static bool TryEnsureZeroEntryBlock(
            ref InstrBlock targetIb,
            CilBody fullBody,
            IlStackAnalysisResult stackAnalysis,
            ScopeBlock scope,
            ref List<Instruction> leadingPrefix)
        {
            if (targetIb == null || targetIb.Instructions.Count == 0)
                return false;

            if (stackAnalysis == null || !stackAnalysis.TryGetBeforeStack(targetIb.Instructions[0], out int entryStack))
                return false;

            if (entryStack == 0)
                return true;

            if (entryStack < 0)
                return false;

            int cutIdx = -1;
            var prefixSet = new HashSet<Instruction>();
            for (int k = 0; k < targetIb.Instructions.Count - 1; k++)
            {
                Instruction ins = targetIb.Instructions[k];
                prefixSet.Add(ins);
                if (ins.OpCode.OpCodeType == OpCodeType.Prefix)
                    continue;

                FlowControl fc = ins.OpCode.FlowControl;
                if (fc != FlowControl.Next && fc != FlowControl.Call)
                    return false;

                if (stackAnalysis.TryGetAfterStack(ins, out int afterStack) && afterStack == 0)
                {
                    cutIdx = k;
                    break;
                }
            }

            if (cutIdx < 0 || cutIdx >= targetIb.Instructions.Count - 1)
                return false;

            foreach (Instruction bodyIns in fullBody.Instructions)
            {
                if (prefixSet.Contains(bodyIns))
                    continue;
                if (bodyIns.Operand is Instruction opTarget && prefixSet.Contains(opTarget))
                    return false;
                if (bodyIns.Operand is Instruction[] opTargets)
                {
                    for (int t = 0; t < opTargets.Length; t++)
                    {
                        if (prefixSet.Contains(opTargets[t]))
                            return false;
                    }
                }
            }

            var peeled = targetIb.Instructions.GetRange(0, cutIdx + 1);
            if (leadingPrefix == null)
                leadingPrefix = peeled;
            else
                leadingPrefix.AddRange(peeled);

            var nextIb = new InstrBlock { Parent = scope };
            nextIb.Instructions.AddRange(targetIb.Instructions.GetRange(cutIdx + 1, targetIb.Instructions.Count - (cutIdx + 1)));
            targetIb = nextIb;
            return true;
        }

        private static bool RewriteInstrBlockFlattened(
            ScopeBlock rootScope,
            InstrBlock ib,
            BlockCfgResult cfg,
            CilBody fullBody,
            bool isTryStartBlock,
            EffectiveControlFlowSettings settings,
            ControlFlowRng rng,
            RuntimeSaltManager saltManager,
            Local stateLocal,
            Local scratchLocal,
            Local guardLocal,
            Local boolConfuseLocal,
            int mbaDepth,
            int mbaTerms,
            int decoyCount,
            bool allowOpaque,
            bool allowMixers,
            bool compactTinyBlock,
            out DispatcherTopology selectedTopology)
        {
            var statements = cfg.Statements;
            int n = statements.Count;
            selectedTopology = StateEncodingEngine.SelectTopology(n, settings, rng);

            FieldDef saltField = saltManager != null ? saltManager.GetSaltFieldAndMarkUsed() : null;
            uint saltVal = saltManager != null ? saltManager.SaltValue : 0u;

            DispatchPlan plan = StateEncodingEngine.CreateDispatchPlan(
                n,
                selectedTopology,
                settings,
                rng,
                saltField,
                saltVal,
                enableGuard: settings.EnableStateIntegrityGuard && guardLocal != null && !compactTinyBlock,
                allowCubic: !compactTinyBlock);

            var blockStartTargets = new Instruction[n];
            for (int i = 0; i < n; i++)
                blockStartTargets[i] = statements[i].Entry;

            var dispatcherInstrs = new List<Instruction>();
            Instruction dispatchEntry = StateEncodingEngine.EmitDispatcher(
                dispatcherInstrs,
                plan,
                blockStartTargets,
                stateLocal,
                scratchLocal,
                guardLocal,
                rng,
                settings.EnableMbaTransitions && !compactTinyBlock,
                mbaDepth,
                mbaTerms);

            var trampolines = new List<List<Instruction>>();
            var rewrittenBlocks = new List<List<Instruction>>(n);

            for (int i = 0; i < n; i++)
            {
                StatementBlock st = statements[i];
                var blockList = new List<Instruction>(st.Instructions);
                uint? currentGuaranteedKey = st.HasExternalIncomingEdge ? (uint?)null : plan.RawStateKeys[i];
                Instruction tail = blockList[blockList.Count - 1];

                bool isInternalUncondBranch =
                    (tail.OpCode.FlowControl == FlowControl.Branch) &&
                    tail.Operand is Instruction brTarget &&
                    cfg.EntryToBlockIndex.TryGetValue(brTarget, out int brDst);

                if (isInternalUncondBranch)
                {
                    int targetIdx = cfg.EntryToBlockIndex[tail.Operand as Instruction];

                    tail.OpCode = OpCodes.Nop;
                    tail.Operand = null;

                    EmitTransitionJump(
                        blockList,
                        plan.RawStateKeys[targetIdx],
                        currentGuaranteedKey,
                        stateLocal,
                        scratchLocal,
                        guardLocal,
                        boolConfuseLocal,
                        plan,
                        saltManager,
                        dispatchEntry,
                        rng,
                        settings.EnableMbaTransitions && !compactTinyBlock,
                        mbaDepth,
                        mbaTerms,
                        allowOpaque,
                        allowMixers,
                        unchecked((int)rng.NextUInt32()));
                }
                else if (tail.OpCode.Code == Code.Switch && tail.Operand is Instruction[] swTargets)
                {
                    var newSwTargets = new Instruction[swTargets.Length];
                    var armTrampolineCache = new Dictionary<int, Instruction>();

                    for (int k = 0; k < swTargets.Length; k++)
                    {
                        Instruction origArm = swTargets[k];
                        if (origArm != null && cfg.EntryToBlockIndex.TryGetValue(origArm, out int armIdx))
                        {
                            if (!armTrampolineCache.TryGetValue(armIdx, out Instruction trampHead))
                            {
                                var tramp = new List<Instruction>();
                                EmitTransitionJump(
                                    tramp,
                                    plan.RawStateKeys[armIdx],
                                    currentGuaranteedKey,
                                    stateLocal,
                                    scratchLocal,
                                    guardLocal,
                                    boolConfuseLocal,
                                    plan,
                                    saltManager,
                                    dispatchEntry,
                                    rng,
                                    settings.EnableMbaTransitions,
                                    mbaDepth,
                                    mbaTerms,
                                    false,
                                    allowMixers,
                                    unchecked((int)rng.NextUInt32()));
                                trampolines.Add(tramp);
                                trampHead = tramp[0];
                                armTrampolineCache[armIdx] = trampHead;
                            }
                            newSwTargets[k] = trampHead;
                        }
                        else
                        {
                            newSwTargets[k] = origArm;
                        }
                    }

                    tail.Operand = newSwTargets;

                    if (i + 1 < n)
                    {
                        EmitTransitionJump(
                            blockList,
                            plan.RawStateKeys[i + 1],
                            currentGuaranteedKey,
                            stateLocal,
                            scratchLocal,
                            guardLocal,
                            boolConfuseLocal,
                            plan,
                            saltManager,
                            dispatchEntry,
                            rng,
                            settings.EnableMbaTransitions,
                            mbaDepth,
                            mbaTerms,
                            allowOpaque,
                            allowMixers,
                            unchecked((int)rng.NextUInt32()));
                    }
                }
                else if (tail.OpCode.FlowControl == FlowControl.Cond_Branch)
                {
                    if (settings.EnableBranchlessConditionals &&
                        !compactTinyBlock &&
                        tail.Operand is Instruction branchCondTarget &&
                        cfg.EntryToBlockIndex.TryGetValue(branchCondTarget, out int branchTrueIdx) &&
                        i + 1 < n)
                    {
                        StateEncodingEngine.EmitBranchlessConditionalStateUpdate(
                            blockList,
                            tail,
                            plan.RawStateKeys[branchTrueIdx],
                            plan.RawStateKeys[i + 1],
                            currentGuaranteedKey,
                            stateLocal,
                            scratchLocal,
                            guardLocal,
                            boolConfuseLocal,
                            plan,
                            saltManager,
                            rng,
                            settings.EnableMbaTransitions,
                            Math.Min(2, mbaDepth),
                            Math.Min(2, mbaTerms),
                            allowMixers);

                        if (allowOpaque)
                        {
                            OpaquePredicateEngine.EmitOpaqueGuardedJump(
                                blockList,
                                dispatchEntry,
                                stateLocal,
                                scratchLocal,
                                stateLocal,
                                dispatchEntry,
                                rng,
                                settings.EnableMbaTransitions,
                                unchecked((int)rng.NextUInt32()));
                        }
                        else
                        {
                            blockList.Add(Instruction.Create(OpCodes.Br, dispatchEntry));
                        }
                    }
                    else
                    {
                        if (tail.Operand is Instruction condTarget && cfg.EntryToBlockIndex.TryGetValue(condTarget, out int trueIdx))
                        {
                            var trueTramp = new List<Instruction>();
                            EmitTransitionJump(
                                trueTramp,
                                plan.RawStateKeys[trueIdx],
                                currentGuaranteedKey,
                                stateLocal,
                                scratchLocal,
                                guardLocal,
                                boolConfuseLocal,
                                plan,
                                saltManager,
                                dispatchEntry,
                                rng,
                                settings.EnableMbaTransitions,
                                mbaDepth,
                                mbaTerms,
                                false,
                                allowMixers,
                                unchecked((int)rng.NextUInt32()));
                            trampolines.Add(trueTramp);
                            tail.Operand = trueTramp[0];
                        }

                        if (i + 1 < n)
                        {
                            EmitTransitionJump(
                                blockList,
                                plan.RawStateKeys[i + 1],
                                currentGuaranteedKey,
                                stateLocal,
                                scratchLocal,
                                guardLocal,
                                boolConfuseLocal,
                                plan,
                                saltManager,
                                dispatchEntry,
                                rng,
                                settings.EnableMbaTransitions,
                                mbaDepth,
                                mbaTerms,
                                allowOpaque,
                                allowMixers,
                                unchecked((int)rng.NextUInt32()));
                        }
                    }
                }
                else if (ControlFlowAnalyzer.CanFallThrough(tail) && i + 1 < n)
                {
                    EmitTransitionJump(
                        blockList,
                        plan.RawStateKeys[i + 1],
                        currentGuaranteedKey,
                        stateLocal,
                        scratchLocal,
                        guardLocal,
                        boolConfuseLocal,
                        plan,
                        saltManager,
                        dispatchEntry,
                        rng,
                        settings.EnableMbaTransitions && !compactTinyBlock,
                        mbaDepth,
                        mbaTerms,
                        allowOpaque,
                        allowMixers,
                        unchecked((int)rng.NextUInt32()));
                }

                rewrittenBlocks.Add(blockList);
            }

            var decoyBlocks = new List<List<Instruction>>();
            for (int d = 0; d < decoyCount; d++)
                decoyBlocks.Add(BuildVerifiableDecoyBlock(stateLocal, scratchLocal, guardLocal, plan, dispatchEntry, rng));

            var preEntry = new List<Instruction>();
            if (settings.EnablePrologueConfusion && !compactTinyBlock)
            {
                EmitDiversifiedPrologue(
                    preEntry,
                    stateLocal,
                    scratchLocal,
                    guardLocal,
                    plan,
                    saltManager,
                    plan.RawStateKeys[0],
                    rng,
                    settings.EnableMbaTransitions,
                    mbaDepth,
                    mbaTerms,
                    allowMixers);
            }
            else
            {
                if (saltField != null)
                {
                    preEntry.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)(plan.RawStateKeys[0] ^ saltVal))));
                    preEntry.Add(Instruction.Create(OpCodes.Ldsfld, saltField));
                    preEntry.Add(Instruction.Create(OpCodes.Xor));
                    preEntry.Add(Instruction.Create(OpCodes.Stloc, stateLocal));
                    StateEncodingEngine.EmitGuardSync(preEntry, stateLocal, guardLocal, plan);
                }
                else
                {
                    StateEncodingEngine.EmitStateUpdate(
                        preEntry,
                        plan.RawStateKeys[0],
                        null,
                        stateLocal,
                        scratchLocal,
                        rng,
                        settings.EnableMbaTransitions && !compactTinyBlock,
                        1,
                        1,
                        guardLocal,
                        plan);
                }
            }
            preEntry.Add(Instruction.Create(OpCodes.Br, dispatchEntry));

            var layoutChunks = new List<List<Instruction>>();
            layoutChunks.AddRange(rewrittenBlocks);
            layoutChunks.AddRange(trampolines);
            layoutChunks.AddRange(decoyBlocks);
            layoutChunks.Add(dispatcherInstrs);
            rng.Shuffle(layoutChunks);

            ib.Instructions.Clear();
            foreach (var instr in preEntry)
                ib.Instructions.Add(instr);
            foreach (var chunk in layoutChunks)
            {
                foreach (var instr in chunk)
                    ib.Instructions.Add(instr);
            }

            if (isTryStartBlock && preEntry.Count > 0)
            {
                Instruction oldEntry = blockStartTargets[0];
                Instruction newTryEntry = preEntry[0];
                RetargetExternalReferences(rootScope, ib, oldEntry, newTryEntry);
            }

            return true;
        }

        private static void RetargetExternalReferences(
            ScopeBlock scope,
            InstrBlock skipBlock,
            Instruction oldTarget,
            Instruction newTarget)
        {
            foreach (var child in scope.Children)
            {
                if (child is InstrBlock childIb)
                {
                    if (ReferenceEquals(childIb, skipBlock))
                        continue;
                    foreach (var instr in childIb.Instructions)
                    {
                        if (ReferenceEquals(instr.Operand, oldTarget))
                            instr.Operand = newTarget;
                        else if (instr.Operand is Instruction[] swArr)
                        {
                            for (int idx = 0; idx < swArr.Length; idx++)
                            {
                                if (ReferenceEquals(swArr[idx], oldTarget))
                                    swArr[idx] = newTarget;
                            }
                        }
                    }
                }
                else if (child is ScopeBlock childSb)
                {
                    RetargetExternalReferences(childSb, skipBlock, oldTarget, newTarget);
                }
            }
        }

        private static void EmitTransitionJump(
            IList<Instruction> target,
            uint nextRawKey,
            uint? currentGuaranteedKey,
            Local stateLocal,
            Local scratchLocal,
            Local guardLocal,
            Local boolConfuseLocal,
            DispatchPlan plan,
            RuntimeSaltManager saltManager,
            Instruction dispatchEntry,
            ControlFlowRng rng,
            bool enableMba,
            int mbaDepth,
            int mbaTerms,
            bool allowOpaque,
            bool allowMixers,
            int poisonStateConst)
        {
            StateEncodingEngine.EmitStateUpdate(
                target,
                nextRawKey,
                currentGuaranteedKey,
                stateLocal,
                scratchLocal,
                rng,
                enableMba,
                mbaDepth,
                mbaTerms,
                guardLocal,
                plan,
                allowOpaque ? boolConfuseLocal : null,
                saltManager,
                allowMixers);

            if (allowOpaque)
            {
                OpaquePredicateEngine.EmitOpaqueGuardedJump(
                    target,
                    dispatchEntry,
                    stateLocal,
                    scratchLocal,
                    stateLocal,
                    dispatchEntry,
                    rng,
                    enableMba,
                    poisonStateConst);
            }
            else
            {
                target.Add(Instruction.Create(OpCodes.Br, dispatchEntry));
            }
        }

        private static void EmitDiversifiedPrologue(
            IList<Instruction> target,
            Local stateLocal,
            Local scratchLocal,
            Local guardLocal,
            DispatchPlan plan,
            RuntimeSaltManager saltManager,
            uint initialRawKey,
            ControlFlowRng rng,
            bool enableMba,
            int mbaDepth,
            int mbaTerms,
            bool allowMixers)
        {
            int pattern = rng.Next(allowMixers && saltManager != null ? 5 : 4);
            uint seedA = rng.NextUInt32();
            uint seedB = rng.NextUInt32();

            switch (pattern)
            {
                case 0:
                    target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)seedA)));
                    target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)seedB)));
                    target.Add(Instruction.Create(OpCodes.Xor));
                    target.Add(Instruction.Create(OpCodes.Stloc, scratchLocal));
                    StateEncodingEngine.EmitStateUpdate(target, initialRawKey, null, stateLocal, scratchLocal, rng, enableMba, Math.Min(2, mbaDepth), mbaTerms, guardLocal, plan, null, saltManager, allowMixers);
                    break;

                case 1:
                {
                    uint mul = rng.NextOddUInt32();
                    target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)seedA)));
                    target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)mul)));
                    target.Add(Instruction.Create(OpCodes.Mul));
                    target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)seedB)));
                    target.Add(Instruction.Create(OpCodes.Add));
                    target.Add(Instruction.Create(OpCodes.Stloc, scratchLocal));
                    StateEncodingEngine.EmitStateUpdate(target, initialRawKey, null, stateLocal, scratchLocal, rng, enableMba, Math.Min(2, mbaDepth), mbaTerms, guardLocal, plan, null, saltManager, allowMixers);
                    break;
                }

                case 2:

                    target.Add(Instruction.Create(OpCodes.Ldloc, scratchLocal));
                    target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)seedA)));
                    target.Add(Instruction.Create(OpCodes.Add));
                    target.Add(Instruction.Create(OpCodes.Stloc, stateLocal));
                    StateEncodingEngine.EmitStateUpdate(target, initialRawKey, null, stateLocal, scratchLocal, rng, enableMba, Math.Min(2, mbaDepth), mbaTerms, guardLocal, plan, null, saltManager, allowMixers);
                    break;

                case 4:
                {

                    int a = unchecked((int)seedA);
                    int b = unchecked((int)seedB);
                    MethodDef mixMethod = saltManager.GetMixSeedMethodAndMarkUsed();
                    uint mixed = saltManager.EvaluateMixSeed(a, b);
                    target.Add(OpCodes.Ldc_I4.ToInstruction(a));
                    target.Add(OpCodes.Ldc_I4.ToInstruction(b));
                    target.Add(Instruction.Create(OpCodes.Call, mixMethod));
                    target.Add(Instruction.Create(OpCodes.Dup));
                    target.Add(Instruction.Create(OpCodes.Stloc, scratchLocal));
                    target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)(initialRawKey ^ mixed))));
                    target.Add(Instruction.Create(OpCodes.Xor));
                    target.Add(Instruction.Create(OpCodes.Stloc, stateLocal));
                    StateEncodingEngine.EmitGuardSync(target, stateLocal, guardLocal, plan);
                    break;
                }

                default:
                    target.Add(Instruction.Create(OpCodes.Ldloc, stateLocal));
                    target.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)seedB)));
                    target.Add(Instruction.Create(OpCodes.Xor));
                    target.Add(Instruction.Create(OpCodes.Stloc, scratchLocal));
                    StateEncodingEngine.EmitStateUpdate(target, initialRawKey, null, stateLocal, scratchLocal, rng, enableMba, 1, 2, guardLocal, plan, null, saltManager, allowMixers);
                    break;
            }
        }

        private static List<Instruction> BuildVerifiableDecoyBlock(
            Local stateLocal,
            Local scratchLocal,
            Local guardLocal,
            DispatchPlan plan,
            Instruction dispatchEntry,
            ControlFlowRng rng)
        {
            var list = new List<Instruction>();
            int variant = rng.Next(3);
            uint c1 = rng.NextUInt32();
            uint c2 = rng.NextOddUInt32();

            switch (variant)
            {
                case 0:
                    list.Add(Instruction.Create(OpCodes.Ldloc, scratchLocal));
                    list.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)c2)));
                    list.Add(Instruction.Create(OpCodes.Mul));
                    list.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)c1)));
                    list.Add(Instruction.Create(OpCodes.Xor));
                    list.Add(Instruction.Create(OpCodes.Stloc, stateLocal));
                    break;

                case 1:
                    MbaExpressionEngine.BuildZeroIdentity(rng.Next(MbaExpressionEngine.ZeroIdentityCount), true)
                        .Emit(list, stateLocal, scratchLocal);
                    list.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)c1)));
                    list.Add(Instruction.Create(OpCodes.Add));
                    list.Add(Instruction.Create(OpCodes.Stloc, stateLocal));
                    break;

                default:
                    list.Add(Instruction.Create(OpCodes.Ldloc, stateLocal));
                    list.Add(Instruction.Create(OpCodes.Ldloc, scratchLocal));
                    list.Add(Instruction.Create(OpCodes.Xor));
                    list.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)c2)));
                    list.Add(Instruction.Create(OpCodes.Add));
                    list.Add(Instruction.Create(OpCodes.Stloc, scratchLocal));
                    list.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)c1)));
                    list.Add(Instruction.Create(OpCodes.Stloc, stateLocal));
                    break;
            }

            StateEncodingEngine.EmitGuardSync(list, stateLocal, guardLocal, plan);
            list.Add(Instruction.Create(OpCodes.Br, dispatchEntry));
            return list;
        }

        private static void InjectMethodPrologueLocals(
            ScopeBlock rootScope,
            Local stateLocal,
            Local scratchLocal,
            Local guardLocal,
            Local boolConfuseLocal,
            RuntimeSaltManager saltManager,
            ControlFlowRng rng)
        {
            uint initState = rng.NextUInt32();
            uint initScratch = rng.NextOddUInt32();
            var initInstrs = new List<Instruction>();

            FieldDef saltField = saltManager != null ? saltManager.GetSaltFieldAndMarkUsed() : null;
            if (saltField != null)
            {
                uint mul1 = rng.NextOddUInt32();
                uint bias1 = unchecked(initState - saltManager.SaltValue * mul1);
                uint xorMask = rng.NextUInt32();
                uint bias2 = unchecked(initScratch - (saltManager.SaltValue ^ xorMask));

                initInstrs.Add(Instruction.Create(OpCodes.Ldsfld, saltField));
                initInstrs.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)mul1)));
                initInstrs.Add(Instruction.Create(OpCodes.Mul));
                initInstrs.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)bias1)));
                initInstrs.Add(Instruction.Create(OpCodes.Add));
                initInstrs.Add(Instruction.Create(OpCodes.Stloc, stateLocal));

                initInstrs.Add(Instruction.Create(OpCodes.Ldsfld, saltField));
                initInstrs.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)xorMask)));
                initInstrs.Add(Instruction.Create(OpCodes.Xor));
                initInstrs.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)bias2)));
                initInstrs.Add(Instruction.Create(OpCodes.Add));
                initInstrs.Add(Instruction.Create(OpCodes.Stloc, scratchLocal));
            }
            else
            {
                initInstrs.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)initState)));
                initInstrs.Add(Instruction.Create(OpCodes.Stloc, stateLocal));
                initInstrs.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)initScratch)));
                initInstrs.Add(Instruction.Create(OpCodes.Stloc, scratchLocal));
            }

            if (guardLocal != null)
            {
                initInstrs.Add(Instruction.Create(OpCodes.Ldloc, scratchLocal));
                initInstrs.Add(Instruction.Create(OpCodes.Stloc, guardLocal));
            }

            if (boolConfuseLocal != null)
            {
                initInstrs.Add(Instruction.Create(OpCodes.Ldloc, scratchLocal));
                initInstrs.Add(OpCodes.Ldc_I4_1.ToInstruction());
                initInstrs.Add(Instruction.Create(OpCodes.And));
                initInstrs.Add(Instruction.Create(OpCodes.Stloc, boolConfuseLocal));
            }

            if (rootScope.Children.Count > 0 && rootScope.Children[0] is InstrBlock firstIb)
            {
                firstIb.Instructions.InsertRange(0, initInstrs);
            }
            else
            {
                var preBlock = new InstrBlock { Parent = rootScope };
                preBlock.Instructions.AddRange(initInstrs);
                rootScope.Children.Insert(0, preBlock);
            }
        }

        private static void InjectDecoyAttributes(ModuleDef module, ControlFlowRng rng)
        {
            string[] attrNames =
            {
                "BinggerProtectorAttribute"
            };

            foreach (string fullName in attrNames)
            {
                if (module.Types.Any(t => t.FullName == fullName))
                    continue;

                int dot = fullName.LastIndexOf('.');
                string ns = dot > 0 ? fullName.Substring(0, dot) : "";
                string name = dot > 0 ? fullName.Substring(dot + 1) : fullName;

                var attrType = new TypeDefUser(
                    ns,
                    name,
                    module.CorLibTypes.GetTypeRef("System", "Attribute"));
                attrType.Attributes = TypeAttributes.NotPublic | TypeAttributes.Sealed;

                var ctorSig = MethodSig.CreateInstance(module.CorLibTypes.Void, module.CorLibTypes.String);
                var ctor = new MethodDefUser(
                    ".ctor",
                    ctorSig,
                    MethodImplAttributes.IL | MethodImplAttributes.Managed,
                    MethodAttributes.Public | MethodAttributes.HideBySig |
                    MethodAttributes.SpecialName | MethodAttributes.RTSpecialName);

                var baseCtorRef = new MemberRefUser(
                    module,
                    ".ctor",
                    MethodSig.CreateInstance(module.CorLibTypes.Void),
                    module.CorLibTypes.GetTypeRef("System", "Attribute"));

                var body = new CilBody { InitLocals = false, MaxStack = 2 };
                body.Instructions.Add(OpCodes.Ldarg_0.ToInstruction());
                body.Instructions.Add(OpCodes.Call.ToInstruction(baseCtorRef));
                body.Instructions.Add(OpCodes.Ret.ToInstruction());
                ctor.Body = body;
                attrType.Methods.Add(ctor);
                module.Types.Add(attrType);

                var ca = new CustomAttribute(ctor);
                ca.ConstructorArguments.Add(new CAArgument(module.CorLibTypes.String, NamePool.RandomAscii(rng, 8)));
                module.CustomAttributes.Add(ca);
            }
        }
    }
}
