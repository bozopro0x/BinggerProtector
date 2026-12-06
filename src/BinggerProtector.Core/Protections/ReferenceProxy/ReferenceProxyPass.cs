using System;
using System.Collections.Generic;
using System.Linq;
using BinggerProtector.Core.Common;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Protections.ReferenceProxy
{

    public sealed class ReferenceProxyOptions
    {

        public bool ProxyMethodCalls { get; set; } = true;

        public bool ProxyNewObj { get; set; } = true;

        public bool ProxyStaticFieldReads { get; set; } = true;

        public bool EnableSwitchDispatchers { get; set; } = true;

        public bool ProxyInternalMethods { get; set; } = true;

        public bool AddDecoyAttributes { get; set; } = true;
    }

    public static class ReferenceProxyPass
    {
        private static readonly string[] DecoyAttributeNames =
        {
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute"
        };

        private static readonly HashSet<string> StackSensitiveMethodNames = new HashSet<string>(StringComparer.Ordinal)
        {
            "InitializeArray",
            "GetCallingAssembly",
            "GetCurrentMethod"
        };

        private sealed class MultiDispatcher
        {
            public MethodDef Method;
            public int KeyMask;
            public Dictionary<string, int> CaseIndexByTarget = new Dictionary<string, int>(StringComparer.Ordinal);
        }

        public static int Execute(ModuleDef module, ReferenceProxyOptions options = null)
        {
            if (module == null)
                throw new ArgumentNullException(nameof(module));

            options ??= new ReferenceProxyOptions();
            var rng = new SecureRng();
            int proxiedCount = 0;

            foreach (TypeDef type in module.GetTypes().ToArray())
            {
                if (type.IsGlobalModuleType || type.IsInterface || type.IsEnum || type.IsValueType)
                    continue;
                if (type.HasGenericParameters || IsNestedInGeneric(type))
                    continue;
                if (NamePool.IsStealthType(type))
                    continue;

                var directProxies = new Dictionary<string, MethodDef>(StringComparer.Ordinal);
                var fieldProxies = new Dictionary<string, MethodDef>(StringComparer.Ordinal);
                var createdProxies = new List<MethodDef>();

                var dispatchers = (options.EnableSwitchDispatchers && options.ProxyMethodCalls)
                    ? BuildTypeSwitchDispatchers(module, type, createdProxies, options.ProxyInternalMethods, rng)
                    : new Dictionary<string, MultiDispatcher>(StringComparer.Ordinal);

                foreach (MethodDef method in type.Methods.ToArray())
                {
                    if (!method.HasBody || method.Body == null || method.Body.Instructions.Count < 2)
                        continue;
                    if (method.HasGenericParameters)
                        continue;
                    if (createdProxies.Contains(method))
                        continue;

                    CilBody body = method.Body;
                    body.SimplifyBranches();
                    body.SimplifyMacros(method.Parameters);

                    IList<Instruction> instrs = body.Instructions;
                    for (int i = 0; i < instrs.Count; i++)
                    {

                        if (i > 0 && instrs[i - 1].OpCode.OpCodeType == OpCodeType.Prefix)
                            continue;

                        Instruction instr = instrs[i];
                        Code code = instr.OpCode.Code;

                        if ((code == Code.Call || code == Code.Callvirt || code == Code.Newobj) &&
                            instr.Operand is IMethod targetMethod)
                        {
                            if (code == Code.Newobj && !options.ProxyNewObj)
                                continue;
                            if ((code == Code.Call || code == Code.Callvirt) && !options.ProxyMethodCalls)
                                continue;

                            if (!CanProxyMethod(type, method, code, targetMethod, options.ProxyInternalMethods))
                                continue;

                            if (code == Code.Call &&
                                !targetMethod.MethodSig.HasThis &&
                                targetMethod is IMethodDefOrRef mdRef)
                            {
                                string sigKey = GetSignatureKey(mdRef.MethodSig);
                                string targetId = GetMethodUniqueKey(Code.Call, mdRef);
                                if (dispatchers.TryGetValue(sigKey, out MultiDispatcher disp) &&
                                    disp.CaseIndexByTarget.TryGetValue(targetId, out int caseIdx))
                                {
                                    int callSalt = rng.Next(0x100, 0x7FFF0000);
                                    int encodedSelector = caseIdx ^ disp.KeyMask ^ callSalt;

                                    instr.OpCode = OpCodes.Ldc_I4;
                                    instr.Operand = encodedSelector;
                                    instrs.Insert(i + 1, Instruction.Create(OpCodes.Ldc_I4, callSalt));
                                    instrs.Insert(i + 2, Instruction.Create(OpCodes.Xor));
                                    instrs.Insert(i + 3, Instruction.Create(OpCodes.Call, disp.Method));
                                    i += 3;
                                    proxiedCount++;
                                    continue;
                                }
                            }

                            string key = GetMethodUniqueKey(code, targetMethod);
                            if (!directProxies.TryGetValue(key, out MethodDef proxy))
                            {
                                proxy = CreateMethodProxy(module, type, code, targetMethod, rng);
                                if (proxy == null)
                                    continue;
                                directProxies[key] = proxy;
                                createdProxies.Add(proxy);
                            }

                            instr.OpCode = OpCodes.Call;
                            instr.Operand = proxy;
                            proxiedCount++;
                        }
                        else if (code == Code.Ldsfld &&
                                 options.ProxyStaticFieldReads &&
                                 instr.Operand is IField targetField)
                        {

                            if (!CanProxyStaticFieldRead(type, targetField))
                                continue;

                            string fKey = "ldsfld:" + targetField.FullName;
                            if (!fieldProxies.TryGetValue(fKey, out MethodDef fProxy))
                            {
                                fProxy = CreateFieldReadProxy(module, type, targetField, rng);
                                if (fProxy == null)
                                    continue;
                                fieldProxies[fKey] = fProxy;
                                createdProxies.Add(fProxy);
                            }

                            instr.OpCode = OpCodes.Call;
                            instr.Operand = fProxy;
                            proxiedCount++;
                        }
                    }

                    body.OptimizeMacros();
                    body.SimplifyBranches();
                    body.OptimizeBranches();
                }

                foreach (MethodDef created in createdProxies)
                    type.Methods.Add(created);
            }

            if (options.AddDecoyAttributes)
                InjectDecoyAttributes(module);

            return proxiedCount;
        }

        private static Dictionary<string, MultiDispatcher> BuildTypeSwitchDispatchers(
            ModuleDef module,
            TypeDef declaringType,
            List<MethodDef> createdProxies,
            bool allowInternal,
            Random rng)
        {
            var result = new Dictionary<string, MultiDispatcher>(StringComparer.Ordinal);
            var pools = new Dictionary<string, List<IMethodDefOrRef>>(StringComparer.Ordinal);
            var seen = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);

            foreach (MethodDef method in declaringType.Methods)
            {
                if (!method.HasBody || method.Body == null || method.HasGenericParameters)
                    continue;

                IList<Instruction> instrs = method.Body.Instructions;
                for (int i = 0; i < instrs.Count; i++)
                {
                    if (i > 0 && instrs[i - 1].OpCode.OpCodeType == OpCodeType.Prefix)
                        continue;

                    Instruction instr = instrs[i];
                    if (instr.OpCode.Code != Code.Call || !(instr.Operand is IMethodDefOrRef target))
                        continue;
                    if (target.MethodSig == null || target.MethodSig.HasThis)
                        continue;
                    if (!CanProxyMethod(declaringType, method, Code.Call, target, allowInternal))
                        continue;

                    string sigKey = GetSignatureKey(target.MethodSig);
                    string targetId = GetMethodUniqueKey(Code.Call, target);

                    if (!pools.TryGetValue(sigKey, out List<IMethodDefOrRef> list))
                    {
                        list = new List<IMethodDefOrRef>();
                        pools[sigKey] = list;
                        seen[sigKey] = new HashSet<string>(StringComparer.Ordinal);
                    }

                    if (seen[sigKey].Add(targetId) && list.Count < 8)
                        list.Add(target);
                }
            }

            foreach (KeyValuePair<string, List<IMethodDefOrRef>> kv in pools)
            {
                List<IMethodDefOrRef> targets = kv.Value;
                if (targets.Count < 2)
                    continue;

                MethodSig baseSig = targets[0].MethodSig;
                var paramTypes = new TypeSig[baseSig.Params.Count + 1];
                for (int i = 0; i < baseSig.Params.Count; i++)
                    paramTypes[i] = baseSig.Params[i];
                paramTypes[baseSig.Params.Count] = module.CorLibTypes.Int32;

                var dispSig = MethodSig.CreateStatic(baseSig.RetType, paramTypes);
                var dispMethod = new MethodDefUser(
                    NamePool.RandomAscii(rng, 11),
                    dispSig,
                    MethodImplAttributes.IL | MethodImplAttributes.Managed,
                    MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.HideBySig)
                {
                    Body = new CilBody { InitLocals = true }
                };

                int keyMask = rng.Next(0x1000, 0x7FFF0000);
                var multi = new MultiDispatcher
                {
                    Method = dispMethod,
                    KeyMask = keyMask
                };

                IList<Instruction> il = dispMethod.Body.Instructions;
                Parameter selectorParam = dispMethod.Parameters[baseSig.Params.Count];
                var caseLabels = new Instruction[targets.Count];
                for (int c = 0; c < targets.Count; c++)
                {
                    caseLabels[c] = Instruction.Create(OpCodes.Nop);
                    multi.CaseIndexByTarget[GetMethodUniqueKey(Code.Call, targets[c])] = c;
                }
                Instruction defaultLabel = Instruction.Create(OpCodes.Nop);

                il.Add(Instruction.Create(OpCodes.Ldarg, selectorParam));
                il.Add(Instruction.Create(OpCodes.Ldc_I4, keyMask));
                il.Add(Instruction.Create(OpCodes.Xor));
                il.Add(Instruction.Create(OpCodes.Switch, caseLabels));
                il.Add(Instruction.Create(OpCodes.Br, defaultLabel));

                for (int c = 0; c < targets.Count; c++)
                {
                    il.Add(caseLabels[c]);
                    for (int p = 0; p < baseSig.Params.Count; p++)
                        il.Add(Instruction.Create(OpCodes.Ldarg, dispMethod.Parameters[p]));
                    il.Add(Instruction.Create(OpCodes.Call, targets[c]));
                    il.Add(Instruction.Create(OpCodes.Ret));
                }

                il.Add(defaultLabel);
                for (int p = 0; p < baseSig.Params.Count; p++)
                    il.Add(Instruction.Create(OpCodes.Ldarg, dispMethod.Parameters[p]));
                il.Add(Instruction.Create(OpCodes.Call, targets[0]));
                il.Add(Instruction.Create(OpCodes.Ret));

                dispMethod.Body.OptimizeMacros();
                dispMethod.Body.SimplifyBranches();
                dispMethod.Body.OptimizeBranches();

                createdProxies.Add(dispMethod);
                result[kv.Key] = multi;
            }

            return result;
        }

        private static MethodDef CreateMethodProxy(
            ModuleDef module,
            TypeDef declaringType,
            Code invokeCode,
            IMethod target,
            Random rng)
        {
            MethodSig targetSig = target.MethodSig;
            if (targetSig == null)
                return null;

            var paramSigs = new List<TypeSig>();
            TypeSig returnSig;

            if (invokeCode == Code.Newobj)
            {
                if (target.DeclaringType == null)
                    return null;
                returnSig = target.DeclaringType.ToTypeSig();
                foreach (TypeSig p in targetSig.Params)
                    paramSigs.Add(p);
            }
            else
            {
                if (targetSig.HasThis && !targetSig.ExplicitThis)
                {
                    if (target.DeclaringType == null)
                        return null;
                    paramSigs.Add(target.DeclaringType.ToTypeSig());
                }
                foreach (TypeSig p in targetSig.Params)
                    paramSigs.Add(p);
                returnSig = targetSig.RetType;
            }

            var proxySig = MethodSig.CreateStatic(returnSig, paramSigs.ToArray());
            var proxy = new MethodDefUser(
                NamePool.RandomAscii(rng, 10 + rng.Next(0, 5)),
                proxySig,
                MethodImplAttributes.IL | MethodImplAttributes.Managed,
                MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.HideBySig)
            {
                Body = new CilBody { InitLocals = true }
            };

            IList<Instruction> il = proxy.Body.Instructions;
            for (int i = 0; i < proxy.Parameters.Count; i++)
                il.Add(Instruction.Create(OpCodes.Ldarg, proxy.Parameters[i]));

            OpCode op = invokeCode == Code.Newobj
                ? OpCodes.Newobj
                : (invokeCode == Code.Callvirt ? OpCodes.Callvirt : OpCodes.Call);

            il.Add(Instruction.Create(op, target));
            il.Add(Instruction.Create(OpCodes.Ret));
            proxy.Body.OptimizeMacros();
            return proxy;
        }

        private static MethodDef CreateFieldReadProxy(
            ModuleDef module,
            TypeDef declaringType,
            IField targetField,
            Random rng)
        {
            TypeSig fieldType = targetField.FieldSig?.Type;
            if (fieldType == null)
                return null;

            var proxy = new MethodDefUser(
                NamePool.RandomAscii(rng, 10 + rng.Next(0, 5)),
                MethodSig.CreateStatic(fieldType),
                MethodImplAttributes.IL | MethodImplAttributes.Managed,
                MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.HideBySig)
            {
                Body = new CilBody { InitLocals = true }
            };

            proxy.Body.Instructions.Add(Instruction.Create(OpCodes.Ldsfld, targetField));
            proxy.Body.Instructions.Add(Instruction.Create(OpCodes.Ret));
            proxy.Body.OptimizeMacros();
            return proxy;
        }

        private static bool CanProxyMethod(
            TypeDef callerType,
            MethodDef callerMethod,
            Code invokeCode,
            IMethod target,
            bool allowInternal)
        {
            if (target == null || target.MethodSig == null)
                return false;
            if (target is MethodSpec)
                return false;

            MethodSig sig = target.MethodSig;
            if (sig.GenParamCount > 0)
                return false;
            if (sig.ParamsAfterSentinel != null && sig.ParamsAfterSentinel.Count > 0)
                return false;
            if (sig.ExplicitThis)
                return false;

            string methodName = target.Name ?? string.Empty;
            if (StackSensitiveMethodNames.Contains(methodName))
                return false;
            if (methodName == ".cctor")
                return false;
            if (invokeCode != Code.Newobj && methodName == ".ctor")
                return false;
            if (invokeCode == Code.Newobj && methodName != ".ctor")
                return false;

            ITypeDefOrRef declType = target.DeclaringType;
            if (declType == null || declType is TypeSpec)
                return false;

            if (HasUnsupportedSignatureType(sig.RetType))
                return false;
            foreach (TypeSig p in sig.Params)
            {
                if (HasUnsupportedSignatureType(p))
                    return false;
            }

            TypeDef resolvedDeclType = declType.ResolveTypeDef();
            if (resolvedDeclType != null)
            {
                if (resolvedDeclType.IsGlobalModuleType ||
                    resolvedDeclType.HasGenericParameters ||
                    IsNestedInGeneric(resolvedDeclType) ||
                    IsDelegateType(resolvedDeclType))
                {
                    return false;
                }

                if (resolvedDeclType.IsValueType && (sig.HasThis || invokeCode == Code.Newobj))
                    return false;

                MethodDef resolvedMethod = target.ResolveMethodDef();
                if (resolvedMethod != null)
                {
                    if (!allowInternal && resolvedMethod.Module == callerType.Module)
                        return false;
                    if (invokeCode == Code.Call && resolvedMethod.IsVirtual)
                        return false;
                    if (resolvedMethod.IsPinvokeImpl)
                        return false;

                    if (resolvedMethod.IsPrivate && resolvedDeclType != callerType)
                        return false;
                    if (resolvedMethod.IsFamily && !IsSubtypeOf(callerType, resolvedDeclType))
                        return false;
                }
            }
            else
            {

                if (sig.HasThis || invokeCode == Code.Newobj)
                {
                    if (!IsKnownReferenceTypeRef(declType))
                        return false;
                }
            }

            return true;
        }

        private static bool CanProxyStaticFieldRead(TypeDef callerType, IField field)
        {
            if (field == null || field.FieldSig?.Type == null)
                return false;
            if (field.DeclaringType == null || field.DeclaringType is TypeSpec)
                return false;
            if (HasUnsupportedSignatureType(field.FieldSig.Type))
                return false;

            FieldDef resolved = field.ResolveFieldDef();
            if (resolved != null)
            {
                if (resolved.HasFieldRVA || resolved.IsLiteral)
                    return false;
                if (resolved.DeclaringType != null &&
                    (resolved.DeclaringType.IsGlobalModuleType || resolved.DeclaringType.HasGenericParameters))
                {
                    return false;
                }
                if (resolved.IsPrivate && resolved.DeclaringType != callerType)
                    return false;
            }

            return true;
        }

        private static bool IsKnownReferenceTypeRef(ITypeDefOrRef typeRef)
        {
            string full = typeRef.FullName;
            return full == "System.String" ||
                   full == "System.Object" ||
                   full == "System.Type" ||
                   full == "System.Text.Encoding" ||
                   full == "System.Text.StringBuilder" ||
                   full == "System.Reflection.Assembly" ||
                   full == "System.Reflection.AssemblyName" ||
                   full == "System.Reflection.Module" ||
                   full == "System.IO.MemoryStream" ||
                   full == "System.IO.Stream" ||
                   full == "System.Diagnostics.Process";
        }

        private static bool HasUnsupportedSignatureType(TypeSig sig)
        {
            if (sig == null)
                return true;
            if (sig.ContainsGenericParameter)
                return true;

            switch (sig.ElementType)
            {
                case ElementType.ByRef:
                case ElementType.Ptr:
                case ElementType.FnPtr:
                case ElementType.TypedByRef:
                case ElementType.Var:
                case ElementType.MVar:
                case ElementType.Pinned:
                    return true;
                default:
                    return false;
            }
        }

        private static bool IsDelegateType(TypeDef type)
        {
            ITypeDefOrRef bt = type.BaseType;
            if (bt == null)
                return false;
            string name = bt.FullName;
            return name == "System.Delegate" || name == "System.MulticastDelegate";
        }

        private static bool IsSubtypeOf(TypeDef candidate, TypeDef targetBase)
        {
            TypeDef curr = candidate;
            while (curr != null)
            {
                if (curr == targetBase)
                    return true;
                curr = curr.BaseType?.ResolveTypeDef();
            }
            return false;
        }

        private static bool IsNestedInGeneric(TypeDef type)
        {
            TypeDef curr = type;
            while (curr != null)
            {
                if (curr.HasGenericParameters)
                    return true;
                curr = curr.DeclaringType;
            }
            return false;
        }

        private static string GetSignatureKey(MethodSig sig)
        {
            string ret = sig.RetType?.FullName ?? "void";
            string args = string.Join("|", sig.Params.Select(p => p.FullName));
            return ret + "::(" + args + ")";
        }

        private static string GetMethodUniqueKey(Code op, IMethod method)
        {
            return op.ToString() + "::" + method.FullName;
        }

        private static void InjectDecoyAttributes(ModuleDef module)
        {
            foreach (string name in DecoyAttributeNames)
            {
                IlInjector.InjectDecoyAttribute(module, name);
            }
        }
    }
}
