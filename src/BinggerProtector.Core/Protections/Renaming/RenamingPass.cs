using System;
using System.Collections.Generic;
using System.Linq;
using BinggerProtector.Core.Common;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Protections.Renaming
{
    public enum RenameScheme
    {
        Alphanumeric = 0,
        Stealth = 1,
        Invisible = 2,
        CustomPrefix = 3
    }

    public sealed class RenamingOptions
    {
        public RenameScheme Scheme { get; set; } = RenameScheme.Alphanumeric;
        public string CustomPrefix { get; set; } = "_bozo_";
        public string TargetNamespace { get; set; } = string.Empty;
        public bool RenameTypes { get; set; } = true;
        public bool RenameNamespaces { get; set; } = true;
        public bool FlattenNamespaces { get; set; } = true;
        public bool RenameMethods { get; set; } = true;
        public bool RenameFields { get; set; } = true;
        public bool RenameProperties { get; set; } = true;
        public bool RenameEvents { get; set; } = true;
        public bool RenameParameters { get; set; } = true;
        public bool StripLocalVariableNames { get; set; } = true;
        public bool EnableOverloadInduction { get; set; } = true;
        public bool PreservePublicApi { get; set; } = false;
        public bool RenameModuleAndAssembly { get; set; } = false;
        public bool InjectDecoyAttributes { get; set; } = false;
    }

    public sealed class RenamingResult
    {
        public int RenamedTypes { get; set; }
        public int RenamedMethods { get; set; }
        public int RenamedFields { get; set; }
        public int RenamedProperties { get; set; }
        public int RenamedEvents { get; set; }
        public int RenamedParameters { get; set; }
        public int UpdatedMemberRefs { get; set; }
        public int UpdatedResources { get; set; }
    }

    public static class RenamingPass
    {
        public static RenamingResult Execute(ModuleDef module, RenamingOptions options = null)
        {
            return Apply(module, options);
        }

        public static RenamingResult Apply(ModuleDef module, RenamingOptions options = null)
        {
            if (module == null) throw new ArgumentNullException(nameof(module));
            options = options ?? new RenamingOptions();
            var result = new RenamingResult();

            bool preservePublic = options.PreservePublicApi ||
                                  (module.Kind == ModuleKind.Dll || module.Kind == ModuleKind.NetModule);
            bool isWpf = IsWpfModule(module);
            HashSet<string> bamlStrings = isWpf ? ExtractBamlIdentifiers(module) : null;

            Dictionary<MemberRef, IMemberDef> memberRefMap = CaptureInternalMemberRefs(module);

            var typeFullNameMap = new Dictionary<string, string>(StringComparer.Ordinal);
            var namespaceMap = new Dictionary<string, string>(StringComparer.Ordinal);
            var usedTypeNames = new HashSet<string>(StringComparer.Ordinal);

            if (options.RenameTypes || options.RenameNamespaces)
            {
                foreach (TypeDef type in module.GetTypes().ToList())
                {
                    if (!CanRenameType(module, type, preservePublic, isWpf, bamlStrings))
                        continue;

                    string oldFullName = type.FullName;

                    if (options.RenameNamespaces && !type.IsNested)
                    {
                        string oldNs = UTF8String.ToSystemStringOrEmpty(type.Namespace);
                        if (!string.IsNullOrEmpty(oldNs))
                        {
                            if (options.FlattenNamespaces)
                            {
                                type.Namespace = options.TargetNamespace ?? string.Empty;
                            }
                            else
                            {
                                string newNs;
                                if (!namespaceMap.TryGetValue(oldNs, out newNs))
                                {
                                    newNs = GenerateSymbolName(options, "N");
                                    namespaceMap[oldNs] = newNs;
                                }
                                type.Namespace = newNs;
                            }
                        }
                    }

                    if (options.RenameTypes)
                    {
                        string newTypeName;
                        do
                        {
                            newTypeName = GenerateSymbolName(options, "T");
                        } while (!usedTypeNames.Add(UTF8String.ToSystemStringOrEmpty(type.Namespace) + "." + newTypeName));

                        type.Name = newTypeName;
                        result.RenamedTypes++;
                    }

                    string newFullName = type.FullName;
                    if (!string.Equals(oldFullName, newFullName, StringComparison.Ordinal))
                    {
                        typeFullNameMap[oldFullName] = newFullName;
                    }
                }

                if (typeFullNameMap.Count > 0)
                {
                    result.UpdatedResources = SynchronizeResources(module, typeFullNameMap);
                }
            }

            if (options.RenameMethods)
            {
                RenameMethodsInModule(module, options, preservePublic, isWpf, bamlStrings, result);
            }

            if (options.RenameFields)
            {
                RenameFieldsInModule(module, options, preservePublic, isWpf, bamlStrings, result);
            }

            if (options.RenameProperties)
            {
                RenamePropertiesInModule(module, options, preservePublic, isWpf, bamlStrings, result);
            }

            if (options.RenameEvents)
            {
                RenameEventsInModule(module, options, preservePublic, isWpf, bamlStrings, result);
            }

            if (options.RenameParameters || options.StripLocalVariableNames)
            {
                ScrubParametersAndLocals(module, options, result);
            }

            foreach (var kvp in memberRefMap)
            {
                MemberRef mr = kvp.Key;
                IMemberDef def = kvp.Value;
                if (mr.Name != def.Name)
                {
                    mr.Name = def.Name;
                    result.UpdatedMemberRefs++;
                }
            }

            if (options.RenameModuleAndAssembly && !IsWpfModule(module))
            {
                module.Name = GenerateSymbolName(options, "M") + ".dll";
                module.Mvid = Guid.NewGuid();
                if (module.Assembly != null && module.Kind != ModuleKind.Dll)
                {
                    module.Assembly.Name = GenerateSymbolName(options, "A");
                }
            }

            if (options.InjectDecoyAttributes)
            {
                InjectDecoyAttribute(module, "BinggerProtectorAttribute");
            }

            return result;
        }

        private static void RenameMethodsInModule(
            ModuleDef module,
            RenamingOptions options,
            bool preservePublic,
            bool isWpf,
            HashSet<string> bamlStrings,
            RenamingResult result)
        {

            foreach (TypeDef type in module.GetTypes())
            {
                if (type.IsGlobalModuleType || type.IsInterface || type.IsDelegate)
                    continue;

                var signatureNamePool = new Dictionary<string, List<string>>(StringComparer.Ordinal);
                var usedNamesInType = new HashSet<string>(StringComparer.Ordinal);

                foreach (MethodDef existing in type.Methods)
                {
                    usedNamesInType.Add(existing.Name);
                }

                foreach (MethodDef method in type.Methods)
                {
                    if (method.IsVirtual)
                        continue;

                    if (!CanRenameMethod(module, type, method, preservePublic, isWpf, bamlStrings))
                        continue;

                    string sigKey = GetMethodSignatureKey(method);
                    string chosenName = null;

                    if (options.EnableOverloadInduction)
                    {
                        chosenName = PickOverloadedName(signatureNamePool, usedNamesInType, sigKey, options);
                    }
                    else
                    {
                        do
                        {
                            chosenName = GenerateSymbolName(options, "m");
                        } while (!usedNamesInType.Add(chosenName));
                    }

                    method.Name = chosenName;
                    result.RenamedMethods++;
                }
            }

            RenameInternalVirtualSlots(module, options, preservePublic, isWpf, bamlStrings, result);
        }

        private static void RenameInternalVirtualSlots(
            ModuleDef module,
            RenamingOptions options,
            bool preservePublic,
            bool isWpf,
            HashSet<string> bamlStrings,
            RenamingResult result)
        {
            var allTypes = module.GetTypes().ToList();
            var moduleTypeSet = new HashSet<TypeDef>(allTypes);

            var virtualCandidates = new List<MethodDef>();
            var candidateIndex = new Dictionary<MethodDef, int>();
            foreach (TypeDef type in allTypes)
            {
                if (type.IsGlobalModuleType || type.IsDelegate)
                    continue;

                foreach (MethodDef method in type.Methods)
                {
                    if (!method.IsVirtual)
                        continue;
                    candidateIndex[method] = virtualCandidates.Count;
                    virtualCandidates.Add(method);
                }
            }

            if (virtualCandidates.Count == 0)
                return;

            var parent = new int[virtualCandidates.Count];
            for (int i = 0; i < parent.Length; i++)
                parent[i] = i;

            int Find(int x)
            {
                while (parent[x] != x)
                {
                    parent[x] = parent[parent[x]];
                    x = parent[x];
                }
                return x;
            }

            void Union(MethodDef a, MethodDef b)
            {
                if (a == null || b == null)
                    return;
                if (!candidateIndex.TryGetValue(a, out int ia) || !candidateIndex.TryGetValue(b, out int ib))
                    return;
                int ra = Find(ia);
                int rb = Find(ib);
                if (ra != rb)
                    parent[rb] = ra;
            }

            var externalHierarchyCache = new Dictionary<TypeDef, bool>();
            bool IsExternalTypeCached(TypeDef t)
            {
                if (t == null)
                    return true;
                if (externalHierarchyCache.TryGetValue(t, out bool cached))
                    return cached;
                bool ext = HasExternalHierarchyOrInterface(t, moduleTypeSet);
                externalHierarchyCache[t] = ext;
                return ext;
            }

            var comparer = new SigComparer();

            foreach (TypeDef type in allTypes)
            {
                if (type.IsGlobalModuleType || type.IsDelegate)
                    continue;

                var ancestors = CollectInternalBaseChain(type, moduleTypeSet);
                var interfaces = CollectInternalInterfaces(type, moduleTypeSet);

                foreach (MethodDef m in type.Methods)
                {
                    if (!m.IsVirtual)
                        continue;

                    if (m.HasOverrides)
                    {
                        foreach (MethodOverride ov in m.Overrides)
                        {
                            MethodDef resolvedDecl = ResolveMethodInModule(ov.MethodDeclaration, moduleTypeSet);
                            if (resolvedDecl != null)
                                Union(m, resolvedDecl);
                        }
                    }

                    if (!m.IsNewSlot)
                    {
                        for (int a = 1; a < ancestors.Count; a++)
                        {
                            var anc = ancestors[a];
                            foreach (MethodDef bm in anc.Type.Methods)
                            {
                                if (!bm.IsVirtual)
                                    continue;
                                if (VirtualMethodSigsMatch(m, null, bm, anc.ArgsInDerivedSpace, comparer))
                                    Union(m, bm);
                            }
                        }
                    }
                }

                foreach (var iface in interfaces)
                {
                    foreach (MethodDef im in iface.Type.Methods)
                    {
                        if (!im.IsVirtual)
                            continue;

                        foreach (var anc in ancestors)
                        {
                            foreach (MethodDef cm in anc.Type.Methods)
                            {
                                if (!cm.IsVirtual)
                                    continue;
                                if (VirtualMethodSigsMatch(cm, anc.ArgsInDerivedSpace, im, iface.ArgsInDerivedSpace, comparer))
                                    Union(cm, im);
                            }
                        }
                    }
                }
            }

            var components = new Dictionary<int, List<MethodDef>>();
            for (int i = 0; i < virtualCandidates.Count; i++)
            {
                int root = Find(i);
                if (!components.TryGetValue(root, out var list))
                {
                    list = new List<MethodDef>();
                    components[root] = list;
                }
                list.Add(virtualCandidates[i]);
            }

            foreach (var list in components.Values)
            {
                bool safeGroup = true;
                foreach (MethodDef m in list)
                {
                    if (!CanRenameMethod(module, m.DeclaringType, m, preservePublic, isWpf, bamlStrings))
                    {
                        safeGroup = false;
                        break;
                    }

                    if (IsExternalTypeCached(m.DeclaringType))
                    {
                        safeGroup = false;
                        break;
                    }

                    if (m.HasOverrides)
                    {
                        foreach (MethodOverride ov in m.Overrides)
                        {
                            if (ResolveMethodInModule(ov.MethodDeclaration, moduleTypeSet) == null)
                            {
                                safeGroup = false;
                                break;
                            }
                        }
                    }

                    if (!safeGroup)
                        break;
                }

                if (!safeGroup)
                    continue;

                string unifiedName = GenerateUniqueGroupMethodName(options, list);
                foreach (MethodDef m in list)
                {
                    m.Name = unifiedName;
                    result.RenamedMethods++;
                }
            }
        }

        private sealed class AncestorFrame
        {
            public TypeDef Type;
            public IList<TypeSig> ArgsInDerivedSpace;
        }

        private static TypeDef ResolveInternalTypeDef(ITypeDefOrRef tdr, HashSet<TypeDef> moduleTypes)
        {
            if (tdr is TypeDef td)
                return moduleTypes.Contains(td) ? td : null;

            if (tdr is TypeSpec ts && ts.TypeSig != null)
            {
                TypeSig sig = ts.TypeSig.RemovePinnedAndModifiers();
                ITypeDefOrRef inner = null;
                if (sig is GenericInstSig gis && gis.GenericType != null)
                    inner = gis.GenericType.TypeDefOrRef;
                else if (sig is ClassOrValueTypeSig cvt)
                    inner = cvt.TypeDefOrRef;

                if (inner is TypeDef resolved && moduleTypes.Contains(resolved))
                    return resolved;
            }

            return null;
        }

        private static MethodDef ResolveMethodInModule(IMethodDefOrRef methodRef, HashSet<TypeDef> moduleTypes)
        {
            if (methodRef is MethodDef md)
                return md.DeclaringType != null && moduleTypes.Contains(md.DeclaringType) ? md : null;

            if (methodRef is MemberRef mr)
            {
                TypeDef declType = ResolveDeclaringTypeInModule(mr.Class, moduleTypes);
                if (declType != null)
                    return FindMatchingMethod(declType, mr);
            }

            return null;
        }

        private static IList<TypeSig> AdvanceGenericArgs(ITypeDefOrRef targetRef, IList<TypeSig> currentArgs, HashSet<TypeDef> moduleTypes, out TypeDef resolvedType)
        {
            resolvedType = null;
            if (targetRef is TypeDef td)
            {
                if (!moduleTypes.Contains(td))
                    return null;
                resolvedType = td;
                return null;
            }

            if (targetRef is TypeSpec ts && ts.TypeSig != null)
            {
                TypeSig sig = ts.TypeSig.RemovePinnedAndModifiers();
                if (sig is GenericInstSig gis && gis.GenericType?.TypeDefOrRef is TypeDef gtd && moduleTypes.Contains(gtd))
                {
                    resolvedType = gtd;
                    var mapped = new List<TypeSig>(gis.GenericArguments.Count);
                    foreach (TypeSig a in gis.GenericArguments)
                        mapped.Add(ResolveTypeArgs(a, currentArgs));
                    return mapped;
                }

                if (sig is ClassOrValueTypeSig cvt && cvt.TypeDefOrRef is TypeDef cvTd && moduleTypes.Contains(cvTd))
                {
                    resolvedType = cvTd;
                    return null;
                }
            }

            return null;
        }

        private static List<AncestorFrame> CollectInternalBaseChain(TypeDef type, HashSet<TypeDef> moduleTypes)
        {
            var chain = new List<AncestorFrame>();
            IList<TypeSig> rootArgs = null;
            if (type.HasGenericParameters)
            {
                rootArgs = new List<TypeSig>(type.GenericParameters.Count);
                for (int i = 0; i < type.GenericParameters.Count; i++)
                    rootArgs.Add(new GenericVar(i, type));
            }

            TypeDef current = type;
            IList<TypeSig> currentArgs = rootArgs;
            var visited = new HashSet<TypeDef>();
            int depth = 0;

            while (current != null && depth++ < 32 && visited.Add(current))
            {
                chain.Add(new AncestorFrame { Type = current, ArgsInDerivedSpace = currentArgs });

                if (current.BaseType == null)
                    break;

                string baseFull = current.BaseType.FullName;
                if (baseFull == "System.Object" || baseFull == "System.ValueType")
                    break;

                TypeDef nextType;
                IList<TypeSig> nextArgs = AdvanceGenericArgs(current.BaseType, currentArgs, moduleTypes, out nextType);
                if (nextType == null)
                    break;

                current = nextType;
                currentArgs = nextArgs;
            }

            return chain;
        }

        private static List<AncestorFrame> CollectInternalInterfaces(TypeDef type, HashSet<TypeDef> moduleTypes)
        {
            var list = new List<AncestorFrame>();
            var queue = new Queue<AncestorFrame>();
            IList<TypeSig> rootArgs = null;
            if (type.HasGenericParameters)
            {
                rootArgs = new List<TypeSig>(type.GenericParameters.Count);
                for (int i = 0; i < type.GenericParameters.Count; i++)
                    rootArgs.Add(new GenericVar(i, type));
            }

            queue.Enqueue(new AncestorFrame { Type = type, ArgsInDerivedSpace = rootArgs });
            var seenTypes = new HashSet<TypeDef>();
            int guard = 0;

            while (queue.Count > 0 && guard++ < 128)
            {
                AncestorFrame frame = queue.Dequeue();
                if (frame.Type.HasInterfaces)
                {
                    foreach (InterfaceImpl iface in frame.Type.Interfaces)
                    {
                        TypeDef ifaceType;
                        IList<TypeSig> ifaceArgs = AdvanceGenericArgs(iface.Interface, frame.ArgsInDerivedSpace, moduleTypes, out ifaceType);
                        if (ifaceType != null && seenTypes.Add(ifaceType))
                        {
                            var ifaceFrame = new AncestorFrame { Type = ifaceType, ArgsInDerivedSpace = ifaceArgs };
                            list.Add(ifaceFrame);
                            queue.Enqueue(ifaceFrame);
                        }
                    }
                }
            }

            return list;
        }

        private static bool VirtualMethodSigsMatch(
            MethodDef a,
            IList<TypeSig> aClassArgs,
            MethodDef b,
            IList<TypeSig> bClassArgs,
            SigComparer comparer)
        {
            if (a.Name != b.Name)
                return false;
            if (a.GenericParameters.Count != b.GenericParameters.Count)
                return false;
            if (a.MethodSig == null || b.MethodSig == null)
                return false;
            if (a.MethodSig.HasThis != b.MethodSig.HasThis || a.MethodSig.Params.Count != b.MethodSig.Params.Count)
                return false;

            TypeSig retA = ResolveTypeArgs(a.MethodSig.RetType, aClassArgs);
            TypeSig retB = ResolveTypeArgs(b.MethodSig.RetType, bClassArgs);
            if (!comparer.Equals(retA, retB))
                return false;

            for (int i = 0; i < a.MethodSig.Params.Count; i++)
            {
                TypeSig pA = ResolveTypeArgs(a.MethodSig.Params[i], aClassArgs);
                TypeSig pB = ResolveTypeArgs(b.MethodSig.Params[i], bClassArgs);
                if (!comparer.Equals(pA, pB))
                    return false;
            }

            return true;
        }

        private static TypeSig ResolveTypeArgs(TypeSig sig, IList<TypeSig> typeArgs)
        {
            if (sig == null || typeArgs == null || typeArgs.Count == 0)
                return sig;
            if (sig is GenericVar gv && gv.Number < typeArgs.Count)
                return typeArgs[(int)gv.Number];
            if (sig is GenericInstSig gis)
            {
                var args = new TypeSig[gis.GenericArguments.Count];
                for (int i = 0; i < args.Length; i++)
                    args[i] = ResolveTypeArgs(gis.GenericArguments[i], typeArgs);
                return new GenericInstSig(gis.GenericType, args);
            }
            if (sig is SZArraySig sz)
                return new SZArraySig(ResolveTypeArgs(sz.Next, typeArgs));
            if (sig is ByRefSig br)
                return new ByRefSig(ResolveTypeArgs(br.Next, typeArgs));
            return sig;
        }

        private static string GenerateUniqueGroupMethodName(RenamingOptions options, List<MethodDef> groupMembers)
        {
            var existingNames = new HashSet<string>(StringComparer.Ordinal);
            foreach (MethodDef m in groupMembers)
            {
                if (m.DeclaringType == null)
                    continue;
                foreach (MethodDef other in m.DeclaringType.Methods)
                {
                    if (!groupMembers.Contains(other))
                        existingNames.Add(UTF8String.ToSystemStringOrEmpty(other.Name));
                }
            }

            string candidate;
            int tries = 0;
            do
            {
                candidate = GenerateSymbolName(options, "v");
            }
            while (existingNames.Contains(candidate) && tries++ < 32);

            return candidate;
        }

        private static bool HasExternalHierarchyOrInterface(TypeDef type, HashSet<TypeDef> moduleTypes, HashSet<TypeDef> visited = null)
        {
            if (type == null)
                return true;

            visited = visited ?? new HashSet<TypeDef>();
            TypeDef current = type;
            int depth = 0;
            while (current != null && depth++ < 32 && visited.Add(current))
            {
                if (current.HasInterfaces)
                {
                    foreach (InterfaceImpl iface in current.Interfaces)
                    {
                        TypeDef ifaceDef = ResolveInternalTypeDef(iface.Interface, moduleTypes);
                        if (ifaceDef == null)
                            return true;
                        if (HasExternalHierarchyOrInterface(ifaceDef, moduleTypes, visited))
                            return true;
                    }
                }

                if (current.BaseType == null)
                    break;

                string baseFull = current.BaseType.FullName;
                if (baseFull == "System.Object" || baseFull == "System.ValueType")
                {
                    current = null;
                }
                else
                {
                    TypeDef baseDef = ResolveInternalTypeDef(current.BaseType, moduleTypes);
                    if (baseDef == null)
                        return true;
                    current = baseDef;
                }
            }

            return false;
        }

        private static void RenameFieldsInModule(
            ModuleDef module,
            RenamingOptions options,
            bool preservePublic,
            bool isWpf,
            HashSet<string> bamlStrings,
            RenamingResult result)
        {
            foreach (TypeDef type in module.GetTypes())
            {
                if (type.IsGlobalModuleType || type.IsEnum)
                    continue;

                if (HasSensitiveTypeAttributes(type))
                    continue;

                var sigPool = new Dictionary<string, List<string>>(StringComparer.Ordinal);
                var usedNames = new HashSet<string>(StringComparer.Ordinal);

                foreach (FieldDef existing in type.Fields)
                {
                    usedNames.Add(existing.Name);
                }

                foreach (FieldDef field in type.Fields)
                {
                    if (!CanRenameField(type, field, preservePublic, isWpf, bamlStrings))
                        continue;

                    string sigKey = field.FieldSig != null && field.FieldSig.Type != null
                        ? field.FieldSig.Type.FullName
                        : "field";

                    string newName;
                    if (options.EnableOverloadInduction)
                    {
                        newName = PickOverloadedName(sigPool, usedNames, sigKey, options);
                    }
                    else
                    {
                        do
                        {
                            newName = GenerateSymbolName(options, "f");
                        } while (!usedNames.Add(newName));
                    }

                    field.Name = newName;
                    result.RenamedFields++;
                }
            }
        }

        private static void RenamePropertiesInModule(
            ModuleDef module,
            RenamingOptions options,
            bool preservePublic,
            bool isWpf,
            HashSet<string> bamlStrings,
            RenamingResult result)
        {
            foreach (TypeDef type in module.GetTypes())
            {
                if (type.IsGlobalModuleType || HasSensitiveTypeAttributes(type))
                    continue;
                if (isWpf && IsWpfPreserveType(type, bamlStrings))
                    continue;

                var usedNames = new HashSet<string>(StringComparer.Ordinal);
                foreach (PropertyDef prop in type.Properties)
                {
                    if (prop.IsRuntimeSpecialName || prop.IsSpecialName)
                        continue;
                    if (prop.Name == "ResourceManager" || prop.Name == "Culture" || prop.Name == "Default")
                        continue;
                    if (prop.HasCustomAttributes)
                        continue;
                    if (isWpf && bamlStrings != null && bamlStrings.Contains(UTF8String.ToSystemStringOrEmpty(prop.Name)))
                        continue;
                    if (preservePublic && IsPropertyPublic(prop))
                        continue;

                    string newName;
                    do
                    {
                        newName = GenerateSymbolName(options, "P");
                    } while (!usedNames.Add(newName));

                    prop.Name = newName;
                    result.RenamedProperties++;
                }
            }
        }

        private static void RenameEventsInModule(
            ModuleDef module,
            RenamingOptions options,
            bool preservePublic,
            bool isWpf,
            HashSet<string> bamlStrings,
            RenamingResult result)
        {
            foreach (TypeDef type in module.GetTypes())
            {
                if (type.IsGlobalModuleType || HasSensitiveTypeAttributes(type))
                    continue;
                if (isWpf && IsWpfPreserveType(type, bamlStrings))
                    continue;

                var usedNames = new HashSet<string>(StringComparer.Ordinal);
                foreach (EventDef ev in type.Events)
                {
                    if (ev.IsRuntimeSpecialName || ev.IsSpecialName)
                        continue;
                    if (ev.HasCustomAttributes)
                        continue;
                    if (isWpf && bamlStrings != null && bamlStrings.Contains(UTF8String.ToSystemStringOrEmpty(ev.Name)))
                        continue;
                    if (preservePublic && IsEventPublic(ev))
                        continue;

                    string newName;
                    do
                    {
                        newName = GenerateSymbolName(options, "E");
                    } while (!usedNames.Add(newName));

                    ev.Name = newName;
                    result.RenamedEvents++;
                }
            }
        }

        private static void ScrubParametersAndLocals(
            ModuleDef module,
            RenamingOptions options,
            RenamingResult result)
        {
            foreach (TypeDef type in module.GetTypes())
            {
                foreach (MethodDef method in type.Methods)
                {
                    if (options.RenameParameters)
                    {
                        foreach (Parameter param in method.Parameters)
                        {
                            if (param.IsHiddenThisParameter)
                                continue;
                            if (param.HasParamDef && param.ParamDef.HasCustomAttributes)
                                continue;

                            if (!string.IsNullOrEmpty(param.Name))
                            {
                                param.Name = string.Empty;
                                result.RenamedParameters++;
                            }
                        }
                    }

                    if (options.StripLocalVariableNames && method.HasBody && method.Body.HasVariables)
                    {
                        foreach (Local local in method.Body.Variables)
                        {
                            if (!string.IsNullOrEmpty(local.Name))
                            {
                                local.Name = null;
                            }
                        }
                    }
                }
            }
        }

        private static int SynchronizeResources(ModuleDef module, Dictionary<string, string> typeFullNameMap)
        {
            int updated = 0;

            if (module.HasResources)
            {
                foreach (Resource res in module.Resources)
                {
                    string resName = UTF8String.ToSystemStringOrEmpty(res.Name);
                    if (!resName.EndsWith(".resources", StringComparison.Ordinal))
                        continue;

                    string baseName = resName.Substring(0, resName.Length - ".resources".Length);
                    string newBaseName;
                    if (typeFullNameMap.TryGetValue(baseName, out newBaseName))
                    {
                        res.Name = newBaseName + ".resources";
                        updated++;
                    }
                }
            }

            foreach (TypeDef type in module.GetTypes())
            {
                foreach (MethodDef method in type.Methods)
                {
                    if (!method.HasBody)
                        continue;

                    var instrs = method.Body.Instructions;
                    for (int i = 0; i < instrs.Count; i++)
                    {
                        if (instrs[i].OpCode != OpCodes.Ldstr)
                            continue;

                        string s = instrs[i].Operand as string;
                        if (string.IsNullOrEmpty(s))
                            continue;

                        string newFullName;
                        if (typeFullNameMap.TryGetValue(s, out newFullName))
                        {
                            instrs[i].Operand = newFullName;
                            updated++;
                        }
                    }
                }
            }

            return updated;
        }

        private static Dictionary<MemberRef, IMemberDef> CaptureInternalMemberRefs(ModuleDef module)
        {
            var map = new Dictionary<MemberRef, IMemberDef>();
            var moduleTypes = new HashSet<TypeDef>(module.GetTypes());

            foreach (TypeDef type in moduleTypes)
            {
                foreach (MethodDef method in type.Methods)
                {
                    if (method.HasOverrides)
                    {
                        foreach (MethodOverride ov in method.Overrides)
                        {
                            if (ov.MethodDeclaration is MemberRef mrOv)
                            {
                                TypeDef ovDecl = ResolveDeclaringTypeInModule(mrOv.Class, moduleTypes);
                                if (ovDecl != null)
                                {
                                    MethodDef targetOv = FindMatchingMethod(ovDecl, mrOv);
                                    if (targetOv != null)
                                        map[mrOv] = targetOv;
                                }
                            }
                        }
                    }

                    if (!method.HasBody)
                        continue;

                    foreach (Instruction instr in method.Body.Instructions)
                    {
                        MemberRef mr = instr.Operand as MemberRef ?? (instr.Operand as MethodSpec)?.Method as MemberRef;
                        if (mr == null)
                            continue;

                        TypeDef declType = ResolveDeclaringTypeInModule(mr.Class, moduleTypes);
                        if (declType == null)
                            continue;

                        if (mr.IsMethodRef)
                        {
                            MethodDef targetMethod = FindMatchingMethod(declType, mr);
                            if (targetMethod != null)
                                map[mr] = targetMethod;
                        }
                        else if (mr.IsFieldRef)
                        {
                            FieldDef targetField = FindMatchingField(declType, mr);
                            if (targetField != null)
                                map[mr] = targetField;
                        }
                    }
                }
            }

            return map;
        }

        private static TypeDef ResolveDeclaringTypeInModule(IMemberRefParent parent, HashSet<TypeDef> moduleTypes)
        {
            if (parent is TypeDef td)
                return moduleTypes.Contains(td) ? td : null;

            if (parent is TypeSpec ts && ts.TypeSig != null)
            {
                TypeSig sig = ts.TypeSig.RemovePinnedAndModifiers();
                if (sig is GenericInstSig gis && gis.GenericType != null)
                {
                    TypeDef gtd = gis.GenericType.TypeDefOrRef as TypeDef;
                    if (gtd != null && moduleTypes.Contains(gtd))
                        return gtd;
                }
                else if (sig is ClassOrValueTypeSig cvt && cvt.TypeDefOrRef is TypeDef cvTd && moduleTypes.Contains(cvTd))
                {
                    return cvTd;
                }
            }

            return null;
        }

        private static MethodDef FindMatchingMethod(TypeDef declType, MemberRef mr)
        {
            if (declType == null || mr == null)
                return null;

            var comparer = new SigComparer();
            foreach (MethodDef m in declType.Methods)
            {
                if (m.Name != mr.Name)
                    continue;
                if (m.MethodSig != null && mr.MethodSig != null &&
                    m.MethodSig.Params.Count == mr.MethodSig.Params.Count &&
                    comparer.Equals(m.MethodSig, mr.MethodSig))
                {
                    return m;
                }
            }
            return null;
        }

        private static FieldDef FindMatchingField(TypeDef declType, MemberRef mr)
        {
            var comparer = new SigComparer();
            foreach (FieldDef f in declType.Fields)
            {
                if (f.Name != mr.Name)
                    continue;
                if (mr.FieldSig == null || f.FieldSig == null || comparer.Equals(f.FieldSig, mr.FieldSig))
                    return f;
            }
            return null;
        }

        private static bool CanRenameType(ModuleDef module, TypeDef type, bool preservePublic, bool isWpf, HashSet<string> bamlStrings)
        {
            if (type == null || type.IsGlobalModuleType)
                return false;
            if (type.IsRuntimeSpecialName || type.IsSpecialName)
                return false;
            if (type.IsImport || type.IsWindowsRuntime)
                return false;
            if (preservePublic && (type.IsPublic || type.IsNestedPublic || type.IsNestedFamily || type.IsNestedFamilyOrAssembly))
                return false;

            string name = UTF8String.ToSystemStringOrEmpty(type.Name);
            if (name == "GeneratedInternalTypeHelper" || name == "Resources" || name == "Settings" ||
                name.StartsWith("<", StringComparison.Ordinal))
                return false;

            if (isWpf && IsWpfPreserveType(type, bamlStrings))
                return false;

            if (HasSensitiveTypeAttributes(type))
                return false;

            if (type.BaseType != null && type.BaseType.FullName == "System.Attribute")
                return false;

            return true;
        }

        private static bool IsStealthTypeOrNested(TypeDef type)
        {
            for (TypeDef cur = type; cur != null; cur = cur.DeclaringType)
            {
                if (UTF8String.ToSystemStringOrEmpty(cur.Name).StartsWith("<", StringComparison.Ordinal))
                    return true;
            }
            return false;
        }

        private static bool CanRenameMethod(ModuleDef module, TypeDef type, MethodDef method, bool preservePublic, bool isWpf, HashSet<string> bamlStrings)
        {
            if (method == null || type == null || type.IsGlobalModuleType || IsStealthTypeOrNested(type))
                return false;
            if (method == module.EntryPoint)
                return false;
            if (method.IsConstructor || method.IsStaticConstructor || method.IsRuntimeSpecialName || method.IsSpecialName)
                return false;
            if (method.IsPinvokeImpl || method.IsInternalCall || method.IsRuntime || method.IsNative)
                return false;
            if (preservePublic && (method.IsPublic || method.IsFamily || method.IsFamilyOrAssembly) &&
                (type.IsPublic || type.IsNestedPublic))
                return false;

            string name = UTF8String.ToSystemStringOrEmpty(method.Name);
            if (name == "Main" || name == "InitializeComponent" || name == "GetObjectData")
                return false;

            if (isWpf && (name.EndsWith(".Connect", StringComparison.Ordinal) ||
                          name == "Connect" ||
                          (bamlStrings != null && bamlStrings.Contains(name))))
                return false;

            if (HasSensitiveCustomAttributes(method.CustomAttributes))
                return false;

            return true;
        }

        private static bool CanRenameField(TypeDef type, FieldDef field, bool preservePublic, bool isWpf, HashSet<string> bamlStrings)
        {
            if (field == null || type == null || type.IsGlobalModuleType || type.IsEnum || IsStealthTypeOrNested(type))
                return false;
            if (field.IsRuntimeSpecialName || field.IsSpecialName || field.HasFieldRVA || field.IsLiteral)
                return false;
            if (preservePublic && (field.IsPublic || field.IsFamily || field.IsFamilyOrAssembly) &&
                (type.IsPublic || type.IsNestedPublic))
                return false;

            string name = UTF8String.ToSystemStringOrEmpty(field.Name);
            if (name == "value__" || name == "_contentLoaded")
                return false;

            if (isWpf && bamlStrings != null && bamlStrings.Contains(name))
                return false;

            if (HasSensitiveCustomAttributes(field.CustomAttributes))
                return false;

            return true;
        }

        private static bool HasSensitiveTypeAttributes(TypeDef type)
        {
            if (type.IsSerializable || type.IsImport)
                return true;
            return HasSensitiveCustomAttributes(type.CustomAttributes);
        }

        private static bool HasSensitiveCustomAttributes(CustomAttributeCollection attrs)
        {
            if (attrs == null || attrs.Count == 0)
                return false;

            foreach (CustomAttribute ca in attrs)
            {
                string attrName = ca.AttributeType != null ? ca.AttributeType.FullName : string.Empty;
                if (attrName.IndexOf("Serializable", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    attrName.IndexOf("DataContract", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    attrName.IndexOf("DataMember", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    attrName.IndexOf("Json", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    attrName.IndexOf("Xml", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    attrName.IndexOf("DllImport", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    attrName.IndexOf("ComImport", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    attrName.IndexOf("Obfuscation", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return true;
                }
            }
            return false;
        }

        private static bool IsPropertyPublic(PropertyDef prop)
        {
            if (prop.GetMethod != null && (prop.GetMethod.IsPublic || prop.GetMethod.IsFamily))
                return true;
            if (prop.SetMethod != null && (prop.SetMethod.IsPublic || prop.SetMethod.IsFamily))
                return true;
            return false;
        }

        private static bool IsEventPublic(EventDef ev)
        {
            if (ev.AddMethod != null && (ev.AddMethod.IsPublic || ev.AddMethod.IsFamily))
                return true;
            if (ev.RemoveMethod != null && (ev.RemoveMethod.IsPublic || ev.RemoveMethod.IsFamily))
                return true;
            return false;
        }

        private static bool IsWpfModule(ModuleDef module)
        {
            foreach (AssemblyRef asmRef in module.GetAssemblyRefs())
            {
                string n = UTF8String.ToSystemStringOrEmpty(asmRef.Name);
                if (n == "PresentationFramework" || n == "PresentationCore" || n == "WindowsBase" || n == "System.Xaml")
                    return true;
            }
            return false;
        }

        private static bool IsWpfPreserveType(TypeDef type, HashSet<string> bamlStrings)
        {
            if (type == null)
                return false;

            if (type.IsNested && IsWpfPreserveType(type.DeclaringType, bamlStrings))
                return true;

            if (type.BaseType != null)
            {
                string baseFull = type.BaseType.FullName ?? string.Empty;
                if (baseFull.StartsWith("System.Windows.", StringComparison.Ordinal) ||
                    baseFull.StartsWith("System.Xaml.", StringComparison.Ordinal))
                    return true;
            }

            foreach (InterfaceImpl ii in type.Interfaces)
            {
                string itfFull = ii.Interface != null ? (ii.Interface.FullName ?? string.Empty) : string.Empty;
                if (itfFull == "System.Windows.Markup.IComponentConnector" ||
                    itfFull == "System.Windows.Markup.IStyleConnector" ||
                    itfFull == "System.Windows.Data.IValueConverter" ||
                    itfFull == "System.Windows.Data.IMultiValueConverter" ||
                    itfFull == "System.Windows.Input.ICommand" ||
                    itfFull == "System.ComponentModel.INotifyPropertyChanged")
                {
                    return true;
                }
            }

            foreach (MethodDef md in type.Methods)
            {
                string mName = UTF8String.ToSystemStringOrEmpty(md.Name);
                if (mName == "InitializeComponent" || mName.EndsWith(".Connect", StringComparison.Ordinal))
                    return true;
            }

            foreach (FieldDef fd in type.Fields)
            {
                if (UTF8String.ToSystemStringOrEmpty(fd.Name) == "_contentLoaded")
                    return true;
            }

            if (bamlStrings != null)
            {
                string name = UTF8String.ToSystemStringOrEmpty(type.Name);
                string fullName = type.FullName ?? string.Empty;
                if (bamlStrings.Contains(name) || bamlStrings.Contains(fullName))
                    return true;
            }

            return false;
        }

        private static HashSet<string> ExtractBamlIdentifiers(ModuleDef module)
        {
            var ids = new HashSet<string>(StringComparer.Ordinal);
            if (!module.HasResources)
                return ids;

            var token = new System.Text.StringBuilder();
            foreach (Resource res in module.Resources)
            {
                if (!(res is EmbeddedResource er))
                    continue;
                string rName = UTF8String.ToSystemStringOrEmpty(er.Name);
                if (!rName.EndsWith(".g.resources", StringComparison.OrdinalIgnoreCase) &&
                    !rName.EndsWith(".baml", StringComparison.OrdinalIgnoreCase))
                    continue;

                byte[] data = er.CreateReader().ToArray();
                token.Clear();
                for (int i = 0; i < data.Length; i++)
                {
                    byte b = data[i];
                    bool isIdentChar = (b >= (byte)'A' && b <= (byte)'Z') ||
                                       (b >= (byte)'a' && b <= (byte)'z') ||
                                       (b >= (byte)'0' && b <= (byte)'9') ||
                                       b == (byte)'_' || b == (byte)'.' || b == (byte)'`' || b == (byte)'+';
                    if (isIdentChar)
                    {
                        token.Append((char)b);
                    }
                    else if (token.Length > 0)
                    {
                        if (token.Length >= 2)
                            ids.Add(token.ToString());
                        token.Clear();
                    }
                }
                if (token.Length >= 2)
                    ids.Add(token.ToString());
            }
            return ids;
        }

        private static string GetMethodSignatureKey(MethodDef method)
        {
            if (method.MethodSig == null)
                return "nosig";

            var sb = new System.Text.StringBuilder();
            sb.Append(method.GenericParameters.Count).Append(':');
            sb.Append(method.MethodSig.RetType != null ? method.MethodSig.RetType.FullName : "void").Append('(');
            for (int i = 0; i < method.MethodSig.Params.Count; i++)
            {
                if (i > 0) sb.Append(',');
                var p = method.MethodSig.Params[i];
                sb.Append(p != null ? p.FullName : "?");
            }
            sb.Append(')');
            return sb.ToString();
        }

        private static string PickOverloadedName(
            Dictionary<string, List<string>> sigPool,
            HashSet<string> usedInType,
            string sigKey,
            RenamingOptions options)
        {

            var usedForSameSig = new HashSet<string>(StringComparer.Ordinal);
            List<string> sameSigList;
            if (sigPool.TryGetValue(sigKey, out sameSigList))
            {
                foreach (string s in sameSigList)
                    usedForSameSig.Add(s);
            }
            else
            {
                sameSigList = new List<string>();
                sigPool[sigKey] = sameSigList;
            }

            foreach (var kvp in sigPool)
            {
                if (kvp.Key == sigKey)
                    continue;
                foreach (string candidate in kvp.Value)
                {
                    if (!usedForSameSig.Contains(candidate))
                    {
                        sameSigList.Add(candidate);
                        usedForSameSig.Add(candidate);
                        return candidate;
                    }
                }
            }

            string fresh;
            do
            {
                fresh = GenerateSymbolName(options, "m");
            } while (usedInType.Contains(fresh) || usedForSameSig.Contains(fresh));

            usedInType.Add(fresh);
            sameSigList.Add(fresh);
            return fresh;
        }

        private static readonly Random Rng = new SecureRng();

        private static string GenerateSymbolName(RenamingOptions options, string prefix)
        {
            switch (options.Scheme)
            {
                case RenameScheme.Stealth:
                    return NamePool.StealthTypeName(Rng) + "_" + NamePool.RandomAscii(Rng, 4);
                case RenameScheme.Invisible:
                    return NamePool.UnicodeName(Rng, 10);
                case RenameScheme.CustomPrefix:
                    return (string.IsNullOrEmpty(options.CustomPrefix) ? "_bozo_" : options.CustomPrefix) +
                           NamePool.RandomAscii(Rng, 8);
                case RenameScheme.Alphanumeric:
                default:
                    return prefix + "_" + NamePool.RandomAscii(Rng, 10);
            }
        }

        private static void InjectDecoyAttribute(ModuleDef module, string attributeName)
        {
            foreach (TypeDef existing in module.Types)
            {
                if (existing.Name == attributeName)
                    return;
            }

            var attrRef = module.CorLibTypes.GetTypeRef("System", "Attribute");
            var decoyType = new TypeDefUser(
                string.Empty,
                attributeName,
                attrRef)
            {
                Attributes = TypeAttributes.NotPublic | TypeAttributes.Abstract | TypeAttributes.AnsiClass
            };
            module.Types.Add(decoyType);
        }
    }
}
