using System;
using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Common
{
    public sealed class InjectedBundle
    {
        private readonly Dictionary<string, IDnlibDef> _map = new Dictionary<string, IDnlibDef>(StringComparer.Ordinal);
        public List<IDnlibDef> Members { get; } = new List<IDnlibDef>();

        internal void Register(string key, IDnlibDef def)
        {
            if (!string.IsNullOrEmpty(key) && def != null)
                _map[key] = def;
            if (def != null && !Members.Contains(def))
                Members.Add(def);
        }

        public MethodDef GetMethod(TypeDef sourceType, string methodName)
        {
            string key = sourceType.FullName + "::" + methodName;
            if (_map.TryGetValue(key, out IDnlibDef def) && def is MethodDef md)
                return md;
            return Members.OfType<MethodDef>().FirstOrDefault(m => m.Name == methodName);
        }

        public FieldDef GetField(TypeDef sourceType, string fieldName)
        {
            string key = sourceType.FullName + "::" + fieldName;
            if (_map.TryGetValue(key, out IDnlibDef def) && def is FieldDef fd)
                return fd;
            return Members.OfType<FieldDef>().FirstOrDefault(f => f.Name == fieldName);
        }
    }

    public static class IlInjector
    {
        private sealed class InjectContext : ImportMapper
        {
            public readonly ModuleDef TargetModule;
            public readonly Importer Importer;
            public readonly Dictionary<IMemberDef, IMemberDef> MemberMap = new Dictionary<IMemberDef, IMemberDef>();
            public readonly InjectedBundle Bundle = new InjectedBundle();

            public InjectContext(ModuleDef targetModule)
            {
                TargetModule = targetModule;
                Importer = new Importer(targetModule, ImporterOptions.TryToUseTypeDefs, new GenericParamContext(), this);
            }

            public override ITypeDefOrRef Map(ITypeDefOrRef source)
            {
                if (source is TypeDef td && MemberMap.TryGetValue(td, out IMemberDef mapped))
                    return mapped as ITypeDefOrRef;
                return null;
            }

            public override IMethod Map(MethodDef source)
            {
                if (MemberMap.TryGetValue(source, out IMemberDef mapped))
                    return mapped as IMethod;
                return null;
            }

            public override IField Map(FieldDef source)
            {
                if (MemberMap.TryGetValue(source, out IMemberDef mapped))
                    return mapped as IField;
                return null;
            }
        }

        public static InjectedBundle InjectBundle(ModuleDef targetModule, TypeDef targetContainer, params TypeDef[] sourceTypes)
        {
            var ctx = new InjectContext(targetModule);
            var typesToInject = new List<TypeDef>();

            void CollectNested(TypeDef td)
            {
                if (td == null || typesToInject.Contains(td)) return;
                typesToInject.Add(td);
                foreach (TypeDef nested in td.NestedTypes)
                    CollectNested(nested);
            }

            foreach (TypeDef st in sourceTypes)
                CollectNested(st);

            foreach (TypeDef st in typesToInject)
            {
                if (st == sourceTypes[0] && targetContainer != null)
                {
                    ctx.MemberMap[st] = targetContainer;
                    ctx.Bundle.Register(st.FullName, targetContainer);
                }
                else
                {
                    bool isNested = st.DeclaringType != null && ctx.MemberMap.TryGetValue(st.DeclaringType, out IMemberDef parent) && parent is TypeDef;
                    TypeAttributes vis = isNested ? TypeAttributes.NestedAssembly : TypeAttributes.NotPublic;
                    TypeAttributes kind = st.Attributes & ~TypeAttributes.VisibilityMask;
                    var clone = new TypeDefUser(string.Empty, NamePool.StealthTypeName(new Random(Guid.NewGuid().GetHashCode())), null)
                    {
                        Attributes = vis | kind
                    };
                    if (isNested && ctx.MemberMap[st.DeclaringType] is TypeDef parentTd)
                        parentTd.NestedTypes.Add(clone);
                    else
                        targetModule.Types.Add(clone);

                    ctx.MemberMap[st] = clone;
                    ctx.Bundle.Register(st.FullName, clone);
                }
            }

            foreach (TypeDef st in typesToInject)
            {
                var destType = (TypeDef)ctx.MemberMap[st];
                if (st.BaseType != null && destType.BaseType == null)
                    destType.BaseType = NormalizeTypeRef(targetModule, ctx.Importer.Import(st.BaseType));
                if (st != sourceTypes[0] && st.HasClassLayout)
                    destType.ClassLayout = new ClassLayoutUser(st.PackingSize, st.ClassSize);

                foreach (FieldDef f in st.Fields)
                {
                    var nf = new FieldDefUser(f.Name, new FieldSig(NormalizeTypeSig(targetModule, ctx.Importer.Import(f.FieldType))), f.Attributes);
                    if (f.HasConstant && f.Constant != null)
                        nf.Constant = new ConstantUser(f.Constant.Value, f.Constant.Type);
                    if (f.InitialValue != null)
                        nf.InitialValue = (byte[])f.InitialValue.Clone();
                    if (f.HasFieldRVA)
                        nf.RVA = f.RVA;
                    if (f.HasMarshalType && f.MarshalType != null)
                        nf.MarshalType = CloneMarshalType(targetModule, ctx, f.MarshalType);
                    destType.Fields.Add(nf);
                    ctx.MemberMap[f] = nf;
                    ctx.Bundle.Register(st.FullName + "::" + f.Name, nf);
                }

                foreach (MethodDef m in st.Methods)
                {
                    var sig = NormalizeMethodSig(targetModule, ctx.Importer.Import(m.MethodSig));
                    var nm = new MethodDefUser(m.Name, sig, m.ImplAttributes, m.Attributes);
                    foreach (ParamDef p in m.ParamDefs)
                    {
                        var np = new ParamDefUser(p.Name, p.Sequence, p.Attributes);
                        if (p.HasMarshalType && p.MarshalType != null)
                            np.MarshalType = CloneMarshalType(targetModule, ctx, p.MarshalType);
                        if (p.HasConstant && p.Constant != null)
                            np.Constant = new ConstantUser(p.Constant.Value, p.Constant.Type);
                        nm.ParamDefs.Add(np);
                    }
                    nm.Parameters.UpdateParameterTypes();
                    if (m.ImplMap != null)
                    {
                        var modRef = new ModuleRefUser(targetModule, m.ImplMap.Module.Name);
                        nm.ImplMap = new ImplMapUser(modRef, m.ImplMap.Name, m.ImplMap.Attributes);
                    }
                    destType.Methods.Add(nm);
                    ctx.MemberMap[m] = nm;
                    ctx.Bundle.Register(st.FullName + "::" + m.Name, nm);
                }
            }

            foreach (TypeDef st in typesToInject)
            {
                foreach (MethodDef m in st.Methods)
                {
                    if (!m.HasBody || m.Body == null) continue;
                    var nm = (MethodDef)ctx.MemberMap[m];
                    var body = new CilBody
                    {
                        InitLocals = m.Body.InitLocals,
                        MaxStack = m.Body.MaxStack
                    };
                    var instrMap = new Dictionary<Instruction, Instruction>();

                    foreach (Local loc in m.Body.Variables)
                        body.Variables.Add(new Local(NormalizeTypeSig(targetModule, ctx.Importer.Import(loc.Type))));

                    foreach (Instruction instr in m.Body.Instructions)
                    {
                        var ni = new Instruction(instr.OpCode, instr.Operand);
                        if (ni.Operand is ITypeDefOrRef tdr)
                            ni.Operand = NormalizeTypeRef(targetModule, ctx.Importer.Import(tdr));
                        else if (ni.Operand is IMethod im)
                            ni.Operand = NormalizeMember(targetModule, ctx.Importer.Import(im));
                        else if (ni.Operand is IField ifld)
                            ni.Operand = NormalizeField(targetModule, ctx.Importer.Import(ifld));
                        else if (ni.Operand is MethodSig ms)
                            ni.Operand = NormalizeMethodSig(targetModule, ctx.Importer.Import(ms));
                        else if (ni.Operand is Parameter p)
                        {
                            int idx = m.Parameters.IndexOf(p);
                            if (idx >= 0 && idx < nm.Parameters.Count)
                                ni.Operand = nm.Parameters[idx];
                        }
                        else if (ni.Operand is Local lv)
                        {
                            int idx = m.Body.Variables.IndexOf(lv);
                            if (idx >= 0 && idx < body.Variables.Count)
                                ni.Operand = body.Variables[idx];
                        }
                        instrMap[instr] = ni;
                        body.Instructions.Add(ni);
                    }

                    foreach (Instruction ni in body.Instructions)
                    {
                        if (ni.Operand is Instruction target && instrMap.TryGetValue(target, out Instruction mappedTarget))
                            ni.Operand = mappedTarget;
                        else if (ni.Operand is Instruction[] targets)
                            ni.Operand = targets.Select(t => instrMap.TryGetValue(t, out Instruction mt) ? mt : t).ToArray();
                    }

                    foreach (ExceptionHandler eh in m.Body.ExceptionHandlers)
                    {
                        body.ExceptionHandlers.Add(new ExceptionHandler(eh.HandlerType)
                        {
                            TryStart = eh.TryStart != null && instrMap.TryGetValue(eh.TryStart, out var ts) ? ts : null,
                            TryEnd = eh.TryEnd != null && instrMap.TryGetValue(eh.TryEnd, out var te) ? te : null,
                            FilterStart = eh.FilterStart != null && instrMap.TryGetValue(eh.FilterStart, out var fs) ? fs : null,
                            HandlerStart = eh.HandlerStart != null && instrMap.TryGetValue(eh.HandlerStart, out var hs) ? hs : null,
                            HandlerEnd = eh.HandlerEnd != null && instrMap.TryGetValue(eh.HandlerEnd, out var he) ? he : null,
                            CatchType = eh.CatchType != null ? NormalizeTypeRef(targetModule, ctx.Importer.Import(eh.CatchType)) : null
                        });
                    }

                    nm.Body = body;
                }
            }

            return ctx.Bundle;
        }

        public static void NormalizeModuleRefs(ModuleDef module)
        {
            if (module == null) return;
            foreach (TypeDef td in module.GetTypes())
            {
                if (td.BaseType != null)
                    NormalizeTypeRef(module, td.BaseType);
                foreach (InterfaceImpl ii in td.Interfaces)
                    NormalizeTypeRef(module, ii.Interface);
                foreach (GenericParam gp in td.GenericParameters)
                    foreach (GenericParamConstraint gpc in gp.GenericParamConstraints)
                        NormalizeTypeRef(module, gpc.Constraint);
                foreach (CustomAttribute ca in td.CustomAttributes)
                    NormalizeCustomAttr(module, ca);

                foreach (FieldDef fd in td.Fields)
                {
                    if (fd.FieldSig != null)
                        NormalizeTypeSig(module, fd.FieldSig.Type);
                    foreach (CustomAttribute ca in fd.CustomAttributes)
                        NormalizeCustomAttr(module, ca);
                }

                foreach (MethodDef md in td.Methods)
                {
                    if (md.MethodSig != null)
                        NormalizeMethodSig(module, md.MethodSig);
                    foreach (CustomAttribute ca in md.CustomAttributes)
                        NormalizeCustomAttr(module, ca);
                    foreach (ParamDef pd in md.ParamDefs)
                    {
                        foreach (CustomAttribute ca in pd.CustomAttributes)
                            NormalizeCustomAttr(module, ca);
                    }
                    if (md.HasBody && md.Body != null)
                    {
                        foreach (Local loc in md.Body.Variables)
                            NormalizeTypeSig(module, loc.Type);
                        foreach (Instruction instr in md.Body.Instructions)
                        {
                            if (instr.Operand is ITypeDefOrRef tdr)
                                NormalizeTypeRef(module, tdr);
                            else if (instr.Operand is IMethod im)
                                NormalizeMember(module, im);
                            else if (instr.Operand is IField ifld)
                                NormalizeField(module, ifld);
                            else if (instr.Operand is MethodSig ms)
                                NormalizeMethodSig(module, ms);
                        }
                        foreach (ExceptionHandler eh in md.Body.ExceptionHandlers)
                        {
                            if (eh.CatchType != null)
                                NormalizeTypeRef(module, eh.CatchType);
                        }
                    }
                }
            }

            foreach (TypeRef tr in module.GetTypeRefs())
                FixTypeRefScope(module, tr);
        }

        private static MarshalType CloneMarshalType(ModuleDef targetModule, InjectContext ctx, MarshalType src)
        {
            if (src is CustomMarshalType cmt)
            {
                ITypeDefOrRef cust = cmt.CustomMarshaler != null ? NormalizeTypeRef(targetModule, ctx.Importer.Import(cmt.CustomMarshaler)) : null;
                return new CustomMarshalType(cmt.Guid, cmt.NativeTypeName, cust, cmt.Cookie);
            }
            if (src is FixedArrayMarshalType fam)
                return new FixedArrayMarshalType(fam.Size, fam.ElementType);
            if (src is SafeArrayMarshalType sam)
                return new SafeArrayMarshalType(sam.VariantType, sam.UserDefinedSubType != null ? NormalizeTypeRef(targetModule, ctx.Importer.Import(sam.UserDefinedSubType)) : null);
            if (src is ArrayMarshalType am)
                return new ArrayMarshalType(am.ElementType, am.ParamNumber, am.Size, am.Flags);
            if (src is FixedSysStringMarshalType fss)
                return new FixedSysStringMarshalType(fss.Size);
            if (src is InterfaceMarshalType imt)
                return new InterfaceMarshalType(imt.NativeType, imt.IidParamIndex);
            if (src is RawMarshalType rmt)
                return new RawMarshalType(rmt.Data != null ? (byte[])rmt.Data.Clone() : Array.Empty<byte>());
            return new MarshalType(src.NativeType);
        }

        private static void NormalizeCustomAttr(ModuleDef module, CustomAttribute ca)
        {
            if (ca?.Constructor != null)
                NormalizeMember(module, ca.Constructor);
        }

        private static ITypeDefOrRef NormalizeTypeRef(ModuleDef targetModule, ITypeDefOrRef tdr)
        {
            if (tdr is TypeRef tr)
                FixTypeRefScope(targetModule, tr);
            else if (tdr is TypeSpec ts && ts.TypeSig != null)
                ts.TypeSig = NormalizeTypeSig(targetModule, ts.TypeSig);
            return tdr;
        }

        private static TypeSig NormalizeTypeSig(ModuleDef targetModule, TypeSig sig)
        {
            if (sig == null) return null;
            if (sig is TypeDefOrRefSig tdor)
                NormalizeTypeRef(targetModule, tdor.TypeDefOrRef);
            else if (sig is GenericInstSig gis)
            {
                NormalizeTypeSig(targetModule, gis.GenericType);
                for (int i = 0; i < gis.GenericArguments.Count; i++)
                    NormalizeTypeSig(targetModule, gis.GenericArguments[i]);
            }
            else if (sig is ModifierSig msig)
            {
                if (msig.Modifier != null)
                    NormalizeTypeRef(targetModule, msig.Modifier);
                if (msig.Next != null)
                    NormalizeTypeSig(targetModule, msig.Next);
            }
            else if (sig.Next != null)
                NormalizeTypeSig(targetModule, sig.Next);
            return sig;
        }

        private static MethodSig NormalizeMethodSig(ModuleDef targetModule, MethodSig sig)
        {
            if (sig == null) return null;
            NormalizeTypeSig(targetModule, sig.RetType);
            for (int i = 0; i < sig.Params.Count; i++)
                NormalizeTypeSig(targetModule, sig.Params[i]);
            if (sig.ParamsAfterSentinel != null)
            {
                for (int i = 0; i < sig.ParamsAfterSentinel.Count; i++)
                    NormalizeTypeSig(targetModule, sig.ParamsAfterSentinel[i]);
            }
            return sig;
        }

        private static IMethod NormalizeMember(ModuleDef targetModule, IMethod im)
        {
            if (im is MemberRef mr)
            {
                if (mr.Class is ITypeDefOrRef tdr)
                    NormalizeTypeRef(targetModule, tdr);
                if (mr.MethodSig != null)
                    NormalizeMethodSig(targetModule, mr.MethodSig);
                else if (mr.FieldSig != null)
                    NormalizeTypeSig(targetModule, mr.FieldSig.Type);
            }
            else if (im is MethodSpec ms)
            {
                if (ms.Method != null)
                    NormalizeMember(targetModule, ms.Method);
                if (ms.GenericInstMethodSig != null)
                {
                    foreach (TypeSig a in ms.GenericInstMethodSig.GenericArguments)
                        NormalizeTypeSig(targetModule, a);
                }
            }
            return im;
        }

        private static IField NormalizeField(ModuleDef targetModule, IField ifld)
        {
            if (ifld is MemberRef mr)
            {
                if (mr.Class is ITypeDefOrRef tdr)
                    NormalizeTypeRef(targetModule, tdr);
                if (mr.FieldSig != null)
                    NormalizeTypeSig(targetModule, mr.FieldSig.Type);
            }
            return ifld;
        }

        private static void FixTypeRefScope(ModuleDef targetModule, TypeRef tr)
        {
            if (tr == null) return;
            if (tr.ResolutionScope is TypeRef parentTr)
            {
                FixTypeRefScope(targetModule, parentTr);
                return;
            }
            if (!(tr.ResolutionScope is AssemblyRef srcAsm)) return;

            var corLibRef = targetModule.CorLibTypes.AssemblyRef;
            if (corLibRef == null) return;

            string asmName = srcAsm.Name?.String ?? string.Empty;
            bool isBcl9 = asmName == "System.Runtime" || asmName == "System.Private.CoreLib" ||
                          asmName == "System.Collections" || asmName == "System.Collections.NonGeneric" ||
                          asmName == "System.ComponentModel.Primitives" || asmName == "System.Diagnostics.Process" ||
                          asmName == "System.Security.Cryptography" || asmName == "System.Runtime.InteropServices" ||
                          asmName == "System.Threading" || asmName == "System.Threading.Thread" ||
                          asmName == "System.Console" || asmName == "System.Reflection.Primitives" ||
                          asmName == "System.Diagnostics.StackTrace" || asmName == "System.Memory" ||
                          asmName == "System.Net.Primitives" || asmName == "System.Linq";
            if (!isBcl9) return;

            if (string.Equals(corLibRef.Name.String, "mscorlib", StringComparison.OrdinalIgnoreCase))
            {
                string ns = tr.Namespace?.String ?? string.Empty;
                string name = tr.Name?.String ?? string.Empty;
                if ((ns == "System.Diagnostics" && (name == "Process" || name == "ProcessModule" || name == "ProcessModuleCollection" || name == "Stopwatch")) ||
                    (ns == "System.ComponentModel" && name == "Component") ||
                    ns.StartsWith("System.Net", StringComparison.Ordinal))
                {
                    tr.ResolutionScope = new AssemblyRefUser("System", new Version(4, 0, 0, 0), new PublicKeyToken("b77a5c561934e089"));
                }
                else if ((ns == "System.Collections.Generic" && name == "HashSet`1") ||
                         (ns == "System.Linq" && name == "Enumerable"))
                {
                    tr.ResolutionScope = new AssemblyRefUser("System.Core", new Version(4, 0, 0, 0), new PublicKeyToken("b77a5c561934e089"));
                }
                else
                {
                    tr.ResolutionScope = corLibRef;
                }
            }
            else
            {
                Version targetVer = corLibRef.Version ?? srcAsm.Version;
                if (asmName == "System.Security.Cryptography" && targetVer.Major < 7)
                {
                    string name = tr.Name?.String ?? string.Empty;
                    string mappedAsm = (name == "HashAlgorithm" || name == "HashAlgorithmName" || name == "CryptographicException")
                        ? "System.Security.Cryptography.Primitives"
                        : "System.Security.Cryptography.Algorithms";
                    AssemblyRef existing = targetModule.GetAssemblyRef(mappedAsm);
                    tr.ResolutionScope = existing ?? new AssemblyRefUser(mappedAsm, targetVer, srcAsm.PublicKeyOrToken as PublicKeyToken ?? new PublicKeyToken("b03f5f7f11d50a3a"));
                }
                else if (corLibRef.Version != null && srcAsm.Version > corLibRef.Version)
                {
                    srcAsm.Version = corLibRef.Version;
                }
            }
        }

        public static void InjectDecoyAttribute(ModuleDef module, string attrName)
        {
        }
    }
}
