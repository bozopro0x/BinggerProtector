using System;
using System.Collections.Generic;
using System.Linq;
using BinggerProtector.Core.Common;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Protections.AntiDump
{

    public sealed class AntiDumpOptions
    {

        public bool EnableRuntimeAntiDump { get; set; } = true;

        public bool DetectDumpTools { get; set; } = true;

        public bool EraseHeaders { get; set; } = false;

        public bool EraseSectionTable { get; set; }

        public bool WipeClrDirectory { get; set; }

        public bool EnableDistributedPulses { get; set; } = true;

        public bool EnableEntryPointPulse { get; set; } = true;

        public int PulseOneInMethods { get; set; } = 7;

        public bool AddDecoyMetadata { get; set; } = true;

        public int DecoyTypeCount { get; set; } = 20;

        public bool ScrubInjectedNames { get; set; } = true;
    }

    public static class AntiDumpPass
    {
        private static readonly string[] DecoyAttributeNames =
        {
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute"
        };

        public static void Execute(ModuleDef module, AntiDumpOptions options = null)
        {
            if (module == null)
                throw new ArgumentNullException(nameof(module));

            options ??= new AntiDumpOptions();
            var rng = new SecureRng();

            int mode = 0;
            if (options.EraseSectionTable) mode |= 1;
            if (options.WipeClrDirectory) mode |= 2;
            if (options.DetectDumpTools) mode |= 4;
            if (options.EraseHeaders) mode |= 8;

            MethodDef pulseMethod = null;
            TypeDef runtimeContainer = null;

            if (options.EnableRuntimeAntiDump)
            {
                runtimeContainer = InjectRuntimeEngine(module, mode, options.ScrubInjectedNames, options.EnableEntryPointPulse, rng, out pulseMethod);
            }

            if (options.EnableDistributedPulses && pulseMethod != null)
            {
                WeavePulses(module, pulseMethod, runtimeContainer, options.PulseOneInMethods, rng);
            }

            if (options.AddDecoyMetadata)
            {
                InjectDecoyMetadata(module, options.DecoyTypeCount, rng);
            }
        }

        private static TypeDef InjectRuntimeEngine(ModuleDef targetModule, int mode, bool scrubNames, bool entryPointPulse, Random rng, out MethodDef pulseMethod)
        {
            ModuleDefMD runtimeModule = ModuleDefMD.Load(typeof(AntiDumpRuntime).Module);
            TypeDef runtimeType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(AntiDumpRuntime).MetadataToken));
            TypeDef cryptoType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(CryptoEngine).MetadataToken));
            TypeDef hkdfType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(HkdfSha256).MetadataToken));
            TypeDef chachaType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(AeadCipher).MetadataToken));
            TypeDef peType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(PeUtils).MetadataToken));
            TypeDef guardType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(GuardTrap).MetadataToken));

            if (runtimeType == null || cryptoType == null || hkdfType == null || chachaType == null || peType == null || guardType == null)
                throw new InvalidOperationException("AntiDump runtime types could not be resolved from the protector assembly.");

            var container = new TypeDefUser(
                string.Empty,
                NamePool.StealthTypeName(rng),
                targetModule.CorLibTypes.Object.TypeDefOrRef)
            {
                Attributes = TypeAttributes.NotPublic | TypeAttributes.Abstract |
                             TypeAttributes.Sealed | TypeAttributes.BeforeFieldInit
            };
            targetModule.Types.Add(container);

            InjectedBundle bundle = IlInjector.InjectBundle(targetModule, container, runtimeType, cryptoType, hkdfType, chachaType, peType, guardType);

            MethodDef initMethod = bundle.GetMethod(runtimeType, "Initialize");
            pulseMethod = bundle.GetMethod(runtimeType, "Pulse");
            if (initMethod == null || pulseMethod == null)
                throw new InvalidOperationException("AntiDump runtime methods were not injected correctly.");

            MethodDef moduleCctor = targetModule.GlobalType.FindOrCreateStaticConstructor();
            CilBody cctorBody = moduleCctor.Body;
            if (cctorBody == null)
            {
                moduleCctor.Body = cctorBody = new CilBody();
                cctorBody.Instructions.Add(OpCodes.Ret.ToInstruction());
            }
            cctorBody.SimplifyMacros(moduleCctor.Parameters);
            cctorBody.Instructions.Insert(0, OpCodes.Call.ToInstruction(initMethod));
            cctorBody.Instructions.Insert(0, OpCodes.Ldc_I4.ToInstruction(mode));
            cctorBody.OptimizeMacros();

            if (entryPointPulse && targetModule.EntryPoint != null && targetModule.EntryPoint.HasBody && targetModule.EntryPoint.Body != null)
            {
                CilBody ep = targetModule.EntryPoint.Body;
                ep.SimplifyMacros(targetModule.EntryPoint.Parameters);
                ep.Instructions.Insert(0, OpCodes.Call.ToInstruction(pulseMethod));
                ep.OptimizeMacros();
            }

            if (scrubNames)
            {
                ScrubInjectedNames(bundle, container, rng);
            }

            return container;
        }

        private static void WeavePulses(ModuleDef module, MethodDef pulseMethod, TypeDef runtimeContainer,
                                        int oneIn, Random rng)
        {
            if (oneIn < 2)
                oneIn = 2;

            foreach (TypeDef type in module.GetTypes())
            {
                if (type.IsGlobalModuleType || NamePool.IsStealthType(type))
                    continue;
                if (runtimeContainer != null && (type == runtimeContainer || IsNestedIn(type, runtimeContainer)))
                    continue;

                foreach (MethodDef method in type.Methods)
                {
                    if (!method.HasBody || method.Body == null)
                        continue;
                    if (method == pulseMethod || method.IsConstructor)
                        continue;
                    if (method.IsGetter || method.IsSetter || method.IsVirtual)
                        continue;
                    if (method.IsNoInlining && method.IsStatic && !method.IsPublic)
                        continue;
                    if (method.Body.Instructions.Count < 5)
                        continue;
                    if (method.Body.HasExceptionHandlers)
                        continue;
                    if (rng.Next(0, oneIn) != 0)
                        continue;

                    CilBody body = method.Body;
                    body.SimplifyMacros(method.Parameters);
                    body.Instructions.Insert(0, OpCodes.Call.ToInstruction(pulseMethod));
                    body.OptimizeMacros();
                }
            }
        }

        private static bool IsNestedIn(TypeDef candidate, TypeDef parent)
        {
            ITypeDefOrRef declaring = candidate.DeclaringType;
            while (declaring != null)
            {
                if (declaring == parent)
                    return true;
                declaring = declaring.DeclaringType;
            }
            return false;
        }

        private static void ScrubInjectedNames(InjectedBundle bundle, TypeDef container, Random rng)
        {
            container.Name = NamePool.StealthTypeName(rng);

            foreach (IDnlibDef member in bundle.Members)
            {
                if (member is TypeDef type)
                {
                    type.Name = NamePool.StealthTypeName(rng);
                }
                else if (member is MethodDef method)
                {
                    if (!method.IsConstructor)
                        method.Name = NamePool.RandomAscii(rng, 10 + rng.Next(0, 6));
                    foreach (ParamDef param in method.ParamDefs)
                        param.Name = string.Empty;
                }
                else if (member is FieldDef field)
                {
                    field.Name = field.IsLiteral
                        ? NamePool.MetadataName(rng.Next())
                        : NamePool.RandomAscii(rng, 10 + rng.Next(0, 6));
                }
            }
        }

        private static void InjectDecoyMetadata(ModuleDef module, int count, Random rng)
        {
            if (count <= 0)
                return;
            if (count > 200)
                count = 200;

            TypeRef attributeBase = module.CorLibTypes.GetTypeRef("System", "Attribute");

            foreach (string name in DecoyAttributeNames)
            {
                IlInjector.InjectDecoyAttribute(module, name);
            }

            var interfaces = new List<TypeDef>();
            int interfaceCount = Math.Max(3, count / 4);
            for (int i = 0; i < interfaceCount; i++)
            {
                var itf = new TypeDefUser(string.Empty, NamePool.StealthTypeName(rng), null)
                {
                    Attributes = TypeAttributes.Interface | TypeAttributes.Abstract |
                                 TypeAttributes.NotPublic | TypeAttributes.AutoClass | TypeAttributes.AnsiClass
                };
                module.Types.Add(itf);
                if (i > 0)
                    itf.Interfaces.Add(new InterfaceImplUser(interfaces[i - 1]));
                interfaces.Add(itf);
            }

            for (int i = 0; i < count; i++)
            {
                TypeDef decoy = new TypeDefUser(
                    string.Empty,
                    NamePool.StealthTypeName(rng),
                    (i % 3 == 0) ? attributeBase : module.CorLibTypes.Object.TypeDefOrRef)
                {
                    Attributes = (i % 5 == 0 ? TypeAttributes.Abstract : TypeAttributes.NotPublic) |
                                 TypeAttributes.AutoClass | TypeAttributes.AnsiClass
                };
                module.Types.Add(decoy);

                if (interfaces.Count > 0 && i % 2 == 0)
                    decoy.Interfaces.Add(new InterfaceImplUser(interfaces[rng.Next(interfaces.Count)]));

                int fieldCount = rng.Next(1, 4);
                for (int f = 0; f < fieldCount; f++)
                {
                    TypeSig fieldType = PickDecoyType(module, rng);
                    var field = new FieldDefUser(NamePool.RandomAscii(rng, 8), new FieldSig(fieldType), FieldAttributes.Private | FieldAttributes.Static);
                    decoy.Fields.Add(field);
                }

                if (i % 3 != 0)
                {
                    var stub = new MethodDefUser(
                        NamePool.RandomAscii(rng, 10),
                        MethodSig.CreateStatic(module.CorLibTypes.Void),
                        MethodImplAttributes.IL,
                        MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.HideBySig)
                    {
                        Body = new CilBody()
                    };
                    stub.Body.Instructions.Add(OpCodes.Ret.ToInstruction());
                    decoy.Methods.Add(stub);
                }
            }
        }

        private static TypeSig PickDecoyType(ModuleDef module, Random rng)
        {
            switch (rng.Next(0, 8))
            {
                case 0: return module.CorLibTypes.Int32;
                case 1: return module.CorLibTypes.Int64;
                case 2: return module.CorLibTypes.Byte;
                case 3: return module.CorLibTypes.Boolean;
                case 4: return module.CorLibTypes.String;
                case 5: return module.CorLibTypes.Double;
                case 6: return module.CorLibTypes.Object;
                default: return new SZArraySig(module.CorLibTypes.Byte);
            }
        }
    }
}
