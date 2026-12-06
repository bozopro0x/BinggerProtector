using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using BinggerProtector.Core.Common;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Protections.AntiTamper
{

    public sealed class AntiTamperOptions
    {

        public bool VerifyMvid { get; set; } = true;

        public bool VerifyDiskIntegrity { get; set; } = true;

        public bool VerifyMethodBodies { get; set; } = true;

        public bool DetectModuleInjection { get; set; } = true;

        public bool EnableBackgroundWatchdog { get; set; } = true;

        public bool EnableDistributedPulses { get; set; } = true;

        public bool EnableEntryPointPulse { get; set; } = true;

        public int PulseOneInMethods { get; set; } = 6;

        public int MaxTrackedMethods { get; set; } = 64;

        public bool AddDecoyAttributes { get; set; } = true;

        public bool ScrubInjectedNames { get; set; } = true;
    }

    public static class AntiTamperPass
    {
        private static readonly string[] DecoyAttributeNames =
        {
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute"
        };

        public static void Execute(ModuleDef module, AntiTamperOptions options = null)
        {
            if (module == null)
                throw new ArgumentNullException(nameof(module));

            options ??= new AntiTamperOptions();
            var rng = new SecureRng();

            if (module.Mvid == null || module.Mvid == Guid.Empty)
                module.Mvid = Guid.NewGuid();

            ulong mvidHash = PeUtils.Fnv1a64(module.Mvid.Value.ToByteArray());

            int mode = 0;
            if (options.VerifyMvid) mode |= 1;
            if (options.VerifyDiskIntegrity) mode |= 2;
            if (options.VerifyMethodBodies) mode |= 4;
            if (options.DetectModuleInjection) mode |= 8;
            if (options.EnableBackgroundWatchdog) mode |= 16;

            TypeDef container = InjectRuntimeAndWeave(
                module,
                mode,
                (long)mvidHash,
                options,
                rng);

            if (options.AddDecoyAttributes)
            {
                InjectDecoyAttributes(module, container);
            }
        }

        public static void WriteAndSign(ModuleDef module, string outputPath)
        {
            if (module == null)
                throw new ArgumentNullException(nameof(module));
            if (string.IsNullOrEmpty(outputPath))
                throw new ArgumentNullException(nameof(outputPath));

            module.Write(outputPath);
            SignFile(outputPath);
        }

        public static void SignFile(string filePath)
        {
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath))
                throw new FileNotFoundException("Target binary not found for signing.", filePath);

            byte[] data = File.ReadAllBytes(filePath);
            int payloadLen = AntiTamperRuntime.HasSignedTrailer(data)
                ? data.Length - AntiTamperRuntime.TrailerSize
                : data.Length;

            byte[] digest = AntiTamperRuntime.ComputeKeyedFileDigest(data, payloadLen);
            var signed = new byte[payloadLen + AntiTamperRuntime.TrailerSize];
            Buffer.BlockCopy(data, 0, signed, 0, payloadLen);

            ulong magic = AntiTamperRuntime.TrailerMagic;
            for (int i = 0; i < 8; i++)
                signed[payloadLen + i] = (byte)(magic >> (i * 8));

            Buffer.BlockCopy(digest, 0, signed, payloadLen + 8, 32);
            File.WriteAllBytes(filePath, signed);
        }

        private static TypeDef InjectRuntimeAndWeave(
            ModuleDef targetModule,
            int mode,
            long expectedMvidHash,
            AntiTamperOptions options,
            Random rng)
        {
            ModuleDefMD runtimeModule = ModuleDefMD.Load(typeof(AntiTamperRuntime).Module);
            TypeDef runtimeType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(AntiTamperRuntime).MetadataToken));
            TypeDef cryptoType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(CryptoEngine).MetadataToken));
            TypeDef hkdfType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(HkdfSha256).MetadataToken));
            TypeDef peType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(PeUtils).MetadataToken));
            TypeDef guardType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(GuardTrap).MetadataToken));

            var container = new TypeDefUser(
                string.Empty,
                NamePool.StealthTypeName(rng),
                targetModule.CorLibTypes.Object.TypeDefOrRef)
            {
                Attributes = dnlib.DotNet.TypeAttributes.NotPublic |
                             dnlib.DotNet.TypeAttributes.Abstract |
                             dnlib.DotNet.TypeAttributes.Sealed |
                             dnlib.DotNet.TypeAttributes.BeforeFieldInit
            };
            targetModule.Types.Add(container);

            InjectedBundle bundle = IlInjector.InjectBundle(
                targetModule, container, runtimeType, cryptoType, hkdfType, peType, guardType);

            MethodDef initMethod = bundle.GetMethod(runtimeType, "Initialize");
            MethodDef pulseMethod = bundle.GetMethod(runtimeType, "Pulse");
            if (initMethod == null || pulseMethod == null)
                throw new InvalidOperationException("Failed to resolve injected AntiTamper runtime methods.");

            if (options.EnableEntryPointPulse &&
                targetModule.EntryPoint != null &&
                targetModule.EntryPoint.HasBody &&
                targetModule.EntryPoint.Body != null)
            {
                CilBody ep = targetModule.EntryPoint.Body;
                ep.SimplifyMacros(targetModule.EntryPoint.Parameters);
                ep.Instructions.Insert(0, OpCodes.Call.ToInstruction(pulseMethod));
                ep.OptimizeMacros();
            }

            if (options.EnableDistributedPulses)
            {
                WeavePulses(targetModule, pulseMethod, container, options.PulseOneInMethods, rng);
            }

            List<MethodDef> trackedMethods = CollectCandidateMethods(targetModule, container, options.MaxTrackedMethods);
            var hashes = new uint[trackedMethods.Count];
            for (int i = 0; i < trackedMethods.Count; i++)
            {
                hashes[i] = ComputeBuildTimeNormalizedHash(trackedMethods[i]);
            }

            MethodDef bootstrap = CreateBootstrapMethod(
                targetModule,
                container,
                initMethod,
                mode,
                expectedMvidHash,
                trackedMethods,
                hashes,
                rng);

            MethodDef moduleCctor = targetModule.GlobalType.FindOrCreateStaticConstructor();
            CilBody cctorBody = moduleCctor.Body;
            if (cctorBody == null)
            {
                moduleCctor.Body = cctorBody = new CilBody();
                cctorBody.Instructions.Add(OpCodes.Ret.ToInstruction());
            }
            cctorBody.SimplifyMacros(moduleCctor.Parameters);
            cctorBody.Instructions.Insert(0, OpCodes.Call.ToInstruction(bootstrap));
            cctorBody.OptimizeMacros();

            if (options.ScrubInjectedNames)
            {
                ScrubNames(bundle, container, bootstrap, rng);
            }

            return container;
        }

        private static MethodDef CreateBootstrapMethod(
            ModuleDef module,
            TypeDef container,
            MethodDef initMethod,
            int mode,
            long expectedMvidHash,
            List<MethodDef> trackedMethods,
            uint[] hashes,
            Random rng)
        {
            var importer = new Importer(module);
            ITypeDefOrRef methodBaseType = importer.Import(typeof(MethodBase));
            IMethod getMethodFromHandle = importer.Import(
                typeof(MethodBase).GetMethod("GetMethodFromHandle", new[] { typeof(RuntimeMethodHandle) }));

            var bootstrap = new MethodDefUser(
                NamePool.RandomAscii(rng, 11),
                MethodSig.CreateStatic(module.CorLibTypes.Void),
                dnlib.DotNet.MethodImplAttributes.IL,
                dnlib.DotNet.MethodAttributes.Assembly |
                dnlib.DotNet.MethodAttributes.Static |
                dnlib.DotNet.MethodAttributes.HideBySig)
            {
                Body = new CilBody { InitLocals = true }
            };

            IList<Instruction> instrs = bootstrap.Body.Instructions;
            int count = trackedMethods.Count;

            instrs.Add(OpCodes.Ldc_I4.ToInstruction(mode));
            instrs.Add(OpCodes.Ldc_I8.ToInstruction(expectedMvidHash));

            instrs.Add(OpCodes.Ldc_I4.ToInstruction(count));
            instrs.Add(OpCodes.Newarr.ToInstruction(methodBaseType));
            for (int i = 0; i < count; i++)
            {
                instrs.Add(OpCodes.Dup.ToInstruction());
                instrs.Add(OpCodes.Ldc_I4.ToInstruction(i));
                instrs.Add(OpCodes.Ldtoken.ToInstruction(trackedMethods[i]));
                instrs.Add(OpCodes.Call.ToInstruction(getMethodFromHandle));
                instrs.Add(OpCodes.Stelem_Ref.ToInstruction());
            }

            instrs.Add(OpCodes.Ldc_I4.ToInstruction(count));
            instrs.Add(OpCodes.Newarr.ToInstruction(module.CorLibTypes.UInt32));
            for (int i = 0; i < count; i++)
            {
                instrs.Add(OpCodes.Dup.ToInstruction());
                instrs.Add(OpCodes.Ldc_I4.ToInstruction(i));
                instrs.Add(OpCodes.Ldc_I4.ToInstruction(unchecked((int)hashes[i])));
                instrs.Add(OpCodes.Stelem_I4.ToInstruction());
            }

            instrs.Add(OpCodes.Call.ToInstruction(initMethod));
            instrs.Add(OpCodes.Ret.ToInstruction());

            bootstrap.Body.OptimizeMacros();
            container.Methods.Add(bootstrap);
            return bootstrap;
        }

        private static List<MethodDef> CollectCandidateMethods(ModuleDef module, TypeDef container, int maxCount)
        {
            var result = new List<MethodDef>();
            if (maxCount <= 0)
                return result;

            foreach (TypeDef type in module.GetTypes())
            {
                if (type.IsGlobalModuleType || type.HasGenericParameters || type.IsInterface || NamePool.IsStealthType(type))
                    continue;
                if (type == container || IsNestedIn(type, container))
                    continue;

                foreach (MethodDef method in type.Methods)
                {
                    if (!method.HasBody || method.Body == null)
                        continue;
                    if (method.HasGenericParameters || method.IsAbstract || method.IsPinvokeImpl)
                        continue;
                    if (method.Body.Instructions.Count < 2)
                        continue;

                    result.Add(method);
                    if (result.Count >= maxCount)
                        return result;
                }
            }

            return result;
        }

        public static uint ComputeBuildTimeNormalizedHash(MethodDef method)
        {
            if (method == null || !method.HasBody || method.Body == null)
                return 0;

            CilBody body = method.Body;
            body.OptimizeMacros();

            uint hash = 2166136261u;
            IList<Instruction> instrs = body.Instructions;

            for (int i = 0; i < instrs.Count; i++)
            {
                Instruction instr = instrs[i];
                ushort code = (ushort)instr.OpCode.Value;

                if ((code >> 8) == 0xFE)
                {
                    byte b2 = (byte)(code & 0xFF);
                    hash = (hash ^ 0xFEu) * 16777619u;
                    hash = (hash ^ b2) * 16777619u;
                    continue;
                }

                byte op = (byte)(code & 0xFF);
                byte normOp = op;
                if (op >= 0x2B && op <= 0x37)
                    normOp = (byte)(op + 0x0D);
                else if (op == 0xDE)
                    normOp = 0xDD;

                hash = (hash ^ normOp) * 16777619u;

                if (op == 0x1F)
                {
                    int val = ConvertToInt32(instr.Operand);
                    hash = HashInt32(hash, (sbyte)val);
                }
                else if (op == 0x20)
                {
                    int val = ConvertToInt32(instr.Operand);
                    hash = HashInt32(hash, val);
                }
                else if (op == 0x45)
                {
                    int count = (instr.Operand as Instruction[])?.Length ?? 0;
                    hash = HashInt32(hash, count);
                }
            }

            return hash == 0 ? 1u : hash;
        }

        private static int ConvertToInt32(object operand)
        {
            if (operand is int i) return i;
            if (operand is sbyte sb) return sb;
            if (operand is byte b) return b;
            if (operand is short s) return s;
            if (operand is ushort us) return us;
            return 0;
        }

        private static uint HashInt32(uint hash, int value)
        {
            unchecked
            {
                uint v = (uint)value;
                hash = (hash ^ (v & 0xFF)) * 16777619u;
                hash = (hash ^ ((v >> 8) & 0xFF)) * 16777619u;
                hash = (hash ^ ((v >> 16) & 0xFF)) * 16777619u;
                hash = (hash ^ ((v >> 24) & 0xFF)) * 16777619u;
                return hash;
            }
        }

        private static void WeavePulses(ModuleDef module, MethodDef pulseMethod, TypeDef container, int oneIn, Random rng)
        {
            if (oneIn < 2)
                oneIn = 2;

            foreach (TypeDef type in module.GetTypes())
            {
                if (type.IsGlobalModuleType || NamePool.IsStealthType(type))
                    continue;
                if (type == container || IsNestedIn(type, container))
                    continue;

                foreach (MethodDef method in type.Methods)
                {
                    if (!method.HasBody || method.Body == null)
                        continue;
                    if (method.IsConstructor || method.IsGetter || method.IsSetter)
                        continue;
                    if (method.IsNoInlining && method.IsStatic && !method.IsPublic)
                        continue;
                    if (method.Body.Instructions.Count < 12 || method.Body.HasExceptionHandlers)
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

        private static void ScrubNames(InjectedBundle bundle, TypeDef container, MethodDef bootstrap, Random rng)
        {
            container.Name = NamePool.StealthTypeName(rng);
            bootstrap.Name = NamePool.RandomAscii(rng, 12);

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

        private static void InjectDecoyAttributes(ModuleDef module, TypeDef container)
        {
            TypeRef attrBase = module.CorLibTypes.GetTypeRef("System", "Attribute");
            foreach (string name in DecoyAttributeNames)
            {
                IlInjector.InjectDecoyAttribute(module, name);
            }
        }
    }
}
