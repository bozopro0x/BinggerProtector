using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;
using BinggerProtector.Core.Common;
using BinggerProtector.Core.Runtime;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Protections.AntiDebug
{

    public sealed class AntiDebugOptions
    {

        public bool EnableRuntimeAntiDebug { get; set; } = true;

        public bool EnableDistributedPulseChecks { get; set; } = true;

        public bool EnableBreakpointTimingTraps { get; set; } = false;

        public long BreakpointTrapThresholdMs { get; set; } = 4500;

        public bool EnableAntiDe4dot { get; set; } = true;

        public bool EnableAntiDecompiler { get; set; } = true;
    }

    public static class AntiDebugPass
    {
        private static readonly string[] DecoyObfuscatorAttributes =
        {
            "BinggerProtectorAttribute",
            "GuardTrapAttribute",
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute"
        };

        private static readonly string[] BlockingMethodIndicators =
        {
            "Sleep", "Delay", "Wait", "Read", "ReadLine", "ReadKey",
            "Show", "ShowDialog", "Send", "Receive", "GetResponse",
            "Download", "Connect", "Accept", "Join"
        };

        public static void Execute(ModuleDef module, AntiDebugOptions options = null)
        {
            if (module == null)
                throw new ArgumentNullException(nameof(module));

            options ??= new AntiDebugOptions();
            var rng = new SecureRng();

            MethodDef pulseCheckMethod = null;

            if (options.EnableRuntimeAntiDebug)
            {
                pulseCheckMethod = InjectRuntimeEngine(module, rng);
            }

            if (options.EnableDistributedPulseChecks || options.EnableBreakpointTimingTraps || options.EnableAntiDecompiler)
            {
                ProcessMethods(module, options, pulseCheckMethod, rng);
            }

            if (options.EnableAntiDecompiler)
            {
                ApplySuppressIldasm(module);
            }

            if (options.EnableAntiDe4dot)
            {
                ApplySafeAntiDe4dot(module, rng);
            }
        }

        #region 1. Runtime Injection (.cctor + EntryPoint)

        private static MethodDef InjectRuntimeEngine(ModuleDef targetModule, Random rng)
        {
            ModuleDefMD runtimeModule = ModuleDefMD.Load(typeof(AntiDebugRuntime).Module);
            TypeDef runtimeType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(AntiDebugRuntime).MetadataToken));

            var containerType = new TypeDefUser(
                string.Empty,
                GenerateStealthName(rng),
                targetModule.CorLibTypes.Object.TypeDefOrRef)
            {
                Attributes = TypeAttributes.NotPublic | TypeAttributes.Abstract | TypeAttributes.Sealed | TypeAttributes.BeforeFieldInit
            };
            targetModule.Types.Add(containerType);

            InjectedBundle bundle = IlInjector.InjectBundle(targetModule, containerType, runtimeType);

            MethodDef initMethod = bundle.GetMethod(runtimeType, "Initialize");
            MethodDef pulseMethod = bundle.GetMethod(runtimeType, "PulseCheck");
            MethodDef terminateMethod = bundle.GetMethod(runtimeType, "TerminateHostile");

            MethodDef moduleCctor = targetModule.GlobalType.FindOrCreateStaticConstructor();
            moduleCctor.Body.Instructions.Insert(0, OpCodes.Call.ToInstruction(initMethod));

            if (targetModule.EntryPoint?.Body != null)
            {
                targetModule.EntryPoint.Body.Instructions.Insert(0, OpCodes.Call.ToInstruction(pulseMethod));
            }

            foreach (IDnlibDef member in bundle.Members)
            {
                if (member is MethodDef method)
                {
                    if (method.DeclaringType != null && method.DeclaringType.IsDelegate)
                        continue;
                    if (method.IsConstructor || method.IsRuntimeSpecialName)
                        continue;

                    if (method.Access == MethodAttributes.Public)
                        method.Access = MethodAttributes.Assembly;
                    method.Name = GenerateStealthName(rng);

                    foreach (ParamDef param in method.ParamDefs)
                        param.Name = string.Empty;
                }
                else if (member is FieldDef field)
                {
                    if (field.DeclaringType != null && field.DeclaringType.IsDelegate)
                        continue;
                    if (field.Access == FieldAttributes.Public)
                        field.Access = FieldAttributes.Assembly;
                    if (field.IsLiteral)
                    {
                        field.DeclaringType.Fields.Remove(field);
                        continue;
                    }
                    field.Name = GenerateStealthName(rng);
                }
                else if (member is TypeDef nestedType)
                {
                    if (nestedType.IsDelegate)
                        continue;
                    nestedType.Name = GenerateStealthName(rng);
                    foreach (FieldDef nf in nestedType.Fields)
                        nf.Name = GenerateStealthName(rng);
                }
            }

            return pulseMethod;
        }

        #endregion

        #region 2. Method Weaving (Distributed PulseCheck + Safe Breakpoint Traps + Unreachable Box)

        private static void ProcessMethods(
            ModuleDef module,
            AntiDebugOptions options,
            MethodDef pulseCheckMethod,
            Random rng)
        {
            Importer importer = new Importer(module);
            IMethod getTimestampMethod = importer.Import(typeof(Stopwatch).GetMethod(nameof(Stopwatch.GetTimestamp), Type.EmptyTypes));
            IMethod getCurrentProcessMethod = importer.Import(typeof(Process).GetMethod(nameof(Process.GetCurrentProcess), Type.EmptyTypes));
            IMethod killMethod = importer.Import(typeof(Process).GetMethod(nameof(Process.Kill), Type.EmptyTypes));
            IField frequencyField = importer.Import(typeof(Stopwatch).GetField(nameof(Stopwatch.Frequency)));
            ITypeDefOrRef mathTypeRef = importer.Import(typeof(Math));

            foreach (TypeDef type in module.GetTypes())
            {
                if (type.IsGlobalModuleType)
                    continue;

                if (NamePool.IsStealthType(type))
                    continue;
                if (pulseCheckMethod != null && type == pulseCheckMethod.DeclaringType)
                    continue;

                foreach (MethodDef method in type.Methods)
                {
                    if (!method.HasBody || method.Body.Instructions.Count < 6)
                        continue;
                    if (method.IsConstructor || method.IsGetter || method.IsSetter)
                        continue;
                    if (method.IsNoInlining && method.IsStatic && !method.IsPublic)
                        continue;
                    if (method.Body.HasExceptionHandlers)
                        continue;

                    CilBody body = method.Body;
                    body.SimplifyBranches();
                    body.SimplifyMacros(method.Parameters);

                    if (options.EnableAntiDecompiler && rng.Next(0, 3) == 0)
                    {
                        InjectSafeAntiDecompilerPrologue(body, mathTypeRef);
                    }

                    if (options.EnableDistributedPulseChecks && pulseCheckMethod != null && rng.Next(0, 4) == 0)
                    {
                        body.Instructions.Insert(0, OpCodes.Call.ToInstruction(pulseCheckMethod));
                    }

                    if (options.EnableBreakpointTimingTraps && IsSafeForTimingTrap(method) && rng.Next(0, 3) == 0)
                    {
                        WeaveSafeBreakpointTimingTrap(
                            module,
                            body,
                            getTimestampMethod,
                            frequencyField,
                            getCurrentProcessMethod,
                            killMethod,
                            options.BreakpointTrapThresholdMs);
                    }

                    body.OptimizeBranches();
                    body.OptimizeMacros();
                }
            }
        }

        private static void InjectSafeAntiDecompilerPrologue(CilBody body, ITypeDefOrRef mathTypeRef)
        {
            Instruction firstRealInstr = body.Instructions[0];
            body.Instructions.Insert(0, OpCodes.Br_S.ToInstruction(firstRealInstr));
            body.Instructions.Insert(1, OpCodes.Ldnull.ToInstruction());
            body.Instructions.Insert(2, OpCodes.Box.ToInstruction(mathTypeRef));
            body.Instructions.Insert(3, OpCodes.Pop.ToInstruction());
        }

        private static bool IsSafeForTimingTrap(MethodDef method)
        {
            if (method == null || !method.HasBody)
                return false;

            if (method.Name == "MoveNext" || method.Name.StartsWith("<") || method.CustomAttributes.Any(a => a.AttributeType.Name.Contains("StateMachine")))
                return false;

            string mName = method.Name;
            if (mName.Contains("Paint") || mName.Contains("Click") || mName.Contains("Mouse") ||
                mName.Contains("Key") || mName.Contains("Setup") || mName.Contains("Init") ||
                mName.Contains("Dispose") || mName.Contains("Draw") || mName.Contains("Load") ||
                mName.Contains("Tick") || mName.Contains("Main"))
                return false;

            if (method.DeclaringType != null)
            {
                string typeName = method.DeclaringType.FullName;
                if (typeName.Contains("Form") || typeName.Contains("Control") || typeName.Contains("UI"))
                    return false;
            }

            foreach (Instruction instr in method.Body.Instructions)
            {
                if (instr.OpCode != OpCodes.Call && instr.OpCode != OpCodes.Callvirt && instr.OpCode != OpCodes.Newobj)
                    continue;

                if (instr.Operand is IMethod calledMethod)
                {
                    string name = calledMethod.Name ?? string.Empty;
                    for (int i = 0; i < BlockingMethodIndicators.Length; i++)
                    {
                        if (name.IndexOf(BlockingMethodIndicators[i], StringComparison.OrdinalIgnoreCase) >= 0)
                            return false;
                    }
                }
            }

            return true;
        }

        private static void WeaveSafeBreakpointTimingTrap(
            ModuleDef module,
            CilBody body,
            IMethod getTimestampMethod,
            IField frequencyField,
            IMethod getCurrentProcessMethod,
            IMethod killMethod,
            long thresholdMs)
        {
            Local startTicksLocal = new Local(module.CorLibTypes.Int64);
            body.Variables.Add(startTicksLocal);
            body.InitLocals = true;

            body.Instructions.Insert(0, OpCodes.Call.ToInstruction(getTimestampMethod));
            body.Instructions.Insert(1, OpCodes.Stloc.ToInstruction(startTicksLocal));

            var retInstructions = body.Instructions.Where(i => i.OpCode == OpCodes.Ret).ToList();
            foreach (Instruction retInstr in retInstructions)
            {
                int retIndex = body.Instructions.IndexOf(retInstr);
                Instruction checkStart = OpCodes.Call.ToInstruction(getTimestampMethod);

                var trapBlock = new[]
                {
                    checkStart,
                    OpCodes.Ldloc.ToInstruction(startTicksLocal),
                    OpCodes.Sub.ToInstruction(),
                    OpCodes.Ldc_I8.ToInstruction(1000L),
                    OpCodes.Mul.ToInstruction(),
                    OpCodes.Ldsfld.ToInstruction(frequencyField),
                    OpCodes.Ldc_I8.ToInstruction(thresholdMs),
                    OpCodes.Mul.ToInstruction(),
                    OpCodes.Ble.ToInstruction(retInstr),
                    OpCodes.Call.ToInstruction(getCurrentProcessMethod),
                    OpCodes.Callvirt.ToInstruction(killMethod)
                };

                foreach (Instruction instr in body.Instructions)
                {
                    if (instr.Operand == retInstr)
                        instr.Operand = checkStart;
                    else if (instr.Operand is Instruction[] targets)
                    {
                        for (int t = 0; t < targets.Length; t++)
                        {
                            if (targets[t] == retInstr)
                                targets[t] = checkStart;
                        }
                    }
                }

                for (int i = 0; i < trapBlock.Length; i++)
                {
                    body.Instructions.Insert(retIndex + i, trapBlock[i]);
                }
            }
        }

        #endregion

        #region 3. Anti-ILDasm & Reflection-Safe Anti-De4dot

        private static void ApplySuppressIldasm(ModuleDef module)
        {
            TypeRef attrRef = module.CorLibTypes.GetTypeRef("System.Runtime.CompilerServices", nameof(SuppressIldasmAttribute));
            var ctorRef = new MemberRefUser(module, ".ctor", MethodSig.CreateInstance(module.CorLibTypes.Void), attrRef);
            module.CustomAttributes.Add(new CustomAttribute(ctorRef));
        }

        private static void ApplySafeAntiDe4dot(ModuleDef module, Random rng)
        {
            TypeRef attrBase = module.CorLibTypes.GetTypeRef("System", "Attribute");

            foreach (string attrName in DecoyObfuscatorAttributes)
            {
                IlInjector.InjectDecoyAttribute(module, attrName);
            }

            var interfaces = new List<TypeDef>();
            int ifaceCount = rng.Next(6, 12);
            for (int i = 0; i < ifaceCount; i++)
            {
                var itf = new TypeDefUser(string.Empty, GenerateStealthName(rng), null)
                {
                    Attributes = TypeAttributes.Interface | TypeAttributes.Abstract | TypeAttributes.NotPublic |
                                 TypeAttributes.AutoClass | TypeAttributes.AnsiClass
                };
                module.Types.Add(itf);
                if (i > 0)
                    itf.Interfaces.Add(new InterfaceImplUser(interfaces[i - 1]));
                interfaces.Add(itf);
            }

            int classCount = rng.Next(3, 6);
            for (int i = 0; i < classCount; i++)
            {
                var cls = new TypeDefUser(string.Empty, GenerateStealthName(rng), attrBase)
                {
                    Attributes = TypeAttributes.Abstract | TypeAttributes.NotPublic |
                                 TypeAttributes.AutoClass | TypeAttributes.AnsiClass
                };
                module.Types.Add(cls);
                cls.Interfaces.Add(new InterfaceImplUser(interfaces[rng.Next(interfaces.Count)]));
                cls.Interfaces.Add(new InterfaceImplUser(interfaces[rng.Next(interfaces.Count)]));
            }
        }

        private static string GenerateStealthName(Random rng)
        {
            const string chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
            char[] buf = new char[12];
            buf[0] = '<';
            for (int i = 1; i < 10; i++)
                buf[i] = chars[rng.Next(chars.Length)];
            buf[10] = '>';
            buf[11] = (char)('a' + rng.Next(0, 6));
            return new string(buf);
        }

        #endregion
    }
}
