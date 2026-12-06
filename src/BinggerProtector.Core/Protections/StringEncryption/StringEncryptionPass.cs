using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using BinggerProtector.Core.Common;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace BinggerProtector.Core.Protections.StringEncryption
{

    public sealed class StringEncryptionOptions
    {

        public bool CacheDecryptedStrings { get; set; } = true;

        public int CacheCapacity { get; set; } = 32;

        public bool InternDecryptedStrings { get; set; }

        public bool OptimizeEmptyStrings { get; set; } = true;

        public bool EnableCallsiteMba { get; set; } = true;

        public bool AddDecoyAttributes { get; set; } = true;

        public bool ScrubInjectedNames { get; set; } = true;
    }

    public static class StringEncryptionPass
    {
        private static readonly string[] DecoyAttributeNames =
        {
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute",
            "BinggerProtectorAttribute"
        };

        private sealed class StringEntry
        {
            public int Index;
            public int Offset;
            public int CallKey;
        }

        public static int Execute(ModuleDef module, StringEncryptionOptions options = null)
        {
            if (module == null)
                throw new ArgumentNullException(nameof(module));

            options ??= new StringEncryptionOptions();
            var rng = new SecureRng();

            ModuleDefMD runtimeModule = ModuleDefMD.Load(typeof(StringEncryptionRuntime).Module);
            TypeDef runtimeType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(StringEncryptionRuntime).MetadataToken));
            TypeDef cryptoType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(CryptoEngine).MetadataToken));
            TypeDef hkdfType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(HkdfSha256).MetadataToken));
            TypeDef chachaType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(AeadCipher).MetadataToken));
            TypeDef peType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(PeUtils).MetadataToken));
            TypeDef guardType = runtimeModule.ResolveTypeDef(MDToken.ToRID(typeof(GuardTrap).MetadataToken));

            var container = new TypeDefUser(
                string.Empty,
                NamePool.StealthTypeName(rng),
                module.CorLibTypes.Object.TypeDefOrRef)
            {
                Attributes = TypeAttributes.NotPublic |
                             TypeAttributes.Abstract |
                             TypeAttributes.Sealed |
                             TypeAttributes.BeforeFieldInit
            };
            module.Types.Add(container);

            InjectedBundle bundle = IlInjector.InjectBundle(
                module, container, runtimeType, cryptoType, hkdfType, chachaType, peType, guardType);

            MethodDef initMethod = bundle.GetMethod(runtimeType, "Initialize");
            MethodDef resolveMethod = bundle.GetMethod(runtimeType, "Resolve");

            IField stringEmptyField = module.Import(typeof(string).GetField("Empty"));

            int seed = rng.Next(0x100000, int.MaxValue);
            string asmName = module.Assembly?.Name?.String ?? string.Empty;
            byte[] asmDigest;
            using (var sha = SHA256.Create())
            {
                asmDigest = sha.ComputeHash(Encoding.UTF8.GetBytes(asmName + ":" + seed.ToString("X8")));
            }

            bool useExternalKey = BinggerProtector.Core.KeyManagement.KeyManagementPass.TryGetExternalKeyContext(
                module,
                out BinggerProtector.Core.KeyManagement.KeyEnvelopeContext extKeyCtx);

            byte[] masterSecret;
            byte[] keyMask = CryptoEngine.RandomBytes(32);
            byte[] maskedSecret = new byte[32];
            if (useExternalKey)
            {
                masterSecret = extKeyCtx.DeriveBuildDomainKey("BP26.StrMaster.v1:" + seed.ToString("X8"), asmDigest, 32);
                byte[] decoyNoise = CryptoEngine.RandomBytes(32);
                Buffer.BlockCopy(decoyNoise, 0, maskedSecret, 0, 32);
            }
            else
            {
                masterSecret = CryptoEngine.RandomBytes(32);
                for (int i = 0; i < 32; i++)
                {
                    byte s = (byte)(seed >> ((i & 3) * 8));
                    maskedSecret[i] = (byte)(masterSecret[i] ^ keyMask[i] ^ asmDigest[i % asmDigest.Length] ^ s);
                }
            }

            byte[] outerNonce = CryptoEngine.RandomBytes(AeadCipher.NonceSize);
            byte[] noncePrefix = CryptoEngine.RandomBytes(8);
            string seedHex = seed.ToString("X8");
            byte[] envKey = HkdfSha256.Derive(
                masterSecret,
                outerNonce,
                "BP26.StrEnv.v1:" + seedHex,
                AeadCipher.KeySize);
            byte[] recKey = HkdfSha256.Derive(
                masterSecret,
                outerNonce,
                "BP26.StrRec.v1:" + seedHex,
                AeadCipher.KeySize);
            byte[] authKey = HkdfSha256.Derive(
                masterSecret,
                outerNonce,
                "BP26.StrAuth.v1:" + seedHex,
                AeadCipher.KeySize);

            var vaultStream = new MemoryStream();
            var deduplicated = new Dictionary<string, StringEntry>(StringComparer.Ordinal);
            int encryptedCallsites = 0;

            foreach (TypeDef type in module.GetTypes().ToArray())
            {
                if (type.IsGlobalModuleType || type.IsInterface)
                    continue;
                if (type == container || IsNestedIn(type, container))
                    continue;
                if (NamePool.IsStealthType(type))
                    continue;

                foreach (MethodDef method in type.Methods)
                {
                    if (!method.HasBody || method.Body == null || method.Body.Instructions.Count == 0)
                        continue;

                    CilBody body = method.Body;
                    body.SimplifyBranches();
                    body.SimplifyMacros(method.Parameters);

                    IList<Instruction> instrs = body.Instructions;
                    for (int i = 0; i < instrs.Count; i++)
                    {
                        Instruction instr = instrs[i];
                        if (instr.OpCode.Code != Code.Ldstr || !(instr.Operand is string str))
                            continue;

                        if (str.Length == 0 && options.OptimizeEmptyStrings && stringEmptyField != null)
                        {
                            instr.OpCode = OpCodes.Ldsfld;
                            instr.Operand = stringEmptyField;
                            encryptedCallsites++;
                            continue;
                        }

                        if (!deduplicated.TryGetValue(str, out StringEntry entry))
                        {
                            int offset = (int)vaultStream.Position;
                            int index = deduplicated.Count;
                            int callKey = rng.Next(0x1000, int.MaxValue);
                            WriteEncryptedStringRecord(vaultStream, str, index, offset, seed, callKey, recKey, authKey, noncePrefix);
                            entry = new StringEntry { Index = index, Offset = offset, CallKey = callKey };
                            deduplicated.Add(str, entry);
                        }

                        int encodedOffset = unchecked(entry.Offset ^ (entry.CallKey * 16777619) ^ seed);
                        int encodedIndex = entry.Index ^ entry.CallKey ^ seed;

                        if (options.EnableCallsiteMba)
                        {
                            var mbaInstrs = new List<Instruction>();
                            EmitMbaInt(mbaInstrs, encodedOffset, rng);
                            EmitMbaInt(mbaInstrs, encodedIndex, rng);
                            EmitMbaInt(mbaInstrs, entry.CallKey, rng);
                            mbaInstrs.Add(Instruction.Create(OpCodes.Call, resolveMethod));

                            instr.OpCode = mbaInstrs[0].OpCode;
                            instr.Operand = mbaInstrs[0].Operand;
                            for (int m = 1; m < mbaInstrs.Count; m++)
                            {
                                instrs.Insert(i + m, mbaInstrs[m]);
                            }
                            i += mbaInstrs.Count - 1;
                        }
                        else
                        {
                            instr.OpCode = OpCodes.Ldc_I4;
                            instr.Operand = encodedOffset;
                            instrs.Insert(i + 1, Instruction.Create(OpCodes.Ldc_I4, encodedIndex));
                            instrs.Insert(i + 2, Instruction.Create(OpCodes.Ldc_I4, entry.CallKey));
                            instrs.Insert(i + 3, Instruction.Create(OpCodes.Call, resolveMethod));
                            i += 3;
                        }

                        encryptedCallsites++;
                    }

                    body.OptimizeMacros();
                    body.SimplifyBranches();
                    body.OptimizeBranches();
                }
            }

            byte[] recordStream = vaultStream.ToArray();
            int stringCount = deduplicated.Count;
            byte[] streamSha = CryptoEngine.Sha256(recordStream);

            var headerPlain = new byte[56];
            WriteUInt32(headerPlain, 0, 0x36425031u);
            WriteInt32(headerPlain, 4, stringCount);
            Buffer.BlockCopy(noncePrefix, 0, headerPlain, 8, 8);
            Buffer.BlockCopy(streamSha, 0, headerPlain, 16, 32);
            Buffer.BlockCopy(authKey, 0, headerPlain, 48, 8);

            var headerAad = new byte[8];
            WriteInt32(headerAad, 0, seed ^ stringCount ^ BitConverter.ToInt32(asmDigest, 0));
            WriteInt32(headerAad, 4, recordStream.Length);

            int sealedHeaderLen = headerPlain.Length + AeadCipher.TagSize;
            var sealedHeader = new byte[sealedHeaderLen];
            AeadCipher.Seal(envKey, outerNonce, headerAad, headerPlain, sealedHeader);

            var sealedVault = new byte[outerNonce.Length + sealedHeaderLen + recordStream.Length];
            Buffer.BlockCopy(outerNonce, 0, sealedVault, 0, outerNonce.Length);
            Buffer.BlockCopy(sealedHeader, 0, sealedVault, outerNonce.Length, sealedHeaderLen);
            if (recordStream.Length > 0)
                Buffer.BlockCopy(recordStream, 0, sealedVault, outerNonce.Length + sealedHeaderLen, recordStream.Length);

            CryptoEngine.Wipe(masterSecret);
            CryptoEngine.Wipe(envKey);
            CryptoEngine.Wipe(recKey);
            CryptoEngine.Wipe(authKey);
            CryptoEngine.Wipe(headerPlain);
            CryptoEngine.Wipe(noncePrefix);

            int flags = 0;
            if (options.CacheDecryptedStrings && options.CacheCapacity > 0)
            {
                int cap = Math.Max(1, Math.Min(255, options.CacheCapacity));
                flags |= 1 | (cap << 8);
            }
            if (options.InternDecryptedStrings)
                flags |= 2;
            if (useExternalKey)
                flags |= 4;

            EmitVaultInitializer(module, container, initMethod, sealedVault, maskedSecret, keyMask, seed, stringCount, flags, rng);
            BinggerProtector.Core.KeyManagement.KeyManagementPass.EnsureBootstrapFirstInModuleCctor(module);

            if (options.ScrubInjectedNames)
                ScrubNames(bundle, container, rng);

            if (options.AddDecoyAttributes)
                InjectDecoyAttributes(module);

            return encryptedCallsites;
        }

        private static void EmitMbaInt(List<Instruction> instrs, int value, Random rng)
        {
            int key = rng.Next();
            int mode = rng.Next(0, 4);
            unchecked
            {
                switch (mode)
                {
                    case 0:

                        {
                            int a = key;
                            int b = value - a;
                            instrs.Add(Instruction.Create(OpCodes.Ldc_I4, a ^ b));
                            instrs.Add(Instruction.Create(OpCodes.Ldc_I4, (a & b) << 1));
                            instrs.Add(Instruction.Create(OpCodes.Add));
                        }
                        break;
                    case 1:

                        {
                            int a = key;
                            int b = value - a;
                            instrs.Add(Instruction.Create(OpCodes.Ldc_I4, a | b));
                            instrs.Add(Instruction.Create(OpCodes.Ldc_I4, a & b));
                            instrs.Add(Instruction.Create(OpCodes.Add));
                        }
                        break;
                    case 2:

                        instrs.Add(Instruction.Create(OpCodes.Ldc_I4, ~value ^ ~key));
                        instrs.Add(Instruction.Create(OpCodes.Ldc_I4, key));
                        instrs.Add(Instruction.Create(OpCodes.Xor));
                        break;
                    default:

                        instrs.Add(Instruction.Create(OpCodes.Ldc_I4, value - key));
                        instrs.Add(Instruction.Create(OpCodes.Ldc_I4, key));
                        instrs.Add(Instruction.Create(OpCodes.Add));
                        break;
                }
            }
        }

        private static void WriteEncryptedStringRecord(
            Stream stream,
            string value,
            int index,
            int offset,
            int seed,
            int callKey,
            byte[] recKey,
            byte[] authKey,
            byte[] noncePrefix)
        {
            byte[] utf8 = value.Length == 0 ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(value);
            var recNonce = new byte[AeadCipher.NonceSize];
            Buffer.BlockCopy(noncePrefix, 0, recNonce, 0, 8);
            WriteInt32(recNonce, 8, index);

            var recAad = new byte[36];
            Buffer.BlockCopy(authKey, 0, recAad, 0, 16);
            WriteInt32(recAad, 16, seed);
            WriteInt32(recAad, 20, index);
            WriteInt32(recAad, 24, offset);
            WriteInt32(recAad, 28, callKey);
            WriteInt32(recAad, 32, utf8.Length);

            var recCipherAndTag = new byte[utf8.Length + AeadCipher.TagSize];
            AeadCipher.Seal(recKey, recNonce, recAad, utf8, recCipherAndTag);

            int maskedLen = utf8.Length ^ callKey ^ seed;
            WriteInt32(stream, maskedLen);
            stream.Write(recCipherAndTag, 0, recCipherAndTag.Length);

            if (utf8.Length > 0) CryptoEngine.Wipe(utf8);
            CryptoEngine.Wipe(recAad);
            CryptoEngine.Wipe(recNonce);
        }

        private static void WriteInt32(byte[] buf, int offset, int value)
        {
            buf[offset] = (byte)value;
            buf[offset + 1] = (byte)(value >> 8);
            buf[offset + 2] = (byte)(value >> 16);
            buf[offset + 3] = (byte)(value >> 24);
        }

        private static void WriteUInt32(byte[] buf, int offset, uint value) => WriteInt32(buf, offset, unchecked((int)value));

        private static void EmitVaultInitializer(
            ModuleDef module,
            TypeDef container,
            MethodDef initMethod,
            byte[] sealedVault,
            byte[] maskedSecret,
            byte[] keyMask,
            int seed,
            int stringCount,
            int flags,
            Random rng)
        {
            FieldDef payloadField = CreateRvaField(module, container, sealedVault, rng);
            FieldDef secretField = CreateRvaField(module, container, maskedSecret, rng);
            FieldDef maskField = CreateRvaField(module, container, keyMask, rng);

            IMethod initArrayMethod = module.Import(
                typeof(RuntimeHelpers).GetMethod("InitializeArray", new[] { typeof(Array), typeof(RuntimeFieldHandle) }));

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

            instrs.Add(Instruction.Create(OpCodes.Ldc_I4, sealedVault.Length));
            instrs.Add(Instruction.Create(OpCodes.Newarr, module.CorLibTypes.Byte));
            instrs.Add(Instruction.Create(OpCodes.Dup));
            instrs.Add(Instruction.Create(OpCodes.Ldtoken, payloadField));
            instrs.Add(Instruction.Create(OpCodes.Call, initArrayMethod));

            instrs.Add(Instruction.Create(OpCodes.Ldc_I4, maskedSecret.Length));
            instrs.Add(Instruction.Create(OpCodes.Newarr, module.CorLibTypes.Byte));
            instrs.Add(Instruction.Create(OpCodes.Dup));
            instrs.Add(Instruction.Create(OpCodes.Ldtoken, secretField));
            instrs.Add(Instruction.Create(OpCodes.Call, initArrayMethod));

            instrs.Add(Instruction.Create(OpCodes.Ldc_I4, keyMask.Length));
            instrs.Add(Instruction.Create(OpCodes.Newarr, module.CorLibTypes.Byte));
            instrs.Add(Instruction.Create(OpCodes.Dup));
            instrs.Add(Instruction.Create(OpCodes.Ldtoken, maskField));
            instrs.Add(Instruction.Create(OpCodes.Call, initArrayMethod));

            instrs.Add(Instruction.Create(OpCodes.Ldc_I4, seed));
            instrs.Add(Instruction.Create(OpCodes.Ldc_I4, stringCount));
            instrs.Add(Instruction.Create(OpCodes.Ldc_I4, flags));
            instrs.Add(Instruction.Create(OpCodes.Call, initMethod));
            instrs.Add(Instruction.Create(OpCodes.Ret));

            bootstrap.Body.OptimizeMacros();
            container.Methods.Add(bootstrap);

            MethodDef cctor = module.GlobalType.FindOrCreateStaticConstructor();
            CilBody cctorBody = cctor.Body;
            if (cctorBody == null)
            {
                cctor.Body = cctorBody = new CilBody();
                cctorBody.Instructions.Add(Instruction.Create(OpCodes.Ret));
            }
            cctorBody.SimplifyMacros(cctor.Parameters);
            cctorBody.Instructions.Insert(0, Instruction.Create(OpCodes.Call, bootstrap));
            cctorBody.OptimizeMacros();
        }

        private static FieldDef CreateRvaField(ModuleDef module, TypeDef container, byte[] data, Random rng)
        {
            var dataStruct = new TypeDefUser(
                string.Empty,
                NamePool.StealthTypeName(rng),
                module.CorLibTypes.GetTypeRef("System", "ValueType"))
            {
                Attributes = TypeAttributes.NestedAssembly |
                             TypeAttributes.Sealed |
                             TypeAttributes.SequentialLayout,
                ClassLayout = new ClassLayoutUser(1, (uint)data.Length)
            };
            container.NestedTypes.Add(dataStruct);

            var field = new FieldDefUser(
                NamePool.RandomAscii(rng, 10),
                new FieldSig(new ValueTypeSig(dataStruct)),
                FieldAttributes.Assembly | FieldAttributes.Static | FieldAttributes.HasFieldRVA)
            {
                InitialValue = data,
                HasFieldRVA = true
            };
            container.Fields.Add(field);
            return field;
        }

        private static void WriteInt32(Stream s, int value)
        {
            s.WriteByte((byte)value);
            s.WriteByte((byte)(value >> 8));
            s.WriteByte((byte)(value >> 16));
            s.WriteByte((byte)(value >> 24));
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

        private static void ScrubNames(InjectedBundle bundle, TypeDef container, Random rng)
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

        private static void InjectDecoyAttributes(ModuleDef module)
        {
            foreach (string name in DecoyAttributeNames)
            {
                IlInjector.InjectDecoyAttribute(module, name);
            }
        }
    }
}
