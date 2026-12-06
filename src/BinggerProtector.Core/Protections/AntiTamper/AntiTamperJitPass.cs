using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using BinggerProtector.Core.Common;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using dnlib.DotNet.Writer;
using MethodImplAttributes = dnlib.DotNet.MethodImplAttributes;
using DnTypeAttributes = dnlib.DotNet.TypeAttributes;

namespace BinggerProtector.Core.Protections.AntiTamper
{

    public sealed class AntiTamperJitOptions
    {

        public bool ScrubInjectedNames { get; set; } = true;

        public bool ProtectConstructors { get; set; } = true;
    }

    public static class AntiTamperJitPass
    {
        private static readonly byte[] WbSbox =
        {
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
            0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
            0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
            0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
            0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
            0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
            0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
            0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
            0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
            0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
            0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
            0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
            0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
            0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
            0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
            0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
        };

        private sealed class ProtectedMethodRecord
        {
            public MethodDef TargetMethod;
            public uint Token;
            public uint MaxStack;
            public ulong AuthTag;
            public byte[] EncryptedIL;
        }

        public static int Execute(ModuleDef module, AntiTamperJitOptions options = null)
        {
            return ExecuteCore(module, null, options);
        }

        public static int WriteProtected(ModuleDef module, string outputPath, AntiTamperJitOptions options = null)
        {
            if (string.IsNullOrEmpty(outputPath))
                throw new ArgumentNullException(nameof(outputPath));
            return ExecuteCore(module, outputPath, options);
        }

        private static int ExecuteCore(ModuleDef module, string outputPath, AntiTamperJitOptions options)
        {
            if (module == null)
                throw new ArgumentNullException(nameof(module));

            options ??= new AntiTamperJitOptions();
            var rng = new SecureRng();

            if (!module.Mvid.HasValue || module.Mvid.Value == Guid.Empty)
                module.Mvid = Guid.NewGuid();

            byte[] mvidBytes = module.Mvid.Value.ToByteArray();
            ulong mvidHash = ComputeFnv1a64(mvidBytes);
            string asmName = module.Assembly != null ? (module.Assembly.Name?.String ?? string.Empty) : string.Empty;

            byte[] shardBuf = new byte[32];
            using (var csprng = new RNGCryptoServiceProvider())
            {
                csprng.GetBytes(shardBuf);
            }
            ulong shardA = BitConverter.ToUInt64(shardBuf, 0) | 1UL;
            ulong shardB = BitConverter.ToUInt64(shardBuf, 8) | 1UL;
            ulong shardC = BitConverter.ToUInt64(shardBuf, 16) | 1UL;
            ulong shardD = BitConverter.ToUInt64(shardBuf, 24) | 1UL;

            byte[] kek = DeriveAssemblyKek(mvidBytes, asmName, shardA, shardB, shardC, shardD);
            ulong shardMix = ((shardA ^ shardB) + 2UL * (shardA & shardB)) ^ (shardC + shardD);

            string vaultResName = DeriveResName(mvidHash ^ shardMix ^ 0x5641554C545F4944UL);
            string x64ResName = DeriveResName(mvidHash ^ shardMix ^ 0x5836345F484F4F4BUL);
            string x86ResName = DeriveResName(mvidHash ^ shardMix ^ 0x5838365F484F4F4BUL);

            byte[] x64Bytes = LoadStubDll("BpJitHook_x64.dll");
            byte[] x86Bytes = LoadStubDll("BpJitHook_x86.dll");
            if (x64Bytes == null || x86Bytes == null)
                throw new FileNotFoundException("Native JIT hook DLL stubs (BpJitHook_x64.dll / BpJitHook_x86.dll) not found.");

            byte[] x64Sha, x86Sha;
            using (var sha = SHA256.Create())
            {
                x64Sha = sha.ComputeHash(x64Bytes);
                x86Sha = sha.ComputeHash(x86Bytes);
            }

            byte[] keyShares32 = DeriveKeyShares(mvidBytes, kek, shardA, shardB, shardC, shardD);
            byte[] derivedKey = MixWhiteBoxKey(keyShares32, mvidHash);

            module.Resources.Add(new EmbeddedResource(
                x64ResName,
                XorStreamTransform(x64Bytes, kek, 0x64),
                ManifestResourceAttributes.Private));
            module.Resources.Add(new EmbeddedResource(
                x86ResName,
                XorStreamTransform(x86Bytes, kek, 0x86),
                ManifestResourceAttributes.Private));

            var placeholderVault = new EmbeddedResource(
                vaultResName,
                new byte[4],
                ManifestResourceAttributes.Private);
            module.Resources.Add(placeholderVault);

            var container = new TypeDefUser(
                string.Empty,
                NamePool.StealthTypeName(rng),
                module.CorLibTypes.Object.TypeDefOrRef);
            container.Attributes = DnTypeAttributes.NotPublic | DnTypeAttributes.AutoLayout |
                                   DnTypeAttributes.Class | DnTypeAttributes.Abstract | DnTypeAttributes.Sealed;
            module.Types.Add(container);

            var selfModule = ModuleDefMD.Load(typeof(AntiTamperJitRuntime).Module);
            var runtimeSrc = selfModule.Find(typeof(AntiTamperJitRuntime).FullName, false);
            var bundle = IlInjector.InjectBundle(module, container, runtimeSrc);

            MethodDef initMethod = bundle.Members
                .OfType<MethodDef>()
                .FirstOrDefault(m => m.Name == nameof(AntiTamperJitRuntime.Initialize));

            TypeDef injectedRuntimeType = bundle.Members
                .OfType<TypeDef>()
                .FirstOrDefault(t => t.Methods.Contains(initMethod));
            if (injectedRuntimeType != null)
            {
                PatchRuntimeShardsCctor(injectedRuntimeType, shardA, shardB, shardC, shardD, rng);
            }

            if (options.ScrubInjectedNames)
                ScrubBundleNames(bundle, rng);

            MethodDef cctor = module.GlobalType.FindOrCreateStaticConstructor();
            if (!cctor.HasBody)
                cctor.Body = new CilBody();

            var cctorInstrs = cctor.Body.Instructions;
            cctorInstrs.Insert(0, Instruction.Create(OpCodes.Call, initMethod));
            if (cctorInstrs.Count == 1 || cctorInstrs[cctorInstrs.Count - 1].OpCode != OpCodes.Ret)
                cctorInstrs.Add(Instruction.Create(OpCodes.Ret));

            byte[] snapshotBytes;
            using (var ms = new MemoryStream())
            {
                var writerOpts = new ModuleWriterOptions(module)
                {
                    Logger = DummyLogger.NoThrowInstance
                };
                if (module is ModuleDefMD)
                    writerOpts.MetadataOptions.Flags = MetadataFlags.PreserveAll & ~MetadataFlags.PreserveUSOffsets;
                module.Write(ms, writerOpts);
                snapshotBytes = ms.ToArray();
            }

            var records = new List<ProtectedMethodRecord>();
            using (var snapMod = ModuleDefMD.Load(snapshotBytes))
            {
                var origMethods = new Dictionary<uint, MethodDef>();
                int idx = 0;
                foreach (TypeDef t in module.GetTypes())
                {
                    foreach (MethodDef m in t.Methods)
                    {
                        origMethods[(uint)idx++] = m;
                    }
                }

                int snapIdx = 0;
                foreach (TypeDef snapType in snapMod.GetTypes())
                {
                    foreach (MethodDef snapMethod in snapType.Methods)
                    {
                        MethodDef origMethod = origMethods[(uint)snapIdx++];
                        if (!IsEligible(snapMethod, snapType, container.FullName, options))
                            continue;

                        if (ExtractRawIL(snapMod, snapMethod, out byte[] rawIL, out uint maxStack))
                        {
                            uint token = snapMethod.MDToken.Raw;
                            byte[] encIL = ChaCha20Encrypt(rawIL, derivedKey, token, mvidHash);
                            ulong authTag = ComputeAuthTag(derivedKey, token, maxStack, (uint)encIL.Length, encIL, mvidHash);
                            records.Add(new ProtectedMethodRecord
                            {
                                TargetMethod = outputPath != null ? snapMethod : origMethod,
                                Token = token,
                                MaxStack = maxStack,
                                AuthTag = authTag,
                                EncryptedIL = encIL
                            });
                        }
                    }
                }

                if (records.Count == 0)
                {
                    if (outputPath != null)
                        File.WriteAllBytes(outputPath, snapshotBytes);
                    return 0;
                }

                foreach (var rec in records)
                {
                    MethodDef m = rec.TargetMethod;
                    m.ImplAttributes |= MethodImplAttributes.NoInlining;

                    var oldBody = m.Body;
                    var newBody = new CilBody
                    {
                        InitLocals = oldBody.InitLocals,
                        MaxStack = (ushort)Math.Max((int)rec.MaxStack, 8)
                    };
                    foreach (var v in oldBody.Variables)
                        newBody.Variables.Add(new Local(v.Type) { Name = v.Name });

                    newBody.Instructions.Add(Instruction.Create(OpCodes.Ldnull));
                    newBody.Instructions.Add(Instruction.Create(OpCodes.Throw));
                    m.Body = newBody;
                }

                byte[] plainVault;
                using (var vms = new MemoryStream())
                using (var bw = new BinaryWriter(vms))
                {
                    bw.Write(x64Sha);
                    bw.Write(x86Sha);
                    bw.Write((uint)records.Count);
                    foreach (var rec in records)
                    {
                        bw.Write(rec.Token);
                        bw.Write(rec.MaxStack);
                        bw.Write(rec.AuthTag);
                        bw.Write((uint)rec.EncryptedIL.Length);
                        bw.Write(rec.EncryptedIL);
                    }
                    bw.Flush();
                    plainVault = vms.ToArray();
                }

                byte[] encVault = XorStreamTransform(plainVault, kek, 0xA1);

                if (outputPath != null)
                {
                    var snapVault = snapMod.Resources
                        .OfType<EmbeddedResource>()
                        .FirstOrDefault(r => r.Name == vaultResName);
                    if (snapVault != null)
                    {
                        int sIdx = snapMod.Resources.IndexOf(snapVault);
                        snapMod.Resources[sIdx] = new EmbeddedResource(
                            vaultResName,
                            encVault,
                            ManifestResourceAttributes.Private);
                    }

                    var finalOpts = new ModuleWriterOptions(snapMod)
                    {
                        Logger = DummyLogger.NoThrowInstance
                    };
                    finalOpts.MetadataOptions.Flags = MetadataFlags.PreserveAll;
                    snapMod.Write(outputPath, finalOpts);
                }
                else
                {
                    int resIdx = module.Resources.IndexOf(placeholderVault);
                    module.Resources[resIdx] = new EmbeddedResource(
                        vaultResName,
                        encVault,
                        ManifestResourceAttributes.Private);
                }
            }

            return records.Count;
        }

        private static bool IsStealthOrRuntimeContainer(TypeDef type)
        {
            return NamePool.IsStealthType(type);
        }

        private static bool IsEligible(
            MethodDef m,
            TypeDef declaringType,
            string injectedContainerFullName,
            AntiTamperJitOptions options)
        {
            if (m == null || !m.HasBody || m.Body == null)
                return false;
            if (declaringType.IsGlobalModuleType)
                return false;
            if (IsStealthOrRuntimeContainer(declaringType))
                return false;
            if (declaringType.FullName == injectedContainerFullName ||
                (declaringType.DeclaringType != null && declaringType.DeclaringType.FullName == injectedContainerFullName))
                return false;
            if (m.IsStaticConstructor)
                return false;
            if (m == declaringType.Module?.EntryPoint)
                return false;
            if (!options.ProtectConstructors && m.IsConstructor)
                return false;
            if (m.HasGenericParameters || declaringType.HasGenericParameters)
                return false;
            if (m.Body.ExceptionHandlers.Count > 0)
                return false;
            if (m.Body.Instructions.Count < 2)
                return false;
            if (m.RVA == 0)
                return false;
            return true;
        }

        private static bool ExtractRawIL(ModuleDefMD mod, MethodDef method, out byte[] rawIL, out uint maxStack)
        {
            rawIL = null;
            maxStack = 8;

            var reader = mod.Metadata.PEImage.CreateReader(method.RVA);
            byte first = reader.ReadByte();
            int headerFlags = first & 0x03;

            if (headerFlags == 0x02)
            {
                uint codeSize = (uint)(first >> 2);
                if (codeSize == 0) return false;
                rawIL = reader.ReadBytes((int)codeSize);
                maxStack = 8;
                return rawIL != null && rawIL.Length == (int)codeSize;
            }
            if (headerFlags == 0x03)
            {
                byte second = reader.ReadByte();
                ushort flags = (ushort)(first | (second << 8));
                int headerSizeDwords = (flags >> 12) & 0x0F;
                maxStack = reader.ReadUInt16();
                uint codeSize = reader.ReadUInt32();
                uint localVarSigTok = reader.ReadUInt32();
                int extraBytes = (headerSizeDwords * 4) - 12;
                if (extraBytes > 0)
                    reader.Position += (uint)extraBytes;

                if (codeSize == 0) return false;
                rawIL = reader.ReadBytes((int)codeSize);
                return rawIL != null && rawIL.Length == (int)codeSize;
            }

            return false;
        }

        private static string DeriveResName(ulong seed)
        {
            ulong x = seed ^ 0x9E3779B97F4A7C15UL;
            x ^= x >> 30; x *= 0xBF58476D1CE4E5B9UL;
            x ^= x >> 27; x *= 0x94D049BB133111EBUL;
            x ^= x >> 31;
            return "__u_" + x.ToString("x16");
        }

        private static ulong ComputeFnv1a64(byte[] data)
        {
            ulong h = 0xCBF29CE484222325UL;
            for (int i = 0; i < data.Length; i++)
            {
                h ^= data[i];
                h *= 0x100000001B3UL;
            }
            return h;
        }

        private static byte[] DeriveAssemblyKek(
            byte[] mvidBytes,
            string asmName,
            ulong shardA,
            ulong shardB,
            ulong shardC,
            ulong shardD)
        {
            using (var sha = SHA256.Create())
            {
                byte[] nameBytes = Encoding.UTF8.GetBytes(asmName);
                byte[] combined = new byte[mvidBytes.Length + nameBytes.Length + 32];
                Buffer.BlockCopy(mvidBytes, 0, combined, 0, mvidBytes.Length);
                Buffer.BlockCopy(nameBytes, 0, combined, mvidBytes.Length, nameBytes.Length);
                int off = mvidBytes.Length + nameBytes.Length;
                ulong t0 = ((shardA ^ shardB) + 2UL * (shardA & shardB)) ^ 0x554C54494A495432UL;
                ulong t1 = (shardB ^ shardC) + 0x9E3779B97F4A7C15UL;
                ulong t2 = (shardC ^ shardD) * 0xBF58476D1CE4E5B9UL;
                ulong t3 = (shardD + shardA) ^ 0x94D049BB133111EBUL;
                WriteU64(combined, off + 0, t0);
                WriteU64(combined, off + 8, t1);
                WriteU64(combined, off + 16, t2);
                WriteU64(combined, off + 24, t3);
                return sha.ComputeHash(combined);
            }
        }

        private static byte[] DeriveKeyShares(
            byte[] mvidBytes,
            byte[] kek,
            ulong shardA,
            ulong shardB,
            ulong shardC,
            ulong shardD)
        {
            byte[] buf = new byte[mvidBytes.Length + kek.Length + 32];
            Buffer.BlockCopy(mvidBytes, 0, buf, 0, mvidBytes.Length);
            Buffer.BlockCopy(kek, 0, buf, mvidBytes.Length, kek.Length);
            int off = mvidBytes.Length + kek.Length;
            WriteU64(buf, off + 0, shardA);
            WriteU64(buf, off + 8, shardB);
            WriteU64(buf, off + 16, shardC);
            WriteU64(buf, off + 24, shardD);
            using (var sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(buf);
                for (int i = 0; i < 8; i++)
                {
                    h[i] ^= (byte)(shardA >> (i * 8));
                    h[8 + i] ^= (byte)(shardB >> (i * 8));
                    h[16 + i] ^= (byte)(shardC >> (i * 8));
                    h[24 + i] ^= (byte)(shardD >> (i * 8));
                }
                return h;
            }
        }

        private static void WriteU64(byte[] dst, int offset, ulong val)
        {
            for (int i = 0; i < 8; i++)
                dst[offset + i] = (byte)(val >> (i * 8));
        }

        private static void PatchRuntimeShardsCctor(
            TypeDef runtimeType,
            ulong shardA,
            ulong shardB,
            ulong shardC,
            ulong shardD,
            Random rng)
        {
            FieldDef fA = runtimeType.Fields.FirstOrDefault(f => f.Name == "_shardA");
            FieldDef fB = runtimeType.Fields.FirstOrDefault(f => f.Name == "_shardB");
            FieldDef fC = runtimeType.Fields.FirstOrDefault(f => f.Name == "_shardC");
            FieldDef fD = runtimeType.Fields.FirstOrDefault(f => f.Name == "_shardD");
            if (fA == null || fB == null || fC == null || fD == null)
                return;

            MethodDef rtCctor = runtimeType.FindOrCreateStaticConstructor();
            if (!rtCctor.HasBody)
                rtCctor.Body = new CilBody();

            var instrs = rtCctor.Body.Instructions;
            if (instrs.Count > 0 && instrs[instrs.Count - 1].OpCode == OpCodes.Ret)
                instrs.RemoveAt(instrs.Count - 1);

            EmitSplitUlongAssign(instrs, fA, shardA, rng);
            EmitSplitUlongAssign(instrs, fB, shardB, rng);
            EmitSplitUlongAssign(instrs, fC, shardC, rng);
            EmitSplitUlongAssign(instrs, fD, shardD, rng);
            instrs.Add(Instruction.Create(OpCodes.Ret));
        }

        private static void EmitSplitUlongAssign(IList<Instruction> instrs, FieldDef target, ulong value, Random rng)
        {
            ulong r1 = ((ulong)(uint)rng.Next() << 32) | (uint)rng.Next();
            ulong r2 = ((ulong)(uint)rng.Next() << 32) | (uint)rng.Next();
            ulong masked = unchecked((value ^ r1) - r2);
            instrs.Add(Instruction.Create(OpCodes.Ldc_I8, unchecked((long)masked)));
            instrs.Add(Instruction.Create(OpCodes.Ldc_I8, unchecked((long)r2)));
            instrs.Add(Instruction.Create(OpCodes.Add));
            instrs.Add(Instruction.Create(OpCodes.Ldc_I8, unchecked((long)r1)));
            instrs.Add(Instruction.Create(OpCodes.Xor));
            instrs.Add(Instruction.Create(OpCodes.Stsfld, target));
        }

        private static byte[] MixWhiteBoxKey(byte[] shares32, ulong mvidHash)
        {
            byte[] outKey = new byte[32];
            const ulong osBinding = 0x0000455000004550UL;
            ulong acc = mvidHash ^ osBinding ^ 0x9E3779B97F4A7C15UL;
            for (int round = 0; round < 3; round++)
            {
                for (int i = 0; i < 32; i++)
                {
                    byte src = round == 0 ? shares32[i] : outKey[i];
                    byte s = WbSbox[(byte)(src ^ (byte)(acc >> ((i & 7) * 8)))];
                    acc = (acc * 0x100000001B3UL) ^ ((ulong)s << ((i & 3) * 8)) ^ (ulong)(i * 0x27 + round * 0x5D);
                    outKey[i] = (byte)(s ^ WbSbox[(byte)(acc & 0xFF)]);
                }
            }
            return outKey;
        }

        private static uint Rotl32(uint v, int c) => (v << c) | (v >> (32 - c));

        private static void ChaCha20Block(byte[] key, byte[] nonce, uint counter, byte[] outBlock)
        {
            uint[] st = new uint[16];
            st[0] = 0x61707865;
            st[1] = 0x3320646E;
            st[2] = 0x79622D32;
            st[3] = 0x6B206574;
            for (int i = 0; i < 8; i++)
                st[4 + i] = (uint)(key[i * 4] | (key[i * 4 + 1] << 8) | (key[i * 4 + 2] << 16) | (key[i * 4 + 3] << 24));
            st[12] = counter;
            for (int i = 0; i < 3; i++)
                st[13 + i] = (uint)(nonce[i * 4] | (nonce[i * 4 + 1] << 8) | (nonce[i * 4 + 2] << 16) | (nonce[i * 4 + 3] << 24));

            uint[] x = (uint[])st.Clone();
            for (int r = 0; r < 10; r++)
            {
                Qr(x, 0, 4, 8, 12); Qr(x, 1, 5, 9, 13); Qr(x, 2, 6, 10, 14); Qr(x, 3, 7, 11, 15);
                Qr(x, 0, 5, 10, 15); Qr(x, 1, 6, 11, 12); Qr(x, 2, 7, 8, 13); Qr(x, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++)
            {
                uint w = x[i] + st[i];
                outBlock[i * 4 + 0] = (byte)(w & 0xFF);
                outBlock[i * 4 + 1] = (byte)((w >> 8) & 0xFF);
                outBlock[i * 4 + 2] = (byte)((w >> 16) & 0xFF);
                outBlock[i * 4 + 3] = (byte)((w >> 24) & 0xFF);
            }
        }

        private static void Qr(uint[] x, int a, int b, int c, int d)
        {
            x[a] += x[b]; x[d] = Rotl32(x[d] ^ x[a], 16);
            x[c] += x[d]; x[b] = Rotl32(x[b] ^ x[c], 12);
            x[a] += x[b]; x[d] = Rotl32(x[d] ^ x[a], 8);
            x[c] += x[d]; x[b] = Rotl32(x[b] ^ x[c], 7);
        }

        private static byte[] ChaCha20Encrypt(byte[] rawIL, byte[] key, uint token, ulong mvidHash)
        {
            byte[] nonce = new byte[12];
            ulong nLo = mvidHash ^ ((ulong)token * 0x9E3779B97F4A7C15UL);
            uint nHi = token ^ (uint)rawIL.Length ^ 0xA55A3CC3U;
            Buffer.BlockCopy(BitConverter.GetBytes(nLo), 0, nonce, 0, 8);
            Buffer.BlockCopy(BitConverter.GetBytes(nHi), 0, nonce, 8, 4);

            byte[] dst = new byte[rawIL.Length];
            byte[] block = new byte[64];
            uint counter = 1;
            int i = 0;
            while (i < rawIL.Length)
            {
                ChaCha20Block(key, nonce, counter++, block);
                for (int b = 0; b < 64 && i < rawIL.Length; b++, i++)
                    dst[i] = (byte)(rawIL[i] ^ block[b]);
            }
            return dst;
        }

        private static ulong ComputeAuthTag(byte[] key, uint token, uint maxStack, uint ilLen, byte[] cipher, ulong mvidHash)
        {
            ulong h = 0xCBF29CE484222325UL ^ mvidHash;
            for (int i = 0; i < 32; i++)
            {
                h ^= key[i];
                h *= 0x100000001B3UL;
            }
            h ^= token;    h *= 0x100000001B3UL;
            h ^= maxStack; h *= 0x100000001B3UL;
            h ^= ilLen;    h *= 0x100000001B3UL;
            for (int i = 0; i < ilLen; i++)
            {
                h ^= cipher[i];
                h *= 0x100000001B3UL;
            }
            h ^= h >> 33;
            h *= 0xFF51AFD7ED558CCDUL;
            h ^= h >> 33;
            return h;
        }

        private static byte[] XorStreamTransform(byte[] data, byte[] kek, byte domain)
        {
            byte[] outBuf = new byte[data.Length];
            ulong state = ((ulong)domain * 0x9E3779B97F4A7C15UL) ^ ComputeFnv1a64(kek);
            if (state == 0) state = 0xCAFEBABE12345678UL;
            for (int i = 0; i < data.Length; i++)
            {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                ulong k = state * 0x2545F4914F6CDD1DUL;
                outBuf[i] = (byte)(data[i] ^ (byte)(k ^ kek[i & 31]));
            }
            return outBuf;
        }

        private static byte[] LoadStubDll(string fileName)
        {
            System.Reflection.Assembly self = typeof(AntiTamperJitPass).Assembly;
            string resMatch = self.GetManifestResourceNames()
                .FirstOrDefault(n => n.EndsWith(fileName, StringComparison.OrdinalIgnoreCase));
            if (resMatch != null)
            {
                using (Stream s = self.GetManifestResourceStream(resMatch))
                {
                    if (s != null)
                    {
                        byte[] buf = new byte[s.Length];
                        int offset = 0;
                        while (offset < buf.Length)
                        {
                            int r = s.Read(buf, offset, buf.Length - offset);
                            if (r <= 0) break;
                            offset += r;
                        }
                        return buf;
                    }
                }
            }

            string localPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Stubs", fileName);
            if (File.Exists(localPath))
                return File.ReadAllBytes(localPath);

            string devPath = Path.Combine(AppContext.BaseDirectory, "native", "JitHook", "Stubs", fileName);
            if (File.Exists(devPath))
                return File.ReadAllBytes(devPath);

            return null;
        }

        private static void ScrubBundleNames(InjectedBundle bundle, Random rng)
        {
            foreach (TypeDef t in bundle.Members.OfType<TypeDef>())
            {
                if (t.Name == "FnInstallJitHookEx" || t.Name == nameof(AntiTamperJitRuntime))
                    t.Name = NamePool.StealthTypeName(rng);
                if (t.IsDelegate)
                    continue;
                foreach (MethodDef m in t.Methods)
                {
                    if (m.IsConstructor || m.IsStaticConstructor || m.IsRuntime || m.IsRuntimeSpecialName) continue;
                    if (m.HasImplMap) continue;
                    m.Name = NamePool.RandomAscii(rng, 10);
                }
                foreach (FieldDef f in t.Fields)
                    f.Name = NamePool.RandomAscii(rng, 10);
            }
        }
    }
}
