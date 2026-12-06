using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace BinggerProtector.Core.Common
{
    public static class CryptoEngine
    {
        private static readonly List<Action> Scrubbers = new List<Action>();
        private static readonly object ScrubberLock = new object();

        public static byte[] RandomBytes(int count)
        {
            byte[] buf = new byte[count];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(buf);
            return buf;
        }

        public static byte[] Sha256(byte[] data)
        {
            using (var sha = SHA256.Create())
                return sha.ComputeHash(data ?? Array.Empty<byte>());
        }

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        public static void Wipe(byte[] buffer)
        {
            if (buffer == null) return;
            for (int i = 0; i < buffer.Length; i++)
                buffer[i] = 0;
        }

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        public static void SecureZeroString(ref string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                value = null;
                return;
            }
            try
            {
                if (string.IsInterned(value) == null)
                {
                    GCHandle handle = GCHandle.Alloc(value, GCHandleType.Pinned);
                    try
                    {
                        IntPtr ptr = handle.AddrOfPinnedObject();
                        for (int i = 0; i < value.Length; i++)
                            Marshal.WriteInt16(ptr, i * 2, 0);
                    }
                    finally
                    {
                        handle.Free();
                    }
                }
            }
            catch
            {
            }
            value = null;
        }

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        public static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length)
                return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
                diff |= a[i] ^ b[i];
            return diff == 0;
        }

        public static void RegisterMemoryScrubber(Action scrubber)
        {
            if (scrubber == null) return;
            lock (ScrubberLock)
            {
                if (!Scrubbers.Contains(scrubber))
                    Scrubbers.Add(scrubber);
            }
        }

        public static void ScrubAllMemory(bool trimWorkingSet = false)
        {
            Action[] copy;
            lock (ScrubberLock)
                copy = Scrubbers.ToArray();

            foreach (Action act in copy)
            {
                try { act(); } catch { }
            }

            if (trimWorkingSet)
            {
                try { SetProcessWorkingSetSize(GetCurrentProcess(), new IntPtr(-1), new IntPtr(-1)); } catch { }
            }
        }

        public static bool ProtectMemoryInPlace(byte[] buffer)
        {
            if (buffer == null || buffer.Length == 0 || (buffer.Length % 16) != 0)
                return false;
            try
            {
                return CryptProtectMemory(buffer, (uint)buffer.Length, 0);
            }
            catch
            {
                return false;
            }
        }

        public static bool UnprotectMemoryInPlace(byte[] buffer)
        {
            if (buffer == null || buffer.Length == 0 || (buffer.Length % 16) != 0)
                return false;
            try
            {
                return CryptUnprotectMemory(buffer, (uint)buffer.Length, 0);
            }
            catch
            {
                return false;
            }
        }

        public static byte[] DeriveExternalDomainKey(string domain, byte[] asmDigest, int length)
        {
            byte[] salt = Sha256(Encoding.UTF8.GetBytes("BP26:EXT-DOMAIN:BOZO:" + (domain ?? string.Empty)));
            return HkdfSha256.Derive(asmDigest ?? Array.Empty<byte>(), salt, "BP26:SESSION-KEY", length);
        }

        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CryptProtectMemory(byte[] pDataIn, uint cbDataIn, uint dwFlags);

        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CryptUnprotectMemory(byte[] pDataIn, uint cbDataIn, uint dwFlags);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        private static extern bool SetProcessWorkingSetSize(IntPtr hProcess, IntPtr dwMinimumWorkingSetSize, IntPtr dwMaximumWorkingSetSize);
    }

    public static class HkdfSha256
    {
        public static byte[] Derive(byte[] ikm, byte[] salt, string info, int outputLength)
        {
            byte[] infoBytes = Encoding.UTF8.GetBytes(info ?? string.Empty);
            return Derive(ikm, salt, infoBytes, outputLength);
        }

        public static byte[] Derive(byte[] ikm, byte[] salt, byte[] info, int outputLength)
        {
            if (ikm == null) ikm = Array.Empty<byte>();
            if (salt == null || salt.Length == 0) salt = new byte[32];
            if (info == null) info = Array.Empty<byte>();

            byte[] prk;
            using (var hmac = new HMACSHA256(salt))
                prk = hmac.ComputeHash(ikm);

            byte[] okm = new byte[outputLength];
            byte[] t = Array.Empty<byte>();
            int offset = 0;
            byte counter = 1;

            try
            {
                using (var hmac = new HMACSHA256(prk))
                {
                    while (offset < outputLength)
                    {
                        byte[] input = new byte[t.Length + info.Length + 1];
                        Buffer.BlockCopy(t, 0, input, 0, t.Length);
                        Buffer.BlockCopy(info, 0, input, t.Length, info.Length);
                        input[input.Length - 1] = counter++;

                        t = hmac.ComputeHash(input);
                        int copyLen = Math.Min(t.Length, outputLength - offset);
                        Buffer.BlockCopy(t, 0, okm, offset, copyLen);
                        offset += copyLen;
                    }
                }
            }
            finally
            {
                CryptoEngine.Wipe(prk);
                CryptoEngine.Wipe(t);
            }

            return okm;
        }
    }

    public static class AeadCipher
    {
        public const int KeySize = 32;
        public const int NonceSize = 12;
        public const int TagSize = 16;

        public static void Seal(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext, byte[] outputCipherAndTag)
        {
            if (key == null || key.Length != KeySize) throw new ArgumentException(nameof(key));
            if (nonce == null || nonce.Length != NonceSize) throw new ArgumentException(nameof(nonce));
            if (plaintext == null) plaintext = Array.Empty<byte>();
            if (aad == null) aad = Array.Empty<byte>();

            byte[] polyKey = new byte[32];
            byte[] block0 = new byte[64];
            ChaCha20Block(key, 0, nonce, block0);
            Buffer.BlockCopy(block0, 0, polyKey, 0, 32);

            byte[] cipher = new byte[plaintext.Length];
            ChaCha20Xor(key, 1, nonce, plaintext, cipher);
            byte[] tag = ComputeAeadTag(polyKey, aad, cipher);

            Buffer.BlockCopy(cipher, 0, outputCipherAndTag, 0, cipher.Length);
            Buffer.BlockCopy(tag, 0, outputCipherAndTag, cipher.Length, TagSize);

            CryptoEngine.Wipe(polyKey);
            CryptoEngine.Wipe(block0);
        }

        public static bool Open(byte[] key, byte[] nonce, byte[] aad, byte[] cipherAndTag, byte[] plaintextOut)
        {
            if (key == null || key.Length != KeySize) return false;
            if (nonce == null || nonce.Length != NonceSize) return false;
            if (cipherAndTag == null || cipherAndTag.Length < TagSize) return false;
            if (aad == null) aad = Array.Empty<byte>();

            int cipherLen = cipherAndTag.Length - TagSize;
            if (plaintextOut == null || plaintextOut.Length < cipherLen) return false;

            byte[] cipher = new byte[cipherLen];
            byte[] tag = new byte[TagSize];
            Buffer.BlockCopy(cipherAndTag, 0, cipher, 0, cipherLen);
            Buffer.BlockCopy(cipherAndTag, cipherLen, tag, 0, TagSize);

            byte[] polyKey = new byte[32];
            byte[] block0 = new byte[64];
            ChaCha20Block(key, 0, nonce, block0);
            Buffer.BlockCopy(block0, 0, polyKey, 0, 32);

            byte[] expectedTag = ComputeAeadTag(polyKey, aad, cipher);
            CryptoEngine.Wipe(polyKey);
            CryptoEngine.Wipe(block0);

            if (!CryptoEngine.FixedTimeEquals(tag, expectedTag))
                return false;

            byte[] plain = new byte[cipherLen];
            ChaCha20Xor(key, 1, nonce, cipher, plain);
            Buffer.BlockCopy(plain, 0, plaintextOut, 0, cipherLen);
            CryptoEngine.Wipe(plain);
            return true;
        }

        private static void ChaCha20Xor(byte[] key, uint counter, byte[] nonce, byte[] input, byte[] output)
        {
            byte[] block = new byte[64];
            int offset = 0;
            uint ctr = counter;
            while (offset < input.Length)
            {
                ChaCha20Block(key, ctr++, nonce, block);
                int take = Math.Min(64, input.Length - offset);
                for (int i = 0; i < take; i++)
                    output[offset + i] = (byte)(input[offset + i] ^ block[i]);
                offset += take;
            }
            CryptoEngine.Wipe(block);
        }

        private static void ChaCha20Block(byte[] key, uint counter, byte[] nonce, byte[] output)
        {
            uint[] s = new uint[16];
            uint[] x = new uint[16];
            s[0] = 0x61707865u;
            s[1] = 0x3320646Eu;
            s[2] = 0x79622D32u;
            s[3] = 0x6B206574u;
            for (int i = 0; i < 8; i++) s[4 + i] = ReadU32(key, i * 4);
            s[12] = counter;
            for (int i = 0; i < 3; i++) s[13 + i] = ReadU32(nonce, i * 4);

            Buffer.BlockCopy(s, 0, x, 0, 64);
            for (int r = 0; r < 10; r++)
            {
                QuarterRound(x, 0, 4, 8, 12);
                QuarterRound(x, 1, 5, 9, 13);
                QuarterRound(x, 2, 6, 10, 14);
                QuarterRound(x, 3, 7, 11, 15);
                QuarterRound(x, 0, 5, 10, 15);
                QuarterRound(x, 1, 6, 11, 12);
                QuarterRound(x, 2, 7, 8, 13);
                QuarterRound(x, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++)
                WriteU32(output, i * 4, x[i] + s[i]);
        }

        private static void QuarterRound(uint[] x, int a, int b, int c, int d)
        {
            x[a] += x[b]; x[d] = RotL(x[d] ^ x[a], 16);
            x[c] += x[d]; x[b] = RotL(x[b] ^ x[c], 12);
            x[a] += x[b]; x[d] = RotL(x[d] ^ x[a], 8);
            x[c] += x[d]; x[b] = RotL(x[b] ^ x[c], 7);
        }

        private static uint RotL(uint v, int n) => (v << n) | (v >> (32 - n));

        private static uint ReadU32(byte[] b, int o) =>
            (uint)b[o] | ((uint)b[o + 1] << 8) | ((uint)b[o + 2] << 16) | ((uint)b[o + 3] << 24);

        private static void WriteU32(byte[] b, int o, uint v)
        {
            b[o] = (byte)v;
            b[o + 1] = (byte)(v >> 8);
            b[o + 2] = (byte)(v >> 16);
            b[o + 3] = (byte)(v >> 24);
        }

        private static byte[] ComputeAeadTag(byte[] polyKey, byte[] aad, byte[] cipher)
        {
            int aadPad = (16 - (aad.Length % 16)) % 16;
            int cipPad = (16 - (cipher.Length % 16)) % 16;
            byte[] macData = new byte[aad.Length + aadPad + cipher.Length + cipPad + 16];
            int pos = 0;
            Buffer.BlockCopy(aad, 0, macData, pos, aad.Length); pos += aad.Length + aadPad;
            Buffer.BlockCopy(cipher, 0, macData, pos, cipher.Length); pos += cipher.Length + cipPad;
            WriteU64(macData, pos, (ulong)aad.Length); pos += 8;
            WriteU64(macData, pos, (ulong)cipher.Length);
            return Poly1305Mac(polyKey, macData);
        }

        private static void WriteU64(byte[] b, int o, ulong v)
        {
            for (int i = 0; i < 8; i++) b[o + i] = (byte)(v >> (i * 8));
        }

        private static byte[] Poly1305Mac(byte[] key, byte[] msg)
        {
            uint r0 = ReadU32(key, 0) & 0x3FFFFFFu;
            uint r1 = (ReadU32(key, 3) >> 2) & 0x3FFFF03u;
            uint r2 = (ReadU32(key, 6) >> 4) & 0x3FFC0FFu;
            uint r3 = (ReadU32(key, 9) >> 6) & 0x3F03FFFu;
            uint r4 = (ReadU32(key, 12) >> 8) & 0x00FFFFFu;

            uint s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
            uint h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;

            for (int offset = 0; offset < msg.Length; offset += 16)
            {
                int blockLen = Math.Min(16, msg.Length - offset);
                byte[] buf = new byte[17];
                Buffer.BlockCopy(msg, offset, buf, 0, blockLen);
                buf[blockLen] = 1;

                uint t0 = ReadU32(buf, 0);
                uint t1 = ReadU32(buf, 4);
                uint t2 = ReadU32(buf, 8);
                uint t3 = ReadU32(buf, 12);

                h0 += t0 & 0x3FFFFFFu;
                h1 += ((t0 >> 26) | (t1 << 6)) & 0x3FFFFFFu;
                h2 += ((t1 >> 20) | (t2 << 12)) & 0x3FFFFFFu;
                h3 += ((t2 >> 14) | (t3 << 18)) & 0x3FFFFFFu;
                h4 += (t3 >> 8) | ((uint)buf[16] << 24);

                ulong d0 = (ulong)h0 * r0 + (ulong)h1 * s4 + (ulong)h2 * s3 + (ulong)h3 * s2 + (ulong)h4 * s1;
                ulong d1 = (ulong)h0 * r1 + (ulong)h1 * r0 + (ulong)h2 * s4 + (ulong)h3 * s3 + (ulong)h4 * s2;
                ulong d2 = (ulong)h0 * r2 + (ulong)h1 * r1 + (ulong)h2 * r0 + (ulong)h3 * s4 + (ulong)h4 * s3;
                ulong d3 = (ulong)h0 * r3 + (ulong)h1 * r2 + (ulong)h2 * r1 + (ulong)h3 * r0 + (ulong)h4 * s4;
                ulong d4 = (ulong)h0 * r4 + (ulong)h1 * r3 + (ulong)h2 * r2 + (ulong)h3 * r1 + (ulong)h4 * r0;

                ulong c = d0 >> 26; h0 = (uint)d0 & 0x3FFFFFFu;
                d1 += c; c = d1 >> 26; h1 = (uint)d1 & 0x3FFFFFFu;
                d2 += c; c = d2 >> 26; h2 = (uint)d2 & 0x3FFFFFFu;
                d3 += c; c = d3 >> 26; h3 = (uint)d3 & 0x3FFFFFFu;
                d4 += c; c = d4 >> 26; h4 = (uint)d4 & 0x3FFFFFFu;
                h0 += (uint)c * 5; c = h0 >> 26; h0 &= 0x3FFFFFFu;
                h1 += (uint)c;
            }

            uint c2 = h1 >> 26; h1 &= 0x3FFFFFFu;
            h2 += c2; c2 = h2 >> 26; h2 &= 0x3FFFFFFu;
            h3 += c2; c2 = h3 >> 26; h3 &= 0x3FFFFFFu;
            h4 += c2; c2 = h4 >> 26; h4 &= 0x3FFFFFFu;
            h0 += c2 * 5; c2 = h0 >> 26; h0 &= 0x3FFFFFFu;
            h1 += c2;

            uint g0 = h0 + 5; c2 = g0 >> 26; g0 &= 0x3FFFFFFu;
            uint g1 = h1 + c2; c2 = g1 >> 26; g1 &= 0x3FFFFFFu;
            uint g2 = h2 + c2; c2 = g2 >> 26; g2 &= 0x3FFFFFFu;
            uint g3 = h3 + c2; c2 = g3 >> 26; g3 &= 0x3FFFFFFu;
            uint g4 = h4 + c2 - (1u << 26);

            uint mask = (g4 >> 31) - 1;
            g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
            uint nmask = ~mask;
            h0 = (h0 & nmask) | g0;
            h1 = (h1 & nmask) | g1;
            h2 = (h2 & nmask) | g2;
            h3 = (h3 & nmask) | g3;
            h4 = (h4 & nmask) | g4;

            ulong f0 = (ulong)(h0 | (h1 << 26)) + ReadU32(key, 16);
            ulong f1 = (ulong)((h1 >> 6) | (h2 << 20)) + ReadU32(key, 20) + (f0 >> 32);
            ulong f2 = (ulong)((h2 >> 12) | (h3 << 14)) + ReadU32(key, 24) + (f1 >> 32);
            ulong f3 = (ulong)((h3 >> 18) | (h4 << 8)) + ReadU32(key, 28) + (f2 >> 32);

            byte[] tag = new byte[16];
            WriteU32(tag, 0, (uint)f0);
            WriteU32(tag, 4, (uint)f1);
            WriteU32(tag, 8, (uint)f2);
            WriteU32(tag, 12, (uint)f3);
            return tag;
        }
    }

    public sealed class SecureRng : Random
    {
        public override int Next() => Next(0, int.MaxValue);
        public override int Next(int maxValue) => maxValue <= 0 ? 0 : Next(0, maxValue);
        public override int Next(int minValue, int maxValue)
        {
            if (minValue >= maxValue) return minValue;
            byte[] b = new byte[4];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(b);
            uint v = BitConverter.ToUInt32(b, 0);
            return (int)(minValue + (v % (uint)(maxValue - minValue)));
        }
        public override void NextBytes(byte[] buffer)
        {
            if (buffer == null || buffer.Length == 0) return;
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(buffer);
        }
        protected override double Sample() => Next() / (double)int.MaxValue;
    }
}
