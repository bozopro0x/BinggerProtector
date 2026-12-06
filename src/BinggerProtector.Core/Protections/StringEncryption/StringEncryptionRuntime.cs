using System;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using BinggerProtector.Core.Common;

namespace BinggerProtector.Core.Protections.StringEncryption
{

    public static class StringEncryptionRuntime
    {
        private const uint VaultMagicV3 = 0x36425031u;
        private const int HeaderPlainSize = 56;
        private const int FlagUseCache = 1;
        private const int FlagInternStrings = 2;

        private static byte[] _vault;
        private static byte[] _sessionPad;
        private static byte[] _maskedRecKey;
        private static byte[] _maskedAuthKey;
        private static byte[] _noncePrefix;
        private static int[] _cacheIds;
        private static string[] _cacheVals;
        private static readonly object CacheLock = new object();
        private static readonly object KeyPadLock = new object();
        private static int _lastScrubTick;
        private static int _stringCount;
        private static int _seed;
        private static int _flags;

        private const uint WMask = 0x5A3C7E91u;

        private static void AppendWord(StringBuilder sb, uint v)
        {
            for (int s = 0; s < 32; s += 8)
            {
                byte b = (byte)(v >> s);
                if (b == 0)
                    return;
                sb.Append((char)b);
            }
        }

        private static string DecW(
            uint w0,
            uint w1 = WMask,
            uint w2 = WMask,
            uint w3 = WMask,
            uint w4 = WMask,
            uint w5 = WMask,
            uint w6 = WMask)
        {
            var sb = new StringBuilder(28);
            AppendWord(sb, w0 ^ WMask);
            AppendWord(sb, w1 ^ WMask);
            AppendWord(sb, w2 ^ WMask);
            AppendWord(sb, w3 ^ WMask);
            AppendWord(sb, w4 ^ WMask);
            AppendWord(sb, w5 ^ WMask);
            AppendWord(sb, w6 ^ WMask);
            return sb.ToString();
        }

        private static void FailClosed(string reason)
        {
            string envKey = DecW(
                ((uint)'B' | ((uint)'P' << 8) | ((uint)'2' << 16) | ((uint)'6' << 24)) ^ WMask,
                ((uint)'_' | ((uint)'V' << 8) | ((uint)'M' << 16) | ((uint)'_' << 24)) ^ WMask,
                ((uint)'T' | ((uint)'H' << 8) | ((uint)'R' << 16) | ((uint)'O' << 24)) ^ WMask,
                ((uint)'W') ^ WMask);
            if (Environment.GetEnvironmentVariable(envKey) == DecW(((uint)'1') ^ WMask))
                throw new InvalidOperationException(reason);
            GuardTrap.Trip(reason);
            throw new InvalidOperationException(reason);
        }

        private static int ComputeCacheCapacity(int flags)
        {
            int requested = (flags >> 8) & 0xFF;
            if (requested <= 0) requested = 32;
            int cap = 1;
            while (cap < requested && cap < 256)
                cap <<= 1;
            return cap;
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static void ClearCache()
        {
            Volatile.Write(ref _lastScrubTick, Environment.TickCount);
            lock (CacheLock)
            {
                if (_cacheIds != null)
                {
                    for (int i = 0; i < _cacheIds.Length; i++)
                        _cacheIds[i] = -1;
                }
                if (_cacheVals != null)
                {
                    for (int i = 0; i < _cacheVals.Length; i++)
                    {
                        if (_cacheVals[i] != null)
                            CryptoEngine.SecureZeroString(ref _cacheVals[i]);
                    }
                    Array.Clear(_cacheVals, 0, _cacheVals.Length);
                }
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static void Initialize(
            byte[] encryptedVault,
            byte[] maskedSecret,
            byte[] keyMask,
            int seed,
            int stringCount,
            int flags)
        {
            int minEnvelope = AeadCipher.NonceSize + HeaderPlainSize + AeadCipher.TagSize;
            const uint S0 = ((uint)'s' | ((uint)'t' << 8) | ((uint)'r' << 16) | ((uint)'i' << 24)) ^ WMask;
            const uint S1 = ((uint)'n' | ((uint)'g' << 8) | ((uint)'s' << 16) | ((uint)':' << 24)) ^ WMask;
            if (encryptedVault == null || maskedSecret == null || keyMask == null)
                FailClosed(DecW(S0, S1,
                    ((uint)'i' | ((uint)'n' << 8) | ((uint)'i' << 16) | ((uint)'t' << 24)) ^ WMask,
                    ((uint)'-' | ((uint)'n' << 8) | ((uint)'u' << 16) | ((uint)'l' << 24)) ^ WMask,
                    ((uint)'l') ^ WMask));
            if (maskedSecret.Length != keyMask.Length || maskedSecret.Length == 0)
                FailClosed(DecW(S0, S1,
                    ((uint)'i' | ((uint)'n' << 8) | ((uint)'i' << 16) | ((uint)'t' << 24)) ^ WMask,
                    ((uint)'-' | ((uint)'k' << 8) | ((uint)'e' << 16) | ((uint)'y' << 24)) ^ WMask,
                    ((uint)'m' | ((uint)'a' << 8) | ((uint)'s' << 16) | ((uint)'k' << 24)) ^ WMask));
            if (stringCount < 0 || encryptedVault.Length < minEnvelope)
                FailClosed(DecW(S0, S1,
                    ((uint)'i' | ((uint)'n' << 8) | ((uint)'i' << 16) | ((uint)'t' << 24)) ^ WMask,
                    ((uint)'-' | ((uint)'b' << 8) | ((uint)'o' << 16) | ((uint)'u' << 24)) ^ WMask,
                    ((uint)'n' | ((uint)'d' << 8) | ((uint)'s' << 16)) ^ WMask));

            byte[] masterSecret = null;
            byte[] asmDigest = null;
            byte[] envKey = null;
            byte[] recKey = null;
            byte[] authKey = null;
            byte[] outerNonce = null;
            byte[] sealedHeader = null;
            byte[] headerPlain = null;
            byte[] headerAad = null;
            byte[] recordStream = null;
            byte[] streamDigest = null;
            bool initialized = false;

            try
            {
                _seed = seed;
                _stringCount = stringCount;
                _flags = flags;

                string asmName = typeof(StringEncryptionRuntime).Assembly.GetName().Name ?? string.Empty;
                byte[] nameBytes = Encoding.UTF8.GetBytes(asmName + ":" + seed.ToString("X8"));
                using (var sha = SHA256.Create())
                {
                    asmDigest = sha.ComputeHash(nameBytes);
                }

                if ((flags & 4) != 0)
                {
                    masterSecret = CryptoEngine.DeriveExternalDomainKey(
                        DecW(
                            ((uint)'B' | ((uint)'P' << 8) | ((uint)'2' << 16) | ((uint)'6' << 24)) ^ WMask,
                            ((uint)'.' | ((uint)'S' << 8) | ((uint)'t' << 16) | ((uint)'r' << 24)) ^ WMask,
                            ((uint)'M' | ((uint)'a' << 8) | ((uint)'s' << 16) | ((uint)'t' << 24)) ^ WMask,
                            ((uint)'e' | ((uint)'r' << 8) | ((uint)'.' << 16) | ((uint)'v' << 24)) ^ WMask,
                            ((uint)'1' | ((uint)':' << 8)) ^ WMask) + seed.ToString("X8"),
                        asmDigest,
                        32);
                    if (masterSecret == null || masterSecret.Length != 32)
                        FailClosed(DecW(S0, S1,
                            ((uint)'e' | ((uint)'x' << 8) | ((uint)'t' << 16) | ((uint)'k' << 24)) ^ WMask,
                            ((uint)'e' | ((uint)'y' << 8) | ((uint)'-' << 16) | ((uint)'m' << 24)) ^ WMask,
                            ((uint)'i' | ((uint)'s' << 8) | ((uint)'s' << 16) | ((uint)'i' << 24)) ^ WMask,
                            ((uint)'n' | ((uint)'g' << 8)) ^ WMask));
                }
                else
                {
                    masterSecret = new byte[maskedSecret.Length];
                    for (int i = 0; i < masterSecret.Length; i++)
                    {
                        byte s = (byte)(seed >> ((i & 3) * 8));
                        masterSecret[i] = (byte)(maskedSecret[i] ^ keyMask[i] ^ asmDigest[i % asmDigest.Length] ^ s);
                    }
                }

                outerNonce = new byte[AeadCipher.NonceSize];
                Buffer.BlockCopy(encryptedVault, 0, outerNonce, 0, outerNonce.Length);

                int sealedHeaderLen = HeaderPlainSize + AeadCipher.TagSize;
                sealedHeader = new byte[sealedHeaderLen];
                Buffer.BlockCopy(encryptedVault, outerNonce.Length, sealedHeader, 0, sealedHeaderLen);

                int recordStreamOffset = outerNonce.Length + sealedHeaderLen;
                int recordStreamLen = encryptedVault.Length - recordStreamOffset;
                recordStream = new byte[recordStreamLen];
                if (recordStreamLen > 0)
                    Buffer.BlockCopy(encryptedVault, recordStreamOffset, recordStream, 0, recordStreamLen);

                string seedHex = seed.ToString("X8");
                const uint U0 = ((uint)'B' | ((uint)'P' << 8) | ((uint)'2' << 16) | ((uint)'6' << 24)) ^ WMask;
                const uint U1 = ((uint)'.' | ((uint)'S' << 8) | ((uint)'t' << 16) | ((uint)'r' << 24)) ^ WMask;
                envKey = HkdfSha256.Derive(
                    masterSecret,
                    outerNonce,
                    DecW(U0, U1,
                        ((uint)'E' | ((uint)'n' << 8) | ((uint)'v' << 16) | ((uint)'.' << 24)) ^ WMask,
                        ((uint)'v' | ((uint)'1' << 8) | ((uint)':' << 16)) ^ WMask) + seedHex,
                    AeadCipher.KeySize);
                recKey = HkdfSha256.Derive(
                    masterSecret,
                    outerNonce,
                    DecW(U0, U1,
                        ((uint)'R' | ((uint)'e' << 8) | ((uint)'c' << 16) | ((uint)'.' << 24)) ^ WMask,
                        ((uint)'v' | ((uint)'1' << 8) | ((uint)':' << 16)) ^ WMask) + seedHex,
                    AeadCipher.KeySize);
                authKey = HkdfSha256.Derive(
                    masterSecret,
                    outerNonce,
                    DecW(U0, U1,
                        ((uint)'A' | ((uint)'u' << 8) | ((uint)'t' << 16) | ((uint)'h' << 24)) ^ WMask,
                        ((uint)'.' | ((uint)'v' << 8) | ((uint)'1' << 16) | ((uint)':' << 24)) ^ WMask) + seedHex,
                    AeadCipher.KeySize);

                headerAad = new byte[8];
                WriteInt32LE(headerAad, 0, seed ^ stringCount ^ BitConverter.ToInt32(asmDigest, 0));
                WriteInt32LE(headerAad, 4, recordStreamLen);

                headerPlain = new byte[HeaderPlainSize];
                if (!AeadCipher.Open(envKey, outerNonce, headerAad, sealedHeader, headerPlain))
                    FailClosed(DecW(S0, S1,
                        ((uint)'a' | ((uint)'e' << 8) | ((uint)'a' << 16) | ((uint)'d' << 24)) ^ WMask,
                        ((uint)'-' | ((uint)'t' << 8) | ((uint)'a' << 16) | ((uint)'g' << 24)) ^ WMask));

                uint magic = unchecked((uint)ReadInt32LE(headerPlain, 0));
                int headerCount = ReadInt32LE(headerPlain, 4);
                if (magic != VaultMagicV3 || headerCount != stringCount)
                    FailClosed(DecW(S0, S1,
                        ((uint)'h' | ((uint)'e' << 8) | ((uint)'a' << 16) | ((uint)'d' << 24)) ^ WMask,
                        ((uint)'e' | ((uint)'r' << 8)) ^ WMask));

                int authDiff = 0;
                for (int i = 0; i < 8; i++)
                    authDiff |= headerPlain[48 + i] ^ authKey[i];
                if (authDiff != 0)
                    FailClosed(DecW(S0, S1,
                        ((uint)'a' | ((uint)'u' << 8) | ((uint)'t' << 16) | ((uint)'h' << 24)) ^ WMask,
                        ((uint)'-' | ((uint)'c' << 8) | ((uint)'o' << 16) | ((uint)'m' << 24)) ^ WMask,
                        ((uint)'m' | ((uint)'i' << 8) | ((uint)'t' << 16)) ^ WMask));

                using (var sha = SHA256.Create())
                {
                    streamDigest = sha.ComputeHash(recordStream);
                }
                int shaDiff = 0;
                for (int i = 0; i < 32; i++)
                    shaDiff |= headerPlain[16 + i] ^ streamDigest[i];
                if (shaDiff != 0)
                    FailClosed(DecW(S0, S1,
                        ((uint)'s' | ((uint)'t' << 8) | ((uint)'r' << 16) | ((uint)'e' << 24)) ^ WMask,
                        ((uint)'a' | ((uint)'m' << 8) | ((uint)'-' << 16) | ((uint)'s' << 24)) ^ WMask,
                        ((uint)'h' | ((uint)'a' << 8)) ^ WMask));

                var pad = CryptoEngine.RandomBytes(48);
                var maskedRec = new byte[AeadCipher.KeySize];
                for (int i = 0; i < maskedRec.Length; i++)
                    maskedRec[i] = (byte)(recKey[i] ^ pad[i]);

                var maskedAuth = new byte[16];
                for (int i = 0; i < 16; i++)
                    maskedAuth[i] = (byte)(authKey[i] ^ pad[32 + i]);

                var noncePrefix = new byte[8];
                Buffer.BlockCopy(headerPlain, 8, noncePrefix, 0, 8);

                lock (KeyPadLock)
                {
                    CryptoEngine.ProtectMemoryInPlace(pad);
                    CryptoEngine.ProtectMemoryInPlace(maskedRec);
                    CryptoEngine.ProtectMemoryInPlace(maskedAuth);
                    _sessionPad = pad;
                    _maskedRecKey = maskedRec;
                    _maskedAuthKey = maskedAuth;
                }
                _noncePrefix = noncePrefix;
                _vault = recordStream;
                Volatile.Write(ref _lastScrubTick, Environment.TickCount);
                CryptoEngine.RegisterMemoryScrubber(ClearCache);
                if ((flags & FlagUseCache) != 0 && stringCount > 0)
                {
                    int cap = ComputeCacheCapacity(flags);
                    var ids = new int[cap];
                    for (int i = 0; i < cap; i++)
                        ids[i] = -1;
                    lock (CacheLock)
                    {
                        _cacheIds = ids;
                        _cacheVals = new string[cap];
                    }
                }
                else
                {
                    lock (CacheLock)
                    {
                        _cacheIds = null;
                        _cacheVals = null;
                    }
                }
                initialized = true;
            }
            catch (Exception ex) when (!(ex is InvalidOperationException))
            {
                FailClosed(DecW(S0, S1,
                    ((uint)'i' | ((uint)'n' << 8) | ((uint)'i' << 16) | ((uint)'t' << 24)) ^ WMask,
                    ((uint)'-' | ((uint)'f' << 8) | ((uint)'a' << 16) | ((uint)'i' << 24)) ^ WMask,
                    ((uint)'l') ^ WMask));
            }
            finally
            {
                if (!initialized)
                {
                    _vault = null;
                    _sessionPad = null;
                    _maskedRecKey = null;
                    _maskedAuthKey = null;
                    _noncePrefix = null;
                    lock (CacheLock)
                    {
                        _cacheIds = null;
                        _cacheVals = null;
                    }
                }
                if (envKey != null) CryptoEngine.Wipe(envKey);
                if (recKey != null) CryptoEngine.Wipe(recKey);
                if (authKey != null) CryptoEngine.Wipe(authKey);
                if (masterSecret != null) CryptoEngine.Wipe(masterSecret);
                if (asmDigest != null) CryptoEngine.Wipe(asmDigest);
                if (outerNonce != null) CryptoEngine.Wipe(outerNonce);
                if (sealedHeader != null) CryptoEngine.Wipe(sealedHeader);
                if (headerPlain != null) CryptoEngine.Wipe(headerPlain);
                if (headerAad != null) CryptoEngine.Wipe(headerAad);
                if (streamDigest != null) CryptoEngine.Wipe(streamDigest);
                CryptoEngine.Wipe(maskedSecret);
                CryptoEngine.Wipe(keyMask);
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static string Resolve(int encodedOffset, int encodedIndex, int callKey)
        {
            Assembly callingAsm = Assembly.GetCallingAssembly();
            Assembly self = typeof(StringEncryptionRuntime).Assembly;
            const uint R0 = ((uint)'s' | ((uint)'t' << 8) | ((uint)'r' << 16) | ((uint)'i' << 24)) ^ WMask;
            const uint R1 = ((uint)'n' | ((uint)'g' << 8) | ((uint)'s' << 16) | ((uint)':' << 24)) ^ WMask;
            if (callingAsm != null && callingAsm != self &&
                callingAsm != typeof(object).Assembly &&
                callingAsm != typeof(MethodBase).Assembly)
                FailClosed(DecW(R0, R1,
                    ((uint)'c' | ((uint)'a' << 8) | ((uint)'l' << 16) | ((uint)'l' << 24)) ^ WMask,
                    ((uint)'e' | ((uint)'r' << 8)) ^ WMask));

            byte[] v = _vault;
            byte[] pad = _sessionPad;
            byte[] maskedRec = _maskedRecKey;
            byte[] maskedAuth = _maskedAuthKey;
            byte[] noncePrefix = _noncePrefix;
            if (v == null || pad == null || maskedRec == null || maskedAuth == null || noncePrefix == null)
                FailClosed(DecW(R0, R1,
                    ((uint)'n' | ((uint)'o' << 8) | ((uint)'t' << 16) | ((uint)'-' << 24)) ^ WMask,
                    ((uint)'i' | ((uint)'n' << 8) | ((uint)'i' << 16) | ((uint)'t' << 24)) ^ WMask));

            int index = (encodedIndex ^ callKey ^ _seed) & 0x7FFFFFFF;
            if (index < 0 || index >= _stringCount)
                FailClosed(DecW(R0, R1,
                    ((uint)'b' | ((uint)'a' << 8) | ((uint)'d' << 16) | ((uint)'-' << 24)) ^ WMask,
                    ((uint)'i' | ((uint)'n' << 8) | ((uint)'d' << 16) | ((uint)'e' << 24)) ^ WMask,
                    ((uint)'x') ^ WMask));

            int nowTick = Environment.TickCount;
            if (unchecked(nowTick - Volatile.Read(ref _lastScrubTick)) >= 4000)
                ClearCache();

            if (_cacheIds != null)
            {
                lock (CacheLock)
                {
                    int[] ids = _cacheIds;
                    string[] vals = _cacheVals;
                    if (ids != null && vals != null)
                    {
                        int slotIdx = index & (ids.Length - 1);
                        if (ids[slotIdx] == index && vals[slotIdx] != null)
                            return vals[slotIdx];
                    }
                }
            }

            int offset = (encodedOffset ^ (callKey * 16777619) ^ _seed) & 0x7FFFFFFF;
            int minRecord = 4 + AeadCipher.TagSize;
            if (offset < 0 || offset > v.Length - minRecord)
                FailClosed(DecW(R0, R1,
                    ((uint)'b' | ((uint)'a' << 8) | ((uint)'d' << 16) | ((uint)'-' << 24)) ^ WMask,
                    ((uint)'o' | ((uint)'f' << 8) | ((uint)'f' << 16) | ((uint)'s' << 24)) ^ WMask,
                    ((uint)'e' | ((uint)'t' << 8)) ^ WMask));

            int maskedLen = ReadInt32LE(v, offset);
            int byteLength = maskedLen ^ callKey ^ _seed;
            int maxPlain = v.Length - offset - minRecord;
            if (byteLength < 0 || byteLength > maxPlain)
                FailClosed(DecW(R0, R1,
                    ((uint)'b' | ((uint)'a' << 8) | ((uint)'d' << 16) | ((uint)'-' << 24)) ^ WMask,
                    ((uint)'l' | ((uint)'e' << 8) | ((uint)'n' << 16)) ^ WMask));

            int cipherAndTagLen = byteLength + AeadCipher.TagSize;
            byte[] recKey = null;
            byte[] recNonce = null;
            byte[] recAad = null;
            byte[] cipherAndTag = null;
            byte[] utf8 = null;
            string decoded;

            try
            {
                recKey = new byte[AeadCipher.KeySize];
                recAad = new byte[36];
                lock (KeyPadLock)
                {
                    bool uPad = CryptoEngine.UnprotectMemoryInPlace(pad);
                    bool uRec = CryptoEngine.UnprotectMemoryInPlace(maskedRec);
                    bool uAuth = CryptoEngine.UnprotectMemoryInPlace(maskedAuth);
                    try
                    {
                        for (int i = 0; i < recKey.Length; i++)
                            recKey[i] = (byte)(maskedRec[i] ^ pad[i]);
                        for (int i = 0; i < 16; i++)
                            recAad[i] = (byte)(maskedAuth[i] ^ pad[32 + i]);
                    }
                    finally
                    {
                        if (uPad) CryptoEngine.ProtectMemoryInPlace(pad);
                        if (uRec) CryptoEngine.ProtectMemoryInPlace(maskedRec);
                        if (uAuth) CryptoEngine.ProtectMemoryInPlace(maskedAuth);
                    }
                }

                recNonce = new byte[AeadCipher.NonceSize];
                Buffer.BlockCopy(noncePrefix, 0, recNonce, 0, 8);
                WriteInt32LE(recNonce, 8, index);

                WriteInt32LE(recAad, 16, _seed);
                WriteInt32LE(recAad, 20, index);
                WriteInt32LE(recAad, 24, offset);
                WriteInt32LE(recAad, 28, callKey);
                WriteInt32LE(recAad, 32, byteLength);

                cipherAndTag = new byte[cipherAndTagLen];
                Buffer.BlockCopy(v, offset + 4, cipherAndTag, 0, cipherAndTagLen);

                utf8 = new byte[byteLength];
                if (!AeadCipher.Open(recKey, recNonce, recAad, cipherAndTag, utf8))
                    FailClosed(DecW(R0, R1,
                        ((uint)'r' | ((uint)'e' << 8) | ((uint)'c' << 16) | ((uint)'o' << 24)) ^ WMask,
                        ((uint)'r' | ((uint)'d' << 8) | ((uint)'-' << 16) | ((uint)'t' << 24)) ^ WMask,
                        ((uint)'a' | ((uint)'g' << 8)) ^ WMask));

                decoded = byteLength == 0 ? string.Empty : Encoding.UTF8.GetString(utf8, 0, byteLength);
            }
            finally
            {
                if (recKey != null) CryptoEngine.Wipe(recKey);
                if (recNonce != null) CryptoEngine.Wipe(recNonce);
                if (recAad != null) CryptoEngine.Wipe(recAad);
                if (cipherAndTag != null) CryptoEngine.Wipe(cipherAndTag);
                if (utf8 != null) CryptoEngine.Wipe(utf8);
            }

            if ((_flags & FlagInternStrings) != 0)
                decoded = string.Intern(decoded);

            if (_cacheIds != null)
            {
                lock (CacheLock)
                {
                    int[] ids = _cacheIds;
                    string[] vals = _cacheVals;
                    if (ids != null && vals != null)
                    {
                        int slotIdx = index & (ids.Length - 1);
                        ids[slotIdx] = index;
                        vals[slotIdx] = decoded;
                    }
                }
            }

            return decoded;
        }

        private static int ReadInt32LE(byte[] buffer, int offset)
        {
            return buffer[offset]
                   | (buffer[offset + 1] << 8)
                   | (buffer[offset + 2] << 16)
                   | (buffer[offset + 3] << 24);
        }

        private static void WriteInt32LE(byte[] buffer, int offset, int value)
        {
            buffer[offset] = (byte)value;
            buffer[offset + 1] = (byte)(value >> 8);
            buffer[offset + 2] = (byte)(value >> 16);
            buffer[offset + 3] = (byte)(value >> 24);
        }
    }
}
