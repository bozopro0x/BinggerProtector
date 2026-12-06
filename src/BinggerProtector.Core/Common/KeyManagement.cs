using System;
using System.Text;
using dnlib.DotNet;
using BinggerProtector.Core.Common;

namespace BinggerProtector.Core.KeyManagement
{
    public sealed class KeyEnvelopeContext
    {
        public byte[] MasterSecret { get; }

        public KeyEnvelopeContext(byte[] masterSecret)
        {
            MasterSecret = masterSecret ?? CryptoEngine.RandomBytes(32);
        }

        public byte[] DeriveBuildDomainKey(string domain, byte[] asmDigest = null, int length = 32)
        {
            byte[] salt = CryptoEngine.Sha256(Encoding.UTF8.GetBytes("BP26:BUILD:BOZO:" + (domain ?? string.Empty)));
            byte[] ikm = asmDigest != null && asmDigest.Length > 0 ? asmDigest : MasterSecret;
            return HkdfSha256.Derive(ikm, salt, "BP26:DOMAIN-KEY", length);
        }
    }

    public static class KeyManagementPass
    {
        public static bool TryGetExternalKeyContext(ModuleDef module, out KeyEnvelopeContext context)
        {
            context = null;
            return false;
        }

        public static void EnsureBootstrapFirstInModuleCctor(ModuleDef module)
        {
        }
    }
}
