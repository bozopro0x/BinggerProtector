using System;
using System.Collections.Generic;
using System.Text;
using dnlib.DotNet;

namespace BinggerProtector.Core.Common
{
    public enum RenameScheme
    {
        Alphanumeric,
        Invisible,
        Stealth,
        CustomPrefix
    }

    public static class NamePool
    {
        private static readonly HashSet<string> StealthNames = new HashSet<string>(StringComparer.Ordinal);
        private static readonly string[] StealthPrefixes = { "<>c__DisplayClass", "<>f__AnonymousType", "__StaticArrayInitTypeSize=", "<Module>__" };
        private static readonly char[] AsciiAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_".ToCharArray();

        public static string StealthTypeName(Random rng)
        {
            string prefix = StealthPrefixes[rng.Next(StealthPrefixes.Length)];
            string name = prefix + rng.Next(10000, 999999).ToString("X");
            StealthNames.Add(name);
            return name;
        }

        public static bool IsStealthType(TypeDef type)
        {
            if (type == null) return false;
            string n = type.Name?.String ?? string.Empty;
            if (StealthNames.Contains(n)) return true;
            for (int i = 0; i < StealthPrefixes.Length; i++)
            {
                if (n.StartsWith(StealthPrefixes[i], StringComparison.Ordinal))
                    return true;
            }
            return false;
        }

        public static string RandomAscii(Random rng, int length)
        {
            var sb = new StringBuilder(length);
            sb.Append(AsciiAlphabet[rng.Next(52)]);
            for (int i = 1; i < length; i++)
                sb.Append(AsciiAlphabet[rng.Next(AsciiAlphabet.Length)]);
            return sb.ToString();
        }

        public static string MetadataName(int seed)
        {
            uint v = (uint)seed ^ 0x9E3779B9u;
            return "__bp_" + v.ToString("x8");
        }

        public static string UnicodeName(Random rng, int length = 8)
        {
            char[] invis = { '\u200B', '\u200C', '\u200D', '\u2060', '\uFEFF' };
            var sb = new StringBuilder(length);
            for (int i = 0; i < length; i++)
                sb.Append(invis[rng.Next(invis.Length)]);
            return sb.ToString();
        }
    }
}
