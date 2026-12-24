using System.Security.Cryptography;

namespace Vault.Core.Security;

public sealed record PasswordPolicy(
    int Length = 20,
    bool IncludeUppercase = true,
    bool IncludeLowercase = true,
    bool IncludeDigits = true,
    bool IncludeSymbols = true
);

public sealed class PasswordGenerator
{
    private const string Upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string Lower = "abcdefghijkmnopqrstuvwxyz";
    private const string Digits = "23456789";
    private const string Symbols = "!@#$%^&*()-_=+[]{};:,.?";

    public string Generate(PasswordPolicy policy)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(policy.Length, 4);

        var pools = new List<string>(4);
        if (policy.IncludeUppercase) pools.Add(Upper);
        if (policy.IncludeLowercase) pools.Add(Lower);
        if (policy.IncludeDigits) pools.Add(Digits);
        if (policy.IncludeSymbols) pools.Add(Symbols);

        if (pools.Count == 0)
            throw new ArgumentException("At least one character set must be enabled.", nameof(policy));

        var chars = new char[policy.Length];
        int index = 0;

        // Guarantee one character per enabled pool
        foreach (string pool in pools)
        {
            chars[index++] = pool[RandomNumberGenerator.GetInt32(pool.Length)];
        }

        string combined = string.Concat(pools);
        for (; index < chars.Length; index++)
        {
            chars[index] = combined[RandomNumberGenerator.GetInt32(combined.Length)];
        }

        // Fisher-Yates shuffle using CSPRNG
        for (int i = chars.Length - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        return new string(chars);
    }
}