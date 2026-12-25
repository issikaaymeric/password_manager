using System.Security.Cryptography;
using System.Text;

namespace Vault.Core.Security;

public static class RecoveryCodeService
{
    public const int DefaultCodeCount = 10;
    private const int CodeBytes = 8;

    public static string[] CreateCodes()
    {
        var codes = new string[DefaultCodeCount];
        for (int index = 0; index < codes.Length; index++)
        {
            byte[] bytes = RandomNumberGenerator.GetBytes(CodeBytes);
            try
            {
                string hex = Convert.ToHexString(bytes);
                codes[index] = string.Join("-", Enumerable.Range(0, 4).Select(i => hex.Substring(i * 4, 4)));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        return codes;
    }

    public static string Hash(string code)
    {
        string normalized = Normalize(code);
        if (normalized.Length != CodeBytes * 2 || normalized.Any(character => !Uri.IsHexDigit(character)))
            throw new ArgumentException("Recovery code is invalid.", nameof(code));

        byte[] bytes = Encoding.ASCII.GetBytes(normalized);
        byte[] hash = SHA256.HashData(bytes);
        try
        {
            return Convert.ToHexString(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    public static bool TryConsume(string code, IReadOnlyList<string> hashes, out string[] remainingHashes)
    {
        ArgumentNullException.ThrowIfNull(hashes);
        remainingHashes = hashes.ToArray();

        string normalized = Normalize(code);
        if (normalized.Length != CodeBytes * 2 || normalized.Any(character => !Uri.IsHexDigit(character)))
            return false;

        byte[] bytes = Encoding.ASCII.GetBytes(normalized);
        byte[] suppliedHash = SHA256.HashData(bytes);
        CryptographicOperations.ZeroMemory(bytes);
        try
        {
            for (int index = 0; index < hashes.Count; index++)
            {
                byte[] storedHash = Convert.FromHexString(hashes[index]);
                try
                {
                    if (!CryptographicOperations.FixedTimeEquals(storedHash, suppliedHash))
                        continue;

                    remainingHashes = hashes.Where((_, itemIndex) => itemIndex != index).ToArray();
                    return true;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(storedHash);
                }
            }

            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(suppliedHash);
        }
    }

    private static string Normalize(string? code) =>
        (code ?? string.Empty)
            .Replace("-", string.Empty, StringComparison.Ordinal)
            .Replace(" ", string.Empty, StringComparison.Ordinal)
            .Trim()
            .ToUpperInvariant();
}
