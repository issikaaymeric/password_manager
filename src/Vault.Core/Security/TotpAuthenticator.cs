using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;

namespace Vault.Core.Security;

public static class TotpAuthenticator
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const int TimeStepSeconds = 30;
    private const int CodeModulus = 1_000_000;

    public static string CreateSecret()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(20);
        try
        {
            return EncodeBase32(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static string GenerateCode(string base32Secret, DateTimeOffset time)
    {
        byte[] key = DecodeBase32(base32Secret);
        byte[] counter = new byte[sizeof(long)];
        byte[]? hash = null;
        try
        {
            BinaryPrimitives.WriteInt64BigEndian(counter, time.ToUnixTimeSeconds() / TimeStepSeconds);
            hash = HMACSHA1.HashData(key, counter);
            int offset = hash[^1] & 0x0f;
            int binaryCode =
                ((hash[offset] & 0x7f) << 24) |
                ((hash[offset + 1] & 0xff) << 16) |
                ((hash[offset + 2] & 0xff) << 8) |
                (hash[offset + 3] & 0xff);
            return (binaryCode % CodeModulus).ToString("D6", CultureInfo.InvariantCulture);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(counter);
            if (hash is not null)
                CryptographicOperations.ZeroMemory(hash);
        }
    }

    public static bool VerifyCode(string base32Secret, string? code, DateTimeOffset time)
    {
        if (code is null || code.Length != 6 || code.Any(character => character is < '0' or > '9'))
            return false;

        byte[] supplied = System.Text.Encoding.ASCII.GetBytes(code);
        try
        {
            for (int offset = -1; offset <= 1; offset++)
            {
                byte[] expected = System.Text.Encoding.ASCII.GetBytes(
                    GenerateCode(base32Secret, time.AddSeconds(offset * TimeStepSeconds)));
                try
                {
                    if (CryptographicOperations.FixedTimeEquals(expected, supplied))
                        return true;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(expected);
                }
            }

            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(supplied);
        }
    }

    public static string EncodeBase32(ReadOnlySpan<byte> bytes)
    {
        var output = new System.Text.StringBuilder((bytes.Length * 8 + 4) / 5);
        int buffer = 0;
        int bitsInBuffer = 0;

        foreach (byte value in bytes)
        {
            buffer = (buffer << 8) | value;
            bitsInBuffer += 8;
            while (bitsInBuffer >= 5)
            {
                bitsInBuffer -= 5;
                output.Append(Base32Alphabet[(buffer >> bitsInBuffer) & 0x1f]);
            }
            buffer &= (1 << bitsInBuffer) - 1;
        }

        if (bitsInBuffer > 0)
            output.Append(Base32Alphabet[(buffer << (5 - bitsInBuffer)) & 0x1f]);

        return output.ToString();
    }

    private static byte[] DecodeBase32(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);

        string normalized = value.Trim().TrimEnd('=').ToUpperInvariant();
        byte[] output = new byte[normalized.Length * 5 / 8];
        if (output.Length < 16)
            throw new FormatException("The TOTP secret is too short.");
        int buffer = 0;
        int bitsInBuffer = 0;
        int outputIndex = 0;

        foreach (char character in normalized)
        {
            int digit = Base32Alphabet.IndexOf(character);
            if (digit < 0)
                throw new FormatException("The TOTP secret is not valid Base32.");

            buffer = (buffer << 5) | digit;
            bitsInBuffer += 5;
            if (bitsInBuffer >= 8)
            {
                bitsInBuffer -= 8;
                output[outputIndex++] = (byte)(buffer >> bitsInBuffer);
            }
            buffer &= (1 << bitsInBuffer) - 1;
        }

        if (outputIndex != output.Length)
            throw new FormatException("The TOTP secret has an invalid Base32 length.");

        return output;
    }
}
