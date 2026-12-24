using System.Security.Cryptography;
using Vault.Core.Models;

namespace Vault.Core.Crypto;

public sealed class Pbkdf2Kdf : IKeyDerivationFunction
{
    public string AlgorithmName => "PBKDF2-SHA512";

    public byte[] DeriveKey(string secret, ReadOnlySpan<byte> salt, KdfParams parameters, int outputLength = 32)
    {
        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be greater than zero.");
        }

        var hashAlg = parameters.HashAlgorithmId switch
        {
            256 => HashAlgorithmName.SHA256,
            _ => HashAlgorithmName.SHA512
        };

        return Rfc2898DeriveBytes.Pbkdf2(
            password: secret,
            salt: salt,
            iterations: parameters.Iterations,
            hashAlgorithm: hashAlg,
            outputLength: outputLength);
    }
}