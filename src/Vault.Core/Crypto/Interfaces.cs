using Vault.Core.Models;

namespace Vault.Core.Crypto;

public interface IKeyDerivationFunction
{
    string AlgorithmName { get; }
    byte[] DeriveKey(string secret, ReadOnlySpan<byte> salt, KdfParams parameters, int outputLength = 32);
}

public interface ISecretCipher
{
    EncryptedPayload Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad);
    byte[] Decrypt(ReadOnlySpan<byte> key, EncryptedPayload payload, ReadOnlySpan<byte> aad);
}