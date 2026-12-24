using System.Security.Cryptography;
using Vault.Core.Models;

namespace Vault.Core.Crypto;

public sealed class AesGcmSecretCipher : ISecretCipher
{
    private const int NonceSize = 12; // 96-bit GCM nonce
    private const int TagSize = 16;   // 128-bit GCM tag

    public EncryptedPayload Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagSize];

        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);

        return new EncryptedPayload(ciphertext, nonce, tag);
    }

    public byte[] Decrypt(ReadOnlySpan<byte> key, EncryptedPayload payload, ReadOnlySpan<byte> aad)
    {
        byte[] plaintext = new byte[payload.Ciphertext.Length];

        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(payload.Nonce, payload.Ciphertext, payload.Tag, plaintext, aad);

        return plaintext;
    }
};