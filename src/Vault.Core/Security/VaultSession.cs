using System.Security.Cryptography;
using System.Text;
using Vault.Core.Crypto;
using Vault.Core.Models;

namespace Vault.Core.Security;

public sealed class VaultSession : IDisposable
{
    private readonly byte[] _vaultKey;
    private readonly ISecretCipher _cipher;
    private bool _disposed;

    public bool IsUnlocked => !_disposed;
    public DateTimeOffset LastActivityUtc { get; private set; } = DateTimeOffset.UtcNow;

    internal VaultSession(byte[] vaultKey, ISecretCipher cipher)
    {
        _vaultKey = vaultKey;
        _cipher = cipher;
    }

    public void Touch()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        LastActivityUtc = DateTimeOffset.UtcNow;
    }

    public EncryptedPayload EncryptSecret(string plaintext, Guid entryId)
    {
        Touch();
        byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
        try
        {
            return _cipher.Encrypt(_vaultKey, plainBytes, entryId.ToByteArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    public string DecryptSecret(EncryptedPayload payload, Guid entryId)
    {
        Touch();
        byte[] plainBytes = _cipher.Decrypt(_vaultKey, payload, entryId.ToByteArray());
        try
        {
            return Encoding.UTF8.GetString(plainBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        CryptographicOperations.ZeroMemory(_vaultKey);
        _disposed = true;
    }

    internal byte[] CloneKeyCopy()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        Touch();
        var copy = new byte[_vaultKey.Length];
        Buffer.BlockCopy(_vaultKey, 0, copy, 0, _vaultKey.Length);
        return copy;
    }
}