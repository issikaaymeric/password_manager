using System.Security.Cryptography;
using System.Text;
using Vault.Core.Crypto;
using Vault.Core.Data;
using Vault.Core.Models;

namespace Vault.Core.Security;

public sealed class VaultUnlockService
{
    private static readonly byte[] VaultKeyAad = Encoding.UTF8.GetBytes("vault_meta:v1");
    private const int SaltSize = 32;
    private const int VaultKeySize = 32; // AES-256

    private readonly IVaultMetadataRepository _metadataRepository;
    private readonly IKeyDerivationFunction _kdf;
    private readonly ISecretCipher _cipher;

    public VaultUnlockService(
        IVaultMetadataRepository metadataRepository,
        IKeyDerivationFunction kdf,
        ISecretCipher cipher)
    {
        _metadataRepository = metadataRepository;
        _kdf = kdf;
        _cipher = cipher;
    }

    public async Task CreateVaultAsync(
        string masterPassword,
        KdfParams? kdfParams = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(masterPassword);

        var existing = await _metadataRepository.GetMetadataAsync(ct);
        if (existing is not null)
            throw new InvalidOperationException("Vault metadata already exists.");

        var effectiveParams = kdfParams ?? new KdfParams(Iterations: 600_000, HashAlgorithmId: 512);
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] vaultKey = RandomNumberGenerator.GetBytes(VaultKeySize);
        byte[] kek = _kdf.DeriveKey(masterPassword, salt, effectiveParams, VaultKeySize);

        try
        {
            EncryptedPayload wrappedVaultKey = _cipher.Encrypt(kek, vaultKey, VaultKeyAad);
            var metadata = new VaultMetadata(
                KdfAlgorithm: _kdf.AlgorithmName,
                Salt: salt,
                KdfParamsJson: effectiveParams,
                WrappedVaultKey: wrappedVaultKey);

            await _metadataRepository.UpsertMetadataAsync(metadata, ct);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(vaultKey);
        }
    }

    public async Task<VaultSession> UnlockAsync(string masterPassword, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(masterPassword);

        var metadata = await _metadataRepository.GetMetadataAsync(ct)
            ?? throw new InvalidOperationException("Vault has not been initialized.");

        byte[] kek = _kdf.DeriveKey(masterPassword, metadata.Salt, metadata.KdfParamsJson, VaultKeySize);
        try
        {
            byte[] vaultKey = _cipher.Decrypt(kek, metadata.WrappedVaultKey, VaultKeyAad);
            return new VaultSession(vaultKey, _cipher);
        }
        catch (CryptographicException ex)
        {
            throw new InvalidCredentialsException("Master password is incorrect or vault metadata was tampered with.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    public async Task RotateMasterPasswordAsync(
        VaultSession activeSession,
        string newMasterPassword,
        KdfParams? newKdfParams = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(activeSession);
        ArgumentException.ThrowIfNullOrEmpty(newMasterPassword);

        var effectiveParams = newKdfParams ?? new KdfParams(Iterations: 600_000, HashAlgorithmId: 512);
        byte[] newSalt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] newKek = _kdf.DeriveKey(newMasterPassword, newSalt, effectiveParams, VaultKeySize);
        byte[] vaultKeyCopy = activeSession.CloneKeyCopy();

        try
        {
            EncryptedPayload rewrappedKey = _cipher.Encrypt(newKek, vaultKeyCopy, VaultKeyAad);
            var updatedMeta = new VaultMetadata(
                KdfAlgorithm: _kdf.AlgorithmName,
                Salt: newSalt,
                KdfParamsJson: effectiveParams,
                WrappedVaultKey: rewrappedKey);

            await _metadataRepository.UpsertMetadataAsync(updatedMeta, ct);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(newKek);
            CryptographicOperations.ZeroMemory(vaultKeyCopy);
        }
    }
}