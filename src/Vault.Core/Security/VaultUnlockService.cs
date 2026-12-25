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
    private readonly IMfaSecretStore? _mfaSecretStore;

    public VaultUnlockService(
        IVaultMetadataRepository metadataRepository,
        IKeyDerivationFunction kdf,
        ISecretCipher cipher,
        IMfaSecretStore? mfaSecretStore = null)
    {
        _metadataRepository = metadataRepository;
        _kdf = kdf;
        _cipher = cipher;
        _mfaSecretStore = mfaSecretStore;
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

    public Task<VaultSession> UnlockAsync(string masterPassword, CancellationToken ct = default) =>
        UnlockWithMfaAsync(masterPassword, null, ct);

    public async Task<VaultSession> UnlockWithMfaAsync(
        string masterPassword,
        string? mfaCode,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(masterPassword);

        var metadata = await _metadataRepository.GetMetadataAsync(ct)
            ?? throw new InvalidOperationException("Vault has not been initialized.");

        byte[] kek = _kdf.DeriveKey(masterPassword, metadata.Salt, metadata.KdfParamsJson, VaultKeySize);
        byte[]? vaultKey = null;
        bool sessionCreated = false;
        try
        {
            try
            {
                vaultKey = _cipher.Decrypt(kek, metadata.WrappedVaultKey, VaultKeyAad);
            }
            catch (CryptographicException ex)
            {
                throw new InvalidCredentialsException("Master password is incorrect or vault metadata was tampered with.", ex);
            }

            if (metadata.MfaEnabled)
                await VerifyMfaAsync(metadata, mfaCode, ct);

            var session = new VaultSession(vaultKey, _cipher);
            sessionCreated = true;
            return session;
        }
        finally
        {
            if (!sessionCreated && vaultKey is not null)
                CryptographicOperations.ZeroMemory(vaultKey);
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    private async Task VerifyMfaAsync(VaultMetadata metadata, string? code, CancellationToken ct)
    {
        if (RecoveryCodeService.TryConsume(code ?? string.Empty, metadata.RecoveryCodeHashes ?? [], out var remainingHashes))
        {
            await _metadataRepository.UpsertMetadataAsync(metadata with { RecoveryCodeHashes = remainingHashes }, ct);
            return;
        }

        string? secret = _mfaSecretStore is null
            ? null
            : await _mfaSecretStore.ReadAsync(ct);
        if (secret is null || !TotpAuthenticator.VerifyCode(secret, code, DateTimeOffset.UtcNow))
            throw new InvalidCredentialsException("The master password is correct, but the authenticator or recovery code is invalid.");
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
            var currentMetadata = await _metadataRepository.GetMetadataAsync(ct)
                ?? throw new InvalidOperationException("Vault has not been initialized.");
            var updatedMeta = currentMetadata with
            {
                KdfAlgorithm = _kdf.AlgorithmName,
                Salt = newSalt,
                KdfParamsJson = effectiveParams,
                WrappedVaultKey = rewrappedKey
            };

            await _metadataRepository.UpsertMetadataAsync(updatedMeta, ct);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(newKek);
            CryptographicOperations.ZeroMemory(vaultKeyCopy);
        }
    }
}