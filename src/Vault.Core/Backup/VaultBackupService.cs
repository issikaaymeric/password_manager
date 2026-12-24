using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vault.Core.Crypto;
using Vault.Core.Data;
using Vault.Core.Models;
using Vault.Core.Security;

namespace Vault.Core.Backup;

public enum VaultImportMode
{
    SkipExisting,
    OverwriteExisting
}

public sealed class VaultBackupService
{
    public const string FormatName = "DragonVault.EncryptedBackup";
    public const int CurrentVersion = 1;

    private const int SaltSize = 32;
    private const int KeySize = 32;
    private static readonly byte[] KeyWrapAad = Encoding.UTF8.GetBytes("dragonvault:export:key:v1");
    private static readonly byte[] DataAad = Encoding.UTF8.GetBytes("dragonvault:export:data:v1");

    private readonly IEntryRepository _entryRepository;
    private readonly IKeyDerivationFunction _kdf;
    private readonly ISecretCipher _cipher;

    public VaultBackupService(
        IEntryRepository entryRepository,
        IKeyDerivationFunction kdf,
        ISecretCipher cipher)
    {
        _entryRepository = entryRepository ?? throw new ArgumentNullException(nameof(entryRepository));
        _kdf = kdf ?? throw new ArgumentNullException(nameof(kdf));
        _cipher = cipher ?? throw new ArgumentNullException(nameof(cipher));
    }

    public async Task<string> ExportToJsonAsync(
        VaultSession activeSession,
        string backupPassword,
        KdfParams? kdfParams = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(activeSession);
        ArgumentException.ThrowIfNullOrEmpty(backupPassword);

        var summaries = await _entryRepository.GetAllSummariesAsync(ct);
        var entries = new List<ExportedEntryDto>(summaries.Count);

        foreach (var summary in summaries)
        {
            var record = await _entryRepository.GetByIdAsync(summary.Id, ct);
            if (record is null) continue;

            string secret = activeSession.DecryptSecret(record.Secret, record.Id);
            entries.Add(new ExportedEntryDto(
                Id: record.Id,
                Title: record.Title,
                Username: record.Username ?? string.Empty,
                Url: record.Url,
                Secret: secret,
                UpdatedUtc: record.UpdatedUtc));
        }

        byte[] plaintextJson = JsonSerializer.SerializeToUtf8Bytes(entries);
        byte[] sha256Digest = SHA256.HashData(plaintextJson);

        // Prepend 32-byte SHA-256 digest before encrypting so integrity is verified on decrypt.
        byte[] framedPlaintext = new byte[sha256Digest.Length + plaintextJson.Length];
        Buffer.BlockCopy(sha256Digest, 0, framedPlaintext, 0, sha256Digest.Length);
        Buffer.BlockCopy(plaintextJson, 0, framedPlaintext, sha256Digest.Length, plaintextJson.Length);

        var effectiveKdf = kdfParams ?? new KdfParams(Iterations: 600_000, HashAlgorithmId: 512);
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] exportKey = RandomNumberGenerator.GetBytes(KeySize);
        byte[] kek = _kdf.DeriveKey(backupPassword, salt, effectiveKdf, KeySize);

        try
        {
            EncryptedPayload wrappedKey = _cipher.Encrypt(kek, exportKey, KeyWrapAad);
            EncryptedPayload encryptedPayload = _cipher.Encrypt(exportKey, framedPlaintext, DataAad);

            var package = new VaultExportPackage(
                Format: FormatName,
                Version: CurrentVersion,
                ExportedUtc: DateTimeOffset.UtcNow,
                KdfAlgorithm: _kdf.AlgorithmName,
                KdfSaltBase64: Convert.ToBase64String(salt),
                KdfParamsJson: JsonSerializer.Serialize(effectiveKdf),
                WrappedKey: EncryptedPayloadDto.FromDomain(wrappedKey),
                Payload: EncryptedPayloadDto.FromDomain(encryptedPayload));

            return JsonSerializer.Serialize(package, new JsonSerializerOptions { WriteIndented = true });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(exportKey);
            CryptographicOperations.ZeroMemory(plaintextJson);
            CryptographicOperations.ZeroMemory(framedPlaintext);
        }
    }

    public async Task<VaultImportReport> ImportFromJsonAsync(
        VaultSession activeSession,
        string backupJson,
        string backupPassword,
        VaultImportMode mode = VaultImportMode.SkipExisting,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(activeSession);
        ArgumentException.ThrowIfNullOrWhiteSpace(backupJson);
        ArgumentException.ThrowIfNullOrEmpty(backupPassword);

        VaultExportPackage package;
        try
        {
            package = JsonSerializer.Deserialize<VaultExportPackage>(backupJson)
                ?? throw new VaultBackupIntegrityException("Backup JSON is empty or malformed.");
        }
        catch (JsonException ex)
        {
            throw new VaultBackupIntegrityException("Backup JSON could not be parsed.", ex);
        }

        if (package.Format != FormatName || package.Version != CurrentVersion)
            throw new VaultBackupIntegrityException($"Unsupported backup format '{package.Format}' v{package.Version}.");

        var kdfParams = JsonSerializer.Deserialize<KdfParams>(package.KdfParamsJson)
            ?? throw new VaultBackupIntegrityException("Invalid KDF parameters in backup.");

        byte[] salt;
        EncryptedPayload wrappedKeyDomain;
        EncryptedPayload payloadDomain;
        try
        {
            salt = Convert.FromBase64String(package.KdfSaltBase64);
            wrappedKeyDomain = package.WrappedKey.ToDomain();
            payloadDomain = package.Payload.ToDomain();
        }
        catch (FormatException ex)
        {
            throw new VaultBackupIntegrityException("Backup contains invalid base64 fields.", ex);
        }

        byte[] kek = _kdf.DeriveKey(backupPassword, salt, kdfParams, KeySize);
        byte[]? exportKey = null;
        byte[]? framedPlaintext = null;

        try
        {
            exportKey = _cipher.Decrypt(kek, wrappedKeyDomain, KeyWrapAad);
            framedPlaintext = _cipher.Decrypt(exportKey, payloadDomain, DataAad);

            if (framedPlaintext.Length < 32)
                throw new VaultBackupIntegrityException("Backup payload is truncated.");

            ReadOnlySpan<byte> embeddedHash = framedPlaintext.AsSpan(0, 32);
            ReadOnlySpan<byte> entriesJsonBytes = framedPlaintext.AsSpan(32);

            byte[] computedHash = SHA256.HashData(entriesJsonBytes);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(embeddedHash, computedHash))
                    throw new VaultBackupIntegrityException("Backup SHA-256 digest mismatch.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(computedHash);
            }

            var entries = JsonSerializer.Deserialize<List<ExportedEntryDto>>(entriesJsonBytes)
                ?? throw new VaultBackupIntegrityException("Decrypted entries list is null.");

            int imported = 0;
            int skipped = 0;

            foreach (var dto in entries)
            {
                ct.ThrowIfCancellationRequested();
                var existing = await _entryRepository.GetByIdAsync(dto.Id, ct);

                if (existing is not null && mode == VaultImportMode.SkipExisting)
                {
                    skipped++;
                    continue;
                }

                var record = new VaultEntryRecord(
                    Id: dto.Id,
                    Title: dto.Title,
                    Username: dto.Username,
                    Url: dto.Url,
                    Secret: activeSession.EncryptSecret(dto.Secret, dto.Id),
                    UpdatedUtc: dto.UpdatedUtc);

                if (existing is null)
                    await _entryRepository.InsertAsync(record, ct);
                else
                    await _entryRepository.UpdateAsync(record, ct);

                imported++;
            }

            return new VaultImportReport(entries.Count, imported, skipped);
        }
        catch (CryptographicException ex)
        {
            throw new InvalidCredentialsException("Invalid backup password or backup authentication tag failed.", ex);
        }
        finally
        {
            if (kek.Length > 0) CryptographicOperations.ZeroMemory(kek);
            if (exportKey is not null) CryptographicOperations.ZeroMemory(exportKey);
            if (framedPlaintext is not null) CryptographicOperations.ZeroMemory(framedPlaintext);
        }
    }
}