using Vault.Core.Data;
using Vault.Core.Models;

namespace Vault.Core.Security;

public sealed record VaultMfaEnrollment(string Secret, string[] RecoveryCodes);

public sealed class InvalidMfaCodeException : Exception
{
    public InvalidMfaCodeException(string message) : base(message)
    {
    }
}

public sealed class VaultMfaService
{
    private readonly IVaultMetadataRepository _metadataRepository;
    private readonly IMfaSecretStore _secretStore;

    public VaultMfaService(IVaultMetadataRepository metadataRepository, IMfaSecretStore secretStore)
    {
        _metadataRepository = metadataRepository ?? throw new ArgumentNullException(nameof(metadataRepository));
        _secretStore = secretStore ?? throw new ArgumentNullException(nameof(secretStore));
    }

    public VaultMfaEnrollment CreateEnrollment() =>
        new(TotpAuthenticator.CreateSecret(), RecoveryCodeService.CreateCodes());

    public async Task EnableAsync(
        VaultSession activeSession,
        VaultMfaEnrollment enrollment,
        string verificationCode,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(activeSession);
        ArgumentNullException.ThrowIfNull(enrollment);
        activeSession.Touch();

        var metadata = await _metadataRepository.GetMetadataAsync(ct)
            ?? throw new InvalidOperationException("Vault has not been initialized.");
        if (metadata.MfaEnabled)
            throw new InvalidOperationException("MFA is already enabled.");
        if (!TotpAuthenticator.VerifyCode(enrollment.Secret, verificationCode, DateTimeOffset.UtcNow))
            throw new InvalidMfaCodeException("The authenticator code is invalid. Check your device clock and try again.");
        if (enrollment.RecoveryCodes.Length != RecoveryCodeService.DefaultCodeCount)
            throw new InvalidOperationException("The MFA enrollment has invalid recovery codes.");

        await _secretStore.WriteAsync(enrollment.Secret, ct);
        await _metadataRepository.UpsertMetadataAsync(metadata with
        {
            MfaEnabled = true,
            RecoveryCodeHashes = enrollment.RecoveryCodes.Select(RecoveryCodeService.Hash).ToArray()
        }, ct);
    }

    public async Task DisableAsync(
        VaultSession activeSession,
        string verificationCode,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(activeSession);
        activeSession.Touch();

        var metadata = await _metadataRepository.GetMetadataAsync(ct)
            ?? throw new InvalidOperationException("Vault has not been initialized.");
        if (!metadata.MfaEnabled)
            return;

        bool recoveryCodeUsed = RecoveryCodeService.TryConsume(
            verificationCode,
            metadata.RecoveryCodeHashes ?? [],
            out _);
        if (!recoveryCodeUsed)
        {
            string? secret = await _secretStore.ReadAsync(ct);
            if (secret is null || !TotpAuthenticator.VerifyCode(secret, verificationCode, DateTimeOffset.UtcNow))
                throw new InvalidMfaCodeException("The authenticator or recovery code is invalid.");
        }

        await _metadataRepository.UpsertMetadataAsync(metadata with
        {
            MfaEnabled = false,
            RecoveryCodeHashes = []
        }, ct);
        await _secretStore.DeleteAsync(ct);
    }
}
