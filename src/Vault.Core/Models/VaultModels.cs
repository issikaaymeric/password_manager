namespace Vault.Core.Models;
public sealed record EncryptedPayload
(
    byte[] Ciphertext,
    byte[] Nonce,
    byte[] Tag
);
    
public sealed record KdfParams(
    int Iterations,
    int HashAlgorithmId = 512 // 256 for SHA256, 512 for SHA512
);

public sealed record VaultMetadata(
    string KdfAlgorithm,
    byte[] Salt,
    KdfParams KdfParamsJson,
    EncryptedPayload WrappedVaultKey,
    bool MfaEnabled = false,
    string[]? RecoveryCodeHashes = null
);

public sealed record EntrySummary(
    Guid Id,
    string Title,
    string? Username,
    string? Url,
    DateTimeOffset UpdatedUtc
);

public sealed record VaultEntryRecord(
    Guid Id,
    string Title,
    string? Username,
    string? Url,
    EncryptedPayload Secret,
    DateTimeOffset UpdatedUtc
);

public sealed class InvalidCredentialsException : Exception
{
    public InvalidCredentialsException(string message, Exception? innerException = null) : base(message, innerException)
    {}
}
