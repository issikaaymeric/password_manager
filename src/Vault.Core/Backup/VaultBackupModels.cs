using System.Text.Json.Serialization;
using Vault.Core.Models;

namespace Vault.Core.Backup;

public sealed record ExportedEntryDto(
    Guid Id,
    string Title,
    string Username,
    string? Url,
    string Secret,
    DateTimeOffset UpdatedUtc
);

public sealed record VaultExportPackage(
    [property: JsonPropertyName("format")] string Format,
    [property: JsonPropertyName("version")] int Version,
    [property: JsonPropertyName("exported_utc")] DateTimeOffset ExportedUtc,
    [property: JsonPropertyName("kdf_algorithm")] string KdfAlgorithm,
    [property: JsonPropertyName("kdf_salt_b64")] string KdfSaltBase64,
    [property: JsonPropertyName("kdf_params_json")] string KdfParamsJson,
    [property: JsonPropertyName("wrapped_key")] EncryptedPayloadDto WrappedKey,
    [property: JsonPropertyName("payload")] EncryptedPayloadDto Payload
);

public sealed record EncryptedPayloadDto(
    [property: JsonPropertyName("ciphertext_b64")] string CiphertextBase64,
    [property: JsonPropertyName("nonce_b64")] string NonceBase64,
    [property: JsonPropertyName("tag_b64")] string TagBase64
)
{
    public static EncryptedPayloadDto FromDomain(EncryptedPayload p) => new(
        Convert.ToBase64String(p.Ciphertext),
        Convert.ToBase64String(p.Nonce),
        Convert.ToBase64String(p.Tag));

    public EncryptedPayload ToDomain() => new(
        Convert.FromBase64String(CiphertextBase64),
        Convert.FromBase64String(NonceBase64),
        Convert.FromBase64String(TagBase64));
}

public sealed record VaultImportReport(
    int TotalInArchive,
    int ImportedCount,
    int SkippedExistingCount
);

public sealed class VaultBackupIntegrityException : Exception
{
    public VaultBackupIntegrityException(string message, Exception? innerException = null)
        : base(message, innerException) { }
}