using Vault.Core.Models;

namespace Vault.Core.Data;

public interface IVaultMetadataRepository
{
    Task<VaultMetadata?> GetMetadataAsync(CancellationToken ct = default);
    Task UpsertMetadataAsync(VaultMetadata metadata, CancellationToken ct = default);
}

public interface IEntryRepository
{
    Task<IReadOnlyList<EntrySummary>> GetAllSummariesAsync(CancellationToken ct = default);
    Task<VaultEntryRecord?> GetByIdAsync(Guid id, CancellationToken ct = default);
    Task InsertAsync(VaultEntryRecord record, CancellationToken ct = default);
    Task UpdateAsync(VaultEntryRecord record, CancellationToken ct = default);
    Task DeleteAsync(Guid id, CancellationToken ct = default);
}