namespace Vault.Core.Security;

public interface IMfaSecretStore
{
    Task<string?> ReadAsync(CancellationToken ct = default);
    Task WriteAsync(string secret, CancellationToken ct = default);
    Task DeleteAsync(CancellationToken ct = default);
}
