using System.Security.Cryptography;
using System.Text;
using Vault.Core.Security;

namespace Vault.Desktop.Services;

public sealed class WindowsMfaSecretStore : IMfaSecretStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("DragonVault:MFA:v1");
    private readonly string _path;

    public WindowsMfaSecretStore(string appDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appDirectory);
        _path = Path.Combine(appDirectory, "mfa-secret.dat");
    }

    public async Task<string?> ReadAsync(CancellationToken ct = default)
    {
        if (!File.Exists(_path))
            return null;

        byte[] protectedBytes = await File.ReadAllBytesAsync(_path, ct);
        try
        {
            byte[] plaintext = ProtectedData.Unprotect(
                protectedBytes,
                Entropy,
                DataProtectionScope.CurrentUser);
            try
            {
                return Encoding.UTF8.GetString(plaintext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedBytes);
        }
    }

    public async Task WriteAsync(string secret, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(secret);
        byte[] plaintext = Encoding.UTF8.GetBytes(secret);
        byte[] protectedBytes = ProtectedData.Protect(
            plaintext,
            Entropy,
            DataProtectionScope.CurrentUser);
        string temporaryPath = _path + ".tmp";

        try
        {
            await File.WriteAllBytesAsync(temporaryPath, protectedBytes, ct);
            File.Move(temporaryPath, _path, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(protectedBytes);
            if (File.Exists(temporaryPath))
                File.Delete(temporaryPath);
        }
    }

    public Task DeleteAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (File.Exists(_path))
            File.Delete(_path);
        return Task.CompletedTask;
    }
}
