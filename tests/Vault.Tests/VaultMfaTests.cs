using System.Text;
using Vault.Core.Crypto;
using Vault.Core.Data;
using Vault.Core.Models;
using Vault.Core.Security;

namespace Vault.Tests;

public sealed class VaultMfaTests
{
    [Fact]
    public void Totp_MatchesRfc6238AndAcceptsAdjacentTimeSteps()
    {
        const string secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        var time = DateTimeOffset.FromUnixTimeSeconds(59);

        Assert.Equal("287082", TotpAuthenticator.GenerateCode(secret, time));
        Assert.True(TotpAuthenticator.VerifyCode(secret, "287082", time));
        Assert.False(TotpAuthenticator.VerifyCode(secret, "287082", time.AddMinutes(2)));
    }

    [Fact]
    public async Task EnrolledMfa_RequiresTotpOrSingleUseRecoveryCode_AndSurvivesPasswordRotation()
    {
        string dbPath = Path.Combine(Path.GetTempPath(), $"dv_mfa_{Guid.NewGuid():N}.db");
        try
        {
            var repository = new SqliteVaultRepository(dbPath);
            await repository.InitializeAsync();

            var kdf = new Pbkdf2Kdf();
            var cipher = new AesGcmSecretCipher();
            var store = new MemoryMfaSecretStore();
            var unlockService = new VaultUnlockService(repository, kdf, cipher, store);
            var fastKdf = new KdfParams(Iterations: 10_000, HashAlgorithmId: 512);
            await unlockService.CreateVaultAsync("MasterPassword!1", fastKdf);
            using var initialSession = await unlockService.UnlockAsync("MasterPassword!1");

            var mfaService = new VaultMfaService(repository, store);
            var enrollment = mfaService.CreateEnrollment();
            string enrollmentCode = TotpAuthenticator.GenerateCode(enrollment.Secret, DateTimeOffset.UtcNow);
            await mfaService.EnableAsync(initialSession, enrollment, enrollmentCode);

            var metadata = await repository.GetMetadataAsync();
            Assert.NotNull(metadata);
            Assert.True(metadata!.MfaEnabled);
            Assert.Equal(RecoveryCodeService.DefaultCodeCount, metadata.RecoveryCodeHashes!.Length);
            Assert.Equal(enrollment.Secret, await store.ReadAsync());

            await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
                unlockService.UnlockAsync("MasterPassword!1"));
            await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
                unlockService.UnlockWithMfaAsync("MasterPassword!1", "not-a-code"));

            string recoveryCode = enrollment.RecoveryCodes[0];
            using var recoverySession = await unlockService.UnlockWithMfaAsync("MasterPassword!1", recoveryCode);
            metadata = await repository.GetMetadataAsync();
            Assert.NotNull(metadata);
            Assert.Equal(RecoveryCodeService.DefaultCodeCount - 1, metadata!.RecoveryCodeHashes!.Length);

            await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
                unlockService.UnlockWithMfaAsync("MasterPassword!1", recoveryCode));

            await unlockService.RotateMasterPasswordAsync(
                recoverySession,
                "NewMasterPassword!2",
                fastKdf);
            string currentCode = TotpAuthenticator.GenerateCode(enrollment.Secret, DateTimeOffset.UtcNow);
            using var rotatedSession = await unlockService.UnlockWithMfaAsync("NewMasterPassword!2", currentCode);

            await mfaService.DisableAsync(
                rotatedSession,
                TotpAuthenticator.GenerateCode(enrollment.Secret, DateTimeOffset.UtcNow));
            metadata = await repository.GetMetadataAsync();
            Assert.NotNull(metadata);
            Assert.False(metadata!.MfaEnabled);
            Assert.Empty(metadata.RecoveryCodeHashes!);
            Assert.Null(await store.ReadAsync());
            using var withoutMfa = await unlockService.UnlockAsync("NewMasterPassword!2");
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            if (File.Exists(dbPath))
                File.Delete(dbPath);
        }
    }

    [Fact]
    public async Task Initialize_MigratesExistingMetadataTable()
    {
        string dbPath = Path.Combine(Path.GetTempPath(), $"dv_mfa_migration_{Guid.NewGuid():N}.db");
        try
        {
            await using (var connection = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = dbPath }.ToString()))
            {
                await connection.OpenAsync();
                await using var command = connection.CreateCommand();
                command.CommandText = """
                    CREATE TABLE vault_meta (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        kdf_algorithm TEXT NOT NULL,
                        kdf_salt BLOB NOT NULL,
                        kdf_params_json TEXT NOT NULL,
                        wrapped_vault_key BLOB NOT NULL,
                        key_nonce BLOB NOT NULL,
                        key_tag BLOB NOT NULL
                    );
                    """;
                await command.ExecuteNonQueryAsync();
            }

            var repository = new SqliteVaultRepository(dbPath);
            await repository.InitializeAsync();
            await new VaultUnlockService(repository, new Pbkdf2Kdf(), new AesGcmSecretCipher())
                .CreateVaultAsync("MasterPassword!1", new KdfParams(10_000));

            var metadata = await repository.GetMetadataAsync();
            Assert.NotNull(metadata);
            Assert.False(metadata!.MfaEnabled);
            Assert.Empty(metadata.RecoveryCodeHashes!);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            if (File.Exists(dbPath))
                File.Delete(dbPath);
        }
    }

    private sealed class MemoryMfaSecretStore : IMfaSecretStore
    {
        private string? _secret;

        public Task<string?> ReadAsync(CancellationToken ct = default) => Task.FromResult(_secret);

        public Task WriteAsync(string secret, CancellationToken ct = default)
        {
            _secret = secret;
            return Task.CompletedTask;
        }

        public Task DeleteAsync(CancellationToken ct = default)
        {
            _secret = null;
            return Task.CompletedTask;
        }
    }
}
