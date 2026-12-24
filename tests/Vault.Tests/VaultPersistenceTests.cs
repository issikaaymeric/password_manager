using System.Security.Cryptography;
using Vault.Core.Crypto;
using Vault.Core.Data;
using Vault.Core.Models;
using Vault.Core.Security;
using Xunit;

namespace Vault.Tests;

public sealed class VaultPersistenceTests
{
    [Fact]
    public async Task Create_Unlock_Rotate_And_RoundTrip_Entry()
    {
        string dbPath = Path.Combine(Path.GetTempPath(), $"dragonvault_{Guid.NewGuid():N}.db");
        try
        {
            var repo = new SqliteVaultRepository(dbPath);
            await repo.InitializeAsync();

            var kdf = new Pbkdf2Kdf();
            var cipher = new AesGcmSecretCipher();
            var unlockService = new VaultUnlockService(repo, kdf, cipher);

            var fastTestParams = new KdfParams(Iterations: 10_000, HashAlgorithmId: 512);
            await unlockService.CreateVaultAsync("CorrectHorseBatteryStaple", fastTestParams);

            await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
                unlockService.UnlockAsync("WrongPassword"));

            using var session = await unlockService.UnlockAsync("CorrectHorseBatteryStaple");

            var entryId = Guid.NewGuid();
            var encryptedSecret = session.EncryptSecret("SuperSecret!123", entryId);
            var record = new VaultEntryRecord(
                Id: entryId,
                Title: "GitHub",
                Username: "dev@example.com",
                Url: "https://github.com",
                Secret: encryptedSecret,
                UpdatedUtc: DateTimeOffset.UtcNow);

            await repo.InsertAsync(record);

            var loaded = await repo.GetByIdAsync(entryId);
            Assert.NotNull(loaded);
            Assert.Equal("SuperSecret!123", session.DecryptSecret(loaded!.Secret, loaded.Id));

            // Tamper with ciphertext -> authentication must fail
            var tamperedCipher = (byte[])loaded.Secret.Ciphertext.Clone();
            tamperedCipher[0] ^= 0xFF;
            var tamperedPayload = loaded.Secret with { Ciphertext = tamperedCipher };
            Assert.ThrowsAny<CryptographicException>(() => session.DecryptSecret(tamperedPayload, entryId));

            // Rotate master password without re-encrypting entries
            await unlockService.RotateMasterPasswordAsync(session, "NewMasterPassword!99", fastTestParams);

            await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
                unlockService.UnlockAsync("CorrectHorseBatteryStaple"));

            using var rotatedSession = await unlockService.UnlockAsync("NewMasterPassword!99");
            Assert.Equal("SuperSecret!123", rotatedSession.DecryptSecret(loaded.Secret, loaded.Id));
        }
        finally
        {
            SqliteConnectionPoolCleanup(dbPath);
            if (File.Exists(dbPath))
                File.Delete(dbPath);
        }
    }

    private static void SqliteConnectionPoolCleanup(string dbPath)
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        GC.Collect();
        GC.WaitForPendingFinalizers();
    }
}