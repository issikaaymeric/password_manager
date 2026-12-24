using System.Text.Json;
using Vault.Core.Backup;
using Vault.Core.Crypto;
using Vault.Core.Data;
using Vault.Core.Models;
using Vault.Core.Security;
using Xunit;

namespace Vault.Tests;

public sealed class VaultBackupTests
{
    [Fact]
    public async Task Export_Import_And_Detect_Tampering()
    {
        string srcDb = Path.Combine(Path.GetTempPath(), $"dv_src_{Guid.NewGuid():N}.db");
        string dstDb = Path.Combine(Path.GetTempPath(), $"dv_dst_{Guid.NewGuid():N}.db");

        try
        {
            var srcRepo = new SqliteVaultRepository(srcDb);
            await srcRepo.InitializeAsync();
            var dstRepo = new SqliteVaultRepository(dstDb);
            await dstRepo.InitializeAsync();

            var kdf = new Pbkdf2Kdf();
            var cipher = new AesGcmSecretCipher();
            var fastKdf = new KdfParams(Iterations: 10_000, HashAlgorithmId: 512);

            var srcAuth = new VaultUnlockService(srcRepo, kdf, cipher);
            await srcAuth.CreateVaultAsync("SrcMaster!1", fastKdf);
            using var srcSession = await srcAuth.UnlockAsync("SrcMaster!1");

            var id = Guid.NewGuid();
            await srcRepo.InsertAsync(new VaultEntryRecord(
                id, "Mail", "user@example.com", "https://mail.example.com",
                srcSession.EncryptSecret("TopSecret!99", id), DateTimeOffset.UtcNow));

            var srcBackup = new VaultBackupService(srcRepo, kdf, cipher);
            string json = await srcBackup.ExportToJsonAsync(srcSession, "BackupPass!1", fastKdf);

            var dstAuth = new VaultUnlockService(dstRepo, kdf, cipher);
            await dstAuth.CreateVaultAsync("DstMaster!1", fastKdf);
            using var dstSession = await dstAuth.UnlockAsync("DstMaster!1");

            var dstBackup = new VaultBackupService(dstRepo, kdf, cipher);

            // Wrong backup password fails cleanly
            await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
                dstBackup.ImportFromJsonAsync(dstSession, json, "WrongBackupPass"));

            // Valid import
            var report = await dstBackup.ImportFromJsonAsync(dstSession, json, "BackupPass!1");
            Assert.Equal(1, report.TotalInArchive);
            Assert.Equal(1, report.ImportedCount);

            var restored = await dstRepo.GetByIdAsync(id);
            Assert.NotNull(restored);
            Assert.Equal("TopSecret!99", dstSession.DecryptSecret(restored!.Secret, id));

            // Tampering with ciphertext fails integrity check
            var pkg = JsonSerializer.Deserialize<VaultExportPackage>(json)!;
            byte[] tamperedCt = Convert.FromBase64String(pkg.Payload.CiphertextBase64);
            tamperedCt[^1] ^= 0x01;
            var tamperedPkg = pkg with
            {
                Payload = pkg.Payload with { CiphertextBase64 = Convert.ToBase64String(tamperedCt) }
            };
            string tamperedJson = JsonSerializer.Serialize(tamperedPkg);

            await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
                dstBackup.ImportFromJsonAsync(dstSession, tamperedJson, "BackupPass!1"));
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            if (File.Exists(srcDb)) File.Delete(srcDb);
            if (File.Exists(dstDb)) File.Delete(dstDb);
        }
    }
}