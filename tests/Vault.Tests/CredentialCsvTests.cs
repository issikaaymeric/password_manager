using Vault.Core.Crypto;
using Vault.Core.Data;
using Vault.Core.ImportExport;
using Vault.Core.Models;
using Vault.Core.Security;

namespace Vault.Tests;

public sealed class CredentialCsvTests
{
    [Fact]
    public async Task ExportedCsv_CanBeImported_WithoutLosingQuotedFields()
    {
        string sourceDb = Path.Combine(Path.GetTempPath(), $"dv_csv_src_{Guid.NewGuid():N}.db");
        string destinationDb = Path.Combine(Path.GetTempPath(), $"dv_csv_dst_{Guid.NewGuid():N}.db");

        try
        {
            var kdf = new Pbkdf2Kdf();
            var cipher = new AesGcmSecretCipher();
            var fastKdf = new KdfParams(Iterations: 10_000, HashAlgorithmId: 512);
            var sourceRepository = await CreateVaultAsync(sourceDb, "SourceMaster!1", kdf, cipher, fastKdf);
            using var sourceSession = await new VaultUnlockService(sourceRepository, kdf, cipher)
                .UnlockAsync("SourceMaster!1");

            var sourceId = Guid.NewGuid();
            var original = new VaultEntryRecord(
                sourceId,
                "Mail, \"Personal\"",
                "user@example.com",
                "https://example.com/path\nnext",
                sourceSession.EncryptSecret("secret,\"quoted\"\nline", sourceId),
                DateTimeOffset.UtcNow);
            await sourceRepository.InsertAsync(original);

            var csvService = new CredentialCsvService(sourceRepository);
            string csv = await csvService.ExportAsync(sourceSession);
            Assert.Contains("\"Mail, \"\"Personal\"\"\"", csv);
            csv += "No password,,,\r\n";
            csv += "Second account,,,second-secret\r\n";

            var destinationRepository = await CreateVaultAsync(destinationDb, "DestinationMaster!1", kdf, cipher, fastKdf);
            using var destinationSession = await new VaultUnlockService(destinationRepository, kdf, cipher)
                .UnlockAsync("DestinationMaster!1");

            var report = await new CredentialCsvService(destinationRepository)
                .ImportAsync(destinationSession, csv);

            Assert.Equal(2, report.ImportedCount);
            Assert.Equal(1, report.SkippedRowCount);
            var summaries = await destinationRepository.GetAllSummariesAsync();
            Assert.Equal(2, summaries.Count);
            var originalSummary = Assert.Single(summaries, entry => entry.Title == original.Title);
            var restored = await destinationRepository.GetByIdAsync(originalSummary.Id);
            Assert.NotNull(restored);
            Assert.Equal(original.Title, restored!.Title);
            Assert.Equal(original.Username, restored.Username);
            Assert.Equal(original.Url, restored.Url);
            Assert.Equal("secret,\"quoted\"\nline", destinationSession.DecryptSecret(restored.Secret, restored.Id));
            var secondSummary = Assert.Single(summaries, entry => entry.Title == "Second account");
            var secondEntry = await destinationRepository.GetByIdAsync(secondSummary.Id);
            Assert.NotNull(secondEntry);
            Assert.Equal("second-secret", destinationSession.DecryptSecret(secondEntry!.Secret, secondEntry.Id));
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            if (File.Exists(sourceDb)) File.Delete(sourceDb);
            if (File.Exists(destinationDb)) File.Delete(destinationDb);
        }
    }

    [Fact]
    public void Parse_SkipsRowsWithoutRequiredValues()
    {
        var parsed = CredentialCsvService.Parse(
            "title,username,password\nMail,alice,secret\n,alice,untitled\nNo password,alice,\n");

        Assert.Single(parsed.Entries);
        Assert.Equal(2, parsed.SkippedRowCount);
    }

    [Fact]
    public void Parse_RejectsCsvWithoutRequiredColumns()
    {
        Assert.Throws<CredentialCsvFormatException>(() =>
            CredentialCsvService.Parse("username,password\nalice,secret\n"));
    }

    [Fact]
    public void Parse_AcceptsCommonNameAndLoginHeaders()
    {
        var entry = Assert.Single(CredentialCsvService.Parse(
            "\uFEFFname,url,username,password\r\nMail,https://mail.example.com,alice,secret\r\n").Entries);

        Assert.Equal("Mail", entry.Title);
        Assert.Equal("alice", entry.Username);
        Assert.Equal("https://mail.example.com", entry.Url);
        Assert.Equal("secret", entry.Password);
    }

    private static async Task<SqliteVaultRepository> CreateVaultAsync(
        string dbPath,
        string masterPassword,
        Pbkdf2Kdf kdf,
        AesGcmSecretCipher cipher,
        KdfParams kdfParams)
    {
        var repository = new SqliteVaultRepository(dbPath);
        await repository.InitializeAsync();
        await new VaultUnlockService(repository, kdf, cipher).CreateVaultAsync(masterPassword, kdfParams);
        return repository;
    }
}
