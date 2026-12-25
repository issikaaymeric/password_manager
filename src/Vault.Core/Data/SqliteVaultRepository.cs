using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Vault.Core.Models;

namespace Vault.Core.Data;

public sealed class SqliteVaultRepository : IVaultMetadataRepository, IEntryRepository
{
    private readonly string _connectionString;

    public SqliteVaultRepository(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);

        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private
        };
        _connectionString = builder.ToString();
    }

    private async Task<SqliteConnection> OpenConfiguredConnectionAsync(CancellationToken ct)
    {
        var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync(ct);

        await using var pragmaCmd = conn.CreateCommand();
        pragmaCmd.CommandText = """
            PRAGMA foreign_keys = ON;
            PRAGMA secure_delete = ON;
            """;
        await pragmaCmd.ExecuteNonQueryAsync(ct);
        return conn;
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenConfiguredConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS vault_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                kdf_algorithm TEXT NOT NULL,
                kdf_salt BLOB NOT NULL,
                kdf_params_json TEXT NOT NULL,
                wrapped_vault_key BLOB NOT NULL,
                key_nonce BLOB NOT NULL,
                key_tag BLOB NOT NULL,
                mfa_enabled INTEGER NOT NULL DEFAULT 0,
                recovery_code_hashes_json TEXT NOT NULL DEFAULT '[]'
            );

            CREATE TABLE IF NOT EXISTS entries (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                username TEXT NOT NULL,
                url TEXT,
                secret_ciphertext BLOB NOT NULL,
                secret_nonce BLOB NOT NULL,
                secret_tag BLOB NOT NULL,
                updated_utc TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_entries_title ON entries(title);
            """;
        await cmd.ExecuteNonQueryAsync(ct);
        await EnsureMetadataColumnAsync(conn, "mfa_enabled", "INTEGER NOT NULL DEFAULT 0", ct);
        await EnsureMetadataColumnAsync(conn, "recovery_code_hashes_json", "TEXT NOT NULL DEFAULT '[]'", ct);
    }

    private static async Task EnsureMetadataColumnAsync(
        SqliteConnection conn,
        string columnName,
        string columnDefinition,
        CancellationToken ct)
    {
        await using var checkCmd = conn.CreateCommand();
        checkCmd.CommandText = "PRAGMA table_info(vault_meta);";
        await using var reader = await checkCmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            if (reader.GetString(1) == columnName)
                return;
        }
        await reader.DisposeAsync();

        await using var alterCmd = conn.CreateCommand();
        alterCmd.CommandText = $"ALTER TABLE vault_meta ADD COLUMN {columnName} {columnDefinition};";
        await alterCmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<VaultMetadata?> GetMetadataAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenConfiguredConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT kdf_algorithm, kdf_salt, kdf_params_json, wrapped_vault_key, key_nonce, key_tag,
                   mfa_enabled, recovery_code_hashes_json
            FROM vault_meta
            WHERE id = 1;
            """;

        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
            return null;

        return new VaultMetadata(
            KdfAlgorithm: reader.GetString(0),
            Salt: (byte[])reader[1],
            KdfParamsJson: JsonSerializer.Deserialize<KdfParams>(reader.GetString(2))
                ?? throw new InvalidOperationException("Invalid KDF parameters stored in vault."),
            WrappedVaultKey: new EncryptedPayload(
                Ciphertext: (byte[])reader[3],
                Nonce: (byte[])reader[4],
                Tag: (byte[])reader[5]),
            MfaEnabled: reader.GetInt32(6) != 0,
            RecoveryCodeHashes: JsonSerializer.Deserialize<string[]>(reader.GetString(7)) ?? []);
    }

    public async Task UpsertMetadataAsync(VaultMetadata metadata, CancellationToken ct = default)
    {
        await using var conn = await OpenConfiguredConnectionAsync(ct);
        await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);

        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO vault_meta (
                id, kdf_algorithm, kdf_salt, kdf_params_json, wrapped_vault_key, key_nonce, key_tag,
                mfa_enabled, recovery_code_hashes_json
            ) VALUES (
                1, $alg, $salt, $params, $wrapped, $nonce, $tag, $mfa_enabled, $recovery_codes
            )
            ON CONFLICT(id) DO UPDATE SET
                kdf_algorithm = excluded.kdf_algorithm,
                kdf_salt = excluded.kdf_salt,
                kdf_params_json = excluded.kdf_params_json,
                wrapped_vault_key = excluded.wrapped_vault_key,
                key_nonce = excluded.key_nonce,
                key_tag = excluded.key_tag,
                mfa_enabled = excluded.mfa_enabled,
                recovery_code_hashes_json = excluded.recovery_code_hashes_json;
            """;

        cmd.Parameters.AddWithValue("$alg", metadata.KdfAlgorithm);
        cmd.Parameters.AddWithValue("$salt", metadata.Salt);
        cmd.Parameters.AddWithValue("$params", JsonSerializer.Serialize(metadata.KdfParamsJson));
        cmd.Parameters.AddWithValue("$wrapped", metadata.WrappedVaultKey.Ciphertext);
        cmd.Parameters.AddWithValue("$nonce", metadata.WrappedVaultKey.Nonce);
        cmd.Parameters.AddWithValue("$tag", metadata.WrappedVaultKey.Tag);
        cmd.Parameters.AddWithValue("$mfa_enabled", metadata.MfaEnabled ? 1 : 0);
        cmd.Parameters.AddWithValue("$recovery_codes", JsonSerializer.Serialize(metadata.RecoveryCodeHashes ?? []));

        await cmd.ExecuteNonQueryAsync(ct);
        await tx.CommitAsync(ct);
    }

    public async Task<IReadOnlyList<EntrySummary>> GetAllSummariesAsync(CancellationToken ct = default)
    {
        var results = new List<EntrySummary>();
        await using var conn = await OpenConfiguredConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, title, username, url, updated_utc
            FROM entries
            ORDER BY title COLLATE NOCASE ASC;
            """;

        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            results.Add(new EntrySummary(
                Id: Guid.Parse(reader.GetString(0)),
                Title: reader.GetString(1),
                Username: reader.GetString(2),
                Url: reader.IsDBNull(3) ? null : reader.GetString(3),
                UpdatedUtc: DateTimeOffset.Parse(reader.GetString(4), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)));
        }

        return results;
    }

    public async Task<VaultEntryRecord?> GetByIdAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await OpenConfiguredConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, title, username, url, secret_ciphertext, secret_nonce, secret_tag, updated_utc
            FROM entries
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id.ToString("D"));

        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
            return null;

        return new VaultEntryRecord(
            Id: Guid.Parse(reader.GetString(0)),
            Title: reader.GetString(1),
            Username: reader.GetString(2),
            Url: reader.IsDBNull(3) ? null : reader.GetString(3),
            Secret: new EncryptedPayload(
                Ciphertext: (byte[])reader[4],
                Nonce: (byte[])reader[5],
                Tag: (byte[])reader[6]),
            UpdatedUtc: DateTimeOffset.Parse(reader.GetString(7), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind));
    }

    public async Task InsertAsync(VaultEntryRecord record, CancellationToken ct = default)
    {
        await using var conn = await OpenConfiguredConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO entries (
                id, title, username, url, secret_ciphertext, secret_nonce, secret_tag, updated_utc
            ) VALUES (
                $id, $title, $username, $url, $ct, $nonce, $tag, $updated
            );
            """;

        BindEntryParameters(cmd, record);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task UpdateAsync(VaultEntryRecord record, CancellationToken ct = default)
    {
        await using var conn = await OpenConfiguredConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE entries SET
                title = $title,
                username = $username,
                url = $url,
                secret_ciphertext = $ct,
                secret_nonce = $nonce,
                secret_tag = $tag,
                updated_utc = $updated
            WHERE id = $id;
            """;

        BindEntryParameters(cmd, record);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task DeleteAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await OpenConfiguredConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM entries WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id.ToString("D"));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static void BindEntryParameters(SqliteCommand cmd, VaultEntryRecord record)
    {
        cmd.Parameters.AddWithValue("$id", record.Id.ToString("D"));
        cmd.Parameters.AddWithValue("$title", record.Title);
        cmd.Parameters.AddWithValue("$username", record.Username);
        cmd.Parameters.AddWithValue("$url", (object?)record.Url ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$ct", record.Secret.Ciphertext);
        cmd.Parameters.AddWithValue("$nonce", record.Secret.Nonce);
        cmd.Parameters.AddWithValue("$tag", record.Secret.Tag);
        cmd.Parameters.AddWithValue("$updated", record.UpdatedUtc.ToString("O", CultureInfo.InvariantCulture));
    }
}