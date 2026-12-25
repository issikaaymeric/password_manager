using System.Globalization;
using System.Text;
using Microsoft.VisualBasic.FileIO;
using Vault.Core.Data;
using Vault.Core.Models;
using Vault.Core.Security;

namespace Vault.Core.ImportExport;

public sealed record CredentialCsvEntry(string Title, string Username, string? Url, string Password);

public sealed record CredentialCsvParseResult(
    IReadOnlyList<CredentialCsvEntry> Entries,
    int SkippedRowCount);

public sealed record CredentialCsvImportReport(int ImportedCount, int SkippedRowCount);

public sealed class CredentialCsvFormatException : FormatException
{
    public CredentialCsvFormatException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}

public sealed class CredentialCsvService
{
    private readonly IEntryRepository _entryRepository;

    public CredentialCsvService(IEntryRepository entryRepository)
    {
        _entryRepository = entryRepository ?? throw new ArgumentNullException(nameof(entryRepository));
    }

    public async Task<string> ExportAsync(VaultSession activeSession, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(activeSession);

        var summaries = await _entryRepository.GetAllSummariesAsync(ct);
        var entries = new List<CredentialCsvEntry>(summaries.Count);

        foreach (var summary in summaries)
        {
            ct.ThrowIfCancellationRequested();
            var record = await _entryRepository.GetByIdAsync(summary.Id, ct);
            if (record is null)
                continue;

            entries.Add(new CredentialCsvEntry(
                record.Title,
                record.Username ?? string.Empty,
                record.Url,
                activeSession.DecryptSecret(record.Secret, record.Id)));
        }

        return Write(entries);
    }

    public async Task<CredentialCsvImportReport> ImportAsync(
        VaultSession activeSession,
        string csv,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(activeSession);
        var parsed = Parse(csv);

        foreach (var entry in parsed.Entries)
        {
            ct.ThrowIfCancellationRequested();
            var id = Guid.NewGuid();
            await _entryRepository.InsertAsync(new VaultEntryRecord(
                id,
                entry.Title,
                entry.Username,
                entry.Url,
                activeSession.EncryptSecret(entry.Password, id),
                DateTimeOffset.UtcNow), ct);
        }

        return new CredentialCsvImportReport(parsed.Entries.Count, parsed.SkippedRowCount);
    }

    public static CredentialCsvParseResult Parse(string csv)
    {
        ArgumentNullException.ThrowIfNull(csv);

        try
        {
            using var reader = new StringReader(csv);
            using var parser = new TextFieldParser(reader)
            {
                TextFieldType = FieldType.Delimited,
                HasFieldsEnclosedInQuotes = true,
                TrimWhiteSpace = false
            };
            parser.SetDelimiters(",");

            if (parser.EndOfData)
                throw new CredentialCsvFormatException("The CSV file is empty.");

            string[] headers = parser.ReadFields()
                ?? throw new CredentialCsvFormatException("The CSV header is missing.");
            var columns = ResolveColumns(headers);
            var entries = new List<CredentialCsvEntry>();
            int skippedRows = 0;

            while (!parser.EndOfData)
            {
                string[] fields = parser.ReadFields()
                    ?? throw new CredentialCsvFormatException($"Could not read the CSV row at line {parser.LineNumber}.");

                if (fields.Length != headers.Length)
                    throw new CredentialCsvFormatException($"The CSV row at line {parser.LineNumber} has an unexpected number of fields.");

                string title = fields[columns.Title].Trim();
                string password = fields[columns.Password];
                if (string.IsNullOrWhiteSpace(title))
                {
                    skippedRows++;
                    continue;
                }
                if (string.IsNullOrEmpty(password))
                {
                    skippedRows++;
                    continue;
                }

                string username = columns.Username is int usernameIndex
                    ? fields[usernameIndex]
                    : string.Empty;
                string? url = columns.Url is int urlIndex && !string.IsNullOrWhiteSpace(fields[urlIndex])
                    ? fields[urlIndex]
                    : null;

                entries.Add(new CredentialCsvEntry(title, username, url, password));
            }

            return new CredentialCsvParseResult(entries, skippedRows);
        }
        catch (MalformedLineException ex)
        {
            throw new CredentialCsvFormatException("The CSV file contains invalid quoting or formatting.", ex);
        }
    }

    public static string Write(IEnumerable<CredentialCsvEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);

        var output = new StringBuilder();
        output.AppendLine("title,username,url,password");
        foreach (var entry in entries)
        {
            ArgumentNullException.ThrowIfNull(entry);
            output.Append(Escape(entry.Title)).Append(',')
                .Append(Escape(entry.Username)).Append(',')
                .Append(Escape(entry.Url ?? string.Empty)).Append(',')
                .Append(Escape(entry.Password)).AppendLine();
        }

        return output.ToString();
    }

    private static (int Title, int? Username, int? Url, int Password) ResolveColumns(string[] headers)
    {
        var normalized = headers.Select(NormalizeHeader).ToArray();
        int? title = FindColumn(normalized, "title", "name");
        int? username = FindColumn(normalized, "username", "user name", "login", "login_username");
        int? url = FindColumn(normalized, "url", "website", "website url");
        int? password = FindColumn(normalized, "password", "secret", "login_password");

        if (title is null || password is null)
            throw new CredentialCsvFormatException("The CSV must contain a title/name column and a password column.");

        return (title.Value, username, url, password.Value);
    }

    private static string NormalizeHeader(string header) =>
        header.Trim().TrimStart('\uFEFF').ToLower(CultureInfo.InvariantCulture);

    private static int? FindColumn(string[] headers, params string[] aliases)
    {
        for (int index = 0; index < headers.Length; index++)
        {
            if (aliases.Contains(headers[index], StringComparer.Ordinal))
                return index;
        }

        return null;
    }

    private static string Escape(string value)
    {
        if (value.IndexOfAny([',', '"', '\r', '\n']) < 0 &&
            (value.Length == 0 || (!char.IsWhiteSpace(value[0]) && !char.IsWhiteSpace(value[^1]))))
            return value;

        return $"\"{value.Replace("\"", "\"\"")}\"";
    }
}
