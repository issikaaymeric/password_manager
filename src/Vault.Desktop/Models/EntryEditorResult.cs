namespace Vault.Desktop.Models;

public sealed record EntryEditorResult(
    string Title,
    string Username,
    string? Url,
    string Secret
);