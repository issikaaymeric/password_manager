using Vault.Desktop.Models;

namespace Vault.Desktop.Services;

public interface IVaultDialogService
{
    bool IsDialogOpen { get; }
    Task<EntryEditorResult?> ShowEntryEditorAsync(EntryEditorResult? initial = null);
    Task<bool> ConfirmDeleteAsync(string entryTitle);
    Task<bool> ConfirmPlaintextCsvExportAsync();
    Task<string?> PickCsvFileToImportAsync();
    Task<string?> PickCsvFileToExportAsync();
    Task ShowCsvImportMessageAsync(string title, string message);
}