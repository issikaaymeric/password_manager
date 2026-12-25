using Vault.Desktop.Models;
using Vault.Core.Security;

namespace Vault.Desktop.Services;

public interface IVaultDialogService
{
    bool IsDialogOpen { get; }
    Task<EntryEditorResult?> ShowEntryEditorAsync(EntryEditorResult? initial = null);
    Task<bool> ConfirmDeleteAsync(string entryTitle);
    Task<bool> ConfirmPlaintextCsvExportAsync();
    Task<string?> PickCsvFileToImportAsync();
    Task<string?> PickCsvFileToExportAsync();
    Task<string?> ShowMfaEnrollmentAsync(VaultMfaEnrollment enrollment);
    Task<string?> ShowMfaVerificationAsync(string title, string message);
    Task ShowMessageAsync(string title, string message);
}