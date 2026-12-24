using Vault.Desktop.Models;

namespace Vault.Desktop.Services;

public interface IVaultDialogService
{
    Task<EntryEditorResult?> ShowEntryEditorAsync(EntryEditorResult? initial = null);
    Task<bool> ConfirmDeleteAsync(string entryTitle);
}