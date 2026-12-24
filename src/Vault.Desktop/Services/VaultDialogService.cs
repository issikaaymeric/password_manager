using Avalonia.Controls;
using Vault.Desktop.Models;
using Vault.Desktop.Views;

namespace Vault.Desktop.Services;

public sealed class VaultDialogService : IVaultDialogService
{
    private readonly Func<Window?> _ownerProvider;

    public VaultDialogService(Func<Window?> ownerProvider)
    {
        _ownerProvider = ownerProvider ?? throw new ArgumentNullException(nameof(ownerProvider));
    }

    public async Task<EntryEditorResult?> ShowEntryEditorAsync(EntryEditorResult? initial = null)
    {
        var owner = _ownerProvider();
        if (owner is null)
            return null;

        var dialog = new EntryEditorWindow();
        if (initial is not null)
        {
            dialog.LoadExisting(initial.Title, initial.Username, initial.Url, initial.Secret);
        }

        await dialog.ShowDialog<object?>(owner);
        return dialog.Result;
    }

    public async Task<bool> ConfirmDeleteAsync(string entryTitle)
    {
        var owner = _ownerProvider();
        if (owner is null)
            return false;

        var dialog = new ConfirmDeleteWindow();
        dialog.SetEntryTitle(entryTitle);

        await dialog.ShowDialog<object?>(owner);
        return dialog.Confirmed;
    }
}