using Avalonia.Controls;
using Vault.Desktop.Models;
using Vault.Desktop.Views;

namespace Vault.Desktop.Services;

public sealed class VaultDialogService : IVaultDialogService
{
    private readonly Func<Window?> _ownerProvider;
    private int _openDialogCount;

    public VaultDialogService(Func<Window?> ownerProvider)
    {
        _ownerProvider = ownerProvider ?? throw new ArgumentNullException(nameof(ownerProvider));
    }

    public bool IsDialogOpen => Volatile.Read(ref _openDialogCount) > 0;

    public event EventHandler? DialogDeactivated;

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

        await ShowDialogAsync(dialog, owner);
        return dialog.Result;
    }

    public async Task<bool> ConfirmDeleteAsync(string entryTitle)
    {
        var owner = _ownerProvider();
        if (owner is null)
            return false;

        var dialog = new ConfirmDeleteWindow();
        dialog.SetEntryTitle(entryTitle);

        await ShowDialogAsync(dialog, owner);
        return dialog.Confirmed;
    }

    private async Task ShowDialogAsync(Window dialog, Window owner)
    {
        bool isClosing = false;
        dialog.Closing += (_, _) => isClosing = true;
        dialog.Deactivated += (_, _) =>
        {
            if (!isClosing)
            {
                DialogDeactivated?.Invoke(this, EventArgs.Empty);
                dialog.Close();
            }
        };

        Interlocked.Increment(ref _openDialogCount);
        try
        {
            await dialog.ShowDialog<object?>(owner);
        }
        finally
        {
            Interlocked.Decrement(ref _openDialogCount);
        }
    }
}