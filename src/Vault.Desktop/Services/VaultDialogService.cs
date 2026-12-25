using Avalonia.Controls;
using Avalonia.Platform.Storage;
using Vault.Core.Security;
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

    public async Task<bool> ConfirmPlaintextCsvExportAsync()
    {
        var owner = _ownerProvider();
        if (owner is null)
            return false;

        var dialog = new ConfirmPlaintextCsvExportWindow();
        await ShowDialogAsync(dialog, owner);
        return dialog.Confirmed;
    }

    public async Task<string?> PickCsvFileToImportAsync()
    {
        var owner = _ownerProvider();
        if (owner is null)
            return null;

        Interlocked.Increment(ref _openDialogCount);
        try
        {
            var files = await owner.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Import credentials from CSV",
                AllowMultiple = false,
                FileTypeFilter = [new FilePickerFileType("CSV files") { Patterns = ["*.csv"] }]
            });

            return files.Count == 0 ? null : files[0].Path.LocalPath;
        }
        finally
        {
            Interlocked.Decrement(ref _openDialogCount);
        }
    }

    public async Task<string?> PickCsvFileToExportAsync()
    {
        var owner = _ownerProvider();
        if (owner is null)
            return null;

        Interlocked.Increment(ref _openDialogCount);
        try
        {
            var file = await owner.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "Export credentials to CSV",
                SuggestedFileName = "dragonvault-credentials.csv",
                DefaultExtension = "csv",
                ShowOverwritePrompt = true,
                FileTypeChoices = [new FilePickerFileType("CSV files") { Patterns = ["*.csv"] }]
            });

            return file?.Path.LocalPath;
        }
        finally
        {
            Interlocked.Decrement(ref _openDialogCount);
        }
    }

    public async Task<string?> ShowMfaEnrollmentAsync(VaultMfaEnrollment enrollment)
    {
        var owner = _ownerProvider();
        if (owner is null)
            return null;

        var dialog = new MfaEnrollmentWindow();
        dialog.SetEnrollment(enrollment);
        await ShowDialogAsync(dialog, owner);
        return dialog.VerificationCode;
    }

    public async Task<string?> ShowMfaVerificationAsync(string title, string message)
    {
        var owner = _ownerProvider();
        if (owner is null)
            return null;

        var dialog = new MfaVerificationWindow();
        dialog.SetPrompt(title, message);
        await ShowDialogAsync(dialog, owner);
        return dialog.VerificationCode;
    }

    public async Task ShowMessageAsync(string title, string message)
    {
        var owner = _ownerProvider();
        if (owner is null)
            return;

        var dialog = new MessageWindow();
        dialog.SetMessage(title, message);
        await ShowDialogAsync(dialog, owner);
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