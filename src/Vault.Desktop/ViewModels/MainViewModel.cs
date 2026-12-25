using System.Collections.ObjectModel;
using System.Security.Cryptography;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.Core.Crypto;
using Vault.Core.Data;
using Vault.Core.ImportExport;
using Vault.Core.Models;
using Vault.Core.Security;
using Vault.Desktop.Models;
using Vault.Desktop.Services;

namespace Vault.Desktop.ViewModels;

public partial class MainWindowViewModel : ViewModelBase
{
    private readonly SqliteVaultRepository _repository;
    private readonly VaultUnlockService _unlockService;
    private readonly VaultMfaService _mfaService;
    private readonly CredentialCsvService _credentialCsvService;
    private readonly PasswordGenerator _passwordGenerator = new();
    private readonly ClipboardGuard _clipboardGuard;
    private readonly IVaultDialogService _dialogService;
    private readonly DispatcherTimer _idleTimer;
    private readonly List<EntrySummary> _allEntries = [];
    private int _isLocking;

    private VaultSession? _session;

    [ObservableProperty] private bool _isUnlocked;
    [ObservableProperty] private bool _vaultExists;
    [ObservableProperty] private string _masterPassword = string.Empty;
    [ObservableProperty] private string _statusMessage = "Vault locked";
    [ObservableProperty] private string _searchQuery = string.Empty;
    [ObservableProperty] private EntrySummary? _selectedEntry;
    [ObservableProperty] private string _revealedSecret = string.Empty;
    [ObservableProperty] private bool _isSecretVisible;
    [ObservableProperty] private bool _isMfaEnabled;
    [ObservableProperty] private string _mfaCode = string.Empty;

    public ObservableCollection<EntrySummary> Entries { get; } = [];

    public MainWindowViewModel(ClipboardGuard clipboardGuard, IVaultDialogService dialogService)
    {
        _clipboardGuard = clipboardGuard;
        _dialogService = dialogService;

        string appDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "DragonVault");
        Directory.CreateDirectory(appDir);
        string dbPath = Path.Combine(appDir, "vault.db");
        var mfaSecretStore = new WindowsMfaSecretStore(appDir);

        _repository = new SqliteVaultRepository(dbPath);
        _unlockService = new VaultUnlockService(_repository, new Pbkdf2Kdf(), new AesGcmSecretCipher(), mfaSecretStore);
        _mfaService = new VaultMfaService(_repository, mfaSecretStore);
        _credentialCsvService = new CredentialCsvService(_repository);

        _idleTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(5) };
        _idleTimer.Tick += async (_, _) => await LockVaultAsync();

        _ = InitializeAsync();
    }

    partial void OnSearchQueryChanged(string value) => ApplySearchFilter();

    partial void OnSelectedEntryChanged(EntrySummary? value)
    {
        IsSecretVisible = false;
        RevealedSecret = string.Empty;
    }

    public bool IsDialogOpen => _dialogService.IsDialogOpen;

    public Task LockForWindowEventAsync() => LockVaultAsync();

    private async Task InitializeAsync()
    {
        await _repository.InitializeAsync();
        var metadata = await _repository.GetMetadataAsync();
        VaultExists = metadata is not null;
        IsMfaEnabled = metadata?.MfaEnabled ?? false;
        StatusMessage = VaultExists ? "Enter master password to unlock" : "Create a master password to initialize vault";
    }

    [RelayCommand]
    private async Task CreateOrUnlockAsync()
    {
        if (string.IsNullOrEmpty(MasterPassword))
        {
            StatusMessage = "Master password is required.";
            return;
        }

        try
        {
            if (!VaultExists)
            {
                await _unlockService.CreateVaultAsync(MasterPassword);
                VaultExists = true;
            }

            _session = await _unlockService.UnlockWithMfaAsync(MasterPassword, MfaCode);
            MasterPassword = string.Empty;
            MfaCode = string.Empty;
            IsUnlocked = true;
            _idleTimer.Start();
            await RefreshEntriesAsync();
            StatusMessage = "Vault unlocked";
        }
        catch (InvalidCredentialsException)
        {
            MasterPassword = string.Empty;
            MfaCode = string.Empty;
            StatusMessage = IsMfaEnabled
                ? "Invalid master password, authenticator code, or recovery code."
                : "Invalid master password.";
        }
        catch (CryptographicException)
        {
            MasterPassword = string.Empty;
            MfaCode = string.Empty;
            StatusMessage = "MFA secret could not be read. Try a recovery code.";
        }
    }

    [RelayCommand]
    private async Task LockVaultAsync()
    {
        if (Interlocked.Exchange(ref _isLocking, 1) != 0)
            return;

        try
        {
            _idleTimer.Stop();
            IsSecretVisible = false;
            RevealedSecret = string.Empty;
            SelectedEntry = null;
            _allEntries.Clear();
            Entries.Clear();

            _session?.Dispose();
            _session = null;
            IsUnlocked = false;
            MfaCode = string.Empty;

            await _clipboardGuard.ClearIfMatchesAsync();
            StatusMessage = "Vault locked";
        }
        finally
        {
            Volatile.Write(ref _isLocking, 0);
        }
    }

    [RelayCommand]
    private async Task CopySelectedSecretAsync()
    {
        if (_session is null || SelectedEntry is null) return;

        var record = await _repository.GetByIdAsync(SelectedEntry.Id);
        if (record is null) return;

        string secret = _session.DecryptSecret(record.Secret, record.Id);
        await _clipboardGuard.CopySecretAsync(secret, TimeSpan.FromSeconds(20));
        StatusMessage = "Copied secret (clears in 20s)";
    }

    [RelayCommand]
    private async Task ToggleRevealAsync()
    {
        if (_session is null || SelectedEntry is null) return;

        if (IsSecretVisible)
        {
            IsSecretVisible = false;
            RevealedSecret = string.Empty;
            return;
        }

        var record = await _repository.GetByIdAsync(SelectedEntry.Id);
        if (record is null) return;

        RevealedSecret = _session.DecryptSecret(record.Secret, record.Id);
        IsSecretVisible = true;
    }

    [RelayCommand]
    private async Task AddEntryAsync()
    {
        var session = _session;
        if (session is null) return;

        var input = await _dialogService.ShowEntryEditorAsync();
        if (input is null || !ReferenceEquals(_session, session)) return;

        var id = Guid.NewGuid();
        var record = new VaultEntryRecord(
            Id: id,
            Title: input.Title,
            Username: input.Username,
            Url: input.Url,
            Secret: session.EncryptSecret(input.Secret, id),
            UpdatedUtc: DateTimeOffset.UtcNow);

        await _repository.InsertAsync(record);
        await RefreshEntriesAsync();
        SelectedEntry = _allEntries.FirstOrDefault(e => e.Id == id);
        StatusMessage = $"Added '{input.Title}'";
    }

    [RelayCommand]
    private async Task EditSelectedEntryAsync()
    {
        var session = _session;
        if (session is null || SelectedEntry is null) return;

        var existing = await _repository.GetByIdAsync(SelectedEntry.Id);
        if (existing is null) return;

        string currentSecret = session.DecryptSecret(existing.Secret, existing.Id);
        var edited = await _dialogService.ShowEntryEditorAsync(
            new EntryEditorResult(existing.Title, existing.Username ?? string.Empty, existing.Url, currentSecret));
        currentSecret = string.Empty;

        if (edited is null || !ReferenceEquals(_session, session)) return;

        var updated = new VaultEntryRecord(
            Id: existing.Id,
            Title: edited.Title,
            Username: edited.Username,
            Url: edited.Url,
            Secret: session.EncryptSecret(edited.Secret, existing.Id),
            UpdatedUtc: DateTimeOffset.UtcNow);

        await _repository.UpdateAsync(updated);
        await RefreshEntriesAsync();
        SelectedEntry = _allEntries.FirstOrDefault(e => e.Id == existing.Id);
        RevealedSecret = string.Empty;
        IsSecretVisible = false;
        StatusMessage = $"Updated '{edited.Title}'";
    }

    [RelayCommand]
    private async Task DeleteSelectedEntryAsync()
    {
        var session = _session;
        if (session is null || SelectedEntry is null) return;

        var target = SelectedEntry;
        bool confirmed = await _dialogService.ConfirmDeleteAsync(target.Title);
        if (!confirmed || !ReferenceEquals(_session, session)) return;

        await _repository.DeleteAsync(target.Id);
        SelectedEntry = null;
        RevealedSecret = string.Empty;
        IsSecretVisible = false;
        await RefreshEntriesAsync();
        StatusMessage = $"Deleted '{target.Title}'";
    }

    [RelayCommand]
    private void GenerateSamplePassword()
    {
        RevealedSecret = _passwordGenerator.Generate(new PasswordPolicy(Length: 24));
        IsSecretVisible = true;
        StatusMessage = "Generated CSPRNG password";
    }

    [RelayCommand]
    private async Task ImportCsvAsync()
    {
        var session = _session;
        if (session is null) return;

        StatusMessage = "Choose a CSV file to import.";
        try
        {
            string? path = await _dialogService.PickCsvFileToImportAsync();
            if (path is null)
            {
                StatusMessage = "CSV import canceled.";
                return;
            }
            if (!ReferenceEquals(_session, session)) return;

            string csv = await File.ReadAllTextAsync(path);
            var report = await _credentialCsvService.ImportAsync(session, csv);
            if (!ReferenceEquals(_session, session)) return;

            SearchQuery = string.Empty;
            await RefreshEntriesAsync();
            StatusMessage = $"Imported {report.ImportedCount} credential{(report.ImportedCount == 1 ? string.Empty : "s")}." +
                (report.SkippedRowCount == 0
                    ? string.Empty
                    : $" Skipped {report.SkippedRowCount} row{(report.SkippedRowCount == 1 ? string.Empty : "s")} with an empty title or password.");
            await _dialogService.ShowMessageAsync("CSV import complete", StatusMessage);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CredentialCsvFormatException or Microsoft.Data.Sqlite.SqliteException or CryptographicException)
        {
            string fileLockHint = ex is IOException
                ? " If the CSV is open in another app, close it and retry."
                : string.Empty;
            StatusMessage = $"CSV import failed: {ex.Message}{fileLockHint}";
            await _dialogService.ShowMessageAsync("CSV import failed", StatusMessage);
        }
    }

    [RelayCommand]
    private async Task ManageMfaAsync()
    {
        var session = _session;
        if (session is null) return;

        if (!IsMfaEnabled)
        {
            var enrollment = _mfaService.CreateEnrollment();
            string? code = await _dialogService.ShowMfaEnrollmentAsync(enrollment);
            if (code is null || !ReferenceEquals(_session, session)) return;

            try
            {
                await _mfaService.EnableAsync(session, enrollment, code);
                IsMfaEnabled = true;
                StatusMessage = "Authenticator MFA enabled.";
            }
            catch (InvalidMfaCodeException ex)
            {
                StatusMessage = ex.Message;
                await _dialogService.ShowMessageAsync("MFA setup failed", ex.Message);
            }
            return;
        }

        string? verificationCode = await _dialogService.ShowMfaVerificationAsync(
            "Disable MFA",
            "Enter a current authenticator code or an unused recovery code.");
        if (verificationCode is null || !ReferenceEquals(_session, session)) return;

        try
        {
            await _mfaService.DisableAsync(session, verificationCode);
            IsMfaEnabled = false;
            StatusMessage = "Authenticator MFA disabled.";
            await _dialogService.ShowMessageAsync("MFA disabled", StatusMessage);
        }
        catch (InvalidMfaCodeException ex)
        {
            StatusMessage = ex.Message;
            await _dialogService.ShowMessageAsync("MFA verification failed", ex.Message);
        }
    }

    [RelayCommand]
    private async Task ExportCsvAsync()
    {
        var session = _session;
        if (session is null) return;

        if (!await _dialogService.ConfirmPlaintextCsvExportAsync() || !ReferenceEquals(_session, session))
            return;

        string? path = await _dialogService.PickCsvFileToExportAsync();
        if (path is null || !ReferenceEquals(_session, session)) return;

        try
        {
            string csv = await _credentialCsvService.ExportAsync(session);
            if (!ReferenceEquals(_session, session)) return;

            await File.WriteAllTextAsync(path, csv);
            StatusMessage = "Credentials exported as unencrypted CSV.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException or CryptographicException)
        {
            StatusMessage = $"CSV export failed: {ex.Message}";
        }
    }

    private async Task RefreshEntriesAsync()
    {
        _allEntries.Clear();
        _allEntries.AddRange(await _repository.GetAllSummariesAsync());
        ApplySearchFilter();
    }

    private void ApplySearchFilter()
    {
        Entries.Clear();
        foreach (var item in _allEntries)
        {
            if (string.IsNullOrWhiteSpace(SearchQuery) ||
                item.Title.Contains(SearchQuery, StringComparison.OrdinalIgnoreCase) ||
                item.Username?.Contains(SearchQuery, StringComparison.OrdinalIgnoreCase) == true ||
                item.Url?.Contains(SearchQuery, StringComparison.OrdinalIgnoreCase) == true)
            {
                Entries.Add(item);
            }
        }
    }
}