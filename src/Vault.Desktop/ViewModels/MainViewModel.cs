using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.Core.Crypto;
using Vault.Core.Data;
using Vault.Core.Models;
using Vault.Core.Security;
using Vault.Desktop.Services;

namespace Vault.Desktop.ViewModels;

public partial class MainWindowViewModel : ViewModelBase
{
    private readonly SqliteVaultRepository _repository;
    private readonly VaultUnlockService _unlockService;
    private readonly PasswordGenerator _passwordGenerator = new();
    private readonly ClipboardGuard _clipboardGuard;
    private readonly DispatcherTimer _idleTimer;

    private VaultSession? _session;

    [ObservableProperty] private bool _isUnlocked;
    [ObservableProperty] private bool _vaultExists;
    [ObservableProperty] private string _masterPassword = string.Empty;
    [ObservableProperty] private string _statusMessage = "Vault locked";
    [ObservableProperty] private string _searchQuery = string.Empty;
    [ObservableProperty] private EntrySummary? _selectedEntry;
    [ObservableProperty] private string _revealedSecret = string.Empty;
    [ObservableProperty] private bool _isSecretVisible;

    public ObservableCollection<EntrySummary> Entries { get; } = [];

    public MainWindowViewModel(ClipboardGuard clipboardGuard)
    {
        _clipboardGuard = clipboardGuard;

        string appDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "DragonVault");
        Directory.CreateDirectory(appDir);
        string dbPath = Path.Combine(appDir, "vault.db");

        _repository = new SqliteVaultRepository(dbPath);
        _unlockService = new VaultUnlockService(_repository, new Pbkdf2Kdf(), new AesGcmSecretCipher());

        _idleTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(5) };
        _idleTimer.Tick += async (_, _) => await LockVaultAsync();

        _ = InitializeAsync();
    }

    private async Task InitializeAsync()
    {
        await _repository.InitializeAsync();
        VaultExists = await _repository.GetMetadataAsync() is not null;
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

            _session = await _unlockService.UnlockAsync(MasterPassword);
            MasterPassword = string.Empty;
            IsUnlocked = true;
            _idleTimer.Start();
            await RefreshEntriesAsync();
            StatusMessage = "Vault unlocked";
        }
        catch (InvalidCredentialsException)
        {
            MasterPassword = string.Empty;
            StatusMessage = "Invalid master password.";
        }
    }

    [RelayCommand]
    private async Task LockVaultAsync()
    {
        _idleTimer.Stop();
        IsSecretVisible = false;
        RevealedSecret = string.Empty;
        SelectedEntry = null;
        Entries.Clear();

        _session?.Dispose();
        _session = null;
        IsUnlocked = false;

        await _clipboardGuard.ClearIfMatchesAsync();
        StatusMessage = "Vault locked";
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
    private void GenerateSamplePassword()
    {
        RevealedSecret = _passwordGenerator.Generate(new PasswordPolicy(Length: 24));
        IsSecretVisible = true;
        StatusMessage = "Generated CSPRNG password";
    }

    private async Task RefreshEntriesAsync()
    {
        Entries.Clear();
        var items = await _repository.GetAllSummariesAsync();
        foreach (var item in items)
        {
            if (string.IsNullOrWhiteSpace(SearchQuery) ||
                item.Title.Contains(SearchQuery, StringComparison.OrdinalIgnoreCase) ||
                item.Username?.Contains(SearchQuery, StringComparison.OrdinalIgnoreCase) == true)
            {
                Entries.Add(item);
            }
        }
    }
}