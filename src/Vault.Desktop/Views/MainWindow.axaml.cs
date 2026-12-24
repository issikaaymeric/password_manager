using Avalonia;
using Avalonia.Controls;
using Vault.Desktop.ViewModels;

namespace Vault.Desktop.Views;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        Deactivated += OnDeactivated;
        PropertyChanged += OnPropertyChanged;
    }

    private async void OnDeactivated(object? sender, EventArgs e)
    {
        if (DataContext is MainWindowViewModel { IsDialogOpen: true })
            return;

        await LockVaultAsync();
    }

    private async void OnPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == Window.WindowStateProperty && WindowState == WindowState.Minimized)
            await LockVaultAsync();
    }

    private Task LockVaultAsync() =>
        DataContext is MainWindowViewModel viewModel
            ? viewModel.LockForWindowEventAsync()
            : Task.CompletedTask;
}