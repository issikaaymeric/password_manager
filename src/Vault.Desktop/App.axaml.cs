using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Vault.Desktop.Services;
using Vault.Desktop.ViewModels;
using Vault.Desktop.Views;

namespace Vault.Desktop;

public partial class App : Application
{
    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var mainWindow = new MainWindow();
            var clipboardGuard = new ClipboardGuard(() => mainWindow.Clipboard);
            var dialogService = new VaultDialogService(() => mainWindow);
            var viewModel = new MainWindowViewModel(clipboardGuard, dialogService);
            dialogService.DialogDeactivated += async (_, _) => await viewModel.LockForWindowEventAsync();
            mainWindow.DataContext = viewModel;
            desktop.MainWindow = mainWindow;
        }

        base.OnFrameworkInitializationCompleted();
    }
}