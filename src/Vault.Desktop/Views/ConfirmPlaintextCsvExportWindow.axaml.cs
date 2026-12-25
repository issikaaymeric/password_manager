using Avalonia.Controls;

namespace Vault.Desktop.Views;

public partial class ConfirmPlaintextCsvExportWindow : Window
{
    public bool Confirmed { get; private set; }

    public ConfirmPlaintextCsvExportWindow()
    {
        InitializeComponent();

        CancelButton.Click += (_, _) => Close();
        ExportButton.Click += (_, _) =>
        {
            Confirmed = true;
            Close();
        };
    }
}
