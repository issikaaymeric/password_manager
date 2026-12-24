using Avalonia.Controls;

namespace Vault.Desktop.Views;

public partial class ConfirmDeleteWindow : Window
{
    public bool Confirmed { get; private set; }

    public ConfirmDeleteWindow()
    {
        InitializeComponent();

        CancelButton.Click += (_, _) => Close();
        DeleteButton.Click += (_, _) =>
        {
            Confirmed = true;
            Close();
        };
    }

    public void SetEntryTitle(string entryTitle)
    {
        MessageText.Text = $"'{entryTitle}' will be permanently removed from the local SQLite vault.";
    }
}