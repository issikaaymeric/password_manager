using Avalonia.Controls;

namespace Vault.Desktop.Views;

public partial class MessageWindow : Window
{
    public MessageWindow()
    {
        InitializeComponent();
        CloseButton.Click += (_, _) => Close();
    }

    public void SetMessage(string title, string message)
    {
        Title = title;
        HeadingText.Text = title;
        MessageText.Text = message;
    }
}
