using Avalonia.Controls;
using Vault.Core.Security;
using Vault.Desktop.Models;

namespace Vault.Desktop.Views;

public partial class EntryEditorWindow : Window
{
    private readonly PasswordGenerator _generator = new();

    public EntryEditorResult? Result { get; private set; }

    public EntryEditorWindow()
    {
        InitializeComponent();

        GenerateButton.Click += (_, _) =>
        {
            SecretBox.Text = _generator.Generate(new PasswordPolicy(Length: 24));
            SecretBox.PasswordChar = '\0';
        };

        CancelButton.Click += (_, _) => Close();

        SaveButton.Click += (_, _) =>
        {
            var title = TitleBox.Text?.Trim() ?? string.Empty;
            var username = UsernameBox.Text?.Trim() ?? string.Empty;
            var secret = SecretBox.Text ?? string.Empty;

            if (string.IsNullOrWhiteSpace(title) || string.IsNullOrEmpty(secret))
                return;

            var url = string.IsNullOrWhiteSpace(UrlBox.Text) ? null : UrlBox.Text.Trim();
            Result = new EntryEditorResult(title, username, url, secret);
            Close();
        };
    }

    public void LoadExisting(string title, string username, string? url, string secret)
    {
        Title = "Edit Entry";
        TitleBox.Text = title;
        UsernameBox.Text = username;
        UrlBox.Text = url;
        SecretBox.Text = secret;
    }
}