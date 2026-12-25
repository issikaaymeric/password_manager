using Avalonia.Controls;

namespace Vault.Desktop.Views;

public partial class MfaVerificationWindow : Window
{
    public string? VerificationCode { get; private set; }

    public MfaVerificationWindow()
    {
        InitializeComponent();
        VerifyButton.Click += (_, _) =>
        {
            string code = VerificationCodeBox.Text?.Trim() ?? string.Empty;
            if (string.IsNullOrEmpty(code))
                return;

            VerificationCode = code;
            Close();
        };
    }

    public void SetPrompt(string title, string message)
    {
        Title = title;
        HeadingText.Text = title;
        MessageText.Text = message;
    }
}
