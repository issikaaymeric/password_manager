using Avalonia.Controls;
using Vault.Core.Security;

namespace Vault.Desktop.Views;

public partial class MfaEnrollmentWindow : Window
{
    public string? VerificationCode { get; private set; }

    public MfaEnrollmentWindow()
    {
        InitializeComponent();
        EnableButton.Click += (_, _) =>
        {
            string code = VerificationCodeBox.Text?.Trim() ?? string.Empty;
            if (SavedCodesCheckBox.IsChecked != true)
            {
                ValidationText.Text = "Save the recovery codes before enabling MFA.";
                return;
            }

            if (code.Length != 6 || code.Any(character => character is < '0' or > '9'))
            {
                ValidationText.Text = "Enter the six-digit code shown by your authenticator.";
                return;
            }

            VerificationCode = code;
            Close();
        };
    }

    public void SetEnrollment(VaultMfaEnrollment enrollment)
    {
        SecretBox.Text = enrollment.Secret;
        RecoveryCodesBox.Text = string.Join(Environment.NewLine, enrollment.RecoveryCodes);
    }
}
