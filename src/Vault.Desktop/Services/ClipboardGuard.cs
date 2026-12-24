using Avalonia.Input.Platform;

namespace Vault.Desktop.Services;

public sealed class ClipboardGuard : IDisposable
{
    private readonly Func<IClipboard?> _clipboardProvider;
    private CancellationTokenSource? _clearCts;
    private string? _lastCopiedSecret;

    public ClipboardGuard(Func<IClipboard?> clipboardProvider)
    {
        _clipboardProvider = clipboardProvider;
    }

    public async Task CopySecretAsync(string secret, TimeSpan ttl)
    {
        _clearCts?.Cancel();
        _clearCts?.Dispose();
        _clearCts = new CancellationTokenSource();
        var token = _clearCts.Token;

        var clipboard = _clipboardProvider();
        if (clipboard is null) return;

        _lastCopiedSecret = secret;
        await clipboard.SetTextAsync(secret);

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(ttl, token);
                await ClearIfMatchesAsync(secret);
            }
            catch (OperationCanceledException)
            {
                // Superseded by a newer copy or manual lock.
            }
        }, token);
    }

    public async Task ClearIfMatchesAsync(string? expectedSecret = null)
    {
        var clipboard = _clipboardProvider();
        if (clipboard is null) return;

        var current = await clipboard.TryGetTextAsync();
        if (expectedSecret is null || current == expectedSecret || current == _lastCopiedSecret)
        {
            await clipboard.ClearAsync();
            _lastCopiedSecret = null;
        }
    }

    public void Dispose()
    {
        _clearCts?.Cancel();
        _clearCts?.Dispose();
        _lastCopiedSecret = null;
    }
}