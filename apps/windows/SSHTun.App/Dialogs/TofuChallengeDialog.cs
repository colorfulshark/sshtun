using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using SSHTun.Core.Models;

namespace SSHTun.App.Dialogs;

/// <summary>
/// Interactive TOFU host key verification dialog (`auth.host_key_verify`).
/// Supports remote auto-dismissal if another connected client resolves the challenge first.
/// </summary>
public static class TofuChallengeDialog
{
    public static ContentDialog Create(
        XamlRoot xamlRoot,
        HostKeyChallengeDto challenge,
        Action<string> onDecision)
    {
        var body = new StackPanel { Spacing = 10, MinWidth = 440 };
        body.Children.Add(new TextBlock
        {
            Text = $"The authenticity of host '{challenge.HostId}' ({challenge.Hostname}:{challenge.Port}) cannot be verified.",
            TextWrapping = TextWrapping.Wrap,
        });
        body.Children.Add(new TextBlock
        {
            Text = $"Key Algorithm: {challenge.Algorithm}",
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
        });
        body.Children.Add(new TextBox
        {
            Header = "SHA-256 Fingerprint",
            Text = challenge.FingerprintSha256,
            IsReadOnly = true,
            FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"),
        });
        body.Children.Add(new TextBlock
        {
            Text = "Are you sure you want to continue connecting?",
            Opacity = 0.85,
        });

        var dlg = new ContentDialog
        {
            XamlRoot = xamlRoot,
            Title = "Verify Unknown SSH Host Key (TOFU)",
            PrimaryButtonText = "Accept & Save",
            SecondaryButtonText = "Accept Once",
            CloseButtonText = "Reject",
            DefaultButton = ContentDialogButton.Close,
            Content = body,
        };

        dlg.PrimaryButtonClick += (_, _) => onDecision(HostKeyDecisions.AcceptAndSave);
        dlg.SecondaryButtonClick += (_, _) => onDecision(HostKeyDecisions.AcceptOnce);
        dlg.CloseButtonClick += (_, _) => onDecision(HostKeyDecisions.Reject);

        return dlg;
    }
}
