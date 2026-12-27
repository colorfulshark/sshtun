using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using SSHTun.Core.Models;
using SSHTun.Core.Services;

namespace SSHTun.App.Dialogs;

/// <summary>
/// Native WinUI 3 wizard dialog to preview and selectively import hosts and forwarding rules
/// from `~/.ssh/config` via `config.preview_ssh_config` and `config.import_ssh_config`.
/// </summary>
public static class SshConfigImportDialog
{
    public sealed record ImportSelection(string? Path, List<string> HostIds, List<string> TunnelIds, string ConflictPolicy);

    public static async Task<ImportSelection?> ShowAsync(
        XamlRoot xamlRoot,
        Func<string?, Task<SshConfigImportPreviewDto>> previewFunc)
    {
        var defaultPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".ssh",
            "config");

        var pathBox = new TextBox
        {
            Header = "OpenSSH Config Path",
            Text = defaultPath,
        };
        var scanBtn = new Button { Content = "Scan Config" };
        var statusBar = new InfoBar { IsOpen = false, IsClosable = false };

        var conflictCombo = new ComboBox
        {
            Header = "When ID already exists",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = new[] { "Skip existing", "Overwrite existing", "Rename imported (-2)" },
            SelectedIndex = 0,
        };

        var hostsPanel = new StackPanel { Spacing = 4 };
        var tunnelsPanel = new StackPanel { Spacing = 4 };
        var hostChecks = new List<(string Id, CheckBox Box)>();
        var tunnelChecks = new List<(string Id, CheckBox Box)>();

        async Task RunScanAsync()
        {
            statusBar.IsOpen = false;
            hostsPanel.Children.Clear();
            tunnelsPanel.Children.Clear();
            hostChecks.Clear();
            tunnelChecks.Clear();

            try
            {
                var pathArg = string.IsNullOrWhiteSpace(pathBox.Text) ? null : pathBox.Text.Trim();
                var preview = await previewFunc(pathArg);

                foreach (var h in preview.Hosts)
                {
                    var cb = new CheckBox
                    {
                        Content = $"{h.Id}  ({h.Username}@{h.Hostname}:{h.Port})",
                        IsChecked = true,
                    };
                    hostChecks.Add((h.Id, cb));
                    hostsPanel.Children.Add(cb);
                }

                foreach (var t in preview.Tunnels)
                {
                    var cb = new CheckBox
                    {
                        Content = $"[{t.ShortModeLabel}] {t.Id} — {TunnelFormatter.FormatDirectionFlow(t)}",
                        IsChecked = true,
                    };
                    tunnelChecks.Add((t.Id, cb));
                    tunnelsPanel.Children.Add(cb);
                }

                statusBar.Severity = InfoBarSeverity.Informational;
                statusBar.Message = $"Found {preview.Hosts.Count} host(s) and {preview.Tunnels.Count} tunnel rule(s).";
                statusBar.IsOpen = true;
            }
            catch (Exception ex)
            {
                statusBar.Severity = InfoBarSeverity.Error;
                statusBar.Message = ex.Message;
                statusBar.IsOpen = true;
            }
        }

        scanBtn.Click += async (_, _) => await RunScanAsync();

        var root = new StackPanel { Spacing = 10, MinWidth = 480 };
        root.Children.Add(pathBox);
        root.Children.Add(scanBtn);
        root.Children.Add(statusBar);
        root.Children.Add(conflictCombo);
        root.Children.Add(new TextBlock { Text = "SSH Hosts", FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        root.Children.Add(hostsPanel);
        root.Children.Add(new TextBlock { Text = "Tunnel Forwarding Rules", FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        root.Children.Add(tunnelsPanel);

        var dlg = new ContentDialog
        {
            XamlRoot = xamlRoot,
            Title = "Import from ~/.ssh/config",
            PrimaryButtonText = "Import Selected",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            Content = new ScrollViewer { MaxHeight = 500, Content = root },
        };

        // Kick off initial scan automatically when dialog opens
        dlg.Opened += async (_, _) => await RunScanAsync();

        var res = await dlg.ShowAsync();
        if (res != ContentDialogResult.Primary)
        {
            return null;
        }

        var selectedHosts = hostChecks.Where(x => x.Box.IsChecked == true).Select(x => x.Id).ToList();
        var selectedTunnels = tunnelChecks.Where(x => x.Box.IsChecked == true).Select(x => x.Id).ToList();
        var policy = conflictCombo.SelectedIndex switch
        {
            1 => ConflictPolicies.Overwrite,
            2 => ConflictPolicies.Rename,
            _ => ConflictPolicies.Skip,
        };

        return new ImportSelection(
            string.IsNullOrWhiteSpace(pathBox.Text) ? null : pathBox.Text.Trim(),
            selectedHosts,
            selectedTunnels,
            policy);
    }
}
