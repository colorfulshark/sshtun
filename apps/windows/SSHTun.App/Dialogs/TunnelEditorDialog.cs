using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using SSHTun.Core.Models;
using SSHTun.Core.Services;

namespace SSHTun.App.Dialogs;

/// <summary>
/// Native WinUI 3 ContentDialog supporting all 4 SSH tunnel modes (`L-R`, `R-L`, `-D`, `-R`)
/// with dynamic mode fields, live `system.probe_port` local port probing, `GatewayPorts` guidance,
/// and `-R` CIDR allowlist validation.
/// </summary>
public static class TunnelEditorDialog
{
    public static async Task<TunnelConfigDto?> ShowAsync(
        XamlRoot xamlRoot,
        TunnelConfigDto? existing,
        IReadOnlyList<HostConfigDto> hosts,
        CredentialManagerService credentials,
        Func<string, ushort, Task<ProbePortResultDto?>> probePortAsync)
    {
        bool isEdit = existing is not null;
        var hostIds = hosts.Select(h => h.Id).ToList();

        var errorBar = new InfoBar
        {
            Severity = InfoBarSeverity.Error,
            IsOpen = false,
            IsClosable = false,
        };

        var hintBar = new InfoBar
        {
            Severity = InfoBarSeverity.Informational,
            IsOpen = true,
            IsClosable = false,
        };

        var idBox = new TextBox
        {
            Header = "Tunnel ID",
            PlaceholderText = "e.g. prod-db",
            Text = existing?.Id ?? string.Empty,
            IsReadOnly = isEdit,
        };

        var hostCombo = new ComboBox
        {
            Header = "SSH Host",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = hostIds,
            SelectedIndex = Math.Max(0, hostIds.FindIndex(h => h == existing?.HostId)),
        };

        var modeCombo = new ComboBox
        {
            Header = "Tunnel Mode",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = new[]
            {
                "L-R  Local Port Forward (-L)",
                "R-L  Remote Port Forward (-R)",
                "-D   Local Dynamic SOCKS5 (-D)",
                "-R   Remote Reverse SOCKS5 (-R port)",
            },
            SelectedIndex = existing?.Mode switch
            {
                TunnelModes.RemoteForward => 1,
                TunnelModes.LocalDynamic => 2,
                TunnelModes.RemoteDynamic => 3,
                _ => 0,
            },
        };

        // Endpoint inputs
        var localBindBox = new TextBox { Header = "Local Bind Address", Text = existing?.LocalBind ?? "127.0.0.1" };
        var localPortBox = new NumberBox
        {
            Header = "Local Port",
            Minimum = 0,
            Maximum = 65535,
            Value = existing?.LocalPort ?? 15432,
            SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact,
        };
        var probePortBtn = new Button { Content = "Check Port Availability" };
        var probeStatusText = new TextBlock
        {
            VerticalAlignment = VerticalAlignment.Center,
            Opacity = 0.85,
        };
        var probeRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 10,
            Children = { probePortBtn, probeStatusText },
        };

        var remoteHostBox = new TextBox { Header = "Remote Target Host", PlaceholderText = "10.0.1.5", Text = existing?.RemoteHost ?? "127.0.0.1" };
        var remoteBindBox = new TextBox { Header = "Remote Bind Address", Text = existing?.RemoteBind ?? "127.0.0.1" };
        var remotePortBox = new NumberBox
        {
            Header = "Remote Port",
            Minimum = 0,
            Maximum = 65535,
            Value = existing?.RemotePort ?? 5432,
            SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact,
        };
        var localHostBox = new TextBox { Header = "Local Target Host", Text = existing?.LocalHost ?? "127.0.0.1" };

        // SOCKS5 optional auth
        var socksUserBox = new TextBox
        {
            Header = "SOCKS5 Username (optional)",
            Text = existing?.Auth?.Username ?? string.Empty,
        };
        var socksPassBox = new PasswordBox
        {
            Header = existing?.Auth is not null
                ? "SOCKS5 Password (stored in Credential Manager — leave blank to keep)"
                : "SOCKS5 Password (optional, stored in Credential Manager)",
        };

        // -R ACL controls
        var cidrBox = new TextBox
        {
            Header = "Allowed Local Outbound CIDRs (comma-separated, e.g. 192.168.50.0/24, 10.0.0.0/8)",
            Text = existing?.AllowCidrs is { Count: > 0 } ? string.Join(", ", existing.AllowCidrs) : "127.0.0.1/32",
        };
        var allowAllToggle = new CheckBox
        {
            Content = "Allow all local destinations when CIDR list is empty (use with caution)",
            IsChecked = existing?.AllowAll ?? false,
        };

        var autoStartCheck = new CheckBox
        {
            Content = "Auto-start tunnel when SSHTun daemon launches",
            IsChecked = existing?.AutoStart ?? false,
        };

        var flowPreview = new TextBlock
        {
            FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"),
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap,
            Opacity = 0.9,
        };

        void UpdateVisibilityAndPreview()
        {
            int m = modeCombo.SelectedIndex;
            localBindBox.Visibility = (m == 0 || m == 2) ? Visibility.Visible : Visibility.Collapsed;
            probeRow.Visibility = (m == 0 || m == 2) ? Visibility.Visible : Visibility.Collapsed;
            localHostBox.Visibility = (m == 1) ? Visibility.Visible : Visibility.Collapsed;
            localPortBox.Visibility = (m == 0 || m == 1 || m == 2) ? Visibility.Visible : Visibility.Collapsed;

            remoteHostBox.Visibility = (m == 0) ? Visibility.Visible : Visibility.Collapsed;
            remoteBindBox.Visibility = (m == 1 || m == 3) ? Visibility.Visible : Visibility.Collapsed;
            remotePortBox.Visibility = (m == 0 || m == 1 || m == 3) ? Visibility.Visible : Visibility.Collapsed;

            socksUserBox.Visibility = (m == 2 || m == 3) ? Visibility.Visible : Visibility.Collapsed;
            socksPassBox.Visibility = (m == 2 || m == 3) ? Visibility.Visible : Visibility.Collapsed;
            cidrBox.Visibility = (m == 3) ? Visibility.Visible : Visibility.Collapsed;
            allowAllToggle.Visibility = (m == 3) ? Visibility.Visible : Visibility.Collapsed;

            hintBar.Message = m switch
            {
                0 => "L-R: Local listener forwards traffic through SSH to a remote host:port.",
                1 => "R-L: Remote SSH server listens and forwards back to your local host:port. Binding non-loopback addresses requires `GatewayPorts yes` in remote sshd_config.",
                2 => "-D: Local SOCKS5 proxy resolves DNS remotely over SSH (no local DNS leak).",
                _ => "-R Reverse SOCKS5: Remote host connects back through SSH to reach your local network. Bound to remote 127.0.0.1 by default and protected by local CIDR allowlist ACL.",
            };

            var previewCfg = BuildDraftConfig(existing, idBox.Text.Trim(), hostCombo.SelectedItem as string ?? string.Empty,
                m, localBindBox.Text, localPortBox.Value, remoteHostBox.Text, remoteBindBox.Text,
                remotePortBox.Value, localHostBox.Text, socksUserBox.Text, socksPassBox.Password,
                cidrBox.Text, allowAllToggle.IsChecked == true, autoStartCheck.IsChecked == true, null);
            flowPreview.Text = "Flow: " + TunnelFormatter.FormatDirectionFlow(previewCfg);
        }

        probePortBtn.Click += async (_, _) =>
        {
            var bind = string.IsNullOrWhiteSpace(localBindBox.Text) ? "127.0.0.1" : localBindBox.Text.Trim();
            var p = double.IsNaN(localPortBox.Value) ? 0 : (int)Math.Round(localPortBox.Value);
            if (p is < 1 or > 65535)
            {
                probeStatusText.Text = "Enter port 1..65535 to probe.";
                return;
            }
            probeStatusText.Text = "Probing…";
            var res = await probePortAsync(bind, (ushort)p);
            probeStatusText.Text = res is null
                ? "Daemon unreachable"
                : res.Available ? $"✓ {bind}:{p} is available" : $"✗ {bind}:{p} is already in use";
        };

        modeCombo.SelectionChanged += (_, _) => UpdateVisibilityAndPreview();
        localBindBox.TextChanged += (_, _) => UpdateVisibilityAndPreview();
        localPortBox.ValueChanged += (_, _) => UpdateVisibilityAndPreview();
        remoteHostBox.TextChanged += (_, _) => UpdateVisibilityAndPreview();
        remoteBindBox.TextChanged += (_, _) => UpdateVisibilityAndPreview();
        remotePortBox.ValueChanged += (_, _) => UpdateVisibilityAndPreview();
        localHostBox.TextChanged += (_, _) => UpdateVisibilityAndPreview();
        cidrBox.TextChanged += (_, _) => UpdateVisibilityAndPreview();
        allowAllToggle.Checked += (_, _) => UpdateVisibilityAndPreview();
        allowAllToggle.Unchecked += (_, _) => UpdateVisibilityAndPreview();

        UpdateVisibilityAndPreview();

        var form = new StackPanel { Spacing = 10, MinWidth = 460 };
        form.Children.Add(errorBar);
        form.Children.Add(hintBar);
        form.Children.Add(idBox);
        form.Children.Add(hostCombo);
        form.Children.Add(modeCombo);
        form.Children.Add(localBindBox);
        form.Children.Add(localHostBox);
        form.Children.Add(localPortBox);
        form.Children.Add(probeRow);
        form.Children.Add(remoteBindBox);
        form.Children.Add(remoteHostBox);
        form.Children.Add(remotePortBox);
        form.Children.Add(socksUserBox);
        form.Children.Add(socksPassBox);
        form.Children.Add(cidrBox);
        form.Children.Add(allowAllToggle);
        form.Children.Add(autoStartCheck);
        form.Children.Add(new Border
        {
            Padding = new Thickness(10),
            CornerRadius = new CornerRadius(6),
            Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(Windows.UI.Color.FromArgb(24, 0, 120, 212)),
            Child = flowPreview,
        });

        var dialog = new ContentDialog
        {
            XamlRoot = xamlRoot,
            Title = isEdit ? $"Edit Tunnel — {existing!.Id}" : "New SSH Tunnel",
            PrimaryButtonText = "Save",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            Content = new ScrollViewer { MaxHeight = 540, Content = form },
        };

        TunnelConfigDto? result = null;
        dialog.PrimaryButtonClick += (_, args) =>
        {
            errorBar.IsOpen = false;
            var id = idBox.Text.Trim();
            var hostId = hostCombo.SelectedItem as string;
            if (string.IsNullOrWhiteSpace(id))
            {
                errorBar.Message = "Tunnel ID cannot be empty.";
                errorBar.IsOpen = true;
                args.Cancel = true;
                return;
            }
            if (string.IsNullOrWhiteSpace(hostId))
            {
                errorBar.Message = "Please add and select an SSH Host first.";
                errorBar.IsOpen = true;
                args.Cancel = true;
                return;
            }

            int m = modeCombo.SelectedIndex;
            if (m == 3)
            {
                var cidrs = ParseCidrs(cidrBox.Text);
                foreach (var c in cidrs)
                {
                    if (!TunnelFormatter.TryValidateCidr(c, out var cidrErr))
                    {
                        errorBar.Message = cidrErr ?? "Invalid CIDR entry.";
                        errorBar.IsOpen = true;
                        args.Cancel = true;
                        return;
                    }
                }
                if (cidrs.Count == 0 && allowAllToggle.IsChecked != true)
                {
                    errorBar.Message = "Specify at least one allowed CIDR (or explicitly check 'Allow all') for -R reverse SOCKS5.";
                    errorBar.IsOpen = true;
                    args.Cancel = true;
                    return;
                }
            }

            // Persist optional SOCKS5 password in Windows Credential Manager
            string? socksPwdRef = existing?.Auth?.Password;
            if ((m == 2 || m == 3) && !string.IsNullOrWhiteSpace(socksUserBox.Text))
            {
                if (!string.IsNullOrEmpty(socksPassBox.Password))
                {
                    var key = CredentialManagerService.TunnelSocksPasswordKey(id);
                    credentials.SetSecret(key, socksPassBox.Password, socksUserBox.Text.Trim());
                    socksPwdRef = CredentialManagerService.ToKeyringReference(key);
                }
                if (string.IsNullOrEmpty(socksPwdRef))
                {
                    errorBar.Message = "SOCKS5 password is required when SOCKS5 username is set.";
                    errorBar.IsOpen = true;
                    args.Cancel = true;
                    return;
                }
            }

            result = BuildDraftConfig(existing, id, hostId, m, localBindBox.Text, localPortBox.Value,
                remoteHostBox.Text, remoteBindBox.Text, remotePortBox.Value, localHostBox.Text,
                socksUserBox.Text, socksPassBox.Password, cidrBox.Text,
                allowAllToggle.IsChecked == true, autoStartCheck.IsChecked == true, socksPwdRef);
        };

        var res = await dialog.ShowAsync();
        return res == ContentDialogResult.Primary ? result : null;
    }

    private static List<string> ParseCidrs(string raw) =>
        raw.Split([',', ';', '\n', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

    private static TunnelConfigDto BuildDraftConfig(
        TunnelConfigDto? existing,
        string id,
        string hostId,
        int modeIndex,
        string localBind,
        double localPort,
        string remoteHost,
        string remoteBind,
        double remotePort,
        string localHost,
        string socksUser,
        string socksPass,
        string cidrsRaw,
        bool allowAll,
        bool autoStart,
        string? socksPwdRef)
    {
        ushort lp = (ushort)Math.Clamp(double.IsNaN(localPort) ? 0 : (int)Math.Round(localPort), 0, 65535);
        ushort rp = (ushort)Math.Clamp(double.IsNaN(remotePort) ? 0 : (int)Math.Round(remotePort), 0, 65535);
        Socks5AuthDto? socksAuth = !string.IsNullOrWhiteSpace(socksUser)
            ? new Socks5AuthDto { Username = socksUser.Trim(), Password = socksPwdRef ?? socksPass }
            : null;

        var cfg = new TunnelConfigDto
        {
            Id = id,
            Name = id,
            HostId = hostId,
            AutoStart = autoStart,
            Reconnect = existing?.Reconnect ?? new ReconnectConfigDto(),
            Group = existing?.Group,
            Notes = existing?.Notes,
        };

        switch (modeIndex)
        {
            case 0:
                cfg.Mode = TunnelModes.LocalForward;
                cfg.LocalBind = string.IsNullOrWhiteSpace(localBind) ? "127.0.0.1" : localBind.Trim();
                cfg.LocalPort = lp;
                cfg.RemoteHost = string.IsNullOrWhiteSpace(remoteHost) ? "127.0.0.1" : remoteHost.Trim();
                cfg.RemotePort = rp;
                break;
            case 1:
                cfg.Mode = TunnelModes.RemoteForward;
                cfg.RemoteBind = string.IsNullOrWhiteSpace(remoteBind) ? "127.0.0.1" : remoteBind.Trim();
                cfg.RemotePort = rp;
                cfg.LocalHost = string.IsNullOrWhiteSpace(localHost) ? "127.0.0.1" : localHost.Trim();
                cfg.LocalPort = lp;
                break;
            case 2:
                cfg.Mode = TunnelModes.LocalDynamic;
                cfg.LocalBind = string.IsNullOrWhiteSpace(localBind) ? "127.0.0.1" : localBind.Trim();
                cfg.LocalPort = lp;
                cfg.Auth = socksAuth;
                break;
            default:
                cfg.Mode = TunnelModes.RemoteDynamic;
                cfg.RemoteBind = string.IsNullOrWhiteSpace(remoteBind) ? "127.0.0.1" : remoteBind.Trim();
                cfg.RemotePort = rp;
                cfg.Auth = socksAuth;
                cfg.AllowCidrs = ParseCidrs(cidrsRaw);
                cfg.AllowAll = allowAll;
                break;
        }

        return cfg;
    }
}
