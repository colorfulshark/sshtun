using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.UI;
using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using SSHTun.App.Dialogs;
using SSHTun.App.Services;
using SSHTun.Core.Ipc;
using SSHTun.Core.Models;
using SSHTun.Core.Services;
using WinRT.Interop;

namespace SSHTun.App;

public sealed partial class MainWindow : Window
{
    private readonly AppLaunchOptions _options;
    private readonly CredentialManagerService _credentials = new();
    private readonly AutoStartService _autoStart = new();
    private readonly DaemonProcessManager _daemonManager = new();
    private readonly ToastNotificationService _toast = new();
    private readonly PowerAndNetworkMonitor _powerMonitor;
    private readonly CancellationTokenSource _lifecycleCts = new();

    private readonly IntPtr _hwnd;
    private readonly AppWindow _appWindow;
    private readonly NativeTrayIcon _trayIcon;
    private readonly PowerBroadcastSubclass _powerSubclass;

    private NamedPipeIpcClient? _client;
    private string _daemonSummary = "Disconnected";
    private string? _pipeSddl;
    private bool _forceExit;
    private bool _isWindowHiddenToTray;
    private string _activeFilterTag = "view:all";
    private ElementTheme _currentTheme = ElementTheme.Default;

    private List<HostConfigDto> _hosts = [];
    private List<TunnelStatusDto> _tunnels = [];
    private readonly Queue<LogEntryDto> _logs = new();
    private readonly Dictionary<string, ContentDialog> _openChallengeDialogs = new();

    private readonly List<NavigationViewItem> _dynamicHostNavItems = [];

    public MainWindow(AppLaunchOptions options)
    {
        _options = options;
        InitializeComponent();

        // Fluent Design: Native Mica Backdrop + Extended TitleBar
        SystemBackdrop = new MicaBackdrop { Kind = MicaKind.Base };
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);

        _hwnd = WindowNative.GetWindowHandle(this);
        var windowId = Win32Interop.GetWindowIdFromWindow(_hwnd);
        _appWindow = AppWindow.GetFromWindowId(windowId);
        _appWindow.Resize(new Windows.Graphics.SizeInt32(1140, 740));

        var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "sshtun.ico");
        if (File.Exists(iconPath))
        {
            _appWindow.SetIcon(iconPath);
        }

        // Hide-to-tray on close so background tunnels remain active
        _appWindow.Closing += AppWindow_Closing;

        // Native Win32 Shell_NotifyIconW system tray
        _trayIcon = new NativeTrayIcon(_hwnd, iconPath, OnTrayAction);

        // Windows App SDK native Toast notifications (with tray balloon fallback)
        _toast.Initialize(_trayIcon);
        _toast.NotificationActivated += _ => DispatcherQueue.TryEnqueue(RestoreFromTray);

        // OS Sleep/Wake + Network Interface Change monitor -> `system.trigger_reconnect`
        _powerMonitor = new PowerAndNetworkMonitor(
            HandleOsWakeOrNetworkChangeAsync,
            debounceWindow: options.SmokeTest ? TimeSpan.FromMilliseconds(50) : TimeSpan.FromMilliseconds(800));
        _powerMonitor.Start();

        _powerSubclass = new PowerBroadcastSubclass(
            _hwnd,
            onResume: reason => _powerMonitor.NotifyPowerResume(reason),
            onSuspend: () => AppendLocalLog("info", "OS entering sleep/suspend state."));

        // Background IPC supervisor loop
        _ = Task.Run(() => IpcSupervisorLoopAsync(_lifecycleCts.Token));

        if (_options.SmokeTest)
        {
            _ = RunAutomatedSmokeTestAsync();
        }
    }

    private void AppWindow_Closing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (_forceExit)
        {
            CleanupBeforeExit();
            return;
        }

        // Intercept window close: hide to system tray without interrupting SSH tunnels.
        args.Cancel = true;
        HideToTray();
    }

    private void HideToTray()
    {
        _isWindowHiddenToTray = true;
        _appWindow.Hide();
    }

    private void RestoreFromTray()
    {
        _isWindowHiddenToTray = false;
        _appWindow.Show();
        Activate();
    }

    private void CleanupBeforeExit()
    {
        _lifecycleCts.Cancel();
        _powerSubclass.Dispose();
        _powerMonitor.Dispose();
        _toast.Dispose();
        _trayIcon.Dispose();
        if (_client is not null)
        {
            _ = _client.DisposeAsync();
            _client = null;
        }
    }

    // ========================================================================
    // IPC Connection & Real-Time Event Loop
    // ========================================================================

    private async Task IpcSupervisorLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (!_options.NoAutoSpawnDaemon)
                {
                    await _daemonManager.EnsureDaemonRunningAsync(_options.PipeEndpoint, cancellationToken: ct)
                        .ConfigureAwait(false);
                }

                var client = await NamedPipeIpcClient.ConnectAsync(_options.PipeEndpoint, 2500, ct)
                    .ConfigureAwait(false);

                string? sddl = null;
                try
                {
                    sddl = client.InspectServerPipeDaclSddl();
                }
                catch
                {
                    // Non-fatal if OS restricts handle query
                }

                var disconnectedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                client.Disconnected += _ => disconnectedTcs.TrySetResult();
                client.EventReceived += ev => DispatcherQueue.TryEnqueue(() => HandleIpcEvent(ev));

                await client.SubscribeEventsAsync(includeMetrics: true, includeLogs: true, ct: ct)
                    .ConfigureAwait(false);
                var ping = await client.PingAsync(ct).ConfigureAwait(false);
                var ver = await client.VersionAsync(ct).ConfigureAwait(false);
                var hosts = await client.ListHostsAsync(ct).ConfigureAwait(false);
                var tunnels = await client.ListTunnelsAsync(ct).ConfigureAwait(false);
                var logs = await client.TailLogsAsync(lines: 120, ct: ct).ConfigureAwait(false);

                _client = client;
                _pipeSddl = sddl;
                _daemonSummary = $"v{ver.Version} (PID {ping.Pid}, {ver.Os}/{ver.Arch})";

                DispatcherQueue.TryEnqueue(() =>
                {
                    _hosts = hosts.Hosts;
                    _tunnels = tunnels.Tunnels;
                    _logs.Clear();
                    foreach (var l in logs.Logs) _logs.Enqueue(l);

                    TitleDaemonBadge.Text = $"Connected · {_daemonSummary}";
                    ConnectionInfoBar.IsOpen = false;
                    RebuildSidebarHosts();
                    RenderTunnelCards();
                    RenderLogs();
                    _trayIcon.UpdateState(true, _tunnels);
                });

                using var reg = ct.Register(() => disconnectedTcs.TrySetResult());
                await disconnectedTcs.Task.ConfigureAwait(false);

                _client = null;
                await client.DisposeAsync().ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _client = null;
                _daemonSummary = "Disconnected";
                DispatcherQueue.TryEnqueue(() =>
                {
                    TitleDaemonBadge.Text = "Disconnected — retrying…";
                    ConnectionInfoBar.Severity = InfoBarSeverity.Warning;
                    ConnectionInfoBar.Title = "Daemon Disconnected";
                    ConnectionInfoBar.Message = $"Cannot reach {_options.PipeEndpoint}: {ex.Message}";
                    ConnectionInfoBar.IsOpen = true;
                    _trayIcon.UpdateState(false, []);
                });
            }

            try
            {
                await Task.Delay(2000, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task RefreshSnapshotAsync()
    {
        var c = _client;
        if (c is null) return;
        try
        {
            var hosts = await c.ListHostsAsync();
            var tunnels = await c.ListTunnelsAsync();
            DispatcherQueue.TryEnqueue(() =>
            {
                _hosts = hosts.Hosts;
                _tunnels = tunnels.Tunnels;
                RebuildSidebarHosts();
                RenderTunnelCards();
                _trayIcon.UpdateState(true, _tunnels);
            });
        }
        catch (Exception ex)
        {
            ShowTransientBanner(InfoBarSeverity.Error, "Refresh Failed", ex.Message);
        }
    }

    private void HandleIpcEvent(IpcEventDto ev)
    {
        switch (ev.Type)
        {
            case "tunnel_state_changed":
                if (ev.TunnelId is not null && ev.State is not null)
                {
                    var item = _tunnels.FirstOrDefault(t => t.Config.Id == ev.TunnelId);
                    if (item is not null)
                    {
                        var prevState = item.State.State;
                        item.State = ev.State;
                        RenderTunnelCards();
                        _trayIcon.UpdateState(true, _tunnels);

                        if (ev.State.State == "error" && prevState != "error")
                        {
                            _toast.Show(
                                $"Tunnel '{ev.TunnelId}' Error",
                                ev.State.Reason ?? "Tunnel entered error state.",
                                tag: $"err-{ev.TunnelId}",
                                isError: true);
                        }
                        else if (ev.State.State == "active" && prevState == "reconnecting")
                        {
                            _toast.Show(
                                $"Tunnel '{ev.TunnelId}' Reconnected",
                                TunnelFormatter.FormatDirectionFlow(item.Config),
                                tag: $"ok-{ev.TunnelId}");
                        }
                    }
                    else
                    {
                        _ = RefreshSnapshotAsync();
                    }
                }
                break;

            case "metrics_snapshot":
                if (ev.TunnelId is not null && ev.Metrics is not null)
                {
                    var item = _tunnels.FirstOrDefault(t => t.Config.Id == ev.TunnelId);
                    if (item is not null)
                    {
                        item.Metrics = ev.Metrics;
                        RenderTunnelCards();
                    }
                }
                break;

            case "log":
                AppendLogEntry(ev.ToLogEntry());
                break;

            case "auth.host_key_verify":
                ShowHostKeyChallenge(ev.ToHostKeyChallenge());
                break;

            case "auth.challenge_resolved":
                if (ev.ChallengeId is not null && _openChallengeDialogs.Remove(ev.ChallengeId, out var dlg))
                {
                    dlg.Hide();
                }
                break;
        }
    }

    private void ShowHostKeyChallenge(HostKeyChallengeDto challenge)
    {
        _toast.Show(
            "Verify SSH Host Key (TOFU)",
            $"Unknown host key for {challenge.HostId} ({challenge.Hostname}:{challenge.Port}). Open SSHTun to confirm.",
            tag: challenge.ChallengeId,
            isWarning: true);

        if (_isWindowHiddenToTray)
        {
            RestoreFromTray();
        }

        if (Content?.XamlRoot is null) return;

        var dlg = TofuChallengeDialog.Create(Content.XamlRoot, challenge, decision =>
        {
            _openChallengeDialogs.Remove(challenge.ChallengeId);
            _ = Task.Run(async () =>
            {
                if (_client is { } c)
                {
                    try
                    {
                        await c.RespondChallengeAsync(challenge.ChallengeId, decision);
                    }
                    catch { }
                }
            });
        });

        _openChallengeDialogs[challenge.ChallengeId] = dlg;
        _ = dlg.ShowAsync();
    }

    private async Task HandleOsWakeOrNetworkChangeAsync(string reason)
    {
        var c = _client;
        if (c is null) return;
        try
        {
            var res = await c.TriggerReconnectAsync(reason).ConfigureAwait(false);
            DispatcherQueue.TryEnqueue(() =>
            {
                AppendLocalLog("info", $"OS wake/network reconnect triggered ({res.Reason}): {res.AffectedTunnels} tunnel(s).");
                if (res.AffectedTunnels > 0 && !_options.SmokeTest)
                {
                    _toast.Show(
                        "SSHTun Auto-Reconnect",
                        $"Re-probing {res.AffectedTunnels} tunnel(s) after system wake / network change.",
                        tag: "os-wakeup");
                }
            });
        }
        catch (Exception ex)
        {
            DispatcherQueue.TryEnqueue(() => AppendLocalLog("warn", $"Auto-reconnect RPC failed: {ex.Message}"));
        }
    }

    // ========================================================================
    // Native Tray Actions
    // ========================================================================

    private void OnTrayAction(TrayMenuAction action)
    {
        DispatcherQueue.TryEnqueue(async () =>
        {
            switch (action.Kind)
            {
                case TrayMenuActionKind.ShowWindow:
                    RestoreFromTray();
                    break;

                case TrayMenuActionKind.ToggleTunnel when action.TunnelId is not null:
                    var t = _tunnels.FirstOrDefault(x => x.Config.Id == action.TunnelId);
                    if (t is not null && _client is { } c1)
                    {
                        try
                        {
                            if (t.State.IsRunning)
                                await c1.StopTunnelAsync(t.Config.Id);
                            else
                                await c1.StartTunnelAsync(t.Config.Id);
                            await RefreshSnapshotAsync();
                        }
                        catch (Exception ex)
                        {
                            ShowTransientBanner(InfoBarSeverity.Error, "Tunnel Toggle Failed", ex.Message);
                        }
                    }
                    break;

                case TrayMenuActionKind.StopAllTunnels:
                    if (_client is { } c2)
                    {
                        await c2.StopTunnelAsync(null, all: true);
                        await RefreshSnapshotAsync();
                    }
                    break;

                case TrayMenuActionKind.TriggerReconnect:
                    await HandleOsWakeOrNetworkChangeAsync("tray_manual_reconnect");
                    break;

                case TrayMenuActionKind.QuitUiOnly:
                    _forceExit = true;
                    Close();
                    break;

                case TrayMenuActionKind.QuitAndStopDaemon:
                    if (_client is { } c3)
                    {
                        try { await c3.ShutdownDaemonAsync(); } catch { }
                    }
                    _daemonManager.StopOwnedProcessIfRunning();
                    _forceExit = true;
                    Close();
                    break;
            }
        });
    }

    // ========================================================================
    // UI Rendering (Sidebar Hosts, Central Tunnel Cards, Bottom Log Drawer)
    // ========================================================================

    private void RebuildSidebarHosts()
    {
        foreach (var old in _dynamicHostNavItems)
        {
            MainNavView.MenuItems.Remove(old);
        }
        _dynamicHostNavItems.Clear();

        foreach (var h in _hosts)
        {
            var item = new NavigationViewItem
            {
                Content = $"{h.DisplayName} ({h.Hostname})",
                Tag = $"host:{h.Id}",
                Icon = new SymbolIcon(Symbol.Remote),
            };
            _dynamicHostNavItems.Add(item);
            MainNavView.MenuItems.Add(item);
        }

        UpdateSelectedHostButtons();
    }

    private void UpdateSelectedHostButtons()
    {
        bool isHostSelected = _activeFilterTag.StartsWith("host:", StringComparison.Ordinal);
        HostActionsPanel.Visibility = isHostSelected ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RenderTunnelCards()
    {
        var stats = TunnelFormatter.AggregateStats(_tunnels);
        StatsSummaryText.Text =
            $"Active: {stats.Active}/{stats.Total}  ·  Reconnecting: {stats.Reconnecting}  ·  Errors: {stats.Errored}  ·  ↑ {TunnelFormatter.FormatRate(stats.TxBytesPerSec)}  ↓ {TunnelFormatter.FormatRate(stats.RxBytesPerSec)}";

        var query = SearchBox.Text?.Trim() ?? string.Empty;
        IEnumerable<TunnelStatusDto> filtered = _tunnels;

        if (_activeFilterTag.StartsWith("mode:", StringComparison.Ordinal))
        {
            var mode = _activeFilterTag["mode:".Length..];
            filtered = filtered.Where(t => t.Config.Mode == mode);
        }
        else if (_activeFilterTag.StartsWith("host:", StringComparison.Ordinal))
        {
            var hostId = _activeFilterTag["host:".Length..];
            filtered = filtered.Where(t => t.Config.HostId == hostId);
        }

        if (!string.IsNullOrEmpty(query))
        {
            filtered = filtered.Where(t =>
                t.Config.Id.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                t.Config.HostId.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                TunnelFormatter.FormatDirectionFlow(t.Config).Contains(query, StringComparison.OrdinalIgnoreCase));
        }

        var list = filtered.ToList();
        TunnelCardsPanel.Children.Clear();

        if (list.Count == 0)
        {
            TunnelCardsPanel.Children.Add(new Border
            {
                Padding = new Thickness(24),
                CornerRadius = new CornerRadius(8),
                BorderThickness = new Thickness(1),
                BorderBrush = (Brush)Application.Current.Resources["CardStrokeColorDefaultBrush"],
                Background = (Brush)Application.Current.Resources["CardBackgroundFillColorDefaultBrush"],
                Child = new TextBlock
                {
                    Text = _hosts.Count == 0
                        ? "No SSH hosts configured yet. Click 'Add SSH Host' or 'Import ~/.ssh/config' to get started."
                        : "No tunnels match the current filter. Click 'New Tunnel' to create an L-R, R-L, -D, or -R tunnel.",
                    Opacity = 0.75,
                    HorizontalAlignment = HorizontalAlignment.Center,
                },
            });
            return;
        }

        foreach (var status in list)
        {
            TunnelCardsPanel.Children.Add(BuildTunnelCard(status));
        }
    }

    private UIElement BuildTunnelCard(TunnelStatusDto t)
    {
        var modeColor = t.Config.Mode switch
        {
            TunnelModes.LocalForward => Windows.UI.Color.FromArgb(255, 0, 120, 212),
            TunnelModes.RemoteForward => Windows.UI.Color.FromArgb(255, 135, 100, 184),
            TunnelModes.LocalDynamic => Windows.UI.Color.FromArgb(255, 16, 124, 16),
            _ => Windows.UI.Color.FromArgb(255, 202, 80, 16),
        };

        var stateColor = t.State.State switch
        {
            "active" => Windows.UI.Color.FromArgb(255, 16, 124, 16),
            "connecting" => Windows.UI.Color.FromArgb(255, 0, 120, 212),
            "reconnecting" => Windows.UI.Color.FromArgb(255, 202, 80, 16),
            "error" => Windows.UI.Color.FromArgb(255, 196, 43, 28),
            _ => Windows.UI.Color.FromArgb(255, 110, 110, 110),
        };

        var modePill = new Border
        {
            Background = new SolidColorBrush(modeColor),
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(7, 2, 7, 2),
            VerticalAlignment = VerticalAlignment.Center,
            Child = new TextBlock
            {
                Text = t.Config.ShortModeLabel,
                Foreground = new SolidColorBrush(Colors.White),
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                FontSize = 11.5,
            },
        };

        var statePill = new Border
        {
            Background = new SolidColorBrush(Windows.UI.Color.FromArgb(35, stateColor.R, stateColor.G, stateColor.B)),
            BorderBrush = new SolidColorBrush(stateColor),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(8, 2, 8, 2),
            VerticalAlignment = VerticalAlignment.Center,
            Child = new TextBlock
            {
                Text = TunnelFormatter.FormatStateBadge(t.State),
                Foreground = new SolidColorBrush(stateColor),
                FontSize = 11.5,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            },
        };

        var topLine = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Children =
            {
                modePill,
                new TextBlock
                {
                    Text = t.Config.DisplayName,
                    FontSize = 14.5,
                    FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                    VerticalAlignment = VerticalAlignment.Center,
                },
                new TextBlock
                {
                    Text = $"via {t.Config.HostId}",
                    Opacity = 0.65,
                    FontSize = 12,
                    VerticalAlignment = VerticalAlignment.Center,
                },
                statePill,
            },
        };

        var flowText = new TextBlock
        {
            Text = TunnelFormatter.FormatDirectionFlow(t.Config),
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 12.5,
            Opacity = 0.9,
        };

        var metricsText = new TextBlock
        {
            Text = $"↑ {TunnelFormatter.FormatRate(t.Metrics.TxBytesPerSec)} ({TunnelFormatter.FormatBytes(t.Metrics.BytesTx)})   " +
                   $"↓ {TunnelFormatter.FormatRate(t.Metrics.RxBytesPerSec)} ({TunnelFormatter.FormatBytes(t.Metrics.BytesRx)})   " +
                   $"Conns: {t.Metrics.ActiveConnections} active / {t.Metrics.TotalConnections} total   " +
                   $"Reconnects: {t.Metrics.ReconnectCount}",
            FontSize = 11.5,
            Opacity = 0.72,
        };

        var leftCol = new StackPanel { Spacing = 4 };
        leftCol.Children.Add(topLine);
        leftCol.Children.Add(flowText);
        leftCol.Children.Add(metricsText);

        if (t.State.State == "error" && !string.IsNullOrWhiteSpace(t.State.Reason))
        {
            leftCol.Children.Add(new TextBlock
            {
                Text = $"Error: {t.State.Reason}",
                Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 196, 43, 28)),
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap,
            });
        }

        // Action buttons
        var toggleBtn = new Button
        {
            Content = t.State.IsRunning ? "Stop" : "Start",
            MinWidth = 64,
        };
        if (!t.State.IsRunning)
        {
            toggleBtn.Style = (Style)Application.Current.Resources["AccentButtonStyle"];
        }
        toggleBtn.Click += async (_, _) =>
        {
            if (_client is null) return;
            try
            {
                if (t.State.IsRunning)
                    await _client.StopTunnelAsync(t.Config.Id);
                else
                    await _client.StartTunnelAsync(t.Config.Id);
                await RefreshSnapshotAsync();
            }
            catch (Exception ex)
            {
                ShowTransientBanner(InfoBarSeverity.Error, "Tunnel Action Failed", ex.Message);
            }
        };

        var restartBtn = new Button { Content = "Restart" };
        restartBtn.Click += async (_, _) =>
        {
            if (_client is null) return;
            try
            {
                await _client.RestartTunnelAsync(t.Config.Id);
                await RefreshSnapshotAsync();
            }
            catch (Exception ex)
            {
                ShowTransientBanner(InfoBarSeverity.Error, "Restart Failed", ex.Message);
            }
        };

        var editBtn = new Button { Content = "Edit" };
        editBtn.Click += async (_, _) => await OpenTunnelEditorAsync(t.Config);

        var deleteBtn = new Button { Content = "Delete" };
        deleteBtn.Click += async (_, _) =>
        {
            if (_client is null) return;
            try
            {
                await _client.DeleteTunnelAsync(t.Config.Id);
                _credentials.DeleteSecret(CredentialManagerService.TunnelSocksPasswordKey(t.Config.Id));
                await RefreshSnapshotAsync();
            }
            catch (Exception ex)
            {
                ShowTransientBanner(InfoBarSeverity.Error, "Delete Failed", ex.Message);
            }
        };

        var actions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 6,
            VerticalAlignment = VerticalAlignment.Center,
            Children = { toggleBtn, restartBtn, editBtn, deleteBtn },
        };

        var grid = new Grid { ColumnSpacing = 12 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(leftCol, 0);
        Grid.SetColumn(actions, 1);
        grid.Children.Add(leftCol);
        grid.Children.Add(actions);

        return new Border
        {
            Padding = new Thickness(14, 10, 14, 10),
            CornerRadius = new CornerRadius(8),
            BorderThickness = new Thickness(1),
            BorderBrush = (Brush)Application.Current.Resources["CardStrokeColorDefaultBrush"],
            Background = (Brush)Application.Current.Resources["CardBackgroundFillColorDefaultBrush"],
            Child = grid,
        };
    }

    private void AppendLocalLog(string level, string message)
    {
        AppendLogEntry(new LogEntryDto
        {
            Timestamp = DateTimeOffset.UtcNow,
            Level = level,
            Message = message,
        });
    }

    private void AppendLogEntry(LogEntryDto entry)
    {
        _logs.Enqueue(entry);
        while (_logs.Count > 500) _logs.Dequeue();
        RenderLogs();
    }

    private void RenderLogs()
    {
        var sb = new StringBuilder();
        foreach (var l in _logs)
        {
            var scope = l.TunnelId is not null ? $"[{l.TunnelId}] " : (l.HostId is not null ? $"[{l.HostId}] " : string.Empty);
            sb.AppendLine($"{l.Timestamp.ToLocalTime():HH:mm:ss} [{l.Level.ToUpperInvariant()}] {scope}{l.Message}");
        }
        LogTextBlock.Text = sb.ToString();
        LogScrollViewer.ChangeView(null, LogScrollViewer.ScrollableHeight, null, disableAnimation: true);
    }

    private void ShowTransientBanner(InfoBarSeverity severity, string title, string message)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            ConnectionInfoBar.Severity = severity;
            ConnectionInfoBar.Title = title;
            ConnectionInfoBar.Message = message;
            ConnectionInfoBar.IsClosable = true;
            ConnectionInfoBar.IsOpen = true;
        });
    }

    // ========================================================================
    // Event Handlers & Dialog Launchers
    // ========================================================================

    private void MainNavView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItem is NavigationViewItem item && item.Tag is string tag)
        {
            _activeFilterTag = tag;
            UpdateSelectedHostButtons();
            RenderTunnelCards();
        }
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => RenderTunnelCards();

    private void LogDrawerToggleBtn_Changed(object sender, RoutedEventArgs e)
    {
        LogDrawerBorder.Visibility = LogDrawerToggleBtn.IsChecked == true
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    private void ClearLogsBtn_Click(object sender, RoutedEventArgs e)
    {
        _logs.Clear();
        RenderLogs();
    }

    private void ThemeToggleBtn_Click(object sender, RoutedEventArgs e)
    {
        var next = _currentTheme switch
        {
            ElementTheme.Default => ElementTheme.Dark,
            ElementTheme.Dark => ElementTheme.Light,
            _ => ElementTheme.Default,
        };
        ApplyTheme(next);
    }

    private void ApplyTheme(ElementTheme theme)
    {
        _currentTheme = theme;
        RootGrid.RequestedTheme = theme;
    }

    private void RetryConnectBtn_Click(object sender, RoutedEventArgs e)
    {
        _ = RefreshSnapshotAsync();
    }

    private async void AddHostBtn_Click(object sender, RoutedEventArgs e)
    {
        if (Content?.XamlRoot is null || _client is null) return;
        var host = await HostEditorDialog.ShowAsync(Content.XamlRoot, null, _hosts, _credentials);
        if (host is null) return;
        try
        {
            await _client.UpsertHostAsync(host);
            await RefreshSnapshotAsync();
            ShowTransientBanner(InfoBarSeverity.Success, "Host Saved", $"SSH host '{host.Id}' saved.");
        }
        catch (Exception ex)
        {
            ShowTransientBanner(InfoBarSeverity.Error, "Save Host Failed", ex.Message);
        }
    }

    private HostConfigDto? GetSelectedHost()
    {
        if (!_activeFilterTag.StartsWith("host:", StringComparison.Ordinal)) return null;
        var id = _activeFilterTag["host:".Length..];
        return _hosts.FirstOrDefault(h => h.Id == id);
    }

    private async void EditSelectedHostBtn_Click(object sender, RoutedEventArgs e)
    {
        var existing = GetSelectedHost();
        if (existing is null || Content?.XamlRoot is null || _client is null) return;
        var updated = await HostEditorDialog.ShowAsync(Content.XamlRoot, existing, _hosts, _credentials);
        if (updated is null) return;
        try
        {
            await _client.UpsertHostAsync(updated);
            await RefreshSnapshotAsync();
        }
        catch (Exception ex)
        {
            ShowTransientBanner(InfoBarSeverity.Error, "Update Host Failed", ex.Message);
        }
    }

    private async void TestSelectedHostBtn_Click(object sender, RoutedEventArgs e)
    {
        var host = GetSelectedHost();
        if (host is null || _client is null) return;
        ShowTransientBanner(InfoBarSeverity.Informational, "Testing Host", $"Connecting to {host.Id} ({host.Hostname}:{host.Port})…");
        try
        {
            var res = await _client.TestHostAsync(host.Id);
            ShowTransientBanner(
                res.Reachable ? InfoBarSeverity.Success : InfoBarSeverity.Error,
                res.Reachable ? $"Host '{host.Id}' Reachable ({res.LatencyMs}ms)" : $"Host '{host.Id}' Failed",
                res.Message);
        }
        catch (Exception ex)
        {
            ShowTransientBanner(InfoBarSeverity.Error, "Host Test Error", ex.Message);
        }
    }

    private async void DeleteSelectedHostBtn_Click(object sender, RoutedEventArgs e)
    {
        var host = GetSelectedHost();
        if (host is null || _client is null) return;
        try
        {
            await _client.DeleteHostAsync(host.Id);
            _credentials.DeleteSecret(CredentialManagerService.HostPasswordKey(host.Id));
            _credentials.DeleteSecret(CredentialManagerService.HostPassphraseKey(host.Id));
            _activeFilterTag = "view:all";
            MainNavView.SelectedItem = NavAll;
            await RefreshSnapshotAsync();
        }
        catch (Exception ex)
        {
            ShowTransientBanner(InfoBarSeverity.Error, "Delete Host Failed", ex.Message);
        }
    }

    private async void NewTunnelBtn_Click(object sender, RoutedEventArgs e) => await OpenTunnelEditorAsync(null);

    private async Task OpenTunnelEditorAsync(TunnelConfigDto? existing)
    {
        if (Content?.XamlRoot is null || _client is null) return;
        var cfg = await TunnelEditorDialog.ShowAsync(
            Content.XamlRoot,
            existing,
            _hosts,
            _credentials,
            async (bind, port) =>
            {
                if (_client is null) return null;
                try { return await _client.ProbePortAsync(bind, port); }
                catch { return null; }
            });

        if (cfg is null) return;
        try
        {
            await _client.UpsertTunnelAsync(cfg);
            await RefreshSnapshotAsync();
            ShowTransientBanner(InfoBarSeverity.Success, "Tunnel Saved", $"Tunnel '{cfg.Id}' ({cfg.ShortModeLabel}) saved.");
        }
        catch (Exception ex)
        {
            ShowTransientBanner(InfoBarSeverity.Error, "Save Tunnel Failed", ex.Message);
        }
    }

    private async void StopAllBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_client is null) return;
        try
        {
            await _client.StopTunnelAsync(null, all: true);
            await RefreshSnapshotAsync();
        }
        catch (Exception ex)
        {
            ShowTransientBanner(InfoBarSeverity.Error, "Stop All Failed", ex.Message);
        }
    }

    private async void ImportSshConfigBtn_Click(object sender, RoutedEventArgs e)
    {
        if (Content?.XamlRoot is null || _client is null) return;
        var selection = await SshConfigImportDialog.ShowAsync(
            Content.XamlRoot,
            async path => await _client.PreviewSshConfigAsync(path));
        if (selection is null) return;
        try
        {
            var res = await _client.ImportSshConfigAsync(
                selection.Path,
                selection.HostIds,
                selection.TunnelIds,
                selection.ConflictPolicy);
            await RefreshSnapshotAsync();
            ShowTransientBanner(
                InfoBarSeverity.Success,
                "SSH Config Imported",
                $"Imported {res.ImportedHosts.Count} host(s), {res.ImportedTunnels.Count} tunnel(s), skipped {res.Skipped.Count}.");
        }
        catch (Exception ex)
        {
            ShowTransientBanner(InfoBarSeverity.Error, "Import Failed", ex.Message);
        }
    }

    private async void SettingsBtn_Click(object sender, RoutedEventArgs e)
    {
        if (Content?.XamlRoot is null) return;
        await SettingsDialog.ShowAsync(
            Content.XamlRoot,
            _currentTheme,
            ApplyTheme,
            _autoStart,
            _credentials,
            _options.PipeEndpoint,
            _daemonSummary,
            _pipeSddl,
            async () =>
            {
                if (_client is null) return "Daemon is not connected.";
                var res = await _client.TriggerReconnectAsync("settings_manual_wakeup_test");
                return $"Triggered reconnect for {res.AffectedTunnels} running tunnel(s) (reason: {res.Reason}).";
            },
            async () =>
            {
                if (_client is null) return string.Empty;
                var exp = await _client.ExportTomlAsync();
                return exp.Toml;
            });
    }

    // ========================================================================
    // Automated Self-Verification Mode (`--smoke-test`)
    // ========================================================================

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    private async Task RunAutomatedSmokeTestAsync()
    {
        // Wait up to 8s for initial IPC connection & snapshot
        for (int i = 0; i < 80 && _client is null; i++)
        {
            await Task.Delay(100);
        }

        bool connected = _client is not null;
        bool trayRegistered = _trayIcon.IsRegistered;
        bool powerSubclassInstalled = _powerSubclass.IsInstalled;
        bool micaActive = SystemBackdrop is MicaBackdrop;

        // Exercise Light / Dark / Default theme switching
        ApplyTheme(ElementTheme.Dark);
        await Task.Delay(100);
        ApplyTheme(ElementTheme.Light);
        await Task.Delay(100);
        ApplyTheme(ElementTheme.Default);

        // Exercise hide-to-tray and restore without terminating daemon
        HideToTray();
        bool hidCleanly = _isWindowHiddenToTray;
        await Task.Delay(100);
        RestoreFromTray();
        bool restoredCleanly = !_isWindowHiddenToTray;

        // Exercise real Win32 WM_POWERBROADCAST (PBT_APMRESUMEAUTOMATIC) -> PowerAndNetworkMonitor -> RPC
        int beforeWake = _powerMonitor.TriggerCount;
        SendMessageW(_hwnd, PowerBroadcastSubclass.WM_POWERBROADCAST, new IntPtr(PowerBroadcastSubclass.PBT_APMRESUMEAUTOMATIC), IntPtr.Zero);
        for (int i = 0; i < 30 && _powerMonitor.TriggerCount == beforeWake; i++)
        {
            await Task.Delay(50);
        }
        bool wakeupTriggered = _powerMonitor.TriggerCount > beforeWake;
        string wakeupReason = _powerMonitor.LastReason ?? string.Empty;

        // Exercise native notification dispatch (AppNotification or tray balloon)
        bool notificationDispatched = false;
        try
        {
            _toast.Show("SSHTun Smoke Test", "Windows native WinUI 3 verification succeeded.", tag: "smoke");
            notificationDispatched = true;
        }
        catch
        {
            notificationDispatched = false;
        }

        static string J(string s) => $"\"{JsonEncodedText.Encode(s)}\"";

        var reportJson = $$"""
        {
          "connected": {{connected.ToString().ToLowerInvariant()}},
          "endpoint": {{J(_options.PipeEndpoint)}},
          "sddl": {{J(_pipeSddl ?? string.Empty)}},
          "tray_registered": {{trayRegistered.ToString().ToLowerInvariant()}},
          "power_subclass_installed": {{powerSubclassInstalled.ToString().ToLowerInvariant()}},
          "mica_backdrop": {{micaActive.ToString().ToLowerInvariant()}},
          "hide_to_tray_ok": {{hidCleanly.ToString().ToLowerInvariant()}},
          "restore_from_tray_ok": {{restoredCleanly.ToString().ToLowerInvariant()}},
          "wakeup_reconnect_triggered": {{wakeupTriggered.ToString().ToLowerInvariant()}},
          "wakeup_reason": {{J(wakeupReason)}},
          "notification_dispatched": {{notificationDispatched.ToString().ToLowerInvariant()}},
          "tunnels_count": {{_tunnels.Count}},
          "hosts_count": {{_hosts.Count}}
        }
        """;

        if (!string.IsNullOrWhiteSpace(_options.SmokeReportPath))
        {
            var dir = Path.GetDirectoryName(_options.SmokeReportPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            await File.WriteAllTextAsync(_options.SmokeReportPath, reportJson);
        }

        _forceExit = true;
        Close();
    }
}
