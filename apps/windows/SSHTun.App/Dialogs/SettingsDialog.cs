using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using SSHTun.Core.Services;

namespace SSHTun.App.Dialogs;

/// <summary>
/// Native WinUI 3 Settings dialog: Theme (System / Light / Dark), Windows Auto-Start,
/// Named Pipe SDDL & Daemon Info, Credential Manager vault count, and Wake-from-Sleep Reconnect test.
/// </summary>
public static class SettingsDialog
{
    public static async Task ShowAsync(
        XamlRoot xamlRoot,
        ElementTheme currentTheme,
        Action<ElementTheme> setTheme,
        AutoStartService autoStart,
        CredentialManagerService credentials,
        string pipeEndpoint,
        string daemonSummary,
        string? pipeSddl,
        Func<Task<string>> triggerReconnectNowAsync,
        Func<Task<string>> exportTomlAsync)
    {
        var themeCombo = new ComboBox
        {
            Header = "Appearance Theme",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = new[] { "Follow Windows System", "Light", "Dark" },
            SelectedIndex = currentTheme switch
            {
                ElementTheme.Light => 1,
                ElementTheme.Dark => 2,
                _ => 0,
            },
        };
        themeCombo.SelectionChanged += (_, _) =>
        {
            var next = themeCombo.SelectedIndex switch
            {
                1 => ElementTheme.Light,
                2 => ElementTheme.Dark,
                _ => ElementTheme.Default,
            };
            setTheme(next);
        };

        var autoStartToggle = new ToggleSwitch
        {
            Header = "Launch SSHTun at Windows sign-in (HKCU\\...\\Run)",
            IsOn = autoStart.IsEnabled(),
        };
        autoStartToggle.Toggled += (_, _) =>
        {
            try
            {
                autoStart.SetEnabled(autoStartToggle.IsOn);
            }
            catch
            {
                // Ignore registry policy errors
            }
        };

        var credCount = 0;
        try { credCount = credentials.ListManagedTargets().Count; } catch { }

        var infoBox = new TextBox
        {
            Header = "Daemon IPC & Security",
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.Wrap,
            FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"),
            FontSize = 11.5,
            Text = $"Endpoint: {pipeEndpoint}\r\nDaemon:   {daemonSummary}\r\nSDDL:     {pipeSddl ?? "(unavailable)"}\r\nKeychain: {credCount} secret(s) in Windows Credential Manager",
        };

        var actionFeedback = new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            Opacity = 0.85,
        };

        var wakeupBtn = new Button { Content = "Test Wake-from-Sleep Reconnect Now" };
        wakeupBtn.Click += async (_, _) =>
        {
            actionFeedback.Text = "Triggering reconnect across running tunnels…";
            actionFeedback.Text = await triggerReconnectNowAsync();
        };

        var exportBtn = new Button { Content = "Copy Declarative TOML to Clipboard" };
        exportBtn.Click += async (_, _) =>
        {
            var toml = await exportTomlAsync();
            var pkg = new Windows.ApplicationModel.DataTransfer.DataPackage();
            pkg.SetText(toml);
            Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(pkg);
            actionFeedback.Text = $"Copied {toml.Length} bytes of declarative TOML configuration to clipboard.";
        };

        var btnRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Children = { wakeupBtn, exportBtn },
        };

        var panel = new StackPanel { Spacing = 12, MinWidth = 480 };
        panel.Children.Add(themeCombo);
        panel.Children.Add(autoStartToggle);
        panel.Children.Add(infoBox);
        panel.Children.Add(btnRow);
        panel.Children.Add(actionFeedback);

        var dlg = new ContentDialog
        {
            XamlRoot = xamlRoot,
            Title = "SSHTun Settings",
            CloseButtonText = "Close",
            Content = new ScrollViewer { MaxHeight = 520, Content = panel },
        };

        await dlg.ShowAsync();
    }
}
