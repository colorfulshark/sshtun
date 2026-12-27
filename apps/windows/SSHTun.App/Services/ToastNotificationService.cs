using System.Security;
using Microsoft.Windows.AppNotifications;
using Microsoft.Windows.AppNotifications.Builder;

namespace SSHTun.App.Services;

/// <summary>
/// Sends Windows native Toast notifications via Windows App SDK `AppNotificationManager`
/// (supports unpackaged WinUI 3 apps) with automatic fallback to native tray balloon (`NIF_INFO`).
/// </summary>
public sealed class ToastNotificationService : IDisposable
{
    private bool _sdkRegistered;
    private NativeTrayIcon? _fallbackTray;

    public bool IsAppNotificationAvailable => _sdkRegistered;

    public void Initialize(NativeTrayIcon? fallbackTray = null)
    {
        _fallbackTray = fallbackTray;
        try
        {
            if (AppNotificationManager.IsSupported())
            {
                var mgr = AppNotificationManager.Default;
                mgr.NotificationInvoked += OnNotificationInvoked;
                mgr.Register();
                _sdkRegistered = true;
            }
        }
        catch
        {
            // In headless or restricted CI sessions, gracefully fall back to Shell_NotifyIcon balloon.
            _sdkRegistered = false;
        }
    }

    public event Action<string>? NotificationActivated;

    private void OnNotificationInvoked(AppNotificationManager sender, AppNotificationActivatedEventArgs args)
    {
        NotificationActivated?.Invoke(args.Argument ?? string.Empty);
    }

    public void Show(string title, string body, string? tag = null, bool isWarning = false, bool isError = false)
    {
        if (_sdkRegistered)
        {
            try
            {
                var builder = new AppNotificationBuilder()
                    .AddText(title)
                    .AddText(body);
                if (!string.IsNullOrWhiteSpace(tag))
                {
                    builder.SetTag(tag);
                }
                var notif = builder.BuildNotification();
                AppNotificationManager.Default.Show(notif);
                return;
            }
            catch
            {
                // Fall back to tray balloon below.
            }
        }

        _fallbackTray?.ShowBalloon(title, body, isWarning, isError);
    }

    public void Dispose()
    {
        if (_sdkRegistered)
        {
            try
            {
                AppNotificationManager.Default.NotificationInvoked -= OnNotificationInvoked;
                AppNotificationManager.Default.Unregister();
            }
            catch
            {
                // Best-effort unregister.
            }
            _sdkRegistered = false;
        }
    }
}
