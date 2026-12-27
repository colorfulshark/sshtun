using System.Net.NetworkInformation;

namespace SSHTun.Core.Services;

/// <summary>
/// Monitors OS sleep/resume (`WM_POWERBROADCAST` forwarded from the WinUI window) and
/// Windows network interface transitions (`NetworkChange`), debouncing bursts and triggering
/// immediate SSH tunnel reconnection probes via `system.trigger_reconnect`.
/// </summary>
public sealed class PowerAndNetworkMonitor : IDisposable
{
    private readonly Func<string, Task> _onReconnectRequested;
    private readonly TimeSpan _debounceWindow;
    private readonly object _gate = new();
    private CancellationTokenSource? _pendingCts;
    private bool _isStarted;
    private bool _disposed;

    public int TriggerCount { get; private set; }
    public string? LastReason { get; private set; }

    public PowerAndNetworkMonitor(
        Func<string, Task> onReconnectRequested,
        TimeSpan? debounceWindow = null)
    {
        _onReconnectRequested = onReconnectRequested;
        _debounceWindow = debounceWindow ?? TimeSpan.FromMilliseconds(800);
    }

    public void Start()
    {
        lock (_gate)
        {
            if (_isStarted || _disposed) return;
            _isStarted = true;
            NetworkChange.NetworkAddressChanged += HandleNetworkAddressChanged;
            NetworkChange.NetworkAvailabilityChanged += HandleNetworkAvailabilityChanged;
        }
    }

    /// <summary>
    /// Called by the Win32 window subclass when `WM_POWERBROADCAST` reports system resume
    /// (`PBT_APMRESUMEAUTOMATIC` = 0x12 or `PBT_APMRESUMESUSPEND` = 0x07).
    /// </summary>
    public void NotifyPowerResume(string detail = "windows_power_resume")
    {
        ScheduleReconnect(detail);
    }

    /// <summary>
    /// Called when a network change is observed (or simulated in diagnostics/tests).
    /// </summary>
    public void NotifyNetworkChange(string detail = "windows_network_change")
    {
        ScheduleReconnect(detail);
    }

    private void HandleNetworkAddressChanged(object? sender, EventArgs e)
    {
        ScheduleReconnect("windows_network_address_changed");
    }

    private void HandleNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
    {
        if (e.IsAvailable)
        {
            ScheduleReconnect("windows_network_available");
        }
    }

    private void ScheduleReconnect(string reason)
    {
        CancellationToken token;
        lock (_gate)
        {
            if (_disposed) return;
            _pendingCts?.Cancel();
            _pendingCts?.Dispose();
            _pendingCts = new CancellationTokenSource();
            token = _pendingCts.Token;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                if (_debounceWindow > TimeSpan.Zero)
                {
                    await Task.Delay(_debounceWindow, token).ConfigureAwait(false);
                }
                token.ThrowIfCancellationRequested();
                TriggerCount++;
                LastReason = reason;
                await _onReconnectRequested(reason).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Coalesced by a newer event or disposed.
            }
            catch
            {
                // Callback errors are handled inside the caller; never crash background monitor.
            }
        }, token);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            if (_isStarted)
            {
                NetworkChange.NetworkAddressChanged -= HandleNetworkAddressChanged;
                NetworkChange.NetworkAvailabilityChanged -= HandleNetworkAvailabilityChanged;
                _isStarted = false;
            }
            _pendingCts?.Cancel();
            _pendingCts?.Dispose();
            _pendingCts = null;
        }
    }
}
