using Microsoft.Win32;
using SSHTun.Core.Services;
using Xunit;

namespace SSHTun.Tests;

public class AutoStartAndMonitorTests
{
    [Fact]
    public void AutoStartServiceWritesReadsAndClearsIsolatedRegistryKey()
    {
        var testSubKey = $@"Software\SSHTunTest\{Guid.NewGuid():N}";
        var svc = new AutoStartService(testSubKey, "SSHTunTestApp");
        try
        {
            Assert.False(svc.IsEnabled());
            svc.Enable(@"C:\Program Files\SSHTun\SSHTun.App.exe", startMinimized: true);
            Assert.True(svc.IsEnabled());
            Assert.Equal("\"C:\\Program Files\\SSHTun\\SSHTun.App.exe\" --minimized", svc.GetCommandLine());

            svc.Disable();
            Assert.False(svc.IsEnabled());
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(testSubKey, throwOnMissingSubKey: false);
        }
    }

    [Fact]
    public async Task PowerAndNetworkMonitorDebouncesBurstsAndInvokesReconnectCallback()
    {
        var received = new List<string>();
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        using var monitor = new PowerAndNetworkMonitor(reason =>
        {
            lock (received)
            {
                received.Add(reason);
                tcs.TrySetResult();
            }
            return Task.CompletedTask;
        }, debounceWindow: TimeSpan.FromMilliseconds(80));

        monitor.Start();
        // Rapid burst of wake + network change events should coalesce into a single reconnect trigger
        monitor.NotifyPowerResume("wm_powerbroadcast_resume_automatic");
        monitor.NotifyNetworkChange("windows_network_address_changed");

        var completed = await Task.WhenAny(tcs.Task, Task.Delay(2000));
        Assert.Same(tcs.Task, completed);

        await Task.Delay(150);
        Assert.Single(received);
        Assert.Equal("windows_network_address_changed", received[0]);
        Assert.Equal(1, monitor.TriggerCount);
    }
}
