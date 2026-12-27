using Microsoft.Win32;

namespace SSHTun.Core.Services;

/// <summary>
/// Manages Windows user sign-in auto-start via `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
/// </summary>
public sealed class AutoStartService
{
    public const string DefaultRunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string DefaultValueName = "SSHTun";

    private readonly string _registrySubKey;
    private readonly string _valueName;

    public AutoStartService(
        string registrySubKey = DefaultRunKeyPath,
        string valueName = DefaultValueName)
    {
        _registrySubKey = registrySubKey;
        _valueName = valueName;
    }

    public bool IsEnabled()
    {
        using var key = Registry.CurrentUser.OpenSubKey(_registrySubKey, writable: false);
        var val = key?.GetValue(_valueName) as string;
        return !string.IsNullOrWhiteSpace(val);
    }

    public string? GetCommandLine()
    {
        using var key = Registry.CurrentUser.OpenSubKey(_registrySubKey, writable: false);
        return key?.GetValue(_valueName) as string;
    }

    public void Enable(string executablePath, bool startMinimized = true)
    {
        using var key = Registry.CurrentUser.CreateSubKey(_registrySubKey, writable: true)
            ?? throw new InvalidOperationException($"Unable to open registry key HKCU\\{_registrySubKey}");
        var cmd = startMinimized
            ? $"\"{executablePath}\" --minimized"
            : $"\"{executablePath}\"";
        key.SetValue(_valueName, cmd, RegistryValueKind.String);
    }

    public void Disable()
    {
        using var key = Registry.CurrentUser.OpenSubKey(_registrySubKey, writable: true);
        key?.DeleteValue(_valueName, throwOnMissingValue: false);
    }

    public void SetEnabled(bool enabled, string? executablePath = null, bool startMinimized = true)
    {
        if (enabled)
        {
            var exe = executablePath ?? Environment.ProcessPath
                ?? throw new InvalidOperationException("Cannot determine current executable path");
            Enable(exe, startMinimized);
        }
        else
        {
            Disable();
        }
    }
}
