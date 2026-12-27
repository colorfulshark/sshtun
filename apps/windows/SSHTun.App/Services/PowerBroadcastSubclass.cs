using System.Runtime.InteropServices;

namespace SSHTun.App.Services;

/// <summary>
/// Installs a Win32 window subclass (`SetWindowSubclass`) on the WinUI 3 top-level HWND
/// to intercept `WM_POWERBROADCAST` OS sleep/resume messages (`PBT_APMRESUMEAUTOMATIC` /
/// `PBT_APMRESUMESUSPEND`) and immediately notify the reconnect monitor.
/// </summary>
public sealed class PowerBroadcastSubclass : IDisposable
{
    public const uint WM_POWERBROADCAST = 0x0218;
    public const uint PBT_APMSUSPEND = 0x0004;
    public const uint PBT_APMRESUMESUSPEND = 0x0007;
    public const uint PBT_APMRESUMEAUTOMATIC = 0x0012;

    private readonly IntPtr _hwnd;
    private readonly nuint _subclassId = 0x53534854; // 'SSHT'
    private readonly SubclassProcDelegate _proc;
    private readonly Action<string> _onResume;
    private readonly Action? _onSuspend;
    private bool _installed;

    public PowerBroadcastSubclass(IntPtr hwnd, Action<string> onResume, Action? onSuspend = null)
    {
        _hwnd = hwnd;
        _onResume = onResume;
        _onSuspend = onSuspend;
        _proc = SubclassProc;
        _installed = SetWindowSubclass(_hwnd, _proc, _subclassId, IntPtr.Zero);
    }

    public bool IsInstalled => _installed;

    private IntPtr SubclassProc(IntPtr hWnd, uint uMsg, IntPtr wParam, IntPtr lParam, nuint uIdSubclass, IntPtr dwRefData)
    {
        if (uMsg == WM_POWERBROADCAST)
        {
            uint evt = (uint)wParam.ToInt64();
            if (evt == PBT_APMRESUMEAUTOMATIC)
            {
                _onResume("wm_powerbroadcast_resume_automatic");
            }
            else if (evt == PBT_APMRESUMESUSPEND)
            {
                _onResume("wm_powerbroadcast_resume_suspend");
            }
            else if (evt == PBT_APMSUSPEND)
            {
                _onSuspend?.Invoke();
            }
        }
        return DefSubclassProc(hWnd, uMsg, wParam, lParam);
    }

    public void Dispose()
    {
        if (_installed)
        {
            RemoveWindowSubclass(_hwnd, _proc, _subclassId);
            _installed = false;
        }
    }

    private delegate IntPtr SubclassProcDelegate(
        IntPtr hWnd,
        uint uMsg,
        IntPtr wParam,
        IntPtr lParam,
        nuint uIdSubclass,
        IntPtr dwRefData);

    [DllImport("comctl32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowSubclass(IntPtr hWnd, SubclassProcDelegate pfnSubclass, nuint uIdSubclass, IntPtr dwRefData);

    [DllImport("comctl32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RemoveWindowSubclass(IntPtr hWnd, SubclassProcDelegate pfnSubclass, nuint uIdSubclass);

    [DllImport("comctl32.dll")]
    private static extern IntPtr DefSubclassProc(IntPtr hWnd, uint uMsg, IntPtr wParam, IntPtr lParam);
}
