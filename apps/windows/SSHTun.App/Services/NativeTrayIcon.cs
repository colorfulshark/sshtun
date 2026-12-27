using System.Runtime.InteropServices;
using SSHTun.Core.Models;

namespace SSHTun.App.Services;

public enum TrayMenuActionKind
{
    ShowWindow,
    ToggleTunnel,
    StopAllTunnels,
    TriggerReconnect,
    QuitAndStopDaemon,
    QuitUiOnly,
}

public sealed record TrayMenuAction(TrayMenuActionKind Kind, string? TunnelId = null);

/// <summary>
/// Pure Win32 `Shell_NotifyIconW` system tray implementation with dynamic native context menu
/// (`CreatePopupMenu` / `TrackPopupMenuEx`) and balloon notifications (`NIF_INFO`).
/// Zero WinForms dependency — 100% compatible with WinUI 3 and C# NativeAOT.
/// </summary>
public sealed class NativeTrayIcon : IDisposable
{
    private const uint WM_USER = 0x0400;
    private const uint WM_TRAYICON = WM_USER + 0x55;
    private const uint WM_LBUTTONUP = 0x0202;
    private const uint WM_LBUTTONDBLCLK = 0x0203;
    private const uint WM_RBUTTONUP = 0x0205;
    private const uint WM_CONTEXTMENU = 0x007B;

    private const uint NIM_ADD = 0x00000000;
    private const uint NIM_MODIFY = 0x00000001;
    private const uint NIM_DELETE = 0x00000002;
    private const uint NIM_SETVERSION = 0x00000004;

    private const uint NIF_MESSAGE = 0x00000001;
    private const uint NIF_ICON = 0x00000002;
    private const uint NIF_TIP = 0x00000004;
    private const uint NIF_INFO = 0x00000010;

    private const uint NIIF_INFO = 0x00000001;
    private const uint NIIF_WARNING = 0x00000002;
    private const uint NIIF_ERROR = 0x00000003;

    private const uint MF_STRING = 0x00000000;
    private const uint MF_GRAYED = 0x00000001;
    private const uint MF_CHECKED = 0x00000008;
    private const uint MF_SEPARATOR = 0x00000800;

    private const uint TPM_RETURNCMD = 0x0100;
    private const uint TPM_RIGHTBUTTON = 0x0002;
    private const uint TPM_BOTTOMALIGN = 0x0020;

    private const uint IMAGE_ICON = 1;
    private const uint LR_LOADFROMFILE = 0x00000010;
    private const uint LR_DEFAULTSIZE = 0x00000040;

    private const uint CMD_SHOW = 1001;
    private const uint CMD_RECONNECT = 1002;
    private const uint CMD_STOP_ALL = 1003;
    private const uint CMD_QUIT_UI = 1004;
    private const uint CMD_QUIT_ALL = 1005;
    private const uint CMD_TUNNEL_BASE = 2000;

    private readonly IntPtr _hwnd;
    private readonly uint _iconId = 1;
    private readonly IntPtr _hIcon;
    private readonly bool _ownsIcon;
    private readonly WndProcDelegate _wndProc;
    private readonly IntPtr _prevWndProc;
    private readonly Action<TrayMenuAction> _onAction;

    private bool _daemonConnected;
    private List<TunnelStatusDto> _tunnels = [];
    private bool _added;
    private bool _disposed;

    public bool IsRegistered => _added && !_disposed;

    public NativeTrayIcon(IntPtr windowHandle, string? iconPath, Action<TrayMenuAction> onAction)
    {
        _hwnd = windowHandle;
        _onAction = onAction;

        IntPtr loaded = IntPtr.Zero;
        if (!string.IsNullOrWhiteSpace(iconPath) && File.Exists(iconPath))
        {
            loaded = LoadImageW(IntPtr.Zero, iconPath, IMAGE_ICON, 32, 32, LR_LOADFROMFILE);
        }

        if (loaded != IntPtr.Zero)
        {
            _hIcon = loaded;
            _ownsIcon = true;
        }
        else
        {
            _hIcon = LoadIconW(IntPtr.Zero, new IntPtr(32512)); // IDI_APPLICATION
            _ownsIcon = false;
        }

        _wndProc = WindowProc;
        _prevWndProc = SetWindowLongPtrW(_hwnd, -4 /* GWLP_WNDPROC */, Marshal.GetFunctionPointerForDelegate(_wndProc));

        var data = CreateBaseData();
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = WM_TRAYICON;
        data.hIcon = _hIcon;
        data.szTip = "SSHTun — Connecting…";

        _added = Shell_NotifyIconW(NIM_ADD, ref data);
        if (_added)
        {
            data.uTimeoutOrVersion = 4; // NOTIFYICON_VERSION_4
            Shell_NotifyIconW(NIM_SETVERSION, ref data);
        }
    }

    public void UpdateState(bool daemonConnected, IReadOnlyList<TunnelStatusDto> tunnels)
    {
        if (_disposed || !_added) return;
        _daemonConnected = daemonConnected;
        _tunnels = [.. tunnels];

        int active = _tunnels.Count(t => t.State.State == "active");
        string tip = daemonConnected
            ? $"SSHTun — {active}/{_tunnels.Count} tunnel(s) active"
            : "SSHTun — Daemon disconnected";

        var data = CreateBaseData();
        data.uFlags = NIF_TIP;
        data.szTip = Truncate(tip, 127);
        Shell_NotifyIconW(NIM_MODIFY, ref data);
    }

    public void ShowBalloon(string title, string message, bool isWarning = false, bool isError = false)
    {
        if (_disposed || !_added) return;
        var data = CreateBaseData();
        data.uFlags = NIF_INFO;
        data.szInfoTitle = Truncate(title, 63);
        data.szInfo = Truncate(message, 255);
        data.dwInfoFlags = isError ? NIIF_ERROR : (isWarning ? NIIF_WARNING : NIIF_INFO);
        Shell_NotifyIconW(NIM_MODIFY, ref data);
    }

    private NOTIFYICONDATAW CreateBaseData() => new()
    {
        cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
        hWnd = _hwnd,
        uID = _iconId,
        szTip = string.Empty,
        szInfo = string.Empty,
        szInfoTitle = string.Empty,
    };

    private IntPtr WindowProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        if (msg == WM_TRAYICON)
        {
            uint evt = (uint)(lParam.ToInt64() & 0xFFFF);
            if (evt is WM_LBUTTONUP or WM_LBUTTONDBLCLK)
            {
                _onAction(new TrayMenuAction(TrayMenuActionKind.ShowWindow));
                return IntPtr.Zero;
            }
            if (evt is WM_RBUTTONUP or WM_CONTEXTMENU)
            {
                ShowContextMenu();
                return IntPtr.Zero;
            }
        }
        return CallWindowProcW(_prevWndProc, hWnd, msg, wParam, lParam);
    }

    private void ShowContextMenu()
    {
        var menu = CreatePopupMenu();
        if (menu == IntPtr.Zero) return;

        try
        {
            int active = _tunnels.Count(t => t.State.State == "active");
            string header = _daemonConnected
                ? $"SSHTun ({active}/{_tunnels.Count} active)"
                : "SSHTun (Daemon disconnected)";

            AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, header);
            AppendMenuW(menu, MF_SEPARATOR, 0, null);
            AppendMenuW(menu, MF_STRING, CMD_SHOW, "Open SSHTun Window");
            AppendMenuW(menu, MF_SEPARATOR, 0, null);

            var idMap = new Dictionary<uint, string>();
            if (_tunnels.Count == 0)
            {
                AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, "(No tunnels configured)");
            }
            else
            {
                uint cmd = CMD_TUNNEL_BASE;
                foreach (var t in _tunnels.Take(16))
                {
                    uint flags = MF_STRING | (t.State.IsRunning ? MF_CHECKED : 0);
                    string label = $"[{t.Config.ShortModeLabel}] {t.Config.DisplayName}";
                    AppendMenuW(menu, flags, cmd, label);
                    idMap[cmd] = t.Config.Id;
                    cmd++;
                }
            }

            AppendMenuW(menu, MF_SEPARATOR, 0, null);
            AppendMenuW(menu, MF_STRING, CMD_RECONNECT, "Reconnect All Tunnels");
            AppendMenuW(menu, MF_STRING, CMD_STOP_ALL, "Stop All Tunnels");
            AppendMenuW(menu, MF_SEPARATOR, 0, null);
            AppendMenuW(menu, MF_STRING, CMD_QUIT_UI, "Close UI (Keep Tunnels Running)");
            AppendMenuW(menu, MF_STRING, CMD_QUIT_ALL, "Quit SSHTun & Stop Daemon");

            GetCursorPos(out var pt);
            SetForegroundWindow(_hwnd);
            uint selected = TrackPopupMenuEx(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.X, pt.Y, _hwnd, IntPtr.Zero);
            PostMessageW(_hwnd, 0 /* WM_NULL */, IntPtr.Zero, IntPtr.Zero);

            if (selected == CMD_SHOW)
            {
                _onAction(new TrayMenuAction(TrayMenuActionKind.ShowWindow));
            }
            else if (selected == CMD_RECONNECT)
            {
                _onAction(new TrayMenuAction(TrayMenuActionKind.TriggerReconnect));
            }
            else if (selected == CMD_STOP_ALL)
            {
                _onAction(new TrayMenuAction(TrayMenuActionKind.StopAllTunnels));
            }
            else if (selected == CMD_QUIT_UI)
            {
                _onAction(new TrayMenuAction(TrayMenuActionKind.QuitUiOnly));
            }
            else if (selected == CMD_QUIT_ALL)
            {
                _onAction(new TrayMenuAction(TrayMenuActionKind.QuitAndStopDaemon));
            }
            else if (idMap.TryGetValue(selected, out var tid))
            {
                _onAction(new TrayMenuAction(TrayMenuActionKind.ToggleTunnel, tid));
            }
        }
        finally
        {
            DestroyMenu(menu);
        }
    }

    private static string Truncate(string s, int maxLen) =>
        s.Length <= maxLen ? s : s[..(maxLen - 1)] + "…";

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        if (_added)
        {
            var data = CreateBaseData();
            Shell_NotifyIconW(NIM_DELETE, ref data);
            _added = false;
        }

        if (_prevWndProc != IntPtr.Zero && _hwnd != IntPtr.Zero)
        {
            SetWindowLongPtrW(_hwnd, -4, _prevWndProc);
        }

        if (_ownsIcon && _hIcon != IntPtr.Zero)
        {
            DestroyIcon(_hIcon);
        }
    }

    private delegate IntPtr WndProcDelegate(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NOTIFYICONDATAW
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;
        public uint uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIconW(uint dwMessage, ref NOTIFYICONDATAW lpData);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadImageW(IntPtr hInst, string name, uint type, int cx, int cy, uint fuLoad);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadIconW(IntPtr hInst, IntPtr iconName);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW")]
    private static extern IntPtr SetWindowLongPtrW(IntPtr hWnd, int nIndex, IntPtr dwNewLong);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr CallWindowProcW(IntPtr lpPrevWndFunc, IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern IntPtr CreatePopupMenu();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AppendMenuW(IntPtr hMenu, uint uFlags, uint uIDNewItem, string? lpNewItem);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyMenu(IntPtr hMenu);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern uint TrackPopupMenuEx(IntPtr hmenu, uint fuFlags, int x, int y, IntPtr hwnd, IntPtr lptpm);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
}
