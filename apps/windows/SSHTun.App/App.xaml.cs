using Microsoft.UI.Xaml;
using SSHTun.Core.Ipc;

namespace SSHTun.App;

public sealed record AppLaunchOptions(
    string PipeEndpoint,
    bool StartMinimized,
    bool SmokeTest,
    string? SmokeReportPath,
    bool NoAutoSpawnDaemon);

public partial class App : Application
{
    public static AppLaunchOptions LaunchOptions { get; private set; } = new(
        WindowsUserSid.GetDefaultPipeEndpoint(),
        StartMinimized: false,
        SmokeTest: false,
        SmokeReportPath: null,
        NoAutoSpawnDaemon: false);

    private MainWindow? _mainWindow;

    public App()
    {
        InitializeComponent();
        LaunchOptions = ParseArgs(Environment.GetCommandLineArgs());
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        _mainWindow = new MainWindow(LaunchOptions);
        if (!LaunchOptions.StartMinimized)
        {
            _mainWindow.Activate();
        }
    }

    private static AppLaunchOptions ParseArgs(string[] argv)
    {
        string endpoint = WindowsUserSid.GetDefaultPipeEndpoint();
        bool minimized = false;
        bool smokeTest = false;
        string? smokeReport = null;
        bool noSpawn = false;

        for (int i = 1; i < argv.Length; i++)
        {
            var a = argv[i];
            if (a.Equals("--minimized", StringComparison.OrdinalIgnoreCase))
            {
                minimized = true;
            }
            else if (a.Equals("--smoke-test", StringComparison.OrdinalIgnoreCase))
            {
                smokeTest = true;
            }
            else if (a.Equals("--no-spawn-daemon", StringComparison.OrdinalIgnoreCase))
            {
                noSpawn = true;
            }
            else if (a.Equals("--socket", StringComparison.OrdinalIgnoreCase) && i + 1 < argv.Length)
            {
                endpoint = argv[++i];
            }
            else if (a.Equals("--report", StringComparison.OrdinalIgnoreCase) && i + 1 < argv.Length)
            {
                smokeReport = argv[++i];
            }
        }

        return new AppLaunchOptions(endpoint, minimized, smokeTest, smokeReport, noSpawn);
    }
}
