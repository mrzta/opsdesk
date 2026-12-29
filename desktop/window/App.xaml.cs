using System.Diagnostics;
using Microsoft.UI.Xaml;

namespace OpsDeskVpn;

public sealed partial class App : Application
{
    private MainWindow? window;

    public App()
    {
        UnhandledException += (_, e) => Report(e.Exception);
        InitializeComponent();
    }

    /// <summary>The app keeps what is said here in its log (internal/window/window_windows.go).</summary>
    public static void Report(Exception e) => Console.Error.WriteLine(e.ToString().ReplaceLineEndings(" "));

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        // The app starts this window and says where its size is kept. Opened by itself it only opens the app.
        if (Environment.GetCommandLineArgs() is not [_, var kept, ..])
        {
            Process.Start(new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "OpsDeskTray.exe")));
            Exit();
            return;
        }
        window = new MainWindow(kept);
        window.Start();
    }
}
