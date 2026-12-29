using System.Runtime.InteropServices;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Graphics;

namespace OpsDeskVpn;

public sealed partial class MainWindow : Window
{
    private readonly string kept;
    private readonly nint handle;
    private RectInt32 place;

    /// <param name="kept">The file with the window's size and place.</param>
    public MainWindow(string kept)
    {
        this.kept = kept;
        InitializeComponent();
        handle = WinRT.Interop.WindowNative.GetWindowHandle(this);
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(Bar);
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "app.ico"));
        Pages.Turned += () =>
        {
            Bar.IsBackButtonVisible = Pages.CanGoBack;
            Bar.Subtitle = Pages.Version;
            Gear.IsEnabled = !Pages.Asking;
            Pages.DrawUpdate(Update);
        };
        ToPlace();
        AppWindow.Changed += (_, e) =>
        {
            if ((e.DidSizeChange || e.DidPositionChange) && AppWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Restored })
                place = new RectInt32(AppWindow.Position.X, AppWindow.Position.Y, AppWindow.Size.Width, AppWindow.Size.Height);
        };
        Closed += (_, _) => KeepPlace();
    }

    public void Start()
    {
        Link.Say($"window {handle}");
        Link.Listen(
            view => DispatcherQueue.TryEnqueue(() =>
            {
                try { Pages.Show(view); }
                catch (Exception e) { App.Report(e); } // the next view may be better, and the menu always works
            }),
            () => DispatcherQueue.TryEnqueue(ToFront),
            () => DispatcherQueue.TryEnqueue(Close));
        Activate();
        ToFront();
    }

    private void ToFront()
    {
        if (AppWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized } p) p.Restore();
        Activate();
        SetForegroundWindow(handle);
    }

    private void BackPressed(TitleBar bar, object e) => Pages.Back();

    private void UpdatePressed(object sender, RoutedEventArgs e) => Pages.Send((string)Update.Tag);

    private void GearPressed(object sender, RoutedEventArgs e) => Pages.Go(Shell.Settings);

    /// <summary>Where the window was, or in the middle, and always on a screen that is there. Sizes are in physical pixels.</summary>
    private void ToPlace()
    {
        var scale = GetDpiForWindow(handle) / 96.0;
        int[] was = [];
        try { was = [.. File.ReadAllText(kept).Split(' ').Select(int.Parse)]; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or FormatException or OverflowException) { }
        var wanted = was is [var x, var y, var w, var h] ? new RectInt32(x, y, w, h) : default;
        var area = (wanted.Width > 0 ? DisplayArea.GetFromRect(wanted, DisplayAreaFallback.Nearest) : DisplayArea.Primary).WorkArea;
        var least = new SizeInt32(Math.Min((int)(400 * scale), area.Width), Math.Min((int)(480 * scale), area.Height));
        if (wanted.Width <= 0)
        {
            var size = new SizeInt32(Math.Min((int)(480 * scale), area.Width), Math.Min((int)(760 * scale), area.Height));
            wanted = new RectInt32(area.X + (area.Width - size.Width) / 2, area.Y + (area.Height - size.Height) / 2, size.Width, size.Height);
        }
        wanted.Width = Math.Clamp(wanted.Width, least.Width, area.Width);
        wanted.Height = Math.Clamp(wanted.Height, least.Height, area.Height);
        wanted.X = Math.Clamp(wanted.X, area.X, area.X + area.Width - wanted.Width);
        wanted.Y = Math.Clamp(wanted.Y, area.Y, area.Y + area.Height - wanted.Height);
        AppWindow.MoveAndResize(place = wanted);
        if (AppWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.PreferredMinimumWidth = least.Width;
            presenter.PreferredMinimumHeight = least.Height;
        }
    }

    private void KeepPlace()
    {
        try { File.WriteAllText(kept, $"{place.X} {place.Y} {place.Width} {place.Height}"); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    [LibraryImport("user32")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetDpiForWindow(nint window);

    [LibraryImport("user32")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint window);
}
