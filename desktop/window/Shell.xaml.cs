using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
using Windows.ApplicationModel.DataTransfer;
using Windows.System;

namespace OpsDeskVpn;

/// <summary>All pages of the window. It draws the newest view; what a button does, the app decides.</summary>
public sealed partial class Shell : UserControl
{
    public const string Settings = "settings";
    private const string Front = "vpn";

    private static readonly Dictionary<string, string> Working = new()
    {
        ["connect"] = "Connecting...", ["disconnect"] = "Disconnecting...", ["check_leaks"] = "Checking...",
    };

    private readonly DispatcherTimer patience = new() { Interval = TimeSpan.FromSeconds(15) };
    private View? view;
    private string page = Front, drawn = "", fault = "";
    private string busy = "", before = ""; // the pressed button that still works, and what the app said until then

    public Shell()
    {
        InitializeComponent();
        patience.Tick += (_, _) => GiveUp();
        patience.Start(); // also when the first view never comes
        Loaded += (_, _) => Draw();
    }

    /// <summary>Another page, or the app's version, is shown.</summary>
    public event Action? Turned;

    public bool CanGoBack => page != Front && !Asking;

    public bool Asking => view?.Ask != null;

    public string Version => view?.App.Version ?? "";

    private static Visibility Any(string text) => Seen(text != "");

    private static Visibility Seen(bool yes) => yes ? Visibility.Visible : Visibility.Collapsed;

    public void Show(View next)
    {
        view = next;
        if (busy == "" || Mark() != before) Done();
        Draw();
    }

    public void Go(string to)
    {
        page = to;
        fault = "";
        Draw();
        Scroller.ChangeView(null, 0, null, true);
        if (to == Front) Power.Focus(FocusState.Programmatic);
    }

    public void Back() => Go(Front);

    private void Done()
    {
        busy = "";
        patience.Stop();
    }

    private void GiveUp()
    {
        var never = view == null;
        Done();
        fault = never ? "The app did not answer this window. Close it and open it again from the icon." : "Nothing has changed yet. Try again.";
        Draw();
    }

    // What has to change before a pressed button stops saying it is working. Bytes and times change by themselves.
    private string Mark() => view is not { } v ? "" : string.Join('\n', v.Vpn.State, v.Vpn.Line, v.Vpn.PrimaryAction, v.Vpn.SecondaryAction,
        v.Leaks.Checking, v.Leaks.Checked, v.Leaks.At, string.Join('\n', (v.Notices ?? []).Select(n => n.Title + n.Text)));

    public void Send(string action, params (string, JsonNode)[] more)
    {
        if (busy == action) return;
        fault = Link.Send(action, more) ? "" : "This window cannot reach the app. Close it and open it again from the icon.";
        if (fault == "" && Working.ContainsKey(action))
        {
            (busy, before) = (action, Mark());
            patience.Stop();
            patience.Start();
        }
        Draw();
    }

    private void Draw()
    {
        Fault.Message = fault;
        Fault.IsOpen = fault != "";
        Fault.Visibility = Any(fault);
        Waiting.Visibility = Seen(view == null && fault == "");
        if (view is not { } v)
        {
            Turned?.Invoke();
            return;
        }
        DrawBox(v.Box);
        AskPage.Visibility = Seen(v.Ask != null);
        if (v.Ask is { } ask)
        {
            foreach (UIElement other in new UIElement[] { PageTitle, Notices, LoginPage, VpnPage, AppNews, ExitsPage, ProtectionPage, NamesPage, LanPage, SettingsPage }) other.Visibility = Visibility.Collapsed;
            DrawAsk(ask);
            Turned?.Invoke();
            return;
        }
        asked = "";
        var login = v.Login != null && page != Settings;
        PageTitle.Text = login ? "" : page switch { "exits" => "Go out through", "protection" => "Protection", "names" => "Your devices", "lan" => "This network", Settings => "Settings", _ => "" };
        PageTitle.Visibility = Any(PageTitle.Text);
        DrawNotices(v.Notices ?? []);
        Notices.Visibility = Seen(!login && noticed.Length > 0);
        LoginPage.Visibility = Seen(login);
        VpnPage.Visibility = Seen(!login && page == Front);
        ExitsPage.Visibility = Seen(!login && page == "exits");
        ProtectionPage.Visibility = Seen(!login && page == "protection");
        NamesPage.Visibility = Seen(!login && page == "names");
        LanPage.Visibility = Seen(!login && page == "lan");
        SettingsPage.Visibility = Seen(page == Settings);
        AppNews.Text = v.App.News && page == Front ? v.App.Text : ""; // what the look for a new version found
        AppNews.Visibility = Any(AppNews.Text);
        if (v.Login is { } l) DrawLogin(l);
        else if (PasswordBox.Password != "") PasswordBox.Password = ""; // signed in: it is not kept here either
        DrawVpn(v);
        DrawExits(v.Exits);
        DrawProtection(v.Protection, v.Leaks);
        DrawNames(v.Names);
        DrawLan(v.Lan);
        DrawSettings(v);
        // A new page starts at its first field.
        var now = login ? v.Login!.Who ? "who" : "server" : page;
        if (now != drawn && login) DispatcherQueue.TryEnqueue(() => (now == "who" ? NameBox : ServerBox).Focus(FocusState.Programmatic));
        drawn = now;
        Turned?.Invoke();
    }

    private Notice[] noticed = [];

    // Only when they change: a button keeps the focus, and nothing is read out twice.
    private void DrawNotices(Notice[] all)
    {
        if (all.SequenceEqual(noticed)) return;
        noticed = all;
        Notices.Children.Clear();
        foreach (var n in all)
        {
            var bar = new InfoBar { IsOpen = true, IsClosable = false, Title = n.Title, Message = n.Text, Severity = n.Kind switch
            {
                "bad" => InfoBarSeverity.Error, "warn" => InfoBarSeverity.Warning, "ok" => InfoBarSeverity.Success, _ => InfoBarSeverity.Informational,
            } };
            if (n.Button != "")
            {
                bar.ActionButton = new Button { Content = n.Button, Tag = n.Action };
                bar.ActionButton.Click += ActionPressed;
            }
            Notices.Children.Add(bar);
        }
    }

    private ContentDialog? dialog;
    private Box? boxed;

    // A short message or question of the app, over the page. The app waits for the answer.
    private void DrawBox(Box? b)
    {
        if (b == boxed || b != null && XamlRoot == null) return; // not on the screen yet: Loaded draws again
        boxed = b;
        var old = dialog;
        dialog = null;
        if (b == null)
        {
            old?.Hide();
            return;
        }
        var now = new ContentDialog
        {
            XamlRoot = XamlRoot, Title = b.Title, PrimaryButtonText = b.Yes, CloseButtonText = b.No,
            Content = new TextBlock { Text = b.Text, TextWrapping = TextWrapping.Wrap },
            DefaultButton = b.Yes == "" || b.Careful ? ContentDialogButton.Close : ContentDialogButton.Primary,
        };
        var yes = false;
        now.PrimaryButtonClick += (_, _) => yes = true;
        now.Closed += (_, _) =>
        {
            if (dialog != now) return; // the app took it away itself
            dialog = null;
            Link.Send("box", ("question", b.Id), ("on", yes));
        };
        dialog = now;
        if (old == null)
        {
            _ = now.ShowAsync();
            return;
        }
        old.Closed += (_, _) => _ = now.ShowAsync(); // there can be only one
        old.Hide();
    }

    private string asked = ""; // the question on the page

    private void DrawAsk(Ask a)
    {
        AskHeading.Text = a.Heading;
        AskText.Text = a.Text;
        AskProblem.Message = a.Problem;
        AskProblem.IsOpen = a.Problem != "";
        AskProblem.Visibility = Any(a.Problem);
        AskAddress.Visibility = AskCode.Visibility = Seen(a.Fields);
        AskSteps.Children.Clear();
        foreach (var s in a.Steps ?? [])
        {
            var line = new TextBlock { Text = $"{s.Mark}  {s.Text}", TextWrapping = TextWrapping.Wrap };
            AutomationProperties.SetName(line, $"{s.Text}: {s.State}");
            AskSteps.Children.Add(line);
        }
        AskSteps.Visibility = Seen(AskSteps.Children.Count > 0);
        AskRoute.Text = a.Route;
        AskRoute.Visibility = Any(a.Route);
        AskNetworks.Text = a.Networks;
        AskNetworks.Visibility = Any(a.Networks);
        AskSwitches.Children.Clear();
        said.Clear();
        foreach (var s in a.Switches ?? [])
        {
            var turn = new ToggleSwitch { Header = s.Text, Tag = s.Button };
            Turn(turn, s.On, true);
            turn.Toggled += AskTurned;
            AskSwitches.Children.Add(turn);
            AskSwitches.Children.Add(new TextBlock { Text = s.Note, Style = (Style)Application.Current.Resources["Under"] });
        }
        AskSwitches.Visibility = Seen(AskSwitches.Children.Count > 0);
        AskButton(AskMain, a.Main, a.MainOff);
        AskButton(AskSecond, a.Second, a.SecondOff);
        AskButton(AskDetails, a.Details, false);
        AskButton(AskExtra, a.Extra, false);
        AskMain.Style = (Style)Application.Current.Resources[a.Careful ? "DefaultButtonStyle" : "AccentButtonStyle"];
        if (asked == a.Heading) return;
        // A new question starts at its safe button, or at the first empty box.
        asked = a.Heading;
        AskAddress.Text = a.Address;
        AskCode.Password = "";
        Scroller.ChangeView(null, 0, null, true);
        DispatcherQueue.TryEnqueue(() => (a.Fields ? a.Address == "" ? AskAddress : AskCode : a.Careful ? AskSecond : (Control)AskMain).Focus(FocusState.Programmatic));
    }

    private static void AskButton(ButtonBase b, string text, bool off)
    {
        (b.Content, b.Visibility, b.IsEnabled) = (text, Any(text), !off);
    }

    private void Answer(string button) => Send("answer", ("button", button), ("question", asked), ("address", AskAddress.Text), ("code", AskCode.Password));

    private void AskPressed(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string { Length: > 0 } button }) Answer(button);
    }

    private void AskTurned(object sender, RoutedEventArgs e)
    {
        var s = (ToggleSwitch)sender;
        if (!said.TryGetValue(s, out var on) || s.IsOn == on) return;
        s.IsOn = on; // it moves when the app did it
        Answer((string)s.Tag);
    }

    private void AskKey(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Enter || !AskMain.IsEnabled) return;
        e.Handled = true;
        Answer("main");
    }

    private void DrawLogin(Login l)
    {
        ServerBox.Visibility = ServerHelp.Visibility = Seen(!l.Who);
        ServerLine.Text = "Server: " + l.Server;
        ServerLine.Visibility = NameBox.Visibility = PasswordBox.Visibility = Seen(l.Who);
        ServerBox.IsEnabled = NameBox.IsEnabled = PasswordBox.IsEnabled = LoginGo.IsEnabled = !l.Busy;
        LoginProblem.Message = l.Problem;
        LoginProblem.IsOpen = l.Problem != "";
        LoginGo.Content = l.Busy ? l.Who ? "Connecting..." : "Looking for the server..." : l.Who ? "Connect" : "Next";
        LoginBack.Content = l.Who ? "Another server" : "Cancel";
        LoginBack.Visibility = Seen(l.Back && !l.Busy);
        LoginBusy.IsActive = l.Busy;
        OtherWays.Visibility = Seen(!l.Who && !l.Busy);
    }

    private void DrawVpn(View v)
    {
        var vpn = v.Vpn;
        var switches = vpn.PrimaryAction is "connect" or "disconnect";
        var turning = busy is "connect" or "disconnect";
        Title.Text = turning ? Working[busy] : vpn.Title;
        Line.Text = turning ? "" : vpn.Line;
        Power.IsEnabled = vpn.PrimaryAction != "";
        ToolTipService.SetToolTip(Power, vpn.Primary);
        AutomationProperties.SetName(Power, vpn.Primary != "" ? vpn.Primary : vpn.Title);
        Power.Style = (Style)Application.Current.Resources[vpn.PrimaryAction == "disconnect" ? "AccentButtonStyle" : "DefaultButtonStyle"];
        Turning.IsActive = turning || vpn.State is "connecting" or "reconnecting" or "setting_up";
        Tone.Visibility = Seen(!Turning.IsActive);
        Tone.Style = (Style)Application.Current.Resources[$"Ring-{(vpn.Tone is "ok" or "warn" or "bad" ? vpn.Tone : "idle")}"];
        Put(PowerWord, switches ? "" : vpn.Primary, vpn.PrimaryAction);
        Put(Second, vpn.Secondary, vpn.SecondaryAction);

        Facts.Visibility = Seen(vpn.State is not ("noserver" or "not_setup" or "setting_up"));
        ExitWord.Text = vpn.PrimaryAction == "disconnect" ? "Going out through" : "Will go out through";
        ExitNow.Text = v.Exits.Current;
        Guard.Text = v.Protection.Short;
        SeenAs.Text = vpn.Seen;
        NamesNow.Text = v.Names.Short;
        NamesRow.Visibility = Any(v.Names.Short);
        AutomationProperties.SetName(NamesRow, $"Your devices: {v.Names.Short}");
        LanNow.Text = v.Lan.Short;
        LanRow.Visibility = Any(v.Lan.Short);
        AutomationProperties.SetName(LanRow, $"This network: {v.Lan.Short}");
        AutomationProperties.SetName(ExitRow, $"{ExitWord.Text}: {ExitNow.Text}");
        AutomationProperties.SetName(GuardRow, $"Protection: {Guard.Text}");
        var data = vpn.Data.Split(" / ");
        Data.Text = data is [var down, var up] ? $"{down} down, {up} up" : "";
        DataRow.Visibility = Seen(vpn.State == "connected");

        OnceLine.Visibility = Seen(v.Once != null);
        OnceText.Text = v.Once?.Text ?? "";
        Put(OnceButton, v.Once?.Button ?? "", v.Once?.Action ?? "");

    }

    /// <summary>The button beside the version: it installs what was found, or looks for something.</summary>
    public void DrawUpdate(Button b)
    {
        if (view?.App is not { } a) return;
        var found = a.Newer != "";
        b.Content = found ? "Install " + a.Newer : a.Checking ? "Checking..." : "Check for updates";
        b.Tag = found ? "install_app_update" : "check_app_updates";
        b.Style = (Style)Application.Current.Resources[found ? "AccentButtonStyle" : "DefaultButtonStyle"];
        b.IsEnabled = !a.Checking;
        b.Visibility = Seen(a.Off == "" && !a.Busy && !Asking);
    }

    // Made by hand: the small build knows no types of ours in a template.
    private Exit[] listed = [];

    private void DrawExits(Exits e)
    {
        var options = e.Options ?? [];
        if (!options.SequenceEqual(listed))
        {
            listed = options;
            ExitList.Items.Clear();
            foreach (var o in options)
            {
                var item = new ListViewItem { Tag = o.Name, Padding = new Thickness(16, 10, 12, 10), Content = new StackPanel { Children =
                {
                    new TextBlock { Text = o.Label },
                    new TextBlock { Text = o.Meta, Style = (Style)Application.Current.Resources["Small"] },
                } } };
                AutomationProperties.SetName(item, o.Label);
                ExitList.Items.Add(item);
            }
        }
        ExitList.SelectedIndex = Array.FindIndex(options, o => o.Current);
        ExitList.IsEnabled = e.CanSet;
        ExitsWhy.Text = e.Why;
        ExitsWhy.Visibility = Any(e.Why);
        NoExits.Visibility = Seen(e.CanSet && options.Length < 2);
    }

    private void DrawProtection(Protection p, Leaks l)
    {
        Turn(DnsSwitch, p.DnsOn, p.CanChange);
        DnsNote.Text = p.DnsNote;
        KillSwitch.Header = p.KillName;
        Turn(KillSwitch, p.KillOn, p.CanChange);
        KillNote.Text = p.KillNote;
        Always.Text = p.HasService ? p.Always : "The VPN is not set up in this app yet.";
        Always.Visibility = Any(Always.Text);
        LeakTitle.Text = l.Checking ? "Checking for leaks..." : l.Checked ? l.Title : "Leaks not checked yet";
        LeakLine.Text = l.Checking ? "Trying addresses that belong to nobody." : l.Line.Replace("No leak found.", "").TrimStart();
        LeakLine.Visibility = Any(LeakLine.Text);
        LeakCheck.Content = l.Checking || busy == "check_leaks" ? "Checking..." : "Check for leaks";
        LeakCheck.IsEnabled = !l.Checking;
        LeakFacts.Text = !l.Checked ? "" : $"DNS: {(l.Dns != "" ? l.Dns : "unknown")}\nIPv6: {l.Ipv6}{(l.Ipv6Sub != "" ? ", " + l.Ipv6Sub : "")}\n" +
            $"Other DNS servers: {(l.DnsBlocked ? "blocked" : "open")}{(l.NameRules ? ". Some software has its own name rules" : "")}";
        LeakFacts.Visibility = Any(LeakFacts.Text);
    }

    private NameOf[] named = [];

    private void DrawNames(Names n)
    {
        NamesNote.Text = n.Note;
        var all = n.List ?? [];
        NamesList.Visibility = Seen(all.Length > 0);
        if (all.SequenceEqual(named)) return; // a button keeps the focus
        named = all;
        NamesList.Children.Clear();
        foreach (var one in all)
        {
            var words = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Children =
            {
                new TextBlock { Text = one.Name != "" ? one.Name : one.Device, IsTextSelectionEnabled = true, TextTrimming = TextTrimming.CharacterEllipsis },
                new TextBlock { Text = one.Device == "" || one.Name == "" ? one.Address : $"{one.Device}, {one.Address}", Style = (Style)Application.Current.Resources["Small"] },
            } };
            var copy = new Button { Content = "Copy", VerticalAlignment = VerticalAlignment.Center };
            var text = one.Name != "" ? one.Name : one.Address;
            AutomationProperties.SetName(copy, "Copy " + text);
            copy.Click += (_, _) =>
            {
                var data = new DataPackage();
                data.SetText(text);
                Clipboard.SetContent(data);
                copy.Content = "Copied";
            };
            Grid.SetColumn(copy, 1);
            NamesList.Children.Add(new Grid { ColumnSpacing = 12, Padding = new Thickness(16, 10, 12, 10), Children = { words, copy },
                ColumnDefinitions = { new ColumnDefinition(), new ColumnDefinition { Width = GridLength.Auto } } });
        }
    }

    private void DrawLan(Lan l)
    {
        LanState.Text = l.Short;
        Turn(LanSwitch, l.On, l.CanChange);
        LanNote.Text = l.Note;
        LanAsk.Visibility = Seen(l.Ask);
    }

    private void DrawSettings(View v)
    {
        var s = v.Settings;
        PcName.Text = v.Pc;
        Turn(StartupSwitch, s.Startup, true);
        Turn(UpdateSwitch, s.AutoUpdate, true);
        AutoUpdate.Visibility = Seen(s.UpdaterOff == "");
        Turn(DirectSwitch, s.Direct, true);
        DirectNote.Text = s.DirectNote;
        DirectPart.Visibility = Seen(s.CanDirect);
        ServerFacts.Text = s.Address == "" ? "Not connected" : s.Address + "\n" + (s.ServerName != "" ? $"{s.ServerName} {s.ServerVersion}" : v.Server.Label);
        WebPage.Visibility = Any(s.Address);
        NewToken.Visibility = Seen(s.CanNewToken);
        CheckCert.Visibility = Seen(s.CanCheckCert);
        AppName.Text = $"{v.Name} VPN {v.App.Version}";
        AppText.Text = s.UpdaterOff != "" ? "No self-update: " + s.UpdaterOff : v.App.Text;
        SignOut.Visibility = Seen(v.Login == null);
        LeaveText.Text = (v.Login == null ? "Sign out switches the VPN off and deletes this PC's connection, for another server or another person. " : "") +
            "Uninstall opens Windows' list of installed apps.";
    }

    private static void Put(Button b, string text, string action)
    {
        (b.Content, b.Tag, b.Visibility) = (text, action, Any(text));
    }

    // Tag has the action; what the app says is kept beside it, so that a switch never moves before the app did it.
    private readonly Dictionary<ToggleSwitch, bool> said = [];

    private void Turn(ToggleSwitch s, bool on, bool can)
    {
        said[s] = on;
        s.IsOn = on;
        s.IsEnabled = can;
    }

    private void SwitchTurned(object sender, RoutedEventArgs e)
    {
        var s = (ToggleSwitch)sender;
        if (!said.TryGetValue(s, out var on) || s.IsOn == on) return;
        var want = s.IsOn;
        s.IsOn = on;
        Send((string)s.Tag, ("on", want));
    }

    private void PowerPressed(object sender, RoutedEventArgs e)
    {
        if (view?.Vpn.PrimaryAction is { Length: > 0 } action && busy == "") Send(action);
    }

    private void ActionPressed(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string { Length: > 0 } action }) Send(action);
    }

    private void RowPressed(object sender, RoutedEventArgs e) => Go((string)((Button)sender).Tag);

    private void ExitPressed(object sender, ItemClickEventArgs e)
    {
        // What was clicked is the item's content.
        var at = ExitList.Items.Cast<ListViewItem>().ToList().FindIndex(i => ReferenceEquals(i, e.ClickedItem) || Equals(i.Content, e.ClickedItem));
        if (at < 0 || listed[at].Current) return;
        Send("choose_exit", ("exit", listed[at].Name));
        // The mark moves when the app says so.
        DispatcherQueue.TryEnqueue(() => ExitList.SelectedIndex = Array.FindIndex(listed, o => o.Current));
    }

    private void LoginPressed(object sender, RoutedEventArgs e)
    {
        if (view?.Login is not { Busy: false } l) return;
        if (l.Who) Send("login", ("person", NameBox.Text), ("password", PasswordBox.Password));
        else
        {
            Send("login_server", ("server", ServerBox.Text));
            if (ServerBox.Text.Contains("/setup?token=", StringComparison.OrdinalIgnoreCase)) ServerBox.Text = ""; // it opens in the browser
        }
    }

    private void LoginKey(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Enter) return;
        e.Handled = true;
        LoginPressed(sender, e);
    }

    private void EscapePressed(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = CanGoBack || Asking;
        if (Asking && AskSecond is { Visibility: Visibility.Visible, IsEnabled: true }) Answer("second");
        else if (CanGoBack) Back();
    }
}
