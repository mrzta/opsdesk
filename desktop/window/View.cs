using System.Text.Json.Serialization;

namespace OpsDeskVpn;

// What the app tells this window (internal/window/state.go). The window decides nothing by itself: every text comes from there.
public sealed record View(string Name, string Version, string Pc, string State, Server Server, Vpn Vpn, Protection Protection, Lan Lan, Names Names, Leaks Leaks,
    Exits Exits, AppInfo App, Settings Settings, Notice[]? Notices, Once? Once, Login? Login, Ask? Ask, Box? Box);

public sealed record Server(string Name, string Address, string Version, bool Reachable, string Tone, string Label);

public sealed record Vpn(string State, string Tone, string Title, string Line, string Primary, string PrimaryAction, string Secondary,
    string SecondaryAction, string Seen, string Data);

public sealed record Protection(bool HasService, bool DnsOn, string DnsNote, bool KillOn, string KillName, string KillNote, string Always,
    string Short, bool CanChange);

public sealed record Lan(string Short, string Note, bool On, bool CanChange, bool Ask);

public sealed record Names(string Short, string Note, NameOf[]? List);

public sealed record NameOf(string Name, string Address, string Device);

public sealed record Leaks(bool Checking, bool Checked, long At, string Line, string Tone, string Title, string Dns, string Ipv6, string Ipv6Sub,
    bool DnsBlocked, bool Ipv6Blocked, bool NameRules);

public sealed record Exits(Exit[]? Options, string Why, bool CanSet, string Current);

public sealed record Exit(string Name, string Label, string Meta, bool Current);

public sealed record AppInfo(string Version, string Newer, string Text, bool News, string Off, bool Checking, bool Busy);

public sealed record Settings(bool Startup, string Address, string ServerName, string ServerVersion, bool AutoUpdate, bool CanNewToken,
    bool CanCheckCert, string UpdaterOff, bool CanDirect, bool Direct, string DirectNote);

public sealed record Notice(string Kind, string Title, string Text, string Action, string Button);

public sealed record Once(string Text, string Action, string Button);

public sealed record Login(bool Who, string Server, string Name, bool Busy, string Problem, bool Back);

public sealed record Ask(string Heading, string Text, string Problem, AskStep[]? Steps, string Route, string Networks, string Details, bool Fields,
    string Address, AskSwitch[]? Switches, string Main, string Second, string Extra, bool MainOff, bool SecondOff, bool Careful);

public sealed record Box(string Id, string Title, string Text, string Yes, string No, bool Careful);

public sealed record AskStep(string Text, string State, string Mark);

public sealed record AskSwitch(string Button, string Text, string Note, bool On);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower)]
[JsonSerializable(typeof(View))]
internal sealed partial class Json : JsonSerializerContext;
