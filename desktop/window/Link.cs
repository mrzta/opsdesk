using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace OpsDeskVpn;

/// <summary>The two pipes to the app that started this window. Each line is one message: a view or "show" comes in, an action goes out.</summary>
internal static class Link
{
    private static readonly StreamWriter Out = new(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\n" };

    /// <summary>Reads until the app is gone, on a thread of its own. The window ends with the app.</summary>
    public static void Listen(Action<View> view, Action show, Action gone) => new Thread(() =>
    {
        try
        {
            using var lines = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false));
            while (lines.ReadLine() is { } line)
            {
                if (line == "show") show();
                else if (JsonSerializer.Deserialize(line, Json.Default.View) is { } v) view(v);
            }
        }
        catch (Exception e) when (e is IOException or JsonException) { }
        gone();
    }) { IsBackground = true, Name = "link" }.Start();

    /// <returns>Whether the app got it.</returns>
    public static bool Send(string action, params (string Name, JsonNode Value)[] more)
    {
        var message = new JsonObject { ["action"] = action };
        foreach (var (name, value) in more) message[name] = value;
        return Say(message.ToJsonString());
    }

    public static bool Say(string line)
    {
        try
        {
            lock (Out) Out.WriteLine(line);
            return true;
        }
        catch (IOException) { return false; }
    }
}
