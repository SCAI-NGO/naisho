// SPDX-License-Identifier: AGPL-3.0-or-later
namespace Naisho.Server;

/// <summary><c>dotnet Naisho.Server.dll healthcheck</c>: the image's HEALTHCHECK (it has no curl). GETs
/// <c>/healthz</c> on the local port without starting the web host; exit code 0 on 200, 1 otherwise.</summary>
public static class Healthcheck
{
    public const string Command = "healthcheck";

    public static async Task<int> RunAsync()
    {
        try
        {
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
            using var response = await client.GetAsync($"http://127.0.0.1:{Port(Environment.GetEnvironmentVariable("ASPNETCORE_URLS"))}/healthz");
            return response.IsSuccessStatusCode && (int)response.StatusCode == 200 ? 0 : 1;
        }
        catch (Exception)
        {
            return 1;
        }
    }

    /// <summary>The port of the first http URL in <c>ASPNETCORE_URLS</c> (e.g. <c>http://+:8080</c>), else 8080.</summary>
    public static int Port(string? urls)
    {
        foreach (var url in (urls ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) continue;
            var hostPort = url["http://".Length..].Split('/')[0];
            var colon = hostPort.LastIndexOf(':');
            if (colon >= 0 && int.TryParse(hostPort[(colon + 1)..], out var port) && port is > 0 and < 65536) return port;
            return 80;
        }
        return 8080;
    }
}
