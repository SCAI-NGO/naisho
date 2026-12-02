// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using MongoDB.Driver;
using Naisho.Server.Auth;
using Naisho.Server.Data;

namespace Naisho.Server.Push;

/// <summary>Sends one wake-up: an empty POST to a UnifiedPush endpoint.</summary>
public interface IPushSender
{
    Task SendAsync(Uri endpoint, CancellationToken ct);
}

/// <summary>Payload-free wake-ups (spec §5.2): at most one per device and minute.</summary>
public sealed class PushService(Db db, ServerSecrets secrets, IPushSender sender, TimeProvider time, ILogger<PushService> log)
{
    public static readonly TimeSpan MinInterval = TimeSpan.FromMinutes(1);
    private readonly ConcurrentDictionary<string, long> lastWake = new();

    /// <summary>Wakes the devices registered for <paramref name="route"/>, in the background.</summary>
    public void Wake(byte[] route) => _ = WakeAsync(route);

    internal async Task WakeAsync(byte[] route)
    {
        try
        {
            var tag = secrets.RouteTag(route);
            var now = time.GetUtcNow();
            var targets = await db.Push.Find(Builders<PushDoc>.Filter.AnyEq(p => p.RouteTags, tag) & Builders<PushDoc>.Filter.Gt(p => p.ExpiresAt, now.UtcDateTime))
                .Project(p => new { p.Id, p.Endpoint }).ToListAsync();
            foreach (var target in targets)
            {
                var key = Convert.ToHexString(target.Id);
                var stamp = now.ToUnixTimeMilliseconds();
                var due = true;
                lastWake.AddOrUpdate(key, stamp, (_, last) =>
                {
                    if (stamp - last < (long)MinInterval.TotalMilliseconds) { due = false; return last; }
                    return stamp;
                });
                if (!due || !Uri.TryCreate(target.Endpoint, UriKind.Absolute, out var uri)) continue;
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await sender.SendAsync(uri, cts.Token);
            }
            if (lastWake.Count > 100_000) lastWake.Clear();
        }
        catch (Exception e)
        {
            // The type only: a message could carry the endpoint.
            log.LogWarning("Push wake-up failed ({Type})", e.GetType().Name);
        }
    }

    /// <summary>Whether <paramref name="endpoint"/> may be registered: absolute https, no credentials, bounded.</summary>
    public static Uri? ValidEndpoint(string? endpoint)
    {
        if (endpoint is null || endpoint.Length > 1024) return null;
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri)) return null;
        if (uri.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment)) return null;
        if (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6 && IPAddress.TryParse(uri.IdnHost.Trim('[', ']'), out var ip) && !IsPublic(ip)) return null;
        return uri;
    }

    /// <summary>Only public unicast addresses: a push endpoint must not reach into the server's own network.</summary>
    public static bool IsPublic(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.Broadcast)) return false;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return !(b[0] == 10 || b[0] == 127 || b[0] == 0 || b[0] >= 224
                || (b[0] == 172 && (b[1] & 0xF0) == 16) || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && (b[1] & 0xC0) == 64)
                || (b[0] == 192 && b[1] == 0 && b[2] == 0) || (b[0] == 198 && (b[1] & 0xFE) == 18));
        }
        if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6UniqueLocal) return false;
        var bytes = ip.GetAddressBytes();
        // 64:ff9b::/96 (NAT64) and 2001:db8::/32 (documentation) lead nowhere public either.
        if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xff && bytes[3] == 0x9b) return false;
        if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8) return false;
        return true;
    }
}

/// <summary>The real sender: no redirects, no cookies, and connections only to public addresses (checked at
/// connect time, after DNS, so a name cannot point the server at its own network).</summary>
public sealed class HttpPushSender : IPushSender, IDisposable
{
    private readonly HttpClient client;

    public HttpPushSender()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            ConnectCallback = async (context, ct) =>
            {
                var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct);
                var target = addresses.FirstOrDefault(PushService.IsPublic) ?? throw new HttpRequestException("push target is not public");
                var socket = new Socket(target.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(new IPEndPoint(target, context.DnsEndPoint.Port), ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };
        client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
    }

    public async Task SendAsync(Uri endpoint, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = new ByteArrayContent([]) };
        request.Headers.TryAddWithoutValidation("TTL", "86400");
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
    }

    public void Dispose() => client.Dispose();
}
