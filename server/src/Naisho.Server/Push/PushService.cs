// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using System.Net.Sockets;

namespace Naisho.Server.Push;

/// <summary>Sends one wake-up: an empty POST to a UnifiedPush endpoint.</summary>
public interface IPushSender
{
    Task SendAsync(Uri endpoint, CancellationToken ct);
}

/// <summary>Payload-free wake-ups (spec §5.2): at most one per device and minute.
///
/// Registrations live in this process's memory only and are never written anywhere (audit H3): a stored list of
/// the routes a device wants to be woken for links its account to its routes, which is exactly what the database
/// must not hold (spec §1 C5). After a restart nothing is registered until the devices register again, which they
/// do on every connect.</summary>
public sealed class PushService(IPushSender sender, TimeProvider time, ILogger<PushService> log)
{
    public static readonly TimeSpan MinInterval = TimeSpan.FromMinutes(1);

    private sealed class Registration(byte[] accountId, byte[] deviceId, Uri endpoint, string[] routes, DateTimeOffset expiresAt)
    {
        public byte[] AccountId { get; } = accountId;
        public byte[] DeviceId { get; } = deviceId;
        public Uri Endpoint { get; } = endpoint;
        public string[] Routes { get; } = routes;
        public DateTimeOffset ExpiresAt { get; } = expiresAt;
        public long LastWake;
    }

    private readonly Dictionary<string, Registration> byDevice = new();
    private readonly Dictionary<string, HashSet<Registration>> byRoute = new();
    private readonly Lock structure = new();

    /// <summary>Replaces the device's registration.</summary>
    public void Register(byte[] accountId, byte[] deviceId, Uri endpoint, IEnumerable<byte[]> routes, TimeSpan lifetime)
    {
        var registration = new Registration(accountId, deviceId, endpoint, [.. routes.Select(r => B64.Encode(r)).Distinct()],
            time.GetUtcNow() + lifetime);
        lock (structure)
        {
            RemoveLocked(B64.Encode(deviceId));
            byDevice[B64.Encode(deviceId)] = registration;
            foreach (var route in registration.Routes)
            {
                if (!byRoute.TryGetValue(route, out var set)) byRoute[route] = set = [];
                set.Add(registration);
            }
        }
    }

    public void Remove(byte[] deviceId)
    {
        lock (structure) RemoveLocked(B64.Encode(deviceId));
    }

    public void RemoveAccount(byte[] accountId)
    {
        lock (structure)
        {
            foreach (var key in byDevice.Where(e => e.Value.AccountId.AsSpan().SequenceEqual(accountId)).Select(e => e.Key).ToList())
                RemoveLocked(key);
        }
    }

    private void RemoveLocked(string deviceKey)
    {
        if (!byDevice.Remove(deviceKey, out var old)) return;
        foreach (var route in old.Routes)
        {
            if (!byRoute.TryGetValue(route, out var set)) continue;
            set.Remove(old);
            if (set.Count == 0) byRoute.Remove(route);
        }
    }

    /// <summary>The number of registrations (tests).</summary>
    public int Count
    {
        get { lock (structure) return byDevice.Count; }
    }

    /// <summary>Wakes the devices registered for <paramref name="route"/>, in the background.</summary>
    public void Wake(byte[] route) => _ = WakeAsync(route);

    internal async Task WakeAsync(byte[] route)
    {
        try
        {
            var now = time.GetUtcNow();
            var stamp = now.ToUnixTimeMilliseconds();
            var due = new List<Uri>();
            lock (structure)
            {
                if (!byRoute.TryGetValue(B64.Encode(route), out var set)) return;
                foreach (var r in set.ToList())
                {
                    if (r.ExpiresAt <= now)
                    {
                        RemoveLocked(B64.Encode(r.DeviceId));
                        continue;
                    }
                    if (stamp - r.LastWake < (long)MinInterval.TotalMilliseconds) continue;
                    r.LastWake = stamp;
                    due.Add(r.Endpoint);
                }
            }
            foreach (var endpoint in due)
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await sender.SendAsync(endpoint, cts.Token);
            }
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
        // Port 443 only (audit L8): a push server is a web server; other ports are other services.
        if (uri.Port != 443) return null;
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
                || (b[0] == 192 && b[1] == 0 && b[2] == 0) || (b[0] == 198 && (b[1] & 0xFE) == 18)
                || (b[0] == 192 && b[1] == 0 && b[2] == 2) || (b[0] == 198 && b[1] == 51 && b[2] == 100)
                || (b[0] == 203 && b[1] == 0 && b[2] == 113) || (b[0] == 192 && b[1] == 88 && b[2] == 99));
        }
        if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6UniqueLocal) return false;
        var bytes = ip.GetAddressBytes();
        // Addresses that carry or reach an IPv4 address the checks above never saw (audit L8): IPv4-compatible
        // (::a.b.c.d, and anything else under ::/96), NAT64 (64:ff9b::/96 and the local-use 64:ff9b:1::/48),
        // 6to4 (2002::/16) and Teredo (2001::/32); also 2001:db8::/32 (documentation) and 100::/64 (discard).
        if (bytes.AsSpan(0, 12).IndexOfAnyExcept((byte)0) < 0) return false;
        if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xff && bytes[3] == 0x9b) return false;
        if (bytes[0] == 0x20 && bytes[1] == 0x02) return false;
        if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x00 && bytes[3] == 0x00) return false;
        if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8) return false;
        if (bytes[0] == 0x01 && bytes[1] == 0x00 && bytes.AsSpan(2, 6).IndexOfAnyExcept((byte)0) < 0) return false;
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
                if (context.DnsEndPoint.Port != 443) throw new HttpRequestException("push target port is not 443");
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
