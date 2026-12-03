// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using MongoDB.Driver;
using Naisho.Server.Data;

namespace Naisho.Server.Push;

/// <summary>Where one wake-up goes.</summary>
public sealed record PushTarget(string Kind, Uri Endpoint);

public enum PushOutcome
{
    Sent,
    /// <summary>The push service says the subscription is gone (404, 410): the registration goes too.</summary>
    Gone,
    Failed,
}

/// <summary>Sends one content-free wake-up.</summary>
public interface IPushSender
{
    Task<PushOutcome> SendAsync(PushTarget target, CancellationToken ct);
}

/// <summary>Content-free wake tokens (additions spec A.4).
///
/// A device keeps a secret <c>pushKey</c> and tells its groups (inside MLS) its <c>wakeToken = SHA-256(pushKey)</c>.
/// It registers its push endpoint under the push key; the database keeps the registration under
/// <c>SHA-256(wakeToken)</c> with nothing that names an account, a device or a route. A member that posted a message
/// asks the server to wake the other devices by their tokens. Members know the tokens but not the push keys, so they
/// can wake a device but not move or delete its registration.
///
/// Wake-ups are looked up and sent in the background by a few workers, never in the request (the answer is the same
/// whether a token is registered or not, in content and in time), and at most once per token every
/// <see cref="MinInterval"/>.</summary>
public sealed class PushService(Db db, IPushSender sender, TimeProvider time, ILogger<PushService> log) : BackgroundService
{
    public const int KeyLength = 32;
    public const int MaxEndpointLength = 2048;
    public const int MaxTokensPerCall = 64;
    public const int MaxTokensPerMinute = 120;
    public static readonly TimeSpan MinInterval = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(30);
    public const int Workers = 16;
    public const int MaxQueued = 4096;
    public static readonly TimeSpan SendTimeout = TimeSpan.FromSeconds(10);
    public static readonly string[] Kinds = ["webpush", "unifiedpush"];

    private readonly Channel<byte[]> queue = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(MaxQueued)
    {
        FullMode = BoundedChannelFullMode.DropWrite,
        SingleWriter = false,
        SingleReader = false,
    });

    // The time of the last wake per registration id, in memory only; pruned when it grows.
    private readonly ConcurrentDictionary<string, long> lastWake = new();
    private const int MaxRemembered = 100_000;

    /// <summary>The wake token of a push key, and the id a registration is stored under.</summary>
    public static byte[] WakeToken(byte[] pushKey) => Hashing.Sha256(pushKey);

    public static byte[] RegistrationId(byte[] wakeToken) => Hashing.Sha256(wakeToken);

    /// <summary>Creates or renews the registration of <paramref name="pushKey"/> for <see cref="Lifetime"/>.</summary>
    public Task RegisterAsync(byte[] pushKey, string kind, Uri endpoint, byte[]? p256dh, byte[]? auth, CancellationToken ct)
    {
        var doc = new PushRegistrationDoc
        {
            Id = RegistrationId(WakeToken(pushKey)),
            Kind = kind,
            Endpoint = endpoint.AbsoluteUri,
            P256dh = p256dh,
            Auth = auth,
            ExpiresAt = time.GetUtcNow().UtcDateTime + Lifetime,
        };
        return db.PushRegistrations.ReplaceOneAsync(r => r.Id == doc.Id, doc, new ReplaceOptions { IsUpsert = true }, ct);
    }

    public Task RemoveAsync(byte[] pushKey, CancellationToken ct)
    {
        var id = RegistrationId(WakeToken(pushKey));
        return db.PushRegistrations.DeleteOneAsync(r => r.Id == id, ct);
    }

    /// <summary>Queues a wake-up for each token not woken within <see cref="MinInterval"/>; the rest, and anything
    /// beyond a full queue, are dropped silently.</summary>
    public void Wake(IEnumerable<byte[]> wakeTokens)
    {
        var now = time.GetUtcNow().ToUnixTimeMilliseconds();
        if (lastWake.Count > MaxRemembered) Prune(now);
        foreach (var token in wakeTokens)
        {
            var id = RegistrationId(token);
            var key = Convert.ToHexString(id);
            var due = false;
            lastWake.AddOrUpdate(key, _ => { due = true; return now; }, (_, last) =>
            {
                if (now - last < (long)MinInterval.TotalMilliseconds) return last;
                due = true;
                return now;
            });
            if (due) queue.Writer.TryWrite(id);
        }
    }

    private void Prune(long now)
    {
        foreach (var (key, last) in lastWake)
        {
            if (now - last >= (long)MinInterval.TotalMilliseconds) lastWake.TryRemove(key, out _);
        }
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        Task.WhenAll(Enumerable.Range(0, Workers).Select(_ => Task.Run(() => WorkAsync(stoppingToken), CancellationToken.None)));

    private async Task WorkAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var id in queue.Reader.ReadAllAsync(stoppingToken))
                await SendOneAsync(id, stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
    }

    /// <summary>Looks up and wakes one registration (tests call it directly).</summary>
    internal async Task SendOneAsync(byte[] id, CancellationToken stoppingToken)
    {
        try
        {
            var now = time.GetUtcNow().UtcDateTime;
            var registration = await db.PushRegistrations.Find(r => r.Id == id && r.ExpiresAt > now).FirstOrDefaultAsync(stoppingToken);
            if (registration is null || !Uri.TryCreate(registration.Endpoint, UriKind.Absolute, out var endpoint)) return;
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            cts.CancelAfter(SendTimeout);
            var outcome = await sender.SendAsync(new PushTarget(registration.Kind, endpoint), cts.Token);
            if (outcome == PushOutcome.Gone)
                await db.PushRegistrations.DeleteOneAsync(r => r.Id == id && r.Endpoint == registration.Endpoint, CancellationToken.None);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { throw; }
        catch (Exception e)
        {
            // The type only: a message could carry the endpoint.
            log.LogWarning("Push wake-up failed ({Type})", e.GetType().Name);
        }
    }

    /// <summary>Whether <paramref name="endpoint"/> may be registered: absolute https on port 443, no credentials, no
    /// fragment, bounded, and not an address literal outside the public internet.</summary>
    public static Uri? ValidEndpoint(string? endpoint)
    {
        if (endpoint is null || endpoint.Length > MaxEndpointLength) return null;
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri)) return null;
        if (uri.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment)) return null;
        // Port 443 only (audit L8): a push server is a web server; other ports are other services.
        if (uri.Port != 443) return null;
        if (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6 && IPAddress.TryParse(uri.IdnHost.Trim('[', ']'), out var ip) && !IsPublic(ip)) return null;
        if (uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6)) return null;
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

/// <summary>The real sender: Web Push (RFC 8030) with VAPID (RFC 8292) and no payload, or an empty UnifiedPush POST.
/// No redirects, no cookies, no proxy, short timeouts, response bodies never read, and connections only to public
/// addresses on port 443 (checked at connect time, after DNS, so a name cannot point the server at its own
/// network).</summary>
public sealed class HttpPushSender : IPushSender, IDisposable
{
    public const string WebPushTtl = "3600";
    public const string Topic = "naisho";

    private readonly HttpClient client;
    private readonly Vapid vapid;

    /// <summary>Tests only: sends to this rewritten address instead, without the address checks, so a fake push
    /// service on the loopback can receive. Never set from configuration.</summary>
    internal Func<Uri, Uri>? RedirectForTests { get; set; }

    public HttpPushSender(Vapid vapid)
    {
        this.vapid = vapid;
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            MaxResponseHeadersLength = 16,
            MaxConnectionsPerServer = 8,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(1),
            ConnectCallback = async (context, ct) =>
            {
                IPAddress target;
                if (RedirectForTests is not null)
                {
                    target = (await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct))[0];
                }
                else
                {
                    if (context.DnsEndPoint.Port != 443) throw new HttpRequestException("push target port is not 443");
                    var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct);
                    target = addresses.FirstOrDefault(PushService.IsPublic) ?? throw new HttpRequestException("push target is not public");
                }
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
        client = new HttpClient(handler) { Timeout = PushService.SendTimeout, MaxResponseContentBufferSize = 1024 };
    }

    public async Task<PushOutcome> SendAsync(PushTarget target, CancellationToken ct)
    {
        var uri = RedirectForTests is { } redirect ? redirect(target.Endpoint) : target.Endpoint;
        if (RedirectForTests is null && (uri.Scheme != Uri.UriSchemeHttps || uri.Port != 443)) return PushOutcome.Failed;
        using var request = new HttpRequestMessage(HttpMethod.Post, uri) { Content = new ByteArrayContent([]) };
        if (target.Kind == "webpush")
        {
            request.Headers.TryAddWithoutValidation("TTL", WebPushTtl);
            request.Headers.TryAddWithoutValidation("Urgency", "high");
            request.Headers.TryAddWithoutValidation("Topic", Topic);
            // The audience is the endpoint as registered, not a test's rewritten address.
            request.Headers.TryAddWithoutValidation("Authorization", vapid.Authorization(target.Endpoint));
        }
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        return response.StatusCode switch
        {
            HttpStatusCode.NotFound or HttpStatusCode.Gone => PushOutcome.Gone,
            >= HttpStatusCode.OK and < HttpStatusCode.MultipleChoices => PushOutcome.Sent,
            _ => PushOutcome.Failed,
        };
    }

    public void Dispose() => client.Dispose();
}
