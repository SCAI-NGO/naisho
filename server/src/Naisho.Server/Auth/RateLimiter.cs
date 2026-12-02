// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Collections.Concurrent;
using System.Net;
using Microsoft.Extensions.Options;

namespace Naisho.Server.Auth;

/// <summary>Fixed-window counters in memory (spec §4.2, §14). Keys are hashes: no address or login name is held,
/// not even in RAM, beyond the request that carries it. Nothing is persisted.</summary>
public sealed class RateLimiter(TimeProvider time)
{
    private readonly ConcurrentDictionary<string, Window> windows = new();
    private readonly byte[] key = Hashing.Random(32);
    private const int MaxEntries = 200_000;

    private sealed class Window
    {
        public long Start;
        public int Count;
    }

    /// <summary>Counts one attempt against <paramref name="bucket"/>; false once more than <paramref name="limit"/>
    /// attempts fell into the current window.</summary>
    public bool Allow(string bucket, ReadOnlySpan<byte> subject, int limit, TimeSpan window)
    {
        var id = bucket + ":" + Convert.ToHexString(Hashing.Hmac(key, bucket, subject).AsSpan(0, 16));
        var now = time.GetUtcNow().ToUnixTimeMilliseconds();
        if (windows.Count > MaxEntries) Prune(now);
        var w = windows.GetOrAdd(id, _ => new Window { Start = now });
        lock (w)
        {
            if (now - w.Start >= (long)window.TotalMilliseconds)
            {
                w.Start = now;
                w.Count = 0;
            }
            w.Count++;
            return w.Count <= limit;
        }
    }

    private void Prune(long now)
    {
        // Windows are at most an hour; anything older is spent.
        foreach (var (id, w) in windows)
        {
            if (now - Volatile.Read(ref w.Start) > 3_600_000) windows.TryRemove(id, out _);
        }
        if (windows.Count > MaxEntries) windows.Clear();
    }
}

/// <summary>The client's address for rate limits only: never stored, never logged.</summary>
public sealed class ClientAddress(IOptions<NaishoOptions> options)
{
    public byte[] Of(HttpContext context)
    {
        if (options.Value.Proxy.Trusted && context.Request.Headers["X-Forwarded-For"] is { Count: > 0 } forwarded)
        {
            // The proxy appends the address it saw; earlier entries are the client's to choose.
            var last = forwarded[^1]?.Split(',')[^1].Trim();
            if (IPAddress.TryParse(last, out var ip)) return Key(ip);
        }
        return context.Connection.RemoteIpAddress is { } remote ? Key(remote) : [];
    }

    /// <summary>IPv4 as is; IPv6 by its /64, which one client usually holds whole.</summary>
    private static byte[] Key(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        var bytes = ip.GetAddressBytes();
        return bytes.Length == 16 ? bytes[..8] : bytes;
    }
}
