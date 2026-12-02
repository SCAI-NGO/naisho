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
    /// attempts fell into the current window. One call may count as <paramref name="cost"/> attempts.</summary>
    public bool Allow(string bucket, ReadOnlySpan<byte> subject, int limit, TimeSpan window, int cost = 1)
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
            w.Count += cost;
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
        // Still full (a flood of fresh keys): the oldest windows go, never all of them (audit L2: clearing everything
        // handed every limited client a fresh allowance).
        if (windows.Count > MaxEntries)
        {
            foreach (var id in windows.OrderBy(e => Volatile.Read(ref e.Value.Start)).Take(windows.Count - MaxEntries * 9 / 10).Select(e => e.Key).ToList())
                windows.TryRemove(id, out _);
        }
    }

    /// <summary>The number of windows held (tests).</summary>
    internal int Count => windows.Count;
}

/// <summary>Login attempts per login name (spec §4.2, audit L2): the first <see cref="FreeAttempts"/> within an hour
/// are free, then each further one must wait twice as long as the last, up to <see cref="MaxDelay"/>. A successful
/// login resets it. Unlike a fixed window, an attacker cannot lock the owner out for long: the wait never exceeds a
/// minute. Keys are HMACs of the login name hash; memory only.</summary>
public sealed class LoginBackoff(TimeProvider time)
{
    public const int FreeAttempts = 10;
    public static readonly TimeSpan MaxDelay = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan Forget = TimeSpan.FromHours(1);
    private const int MaxEntries = 100_000;

    private sealed class Entry
    {
        public int Attempts;
        public DateTimeOffset Last;
        public DateTimeOffset NotBefore;
    }

    private readonly ConcurrentDictionary<string, Entry> entries = new();
    private readonly byte[] key = Hashing.Random(32);

    private string Id(byte[] loginHash) => Convert.ToHexString(Hashing.Hmac(key, "login-backoff", loginHash).AsSpan(0, 16));

    /// <summary>Counts an attempt; false when it comes before the name's wait is over.</summary>
    public bool Allow(byte[] loginHash)
    {
        var now = time.GetUtcNow();
        if (entries.Count > MaxEntries) Prune(now);
        var e = entries.GetOrAdd(Id(loginHash), _ => new Entry());
        lock (e)
        {
            if (now - e.Last > Forget) e.Attempts = 0;
            if (now < e.NotBefore) return false;
            e.Attempts++;
            e.Last = now;
            if (e.Attempts >= FreeAttempts)
            {
                var exponent = Math.Min(e.Attempts - FreeAttempts, 16);
                var delay = TimeSpan.FromSeconds(Math.Min(1L << exponent, (long)MaxDelay.TotalSeconds));
                e.NotBefore = now + delay;
            }
            return true;
        }
    }

    public void Reset(byte[] loginHash) => entries.TryRemove(Id(loginHash), out _);

    private void Prune(DateTimeOffset now)
    {
        foreach (var (id, e) in entries)
        {
            if (now - e.Last > Forget) entries.TryRemove(id, out _);
        }
        if (entries.Count > MaxEntries)
        {
            foreach (var id in entries.OrderBy(e => e.Value.Last).Take(entries.Count - MaxEntries * 9 / 10).Select(e => e.Key).ToList())
                entries.TryRemove(id, out _);
        }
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
