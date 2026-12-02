// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Collections.Concurrent;
using Microsoft.Extensions.Options;
using MongoDB.Driver;
using Naisho.Server.Data;
using Naisho.Server.Push;
using Naisho.Server.Realtime;

namespace Naisho.Server.Routes;

/// <summary>Mailboxes (spec §5): a route id is the capability to read and post. The database links no route to an
/// account.</summary>
public sealed class RouteStore(Db db, Hub hub, PushService push, InstanceSettings settings, TimeProvider time, IOptions<NaishoOptions> options)
{
    // Message bytes per account and UTC day (audit M5), in memory only: (day number, bytes).
    private readonly ConcurrentDictionary<string, (long Day, long Bytes)> posted = new();
    public static readonly string[] Kinds = ["app", "commit", "welcome", "signal"];
    public const int MaxBacklogPage = 500;
    /// <summary>The bodies one page of <see cref="ReadAsync"/> carries at most (audit M5); a page holds at least one
    /// message, so every message can be read.</summary>
    public const long MaxPageBytes = 8L << 20;

    public static bool IsKind(string? kind) => kind is not null && Kinds.Contains(kind);

    /// <summary>The one-commit rule applies to these kinds only (spec §5): welcome and signal are a namespace of
    /// their own on the same route, never closed by a commit and never blocking one (audit M2).</summary>
    public static bool IsGroupKind(string kind) => kind is "app" or "commit";

    // Publishing to one route is serialised (one server process per instance): a sequence number is allocated
    // before its message is stored, so without this a later message could be stored and delivered before an
    // earlier one, and subscribers, whose cursor only moves forwards, would never see the earlier one. Striped by
    // route so the memory stays fixed and nothing here names a route.
    private readonly SemaphoreSlim[] stripes = [.. Enumerable.Range(0, 256).Select(_ => new SemaphoreSlim(1, 1))];

    /// <summary>Stores a message posted by <paramref name="accountId"/> and hands it to subscribers and push. Returns
    /// its sequence number, or an error code (<c>epoch-closed</c>, <c>bad-request</c>, <c>too-large</c>,
    /// <c>rate-limited</c>). <paramref name="expireAfter"/> is the sender's <c>x</c> (additions spec C): seconds after
    /// which the server deletes the message, at least 60, capped by the message retention.</summary>
    public async Task<(long Seq, string? Error)> PublishAsync(byte[] accountId, byte[] route, string kind, byte[] body, long? expireAfter, CancellationToken ct)
    {
        if (route.Length != Frames.RouteLength || !IsKind(kind) || body.Length == 0) return (0, "bad-request");
        if (!InstanceSettings.ValidExpireAfter(expireAfter)) return (0, "bad-request");
        if (body.Length > Frames.MaxBody) return (0, "too-large");
        if (!Charge(accountId, body.Length)) return (0, "rate-limited");

        var stripe = stripes[(route[0] | route[1] << 8) % stripes.Length];
        await stripe.WaitAsync(ct);
        try { return await PublishLockedAsync(route, kind, body, expireAfter, ct); }
        finally { stripe.Release(); }
    }

    /// <summary>Counts <paramref name="bytes"/> against the account's daily allowance; false when it is spent.</summary>
    private bool Charge(byte[] accountId, long bytes)
    {
        var day = time.GetUtcNow().ToUnixTimeSeconds() / 86_400;
        var limit = options.Value.Limits.MessageBytesPerDay;
        var allowed = true;
        posted.AddOrUpdate(Convert.ToHexString(accountId), _ => (day, bytes <= limit ? bytes : 0), (_, old) =>
        {
            var used = old.Day == day ? old.Bytes : 0;
            allowed = used + bytes <= limit;
            return (day, allowed ? used + bytes : used);
        });
        if (bytes > limit) return false;
        // Accounts that posted nothing today are dropped now and then; the map stays the size of the active ones.
        if (posted.Count > 10_000)
        {
            foreach (var (key, value) in posted)
            {
                if (value.Day != day) posted.TryRemove(key, out _);
            }
        }
        return allowed;
    }

    /// <summary>The first sequence number of a new head: time-based (Unix milliseconds × 1000), so a head that expired
    /// and comes back never reuses a number a client's cursor has already passed (audit L4). Stays below 2^53 (a
    /// JavaScript number) for the next two centuries.</summary>
    public long FirstSeq() => time.GetUtcNow().ToUnixTimeMilliseconds() * 1000;

    private async Task<(long Seq, string? Error)> PublishLockedAsync(byte[] route, string kind, byte[] body, long? expireAfter, CancellationToken ct)
    {
        // Under the route's lock: nothing else changes this head meanwhile.
        var head = await db.RouteHeads.Find(h => h.Id == route).FirstOrDefaultAsync(ct);
        var group = IsGroupKind(kind);
        if (group && head is { Committed: true }) return (0, "epoch-closed");

        var now = time.GetUtcNow().UtcDateTime;
        var seq = Math.Max(head?.Seq ?? 0, head is null ? FirstSeq() : 0) + 1;
        var expireAt = InstanceSettings.ExpiryOf(now, expireAfter, TimeSpan.FromDays(settings.Current.MessageRetentionDays));
        var message = new MessageDoc { Route = route, Seq = seq, Kind = kind, Body = body, CreatedAt = now, ExpireAt = expireAt };
        var update = Builders<RouteHeadDoc>.Update.Set(h => h.Seq, seq).Set(h => h.UpdatedAt, now);
        if (kind == "commit") update = update.Set(h => h.Committed, true);

        // The head and the message together or not at all, and not stopped halfway by a client that hangs up: a head
        // marked committed without its commit would close the route for good (audit M2).
        await db.InTransactionAsync(async (tx, c) =>
        {
            await db.RouteHeads.UpdateOneAsync(tx, h => h.Id == route, update, new UpdateOptions { IsUpsert = true }, c);
            await db.Messages.InsertOneAsync(tx, message, cancellationToken: c);
            return true;
        }, CancellationToken.None);
        hub.Deliver(message);
        push.Wake(route);
        return (message.Seq, null);
    }

    /// <summary>Messages after <paramref name="after"/>, at most <paramref name="limit"/> and at most
    /// <see cref="MaxPageBytes"/> of bodies (but always at least one).</summary>
    public async Task<List<MessageDoc>> ReadAsync(byte[] route, long after, int limit, CancellationToken ct)
    {
        var page = new List<MessageDoc>();
        long bytes = 0;
        // Expired but not yet removed (the TTL monitor runs once a minute): already gone for clients.
        var now = time.GetUtcNow().UtcDateTime;
        using var cursor = await db.Messages.Find(m => m.Route == route && m.Seq > after && m.ExpireAt > now, new FindOptions { BatchSize = 64 })
            .SortBy(m => m.Seq).Limit(limit).ToCursorAsync(ct);
        while (await cursor.MoveNextAsync(ct))
        {
            foreach (var m in cursor.Current)
            {
                if (page.Count > 0 && bytes + m.Body.Length > MaxPageBytes) return page;
                bytes += m.Body.Length;
                page.Add(m);
            }
        }
        return page;
    }
}
