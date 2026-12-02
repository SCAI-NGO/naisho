// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Driver;
using Naisho.Server.Data;
using Naisho.Server.Push;
using Naisho.Server.Realtime;

namespace Naisho.Server.Routes;

/// <summary>Mailboxes (spec §5): a route id is the capability to read and post. The database links no route to an
/// account.</summary>
public sealed class RouteStore(Db db, Hub hub, PushService push, TimeProvider time)
{
    public static readonly string[] Kinds = ["app", "commit", "welcome", "signal"];
    public const int MaxBacklogPage = 500;

    public static bool IsKind(string? kind) => kind is not null && Kinds.Contains(kind);

    // Publishing to one route is serialised (one server process per instance): a sequence number is allocated
    // before its message is stored, so without this a later message could be stored and delivered before an
    // earlier one, and subscribers, whose cursor only moves forwards, would never see the earlier one. Striped by
    // route so the memory stays fixed and nothing here names a route.
    private readonly SemaphoreSlim[] stripes = [.. Enumerable.Range(0, 256).Select(_ => new SemaphoreSlim(1, 1))];

    /// <summary>Stores a message and hands it to subscribers and push. Returns its sequence number, or an error code
    /// (<c>epoch-closed</c>, <c>bad-request</c>, <c>too-large</c>).</summary>
    public async Task<(long Seq, string? Error)> PublishAsync(byte[] route, string kind, byte[] body, CancellationToken ct)
    {
        if (route.Length != Frames.RouteLength || !IsKind(kind) || body.Length == 0) return (0, "bad-request");
        if (body.Length > Frames.MaxBody) return (0, "too-large");

        var stripe = stripes[(route[0] | route[1] << 8) % stripes.Length];
        await stripe.WaitAsync(ct);
        try { return await PublishLockedAsync(route, kind, body, ct); }
        finally { stripe.Release(); }
    }

    private async Task<(long Seq, string? Error)> PublishLockedAsync(byte[] route, string kind, byte[] body, CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;
        // The head allocates sequence numbers and enforces one commit per route: the filter matches only a route that
        // can take this kind; when it cannot, the upsert collides with the existing head (duplicate key) instead.
        var filter = Builders<RouteHeadDoc>.Filter.Eq(h => h.Id, route);
        var update = Builders<RouteHeadDoc>.Update.Inc(h => h.Seq, 1).Set(h => h.UpdatedAt, now);
        switch (kind)
        {
            case "app":
                filter &= Builders<RouteHeadDoc>.Filter.Ne(h => h.Committed, true);
                break;
            case "commit":
                filter &= Builders<RouteHeadDoc>.Filter.Ne(h => h.Committed, true) & Builders<RouteHeadDoc>.Filter.Ne(h => h.Plain, true);
                update = update.Set(h => h.Committed, true);
                break;
            default:
                update = update.Set(h => h.Plain, true);
                break;
        }

        RouteHeadDoc? head = null;
        for (var attempt = 0; head is null; attempt++)
        {
            try
            {
                head = await db.RouteHeads.FindOneAndUpdateAsync(filter, update,
                    new FindOneAndUpdateOptions<RouteHeadDoc> { IsUpsert = true, ReturnDocument = ReturnDocument.After }, ct);
            }
            catch (MongoException e) when (Db.IsDuplicateKey(e))
            {
                var existing = await db.RouteHeads.Find(h => h.Id == route).FirstOrDefaultAsync(ct);
                if (existing is { Committed: true }) return (0, "epoch-closed");
                if (existing is { Plain: true } && kind == "commit") return (0, "bad-request");
                // Two first posts raced to create the head: the loser simply tries again.
                if (attempt >= 2) return (0, "bad-request");
            }
        }

        var message = new MessageDoc { Route = route, Seq = head.Seq, Kind = kind, Body = body, CreatedAt = now };
        await db.Messages.InsertOneAsync(message, cancellationToken: ct);
        hub.Deliver(message);
        push.Wake(route);
        return (message.Seq, null);
    }

    public Task<List<MessageDoc>> ReadAsync(byte[] route, long after, int limit, CancellationToken ct) =>
        db.Messages.Find(m => m.Route == route && m.Seq > after).SortBy(m => m.Seq).Limit(limit).ToListAsync(ct);
}
