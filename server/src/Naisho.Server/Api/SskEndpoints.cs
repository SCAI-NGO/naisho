// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Driver;
using Naisho.Server.Auth;
using Naisho.Server.Data;
using Naisho.Server.Http;
using Naisho.Server.Realtime;

namespace Naisho.Server.Api;

public sealed record SskWrapBody(string? Wrap);

/// <summary>Sender Storage Key wraps (spec §9). The wrap id is the capability to read; only its owner writes or
/// deletes, and a deletion tells every watcher at once (<c>revoked</c>).</summary>
public static class SskEndpoints
{
    public const int WrapIdLength = 32;
    public const int MaxWrap = 256;

    public static void Map(RouteGroupBuilder api)
    {
        var full = api.MapGroup("/ssk").RequireSession(Access.Full);
        full.MapPut("/{wrapId}", Put).WithSmallBody();
        full.MapGet("/{wrapId}", Get);
        full.MapDelete("/{wrapId}", Delete);
    }

    private static async Task<IResult> Put(string wrapId, SskWrapBody body, HttpContext http, Db db, TimeProvider time, CancellationToken ct)
    {
        if (B64.Exact(wrapId, WrapIdLength) is not { } id || B64.Decode(body.Wrap, 1, MaxWrap) is not { } wrap) return Err.Bad();
        var owner = http.Session().AccountId;
        var filter = Builders<SskWrapDoc>.Filter.Eq(w => w.Id, id) & Builders<SskWrapDoc>.Filter.Eq(w => w.Owner, owner);
        var update = Builders<SskWrapDoc>.Update.Set(w => w.Wrap, wrap).Set(w => w.UpdatedAt, time.GetUtcNow().UtcDateTime).SetOnInsert(w => w.Owner, owner);
        try
        {
            await db.SskWraps.UpdateOneAsync(filter, update, new UpdateOptions { IsUpsert = true }, ct);
        }
        catch (MongoException e) when (Db.IsDuplicateKey(e))
        {
            // The id exists with another owner.
            return Err.Forbidden();
        }
        return Results.NoContent();
    }

    private static async Task<IResult> Get(string wrapId, Db db, CancellationToken ct)
    {
        if (B64.Exact(wrapId, WrapIdLength) is not { } id) return Err.Bad();
        var wrap = await db.SskWraps.Find(w => w.Id == id).Project(w => w.Wrap).FirstOrDefaultAsync(ct);
        return wrap is null ? Err.NotFound() : Results.Ok(new SskWrapBody(B64.Encode(wrap)));
    }

    private static async Task<IResult> Delete(string wrapId, HttpContext http, Db db, Hub hub, CancellationToken ct)
    {
        if (B64.Exact(wrapId, WrapIdLength) is not { } id) return Err.Bad();
        var owner = http.Session().AccountId;
        var deleted = await db.SskWraps.DeleteOneAsync(w => w.Id == id && w.Owner == owner, ct);
        if (deleted.DeletedCount == 0) return Err.NotFound();
        hub.Revoked(id);
        return Results.NoContent();
    }
}
