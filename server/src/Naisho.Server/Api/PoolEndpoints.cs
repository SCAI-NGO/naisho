// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Driver;
using Naisho.Server.Auth;
using Naisho.Server.Data;
using Naisho.Server.Http;

namespace Naisho.Server.Api;

public sealed record PoolEntriesRequest(string? DeviceId, string[]? Entries, string? LastResort);
public sealed record ClaimedEntry(string DeviceId, string Entry);

/// <summary>KeyPackage pools (spec §6.1). An entry is opaque ciphertext to the server (audit M7: the KeyPackage and
/// the device's welcome route sealed by the client for the pool's readers), so a pool shows nothing of the device
/// behind it.</summary>
public static class PoolEndpoints
{
    public const int PoolIdLength = 32;
    public const int MaxEntry = 16 * 1024;
    /// <summary>Consumable entries per device, stored and per upload.</summary>
    public const int MaxPerDevice = 100;
    public const int ClaimsPerMinute = 30;

    public static void Map(RouteGroupBuilder api)
    {
        var full = api.MapGroup("/pools").RequireSession(Access.Full);
        full.MapPut("/{poolId}", Claim);
        full.MapPost("/{poolId}/keypackages", Upload).WithBodyLimit((MaxPerDevice + 1) * (MaxEntry / 3 * 4 + 8) + 4096);
        full.MapPost("/{poolId}/claim", ClaimEntries);
    }

    /// <summary>The first writer owns the pool; the owner is stored for Jericho. An account owns one pool and can only
    /// claim that one again (audit M5/M7: no pool farming).</summary>
    private static async Task<IResult> Claim(string poolId, HttpContext http, Db db, TimeProvider time, CancellationToken ct)
    {
        if (B64.Exact(poolId, PoolIdLength) is not { } id) return Err.Bad();
        var accountId = http.Session().AccountId;
        try
        {
            // A unique index on the owner makes the one-pool rule hold under concurrency too.
            await db.Pools.InsertOneAsync(new PoolDoc { Id = id, Owner = accountId, CreatedAt = time.GetUtcNow().UtcDateTime }, cancellationToken: ct);
        }
        catch (MongoException e) when (Db.IsDuplicateKey(e))
        {
            var owner = await db.Pools.Find(p => p.Id == id).Project(p => p.Owner).FirstOrDefaultAsync(ct);
            if (owner is not null) return owner.AsSpan().SequenceEqual(accountId) ? Results.NoContent() : Err.Forbidden();
            return Err.Conflict("pool-full");
        }
        return Results.NoContent();
    }

    private static async Task<IResult> Upload(string poolId, PoolEntriesRequest body, HttpContext http, Db db, TimeProvider time, CancellationToken ct)
    {
        if (B64.Exact(poolId, PoolIdLength) is not { } id) return Err.Bad();
        if (B64.Exact(body.DeviceId, AuthEndpoints.IdLength) is not { } deviceId) return Err.Bad();
        if (body.Entries is not { Length: <= MaxPerDevice } entries) return Err.Bad();
        if (B64.Decode(body.LastResort, 1, MaxEntry) is not { } lastResort) return Err.Bad();
        var decoded = new List<byte[]>(entries.Length);
        foreach (var e in entries)
        {
            if (B64.Decode(e, 1, MaxEntry) is not { } entry) return Err.Bad();
            decoded.Add(entry);
        }
        var accountId = http.Session().AccountId;
        if (!await db.Pools.Find(p => p.Id == id && p.Owner == accountId).AnyAsync(ct)) return Err.Forbidden();
        if (!await db.Devices.Find(d => d.Id == deviceId && d.AccountId == accountId && d.Active).AnyAsync(ct)) return Err.Bad("unknown-device");

        var now = time.GetUtcNow().UtcDateTime;
        var docs = decoded.Select(entry => new KeyPackageDoc { PoolId = id, DeviceId = deviceId, Data = entry, CreatedAt = now })
            .Append(new KeyPackageDoc { PoolId = id, DeviceId = deviceId, Data = lastResort, LastResort = true, CreatedAt = now })
            .ToList();
        try
        {
            await db.InTransactionAsync(async (tx, c) =>
            {
                // Touching the pool first serialises concurrent uploads (a write conflict retries the loser), so the
                // count below holds when the insert happens (audit L3).
                await db.Pools.UpdateOneAsync(tx, p => p.Id == id, Builders<PoolDoc>.Update.Inc(p => p.Rev, 1), cancellationToken: c);
                var existing = await db.KeyPackages.CountDocumentsAsync(tx, k => k.PoolId == id && k.DeviceId == deviceId && !k.LastResort, cancellationToken: c);
                if (existing + decoded.Count > MaxPerDevice) throw new Refused(409, "pool-full");
                // The last-resort entry replaces the previous one.
                await db.KeyPackages.DeleteManyAsync(tx, k => k.PoolId == id && k.DeviceId == deviceId && k.LastResort, cancellationToken: c);
                await db.KeyPackages.InsertManyAsync(tx, docs, cancellationToken: c);
                return true;
            }, ct);
        }
        catch (Refused r) { return r.Result; }
        return Results.NoContent();
    }

    /// <summary>One entry per active device of the pool's account; the last-resort one when none is left.</summary>
    private static async Task<IResult> ClaimEntries(string poolId, HttpContext http, Db db, RateLimiter limiter, CancellationToken ct)
    {
        if (B64.Exact(poolId, PoolIdLength) is not { } id) return Err.Bad();
        // Anyone with a session could drain a pool: claims are limited per session.
        if (!limiter.Allow("claim", http.Session().Id, ClaimsPerMinute, TimeSpan.FromMinutes(1))) return Err.RateLimited();
        var owner = await db.Pools.Find(p => p.Id == id).Project(p => p.Owner).FirstOrDefaultAsync(ct);
        if (owner is null) return Err.NotFound();
        var devices = await db.Devices.Find(d => d.AccountId == owner && d.Active).Project(d => d.Id).ToListAsync(ct);
        var claimed = new List<ClaimedEntry>();
        foreach (var deviceId in devices)
        {
            var entry = await db.KeyPackages.FindOneAndDeleteAsync(k => k.PoolId == id && k.DeviceId == deviceId && !k.LastResort,
                new FindOneAndDeleteOptions<KeyPackageDoc> { Sort = Builders<KeyPackageDoc>.Sort.Ascending(k => k.CreatedAt) }, ct)
                ?? await db.KeyPackages.Find(k => k.PoolId == id && k.DeviceId == deviceId && k.LastResort).FirstOrDefaultAsync(ct);
            if (entry is not null) claimed.Add(new ClaimedEntry(B64.Encode(entry.DeviceId), B64.Encode(entry.Data)));
        }
        return Results.Ok(claimed);
    }
}
