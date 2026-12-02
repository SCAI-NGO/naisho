// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Driver;
using Naisho.Server.Auth;
using Naisho.Server.Data;
using Naisho.Server.Http;
using Naisho.Server.Realtime;

namespace Naisho.Server.Api;

public sealed record KeyPackagesRequest(string? DeviceId, string? WelcomeRoute, string[]? KeyPackages);
public sealed record ClaimedKeyPackage(string DeviceId, string WelcomeRoute, string KeyPackage);

/// <summary>KeyPackage pools (spec §6.1).</summary>
public static class PoolEndpoints
{
    public const int PoolIdLength = 32;
    public const int MaxKeyPackage = 8 * 1024;
    public const int MaxPerUpload = 50;
    /// <summary>Consumable KeyPackages kept per device; uploads beyond it are refused.</summary>
    public const int MaxPerDevice = 200;
    public const int ClaimsPerMinute = 30;

    public static void Map(RouteGroupBuilder api)
    {
        var full = api.MapGroup("/pools").RequireSession(Access.Full);
        full.MapPut("/{poolId}", Claim);
        full.MapPost("/{poolId}/keypackages", Upload).WithBodyLimit(MaxPerUpload * (MaxKeyPackage / 3 * 4 + 8) + 4096);
        full.MapPost("/{poolId}/claim", ClaimKeyPackages);
    }

    /// <summary>The first writer owns the pool; the owner is stored for Jericho.</summary>
    private static async Task<IResult> Claim(string poolId, HttpContext http, Db db, TimeProvider time, CancellationToken ct)
    {
        if (B64.Exact(poolId, PoolIdLength) is not { } id) return Err.Bad();
        var accountId = http.Session().AccountId;
        try
        {
            await db.Pools.InsertOneAsync(new PoolDoc { Id = id, Owner = accountId, CreatedAt = time.GetUtcNow().UtcDateTime }, cancellationToken: ct);
        }
        catch (MongoException e) when (Db.IsDuplicateKey(e))
        {
            var owner = await db.Pools.Find(p => p.Id == id).Project(p => p.Owner).FirstOrDefaultAsync(ct);
            if (owner is null || !owner.AsSpan().SequenceEqual(accountId)) return Err.Forbidden();
        }
        return Results.NoContent();
    }

    private static async Task<IResult> Upload(string poolId, KeyPackagesRequest body, HttpContext http, Db db, TimeProvider time, CancellationToken ct)
    {
        if (B64.Exact(poolId, PoolIdLength) is not { } id) return Err.Bad();
        if (B64.Exact(body.DeviceId, AuthEndpoints.IdLength) is not { } deviceId) return Err.Bad();
        if (B64.Exact(body.WelcomeRoute, Frames.RouteLength) is not { } welcomeRoute) return Err.Bad();
        if (body.KeyPackages is not { Length: >= 1 and <= MaxPerUpload } packages) return Err.Bad();
        var decoded = new List<byte[]>(packages.Length);
        foreach (var p in packages)
        {
            if (B64.Decode(p, 1, MaxKeyPackage) is not { } kp) return Err.Bad();
            decoded.Add(kp);
        }
        var accountId = http.Session().AccountId;
        if (!await db.Pools.Find(p => p.Id == id && p.Owner == accountId).AnyAsync(ct)) return Err.Forbidden();
        if (!await db.Devices.Find(d => d.Id == deviceId && d.AccountId == accountId && d.Active).AnyAsync(ct)) return Err.Bad("unknown-device");
        var existing = await db.KeyPackages.CountDocumentsAsync(k => k.PoolId == id && k.DeviceId == deviceId && !k.LastResort, cancellationToken: ct);
        if (existing + decoded.Count - 1 > MaxPerDevice) return Err.Conflict("pool-full");

        var now = time.GetUtcNow().UtcDateTime;
        var docs = decoded.Select((kp, i) => new KeyPackageDoc
        {
            PoolId = id,
            DeviceId = deviceId,
            WelcomeRoute = welcomeRoute,
            Data = kp,
            LastResort = i == decoded.Count - 1,
            CreatedAt = now,
        }).ToList();
        await db.InTransactionAsync(async (tx, c) =>
        {
            // The last one is the last-resort package, which replaces the previous one.
            await db.KeyPackages.DeleteManyAsync(tx, k => k.PoolId == id && k.DeviceId == deviceId && k.LastResort, cancellationToken: c);
            await db.KeyPackages.InsertManyAsync(tx, docs, cancellationToken: c);
            return true;
        }, ct);
        return Results.NoContent();
    }

    /// <summary>One KeyPackage per active device of the pool's account; the last-resort one when none is left.</summary>
    private static async Task<IResult> ClaimKeyPackages(string poolId, HttpContext http, Db db, RateLimiter limiter, CancellationToken ct)
    {
        if (B64.Exact(poolId, PoolIdLength) is not { } id) return Err.Bad();
        // Anyone with a session could drain a pool: claims are limited per session.
        if (!limiter.Allow("claim", http.Session().Id, ClaimsPerMinute, TimeSpan.FromMinutes(1))) return Err.RateLimited();
        var owner = await db.Pools.Find(p => p.Id == id).Project(p => p.Owner).FirstOrDefaultAsync(ct);
        if (owner is null) return Err.NotFound();
        var devices = await db.Devices.Find(d => d.AccountId == owner && d.Active).Project(d => d.Id).ToListAsync(ct);
        var claimed = new List<ClaimedKeyPackage>();
        foreach (var deviceId in devices)
        {
            var kp = await db.KeyPackages.FindOneAndDeleteAsync(k => k.PoolId == id && k.DeviceId == deviceId && !k.LastResort,
                new FindOneAndDeleteOptions<KeyPackageDoc> { Sort = Builders<KeyPackageDoc>.Sort.Ascending(k => k.CreatedAt) }, ct)
                ?? await db.KeyPackages.Find(k => k.PoolId == id && k.DeviceId == deviceId && k.LastResort).FirstOrDefaultAsync(ct);
            if (kp is not null) claimed.Add(new ClaimedKeyPackage(B64.Encode(kp.DeviceId), B64.Encode(kp.WelcomeRoute), B64.Encode(kp.Data)));
        }
        return Results.Ok(claimed);
    }
}
