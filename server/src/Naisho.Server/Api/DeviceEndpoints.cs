// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Driver;
using Naisho.Server.Auth;
using Naisho.Server.Data;
using Naisho.Server.Http;
using Naisho.Server.Realtime;

namespace Naisho.Server.Api;

public sealed record DeviceInfo(string DeviceId, string PublicKey, string State, DateTime CreatedAt);
public sealed record WrapRequest(string? WrappedMk);

/// <summary>Devices of the account and their linking (spec §7).</summary>
public static class DeviceEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var full = api.MapGroup("/devices").RequireSession(Access.Full);
        full.MapGet("", List);
        full.MapPost("/{deviceId}/approve", Approve).RequireReauth();
        full.MapDelete("/{deviceId}", Delete).RequireReauth();
        api.MapGroup("/devices").RequireSession(Access.Pending).MapPut("/self/wrap", PutWrap).WithSmallBody();
    }

    private static async Task<IResult> List(HttpContext http, Db db, CancellationToken ct)
    {
        var accountId = http.Session().AccountId;
        var devices = await db.Devices.Find(d => d.AccountId == accountId).SortBy(d => d.CreatedAt).ToListAsync(ct);
        return Results.Ok(devices.Select(d => new DeviceInfo(B64.Encode(d.Id), B64.Encode(d.PublicKey), d.Active ? "active" : "pending", d.CreatedAt)));
    }

    /// <summary>The new device stores its MK wrap while still pending (spec §7 step 5).</summary>
    private static async Task<IResult> PutWrap(WrapRequest body, HttpContext http, Db db, CancellationToken ct)
    {
        if (B64.Decode(body.WrappedMk, AuthEndpoints.MinWrap, AuthEndpoints.MaxWrap) is not { } wrap) return Err.Bad();
        var session = http.Session();
        var device = await db.Devices.Find(d => d.Id == session.DeviceId && d.AccountId == session.AccountId && !d.Active).FirstOrDefaultAsync(ct);
        if (device is null) return Err.NotFound();
        var doc = new WrapDoc { Id = device.Id, AccountId = device.AccountId, WrappedMk = wrap, PendingExpiresAt = device.PendingExpiresAt };
        await db.Wraps.ReplaceOneAsync(w => w.Id == device.Id, doc, new ReplaceOptions { IsUpsert = true }, ct);
        return Results.NoContent();
    }

    /// <summary>An existing device approves the new one: it becomes active and its session full (spec §7 step 6).</summary>
    private static async Task<IResult> Approve(string deviceId, HttpContext http, Db db, TimeProvider time, CancellationToken ct)
    {
        if (B64.Exact(deviceId, AuthEndpoints.IdLength) is not { } id) return Err.NotFound();
        var accountId = http.Session().AccountId;
        var now = time.GetUtcNow().UtcDateTime;
        try
        {
            await db.InTransactionAsync(async (tx, c) =>
            {
                var device = await db.Devices.Find(tx, d => d.Id == id && d.AccountId == accountId && !d.Active).FirstOrDefaultAsync(c);
                if (device is null) throw new Refused(404, "not-found");
                // Serialises approvals of one account, so the count below holds when the update happens (audit L3).
                await db.Accounts.UpdateOneAsync(tx, a => a.Id == accountId, Builders<AccountDoc>.Update.Inc(a => a.Rev, 1), cancellationToken: c);
                if (!await db.Wraps.Find(tx, w => w.Id == id && w.AccountId == accountId).AnyAsync(c)) throw new Refused(409, "no-wrap");
                if (await db.Devices.CountDocumentsAsync(tx, d => d.AccountId == accountId && d.Active, cancellationToken: c) >= AccountEndpoints.MaxDevices)
                    throw new Refused(403, "too-many-devices");
                await db.Devices.UpdateOneAsync(tx, d => d.Id == id,
                    Builders<DeviceDoc>.Update.Set(d => d.Active, true).Unset(d => d.PendingExpiresAt), cancellationToken: c);
                await db.Wraps.UpdateOneAsync(tx, w => w.Id == id, Builders<WrapDoc>.Update.Unset(w => w.PendingExpiresAt), cancellationToken: c);
                await db.Sessions.UpdateManyAsync(tx, s => s.DeviceId == id && s.AccountId == accountId && s.Scope == Scopes.PendingDevice,
                    Builders<SessionDoc>.Update.Set(s => s.Scope, Scopes.Full).Set(s => s.ExpiresAt, now + Sessions.Lifetime).Unset(s => s.HardExpiresAt), cancellationToken: c);
                return true;
            }, ct);
        }
        catch (Refused r) { return r.Result; }
        return Results.NoContent();
    }

    /// <summary>Removes a device: its wrap, sessions and KeyPackages (spec §7). Its push registration is not linked to
    /// it and expires by itself; the groups stop waking it when they remove the device.</summary>
    private static async Task<IResult> Delete(string deviceId, HttpContext http, Db db, Hub hub, CancellationToken ct)
    {
        if (B64.Exact(deviceId, AuthEndpoints.IdLength) is not { } id) return Err.NotFound();
        var accountId = http.Session().AccountId;
        var found = await db.InTransactionAsync(async (tx, c) =>
        {
            var deleted = await db.Devices.DeleteOneAsync(tx, d => d.Id == id && d.AccountId == accountId, cancellationToken: c);
            if (deleted.DeletedCount == 0) return false;
            await db.Wraps.DeleteOneAsync(tx, w => w.Id == id, cancellationToken: c);
            await db.Sessions.DeleteManyAsync(tx, s => s.DeviceId == id, cancellationToken: c);
            await db.KeyPackages.DeleteManyAsync(tx, k => k.DeviceId == id, cancellationToken: c);
            return true;
        }, ct);
        if (!found) return Err.NotFound();
        hub.CloseDevice(id);
        return Results.NoContent();
    }
}
