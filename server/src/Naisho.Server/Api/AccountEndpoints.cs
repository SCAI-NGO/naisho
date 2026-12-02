// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Driver;
using Naisho.Server.Accounts;
using Naisho.Server.Auth;
using Naisho.Server.Blobs;
using Naisho.Server.Crypto;
using Naisho.Server.Data;
using Naisho.Server.Http;
using Naisho.Server.Realtime;

namespace Naisho.Server.Api;

public sealed record AccountResponse(long UsageBytes, long QuotaBytes);
public sealed record OpaqueStartRequest(int? Slot, string? RegistrationRequest);
public sealed record OpaqueStartResponse(string RegistrationResponse);
public sealed record Rewrap(string? DeviceId, string? WrappedMk);
public sealed record OpaqueFinishRequest(int? Slot, string? RegistrationRecord, Rewrap[]? Rewraps);
public sealed record DeviceWrap(string DeviceId, string WrappedMk);

/// <summary>The account itself: usage, password and duress password, wraps, Jericho (spec §4.4, §8, §10.2).</summary>
public static class AccountEndpoints
{
    public const int MaxDevices = 64;

    public static void Map(RouteGroupBuilder api)
    {
        var full = api.MapGroup("/account").RequireSession(Access.Full);
        full.MapGet("", Get);
        full.MapPost("/opaque/start", OpaqueStart).WithSmallBody();
        full.MapPost("/opaque/finish", OpaqueFinish).WithBodyLimit(MaxDevices * 2048 + 4096);
        full.MapDelete("/opaque/{slot:int}", DeleteDuress);
        full.MapGet("/wraps", Wraps);
        full.MapPost("/jericho", Jericho);
    }

    private static async Task<IResult> Get(HttpContext http, BlobStore blobs, CancellationToken ct)
    {
        var accountId = http.Session().AccountId;
        return Results.Ok(new AccountResponse(await blobs.UsageAsync(accountId, ct), await blobs.QuotaAsync(accountId, ct)));
    }

    private static IResult OpaqueStart(OpaqueStartRequest body, HttpContext http, ServerSecrets secrets)
    {
        if (body.Slot is not (0 or 1) || B64.OpaqueMessage(body.RegistrationRequest) is not { } request) return Err.Bad();
        var response = Opaque.RegistrationResponse(secrets.Keys.OpaqueSetup, B64.Encode(http.Session().AccountId), request);
        return response is null ? Err.Bad() : Results.Ok(new OpaqueStartResponse(response));
    }

    private static async Task<IResult> OpaqueFinish(OpaqueFinishRequest body, HttpContext http, Db db, Hub hub, CancellationToken ct)
    {
        if (body.Slot is not (0 or 1)) return Err.Bad();
        if (B64.OpaqueMessage(body.RegistrationRecord) is not { } record || !Opaque.RecordIsValid(record)) return Err.Bad();
        var accountId = http.Session().AccountId;

        if (body.Slot == 1)
        {
            if (body.Rewraps is not null) return Err.Bad();
            var duress = Records.Doc(accountId, 1, record);
            await db.OpaqueRecords.ReplaceOneAsync(r => r.Id == duress.Id, duress, new ReplaceOptions { IsUpsert = true }, ct);
            return Results.NoContent();
        }

        // A new password: every active device's wrap, re-closed under the new export key, in the same step.
        if (body.Rewraps is not { } rewraps || rewraps.Length > MaxDevices) return Err.Bad("rewraps-required");
        var parsed = new Dictionary<string, byte[]>();
        foreach (var r in rewraps)
        {
            if (B64.Exact(r.DeviceId, AuthEndpoints.IdLength) is null || B64.Decode(r.WrappedMk, AuthEndpoints.MinWrap, AuthEndpoints.MaxWrap) is not { } wrap)
                return Err.Bad();
            if (!parsed.TryAdd(r.DeviceId!, wrap)) return Err.Bad();
        }
        var removedPending = new List<byte[]>();
        try
        {
            await db.InTransactionAsync(async (tx, c) =>
            {
                var devices = await db.Devices.Find(tx, d => d.AccountId == accountId).ToListAsync(c);
                var active = devices.Where(d => d.Active).Select(d => B64.Encode(d.Id)).ToHashSet();
                if (!active.SetEquals(parsed.Keys)) throw new Refused(400, "rewraps-required");
                var doc = Records.Doc(accountId, 0, record);
                await db.OpaqueRecords.ReplaceOneAsync(tx, r => r.Id == doc.Id, doc, new ReplaceOptions { IsUpsert = true }, c);
                foreach (var (id, wrap) in parsed)
                {
                    var deviceId = B64.Exact(id, AuthEndpoints.IdLength)!;
                    await db.Wraps.UpdateOneAsync(tx, w => w.Id == deviceId && w.AccountId == accountId,
                        Builders<WrapDoc>.Update.Set(w => w.WrappedMk, wrap), cancellationToken: c);
                }
                // A device still being linked holds a wrap under the old password: it has to link again.
                foreach (var pending in devices.Where(d => !d.Active))
                {
                    await db.Devices.DeleteOneAsync(tx, d => d.Id == pending.Id, cancellationToken: c);
                    await db.Wraps.DeleteOneAsync(tx, w => w.Id == pending.Id, cancellationToken: c);
                    await db.Sessions.DeleteManyAsync(tx, s => s.DeviceId == pending.Id, cancellationToken: c);
                    removedPending.Add(pending.Id);
                }
                return true;
            }, ct);
        }
        catch (Refused r) { return r.Result; }
        foreach (var id in removedPending) hub.CloseDevice(id);
        return Results.NoContent();
    }

    private static async Task<IResult> DeleteDuress(int slot, HttpContext http, Db db, CancellationToken ct)
    {
        if (slot != 1) return Err.Bad();
        var id = Records.Doc(http.Session().AccountId, 1, "").Id;
        await db.OpaqueRecords.DeleteOneAsync(r => r.Id == id, ct);
        return Results.NoContent();
    }

    private static async Task<IResult> Wraps(HttpContext http, Db db, CancellationToken ct)
    {
        var accountId = http.Session().AccountId;
        var active = await db.Devices.Find(d => d.AccountId == accountId && d.Active).Project(d => d.Id).ToListAsync(ct);
        var wraps = await db.Wraps.Find(Builders<WrapDoc>.Filter.In(w => w.Id, active) & Builders<WrapDoc>.Filter.Eq(w => w.AccountId, accountId)).ToListAsync(ct);
        return Results.Ok(wraps.Select(w => new DeviceWrap(B64.Encode(w.Id), B64.Encode(w.WrappedMk))));
    }

    private static async Task<IResult> Jericho(HttpContext http, AccountWiper wiper, CancellationToken ct)
    {
        await wiper.WipeAsync(http.Session().AccountId, ct);
        return Results.Ok(new JerichoResponse(true));
    }
}
