// SPDX-License-Identifier: AGPL-3.0-or-later
using Microsoft.Extensions.Options;
using MongoDB.Driver;
using Naisho.Server.Accounts;
using Naisho.Server.Auth;
using Naisho.Server.Blobs;
using Naisho.Server.Data;
using Naisho.Server.Http;
using Naisho.Server.Realtime;

namespace Naisho.Server.Api;

public sealed record CreateInviteRequest(int? ExpiresHours);
public sealed record InviteInfo(string InviteId, string Code, DateTime ExpiresAt);
public sealed record AccountInfo(string AccountId, DateTime CreatedAt, long UsageBytes, long QuotaBytes, bool Disabled, bool IsAdmin, int Devices);
public sealed record PatchAccountRequest(bool? Disabled, long? QuotaBytes);
public sealed record SettingsBody(int? MessageRetentionDays, int? AttachmentRetentionDays, long? DefaultQuotaBytes, long? InstanceCapBytes,
    long? MaxFileBytes, int? MaxAccounts, int? MaxGroupMembers);

/// <summary>The admin's powers (spec §13, decision 7): invites, accounts, quotas, retention and limits. Nothing
/// here reads content or can trigger anyone's Jericho.</summary>
public static class AdminEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var admin = api.MapGroup("/admin").RequireSession(Access.Admin);
        admin.MapPost("/invites", CreateInvite).WithSmallBody();
        admin.MapGet("/invites", ListInvites);
        admin.MapDelete("/invites/{inviteId}", DeleteInvite);
        admin.MapGet("/accounts", ListAccounts);
        admin.MapMethods("/accounts/{accountId}", ["PATCH"], PatchAccount).WithSmallBody();
        admin.MapDelete("/accounts/{accountId}", DeleteAccount);
        admin.MapGet("/settings", GetSettings);
        admin.MapPut("/settings", PutSettings).WithSmallBody();
    }

    private static async Task<IResult> CreateInvite(CreateInviteRequest body, HttpContext http, Db db, IOptions<NaishoOptions> options,
        TimeProvider time, CancellationToken ct)
    {
        var hours = body.ExpiresHours ?? 48;
        if (hours is < 1 or > 168) return Err.Bad();
        var secret = Hashing.Random(32);
        var now = time.GetUtcNow().UtcDateTime;
        var invite = new InviteDoc
        {
            Id = Hashing.Random(AuthEndpoints.IdLength),
            SecretHash = Hashing.Sha256(secret),
            CreatedBy = http.Session().AccountId,
            CreatedAt = now,
            ExpiresAt = now.AddHours(hours),
        };
        await db.Invites.InsertOneAsync(invite, cancellationToken: ct);
        // The secret exists only in this answer; the server keeps its hash.
        var code = $"naisho-invite:{options.Value.EffectivePublicUrl}#{B64.Encode(secret)}";
        return Results.Ok(new InviteInfo(B64.Encode(invite.Id), code, invite.ExpiresAt));
    }

    private static async Task<IResult> ListInvites(Db db, TimeProvider time, CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var invites = await db.Invites.Find(i => i.ExpiresAt > now).SortBy(i => i.CreatedAt).ToListAsync(ct);
        return Results.Ok(invites.Select(i => new InviteInfo(B64.Encode(i.Id), "", i.ExpiresAt)));
    }

    private static async Task<IResult> DeleteInvite(string inviteId, Db db, CancellationToken ct)
    {
        if (B64.Exact(inviteId, AuthEndpoints.IdLength) is not { } id) return Err.NotFound();
        var deleted = await db.Invites.DeleteOneAsync(i => i.Id == id, ct);
        return deleted.DeletedCount == 0 ? Err.NotFound() : Results.NoContent();
    }

    private static async Task<IResult> ListAccounts(Db db, BlobStore blobs, InstanceSettings settings, CancellationToken ct)
    {
        var accounts = await db.Accounts.Find(FilterDefinition<AccountDoc>.Empty).SortBy(a => a.CreatedAt).ToListAsync(ct);
        var list = new List<AccountInfo>(accounts.Count);
        foreach (var a in accounts)
        {
            var devices = (int)await db.Devices.CountDocumentsAsync(d => d.AccountId == a.Id && d.Active, cancellationToken: ct);
            list.Add(new AccountInfo(B64.Encode(a.Id), a.CreatedAt, await blobs.UsageAsync(a.Id, ct),
                a.QuotaBytes ?? settings.Current.DefaultQuotaBytes, a.Disabled, a.IsAdmin, devices));
        }
        return Results.Ok(list);
    }

    private static async Task<IResult> PatchAccount(string accountId, PatchAccountRequest body, HttpContext http, Db db, Hub hub, CancellationToken ct)
    {
        if (B64.Exact(accountId, AuthEndpoints.IdLength) is not { } id) return Err.NotFound();
        if (body.QuotaBytes is < 0) return Err.Bad();
        if (body.Disabled == true && id.AsSpan().SequenceEqual(http.Session().AccountId)) return Err.Bad("cannot-disable-self");
        var updates = new List<UpdateDefinition<AccountDoc>>();
        if (body.Disabled is { } disabled) updates.Add(Builders<AccountDoc>.Update.Set(a => a.Disabled, disabled));
        if (body.QuotaBytes is { } quota) updates.Add(Builders<AccountDoc>.Update.Set(a => a.QuotaBytes, quota));
        if (updates.Count == 0) return Err.Bad();
        var result = await db.Accounts.UpdateOneAsync(a => a.Id == id, Builders<AccountDoc>.Update.Combine(updates), cancellationToken: ct);
        if (result.MatchedCount == 0) return Err.NotFound();
        if (body.Disabled == true)
        {
            await db.Sessions.DeleteManyAsync(s => s.AccountId == id, ct);
            hub.CloseAccount(id);
        }
        return Results.NoContent();
    }

    /// <summary>Removes an account like Jericho's first step. This is the admin's account removal, not the
    /// user's Jericho.</summary>
    private static async Task<IResult> DeleteAccount(string accountId, HttpContext http, Db db, AccountWiper wiper, CancellationToken ct)
    {
        if (B64.Exact(accountId, AuthEndpoints.IdLength) is not { } id) return Err.NotFound();
        if (id.AsSpan().SequenceEqual(http.Session().AccountId)) return Err.Bad("cannot-delete-self");
        if (!await db.Accounts.Find(a => a.Id == id).AnyAsync(ct)) return Err.NotFound();
        await wiper.WipeAsync(id, ct);
        return Results.NoContent();
    }

    private static SettingsBody ToBody(SettingsDoc s) => new(s.MessageRetentionDays, s.AttachmentRetentionDays, s.DefaultQuotaBytes,
        s.InstanceCapBytes, s.MaxFileBytes, s.MaxAccounts, s.MaxGroupMembers);

    private static IResult GetSettings(InstanceSettings settings) => Results.Ok(ToBody(settings.Current));

    private static async Task<IResult> PutSettings(SettingsBody body, InstanceSettings settings, BlobStore blobs, CancellationToken ct)
    {
        const long tib = 1L << 40;
        if (body is not
            {
                MessageRetentionDays: >= 1 and <= 365 and var messages,
                AttachmentRetentionDays: >= 1 and <= 365 and var attachments,
                DefaultQuotaBytes: >= 0 and <= tib and var quota,
                InstanceCapBytes: >= 0 and <= 64 * tib and var cap,
                MaxFileBytes: >= 1 and <= tib and var maxFile,
                MaxAccounts: >= 1 and <= 100_000 and var maxAccounts,
                MaxGroupMembers: >= 2 and <= 1000 and var maxMembers,
            })
            return Err.Bad();
        var lowered = attachments < settings.Current.AttachmentRetentionDays;
        await settings.SaveAsync(new SettingsDoc
        {
            MessageRetentionDays = messages,
            AttachmentRetentionDays = attachments,
            DefaultQuotaBytes = quota,
            InstanceCapBytes = cap,
            MaxFileBytes = maxFile,
            MaxAccounts = maxAccounts,
            MaxGroupMembers = maxMembers,
        }, ct);
        // A shorter attachment retention purges older blobs now, not at the next hourly pass.
        if (lowered) await blobs.SweepAsync(ct);
        return Results.Ok(ToBody(settings.Current));
    }
}
