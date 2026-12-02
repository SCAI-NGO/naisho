// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Driver;
using Naisho.Server.Data;

namespace Naisho.Server.Auth;

/// <summary>Bearer sessions (spec §4.3): 32 random bytes, stored as SHA-256, 12 h sliding.</summary>
public sealed class Sessions(Db db, TimeProvider time)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(12);
    /// <summary>A pending-device session only links a device (spec §7); the link code lives 10 minutes.</summary>
    public static readonly TimeSpan PendingLifetime = TimeSpan.FromHours(1);
    private static readonly TimeSpan SlideAfter = TimeSpan.FromMinutes(5);

    public async Task<string> IssueAsync(byte[] accountId, byte[] deviceId, string scope, CancellationToken ct, IClientSessionHandle? tx = null)
    {
        var token = Hashing.Random(32);
        var doc = new SessionDoc
        {
            Id = Hashing.Sha256(token),
            AccountId = accountId,
            DeviceId = deviceId,
            Scope = scope,
            ExpiresAt = time.GetUtcNow().UtcDateTime + (scope == Scopes.Full ? Lifetime : PendingLifetime),
        };
        if (tx is null) await db.Sessions.InsertOneAsync(doc, cancellationToken: ct);
        else await db.Sessions.InsertOneAsync(tx, doc, cancellationToken: ct);
        return B64.Encode(token);
    }

    /// <summary>The session of a bearer token, its expiry slid forward; null for anything else.</summary>
    public async Task<SessionDoc?> ValidateAsync(string? token, CancellationToken ct)
    {
        if (B64.Exact(token, 32) is not { } raw) return null;
        var hash = Hashing.Sha256(raw);
        var now = time.GetUtcNow().UtcDateTime;
        var session = await db.Sessions.Find(s => s.Id == hash && s.ExpiresAt > now).FirstOrDefaultAsync(ct);
        if (session is null) return null;
        var lifetime = session.Scope == Scopes.Full ? Lifetime : PendingLifetime;
        if (session.ExpiresAt - now < lifetime - SlideAfter)
        {
            session.ExpiresAt = now + lifetime;
            await db.Sessions.UpdateOneAsync(s => s.Id == hash, Builders<SessionDoc>.Update.Set(s => s.ExpiresAt, session.ExpiresAt), cancellationToken: ct);
        }
        return session;
    }

    /// <summary>Slides a session found by its hash (a WebSocket's); false when it is gone or expired.</summary>
    public async Task<bool> TouchAsync(byte[] hash, CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var session = await db.Sessions.Find(s => s.Id == hash && s.ExpiresAt > now).FirstOrDefaultAsync(ct);
        if (session is null) return false;
        var lifetime = session.Scope == Scopes.Full ? Lifetime : PendingLifetime;
        await db.Sessions.UpdateOneAsync(s => s.Id == hash, Builders<SessionDoc>.Update.Set(s => s.ExpiresAt, now + lifetime), cancellationToken: ct);
        return true;
    }

    public static string? BearerToken(HttpContext context)
    {
        var header = context.Request.Headers.Authorization.ToString();
        return header.StartsWith("Bearer ", StringComparison.Ordinal) ? header["Bearer ".Length..].Trim() : null;
    }
}

/// <summary>Which sessions an endpoint group takes.</summary>
public enum Access
{
    /// <summary>A full session.</summary>
    Full,
    /// <summary>A full or a pending-device session (routes, logout: what device linking needs).</summary>
    Any,
    /// <summary>Only a pending-device session (<c>PUT /devices/self/wrap</c>).</summary>
    Pending,
    /// <summary>A full session of an admin account.</summary>
    Admin,
}

public static class Caller
{
    private const string Key = "naisho.session";

    public static SessionDoc Session(this HttpContext context) =>
        context.Items[Key] as SessionDoc ?? throw new InvalidOperationException("no session");

    public static RouteGroupBuilder RequireSession(this RouteGroupBuilder group, Access access)
    {
        group.AddEndpointFilter(async (ctx, next) =>
        {
            var http = ctx.HttpContext;
            var services = http.RequestServices;
            var session = await services.GetRequiredService<Sessions>().ValidateAsync(Sessions.BearerToken(http), http.RequestAborted);
            if (session is null) return Err.Unauthorised();
            var allowed = access switch
            {
                Access.Full or Access.Admin => session.Scope == Scopes.Full,
                Access.Pending => session.Scope == Scopes.PendingDevice,
                _ => true,
            };
            if (!allowed) return Err.Forbidden();
            if (access == Access.Admin)
            {
                var db = services.GetRequiredService<Db>();
                var isAdmin = await db.Accounts.Find(a => a.Id == session.AccountId && a.IsAdmin && !a.Disabled).AnyAsync(http.RequestAborted);
                if (!isAdmin) return Err.Forbidden();
            }
            http.Items[Key] = session;
            return await next(ctx);
        });
        return group;
    }
}
