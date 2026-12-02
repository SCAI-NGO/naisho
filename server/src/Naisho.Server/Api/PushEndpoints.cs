// SPDX-License-Identifier: AGPL-3.0-or-later
using Naisho.Server.Auth;
using Naisho.Server.Http;
using Naisho.Server.Push;

namespace Naisho.Server.Api;

public sealed record VapidResponse(string PublicKey);
public sealed record PushRegistrationRequest(string? Kind, string? Endpoint, string? P256dh = null, string? Auth = null);
public sealed record WakeRequest(string[]? Tokens);

/// <summary>Push with content-free wake tokens (additions spec A.4).</summary>
public static class PushEndpoints
{
    /// <summary>Registrations one session may write per hour: a device registers on start and on rotation.</summary>
    public const int RegistrationsPerHour = 30;

    public static void Map(RouteGroupBuilder api)
    {
        api.MapGet("/push/vapid", (Vapid vapid) => Results.Ok(new VapidResponse(B64.Encode(vapid.PublicKey))));
        var full = api.MapGroup("/push").RequireSession(Access.Full);
        full.MapPost("/wake", Wake).WithSmallBody();
        full.MapPut("/{pushKey}", Put).WithSmallBody();
        full.MapDelete("/{pushKey}", Delete);
    }

    private static async Task<IResult> Put(string pushKey, PushRegistrationRequest body, HttpContext http, PushService push, RateLimiter limiter, CancellationToken ct)
    {
        if (B64.Exact(pushKey, PushService.KeyLength) is not { } key) return Err.Bad();
        if (body.Kind is not { } kind || !PushService.Kinds.Contains(kind)) return Err.Bad();
        if (PushService.ValidEndpoint(body.Endpoint) is not { } endpoint) return Err.Bad("invalid-endpoint");
        byte[]? p256dh = null, auth = null;
        // A subscription's keys, when given: an uncompressed P-256 point and a 16-byte secret (RFC 8291). Kept as
        // the spec says, though the server never encrypts a payload with them.
        if (body.P256dh is not null && (p256dh = B64.Exact(body.P256dh, 65)) is not [0x04, ..]) return Err.Bad();
        if (body.Auth is not null && (auth = B64.Exact(body.Auth, 16)) is null) return Err.Bad();
        // Per session and per account (in memory only): registrations are not linked to anyone, so nothing stored
        // can bound how many one account leaves behind; the TTL removes them after 30 days.
        if (!limiter.Allow("push-register", http.Session().Id, RegistrationsPerHour, TimeSpan.FromHours(1))
            || !limiter.Allow("push-register-account", http.Session().AccountId, RegistrationsPerHour * 2, TimeSpan.FromHours(1)))
            return Err.RateLimited();
        await push.RegisterAsync(key, kind, endpoint, p256dh, auth, ct);
        return Results.NoContent();
    }

    private static async Task<IResult> Delete(string pushKey, PushService push, CancellationToken ct)
    {
        if (B64.Exact(pushKey, PushService.KeyLength) is not { } key) return Err.Bad();
        await push.RemoveAsync(key, ct);
        return Results.NoContent();
    }

    /// <summary>Wakes the devices of these tokens. The answer is 204 whether a token is registered or not, and
    /// whether it was woken or dropped by a limit: it tells the caller nothing about the tokens.</summary>
    private static IResult Wake(WakeRequest body, HttpContext http, PushService push, RateLimiter limiter)
    {
        if (body.Tokens is not { Length: <= PushService.MaxTokensPerCall } texts) return Err.Bad();
        var tokens = new List<byte[]>(texts.Length);
        foreach (var text in texts)
        {
            if (B64.Exact(text, PushService.KeyLength) is not { } token) return Err.Bad();
            if (!tokens.Any(t => t.AsSpan().SequenceEqual(token))) tokens.Add(token);
        }
        // Per session and per account (audit 2): more sessions do not buy an account more of the shared send queue.
        if (tokens.Count > 0
            && limiter.Allow("push-wake", http.Session().Id, PushService.MaxTokensPerMinute, TimeSpan.FromMinutes(1), tokens.Count)
            && limiter.Allow("push-wake-account", http.Session().AccountId, PushService.MaxTokensPerMinute * 2, TimeSpan.FromMinutes(1), tokens.Count))
            push.Wake(tokens);
        return Results.NoContent();
    }
}
