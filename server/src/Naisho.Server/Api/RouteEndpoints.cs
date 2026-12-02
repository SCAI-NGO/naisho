// SPDX-License-Identifier: AGPL-3.0-or-later
using Naisho.Server.Auth;
using Naisho.Server.Http;
using Naisho.Server.Realtime;
using Naisho.Server.Routes;

namespace Naisho.Server.Api;

public sealed record PostMessageRequest(string? K, string? B, long? X = null);
public sealed record PostMessageResponse(long S);
public sealed record RouteMessage(long S, string K, string B, long At);

/// <summary>The HTTP fallbacks of the WebSocket (spec §5.1).</summary>
public static class RouteEndpoints
{
    /// <summary>Per session: a client that posts more is doing something other than chatting.</summary>
    public const int PublishLimitPerMinute = 600;

    public static void Map(RouteGroupBuilder api)
    {
        var any = api.MapGroup("/routes").RequireSession(Access.Any);
        any.MapGet("/{route}", Read);
        // base64 of a full body plus the JSON around it.
        any.MapPost("/{route}", Post).WithBodyLimit(Frames.MaxBody / 3 * 4 + 8192);
    }

    private static async Task<IResult> Read(string route, long? after, RouteStore store, CancellationToken ct)
    {
        if (B64.Exact(route, Frames.RouteLength) is not { } r || after is < 0) return Err.Bad();
        var messages = await store.ReadAsync(r, after ?? 0, RouteStore.MaxBacklogPage, ct);
        return Results.Ok(messages.Select(m => new RouteMessage(m.Seq, m.Kind, B64.Encode(m.Body),
            new DateTimeOffset(m.CreatedAt, TimeSpan.Zero).ToUnixTimeMilliseconds())));
    }

    private static async Task<IResult> Post(string route, PostMessageRequest body, HttpContext http, RouteStore store, RateLimiter limiter, CancellationToken ct)
    {
        if (B64.Exact(route, Frames.RouteLength) is not { } r || !RouteStore.IsKind(body.K)) return Err.Bad();
        if (body.B is null || !Data.InstanceSettings.ValidExpireAfter(body.X)) return Err.Bad();
        if (body.B.Length * 3L / 4 > Frames.MaxBody) return Err.TooLarge();
        if (B64.Decode(body.B, 1, Frames.MaxBody) is not { } bytes) return Err.Bad();
        if (!limiter.Allow("publish", http.Session().Id, PublishLimitPerMinute, TimeSpan.FromMinutes(1))) return Err.RateLimited();
        var (seq, error) = await store.PublishAsync(http.Session().AccountId, r, body.K!, bytes, body.X, ct);
        return error switch
        {
            null => Results.Ok(new PostMessageResponse(seq)),
            "epoch-closed" => Err.Conflict("epoch-closed"),
            "too-large" => Err.TooLarge(),
            "rate-limited" => Err.RateLimited(),
            _ => Err.Bad(error),
        };
    }
}
