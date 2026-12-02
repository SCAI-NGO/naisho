// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Naisho.Server.Auth;

/// <summary>Re-authentication tokens (spec §4.5, audit M1): proof that the holder of a full session also knows the
/// password, a moment ago. 32 random bytes, single use, five minutes, bound to the session that asked for them. In
/// memory only: a restart simply asks for the password again.</summary>
public sealed class ReauthTokens(TimeProvider time)
{
    public const string Header = "X-Naisho-Reauth";
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);
    private const int MaxTokens = 10_000;

    private sealed record Entry(byte[] SessionHash, DateTimeOffset ExpiresAt);

    private readonly ConcurrentDictionary<string, Entry> tokens = new();

    public string Issue(byte[] sessionHash)
    {
        var now = time.GetUtcNow();
        if (tokens.Count >= MaxTokens)
        {
            foreach (var (key, entry) in tokens)
            {
                if (entry.ExpiresAt <= now) tokens.TryRemove(key, out _);
            }
            // Still full: the oldest go (a token is cheap to get again with the password).
            if (tokens.Count >= MaxTokens)
            {
                foreach (var key in tokens.OrderBy(t => t.Value.ExpiresAt).Take(MaxTokens / 10).Select(t => t.Key).ToList())
                    tokens.TryRemove(key, out _);
            }
        }
        var token = Hashing.Random(32);
        tokens[Convert.ToHexString(Hashing.Sha256(token))] = new Entry(sessionHash, now + Lifetime);
        return B64.Encode(token);
    }

    /// <summary>Whether the request carries a live token of its own session; <paramref name="consume"/> uses it up.</summary>
    public bool Check(HttpContext http, byte[] sessionHash, bool consume)
    {
        if (B64.Exact(http.Request.Headers[Header].ToString(), 32) is not { } raw) return false;
        var key = Convert.ToHexString(Hashing.Sha256(raw));
        if (!tokens.TryGetValue(key, out var entry)) return false;
        if (entry.ExpiresAt <= time.GetUtcNow())
        {
            tokens.TryRemove(key, out _);
            return false;
        }
        if (!CryptographicOperations.FixedTimeEquals(entry.SessionHash, sessionHash)) return false;
        // Single use: only the caller that removes it may go on.
        return !consume || tokens.TryRemove(new KeyValuePair<string, Entry>(key, entry));
    }
}

/// <summary>An endpoint that needs a re-authentication token besides its session (checked in UseSessions).</summary>
public sealed record ReauthRequirement(bool Consume);

public static class ReauthExtensions
{
    public static RouteHandlerBuilder RequireReauth(this RouteHandlerBuilder builder, bool consume = false) =>
        builder.WithMetadata(new ReauthRequirement(consume));
}
