// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Naisho.Server.Auth;

namespace Naisho.Server.Push;

/// <summary>Voluntary Application Server Identification for Web Push (RFC 8292): the instance's P-256 key, made
/// once and kept sealed in <c>naisho-keys</c>, signs a short-lived ES256 JWT per request.</summary>
public sealed class Vapid : IDisposable
{
    /// <summary>How long a token is valid (RFC 8292 allows at most 24 hours; additions spec A.4: 12).</summary>
    public static readonly TimeSpan TokenLifetime = TimeSpan.FromHours(12);

    private readonly ECDsa key;
    private readonly TimeProvider time;

    public Vapid(ServerSecrets secrets, IOptions<NaishoOptions> options, TimeProvider time)
    {
        this.time = time;
        key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(secrets.Keys.VapidKey, out _);
        var parameters = key.ExportParameters(false);
        PublicKey = [0x04, .. parameters.Q.X!, .. parameters.Q.Y!];
        Subject = SubjectOf(options.Value);
    }

    /// <summary>The uncompressed public key (65 bytes), the <c>applicationServerKey</c> of a browser subscription.</summary>
    public byte[] PublicKey { get; }

    /// <summary>The contact the push services see: <c>Naisho__Push__Subject</c> when it is a <c>mailto:</c> or
    /// <c>https:</c> URI, else the public URL when it is https; null leaves the claim out.</summary>
    public string? Subject { get; }

    public static byte[] CreateKey()
    {
        using var fresh = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return fresh.ExportPkcs8PrivateKey();
    }

    internal static string? SubjectOf(NaishoOptions options)
    {
        static bool Valid(string? s) => s is { Length: > 0 and <= 256 } && !s.Any(char.IsControl)
            && (s.StartsWith("mailto:", StringComparison.Ordinal) && s.Length > 7
                || Uri.TryCreate(s, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps);
        var configured = options.Push.Subject?.Trim();
        if (Valid(configured)) return configured;
        var publicUrl = options.EffectivePublicUrl;
        return Valid(publicUrl) && publicUrl.StartsWith("https:", StringComparison.Ordinal) ? publicUrl : null;
    }

    /// <summary>The audience of an endpoint: its origin (scheme, host and a port other than the default).</summary>
    public static string Audience(Uri endpoint) =>
        endpoint.Scheme + "://" + endpoint.IdnHost.ToLowerInvariant() + (endpoint.IsDefaultPort ? "" : ":" + endpoint.Port);

    /// <summary>The ES256 JWT for <paramref name="endpoint"/>.</summary>
    public string Token(Uri endpoint)
    {
        var header = B64.Encode("{\"typ\":\"JWT\",\"alg\":\"ES256\"}"u8);
        var claims = new Dictionary<string, object>
        {
            ["aud"] = Audience(endpoint),
            ["exp"] = (time.GetUtcNow() + TokenLifetime).ToUnixTimeSeconds(),
        };
        if (Subject is not null) claims["sub"] = Subject;
        var payload = B64.Encode(JsonSerializer.SerializeToUtf8Bytes(claims));
        var signingInput = header + "." + payload;
        var signature = key.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return signingInput + "." + B64.Encode(signature);
    }

    /// <summary>The <c>Authorization</c> header value (RFC 8292 §3).</summary>
    public string Authorization(Uri endpoint) => "vapid t=" + Token(endpoint) + ", k=" + B64.Encode(PublicKey);

    public void Dispose() => key.Dispose();
}
