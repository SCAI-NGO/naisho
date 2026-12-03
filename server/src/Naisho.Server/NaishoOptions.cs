// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Driver;

namespace Naisho.Server;

/// <summary>Configuration under <c>Naisho</c> (environment: <c>Naisho__*</c>).</summary>
public sealed class NaishoOptions
{
    public MongoOptions Mongo { get; set; } = new();

    /// <summary>Where blob files live (<c>{DataPath}/blobs/{aa}/{blobId}</c>). The image sets <c>/data</c>.</summary>
    public string DataPath { get; set; } = "/data";

    /// <summary>Where the app reaches this instance, e.g. <c>https://naisho.example.org</c>; invite codes carry it.</summary>
    public string? PublicUrl { get; set; }

    public ProxyOptions Proxy { get; set; } = new();

    public CorsOptions Cors { get; set; } = new();

    public RealtimeOptions Realtime { get; set; } = new();

    public LimitsOptions Limits { get; set; } = new();

    public KeysOptions Keys { get; set; } = new();

    public PushOptions Push { get; set; } = new();

    public string EffectivePublicUrl => string.IsNullOrWhiteSpace(PublicUrl) ? "http://localhost:8080" : PublicUrl.TrimEnd('/');
}

public sealed class MongoOptions
{
    public string ConnectionString { get; set; } = "mongodb://localhost:27017/?directConnection=true";

    public string Database { get; set; } = "naisho";

    /// <summary>OPAQUE records and server setup, MK and SSK wraps. Backups leave it out (docs/self-hosting.md).</summary>
    public string KeysDatabase { get; set; } = "naisho-keys";

    /// <summary>With <see cref="Password"/>: the user to sign in as, against the <c>admin</c> database.</summary>
    public string User { get; set; } = "naisho";

    public string? Password { get; set; }

    /// <summary>In place of <see cref="Password"/>: a file holding it (a Docker secret). A final line break is not part of it.</summary>
    public string? PasswordFile { get; set; }

    public string? EffectivePassword() =>
        !string.IsNullOrEmpty(Password) ? Password
        : string.IsNullOrEmpty(PasswordFile) ? null
        : File.ReadAllText(PasswordFile).TrimEnd('\r', '\n') is { Length: > 0 } password ? password : null;

    public MongoClientSettings ClientSettings()
    {
        var settings = MongoClientSettings.FromConnectionString(ConnectionString);
        if (EffectivePassword() is { } password) settings.Credential = MongoCredential.CreateCredential("admin", User, password);
        return settings;
    }
}

/// <summary>The key-encryption key of the server's secrets (audit M8); see <see cref="Auth.Kek"/>.</summary>
public sealed class KeysOptions
{
    /// <summary>The KEK itself, base64 of 32 bytes. Prefer <see cref="KekFile"/>: environment variables leak.</summary>
    public string? Kek { get; set; }

    /// <summary>A file holding the KEK in base64 (a Docker secret).</summary>
    public string? KekFile { get; set; }
}

public sealed class PushOptions
{
    /// <summary>The VAPID <c>sub</c> (RFC 8292): a <c>mailto:</c> or <c>https:</c> contact for the push services.
    /// Unset, the public URL.</summary>
    public string? Subject { get; set; }
}

public sealed class ProxyOptions
{
    /// <summary>Behind a reverse proxy that is the only way in: rate limits use the last <c>X-Forwarded-For</c>
    /// entry. Otherwise a client could pick the address its attempts count against.</summary>
    public bool Trusted { get; set; }
}

public sealed class RealtimeOptions
{
    /// <summary>How often an open WebSocket re-checks (and slides) its session; it closes when the session is gone.</summary>
    public int SessionCheckSeconds { get; set; } = 60;
}

public sealed class LimitsOptions
{
    /// <summary>Message bytes one account may post per UTC day, over all its sessions (audit M5). Counted in memory.</summary>
    public long MessageBytesPerDay { get; set; } = 512L << 20;
}

public sealed class CorsOptions
{
    /// <summary>Origins allowed besides the app's own (<c>capacitor://localhost</c>, <c>https://localhost</c>,
    /// <c>http://localhost</c>), e.g. a Vite dev server.</summary>
    public string[] Origins { get; set; } = [];

    /// <summary>Origins of the PWA (additions spec A.1), comma-separated. The official one is <c>https://app.naisho.tidesson.net</c> (ADR 0002); a
    /// self-hoster who serves the PWA from a host name of their own adds it here. Empty allows none.</summary>
    public string PwaOrigins { get; set; } = DefaultPwaOrigins;

    public const string DefaultPwaOrigins = "https://app.naisho.tidesson.net";

    /// <summary>Every origin the API answers to: the app's own, the PWA's and the configured extras, normalised.</summary>
    public string[] AllowedOrigins() =>
    [
        .. Http.CorsPolicy.AppOrigins.Concat(PwaOrigins.Split(',')).Concat(Origins)
            .Select(o => o.Trim().TrimEnd('/')).Where(o => o.Length > 0).Distinct(StringComparer.Ordinal),
    ];
}
