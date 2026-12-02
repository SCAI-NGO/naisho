// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.Options;
using MongoDB.Driver;
using Naisho.Server;
using Naisho.Server.Accounts;
using Naisho.Server.Api;
using Naisho.Server.Auth;
using Naisho.Server.Blobs;
using Naisho.Server.Data;
using Naisho.Server.Http;
using Naisho.Server.Push;
using Naisho.Server.Realtime;
using Naisho.Server.Routes;

if (args is [Healthcheck.Command, ..]) return await Healthcheck.RunAsync();

var builder = WebApplication.CreateBuilder(args);

// Warnings and errors only, whatever the configuration says: below Warning, ASP.NET logs request paths (which
// carry route, blob and wrap ids) and Kestrel logs connections. Configured rules are dropped, not merely
// overridden, so `Logging__LogLevel__*` cannot lower the floor (spec §14).
builder.Services.PostConfigure<LoggerFilterOptions>(o =>
{
    o.Rules.Clear();
    o.MinLevel = LogLevel.Warning;
});

builder.Services.AddOptions<NaishoOptions>().Bind(builder.Configuration.GetSection("Naisho"));
builder.WebHost.ConfigureKestrel(k =>
{
    k.AddServerHeader = false;
    // The default for endpoints that declare nothing; larger bodies are allowed per endpoint (UseBodyLimits).
    k.Limits.MaxRequestBodySize = Hardening.DefaultBodyLimit;
    k.Limits.MaxRequestHeadersTotalSize = 16 * 1024;
    // A ceiling on what any number of clients can hold open (audit H4); far above what 500 accounts need.
    k.Limits.MaxConcurrentConnections = 8192;
    k.Limits.MaxConcurrentUpgradedConnections = 4096;
});
builder.Services.Configure<RouteHandlerOptions>(o => o.ThrowOnBadRequest = false);
builder.Services.ConfigureHttpJsonOptions(o => Json.Configure(o.SerializerOptions));

var corsOptions = builder.Configuration.GetSection("Naisho:Cors").Get<CorsOptions>() ?? new CorsOptions();
var corsOrigins = corsOptions.AllowedOrigins();
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p
    .WithOrigins(corsOrigins)
    .WithMethods("GET", "POST", "PUT", "PATCH", "DELETE")
    // Exactly the request headers the clients send (the PWA calls cross-origin with a session and a re-auth
    // token); no response header is exposed beyond the CORS-safelisted ones.
    .WithHeaders("Authorization", "Content-Type", ReauthTokens.Header)
    .SetPreflightMaxAge(TimeSpan.FromMinutes(10))));

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<IMongoClient>(sp => new MongoClient(sp.GetRequiredService<IOptions<NaishoOptions>>().Value.Mongo.ClientSettings()));
builder.Services.AddSingleton(sp =>
{
    var mongo = sp.GetRequiredService<IOptions<NaishoOptions>>().Value.Mongo;
    return new Db(sp.GetRequiredService<IMongoClient>(), mongo.Database, mongo.KeysDatabase);
});
builder.Services.AddSingleton<InstanceSettings>();
builder.Services.AddSingleton<ServerSecrets>();
builder.Services.AddSingleton<Sessions>();
builder.Services.AddSingleton<ReauthTokens>();
builder.Services.AddSingleton<RateLimiter>();
builder.Services.AddSingleton<LoginBackoff>();
builder.Services.AddSingleton<ClientAddress>();
builder.Services.AddSingleton<CorsPolicy>();
builder.Services.AddSingleton<SetupToken>();
builder.Services.AddSingleton<Hub>();
builder.Services.AddSingleton<SocketLimits>();
builder.Services.AddSingleton<Vapid>();
builder.Services.AddSingleton<IPushSender, HttpPushSender>();
builder.Services.AddSingleton<PushService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<PushService>());
builder.Services.AddSingleton<RouteStore>();
builder.Services.AddSingleton<BlobStore>();
builder.Services.AddSingleton<AccountWiper>();
builder.Services.AddHostedService<BlobSweeper>();
builder.Services.AddHostedService<WipeResumer>();

var app = builder.Build();

// Before the first request: indexes, the server's secrets, the settings (and their TTLs), the setup token.
{
    var db = app.Services.GetRequiredService<Db>();
    await db.CreateIndexesAsync(CancellationToken.None);
    var kek = Kek.Load(app.Services.GetRequiredService<IOptions<NaishoOptions>>().Value, app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Naisho.Keys"));
    app.Services.GetRequiredService<ServerSecrets>().Set(await db.LoadOrCreateServerKeysAsync(kek, CancellationToken.None));
    System.Security.Cryptography.CryptographicOperations.ZeroMemory(kek);
    await app.Services.GetRequiredService<InstanceSettings>().LoadAsync(CancellationToken.None);
    await app.Services.GetRequiredService<SetupToken>().InitialiseAsync(CancellationToken.None);
}

app.UseQuietErrors();
app.UseSecurityHeaders();
app.UseRouting();
app.UseCors();
app.UseBodyLimits();
app.UseSessions();
// A peer that stops answering pings is dropped after the timeout, whatever it left queued (audit H5).
app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(30), KeepAliveTimeout = TimeSpan.FromSeconds(60) });

app.MapGet("/healthz", () => Results.Text("ok"));

var api = app.MapGroup("/api/v1");
api.MapGet("/instance", (InstanceSettings settings) => Results.Ok(new InstanceInfo(
    typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "0.0.0",
    new Retention(settings.Current.MessageRetentionDays, settings.Current.AttachmentRetentionDays),
    settings.Current.MaxFileBytes,
    settings.Current.MaxGroupMembers)));
AuthEndpoints.Map(api);
AccountEndpoints.Map(api);
DeviceEndpoints.Map(api);
RouteEndpoints.Map(api);
PoolEndpoints.Map(api);
SskEndpoints.Map(api);
BlobEndpoints.Map(api);
PushEndpoints.Map(api);
AdminEndpoints.Map(api);
WebSocketEndpoint.Map(api);

await app.RunAsync();
return 0;

namespace Naisho.Server
{
    public sealed record Retention(int MessagesDays, int AttachmentsDays);
    public sealed record InstanceInfo(string Version, Retention Retention, long MaxFileBytes, int MaxGroupMembers);

    public static class Json
    {
        /// <summary>Strict JSON: unknown fields, duplicate fields and numbers in strings are refused (spec §14).</summary>
        public static void Configure(JsonSerializerOptions o)
        {
            o.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow;
            o.NumberHandling = JsonNumberHandling.Strict;
            o.AllowDuplicateProperties = false;
            o.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
            o.PropertyNameCaseInsensitive = false;
            o.MaxDepth = 16;
            o.DefaultIgnoreCondition = JsonIgnoreCondition.Never;
        }
    }

    public partial class Program;
}
