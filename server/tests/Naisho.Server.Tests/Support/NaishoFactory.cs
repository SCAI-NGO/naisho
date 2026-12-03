// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection.Extensions;
using MongoDB.Driver;
using Naisho.Server.Data;
using Naisho.Server.Push;

namespace Naisho.Server.Tests.Support;

/// <summary>The server against the real MongoDB of NAISHO_TEST_MONGO, with databases and a data directory of its
/// own (dropped when done), every log line captured, and push wake-ups recorded instead of sent.</summary>
public sealed class NaishoFactory : WebApplicationFactory<Program>, IAsyncLifetime
{
    public static string MongoUrl => Environment.GetEnvironmentVariable("NAISHO_TEST_MONGO") is { Length: > 0 } url
        ? url : "mongodb://localhost:27017/?directConnection=true";

    private readonly string suffix = Guid.NewGuid().ToString("N")[..12];
    public string DatabaseName => "naisho-test-" + suffix;
    public string KeysDatabaseName => "naisho-keys-test-" + suffix;
    public string DataPath { get; } = Path.Combine(Path.GetTempPath(), "naisho-test-" + Guid.NewGuid().ToString("N"));

    public CapturedLogs Logs { get; } = new();

    /// <summary>The admin, once a test registered it (TestApi.RegisterAdminAsync).</summary>
    internal Task<TestAccount>? Admin { get; set; }
    public RecordingPushSender Push { get; } = new();

    /// <summary>Keep the real HTTP sender (tests of the Web Push request) instead of recording.</summary>
    public bool RealPush { get; set; }

    /// <summary>Extra configuration, for tests that need a different setting.</summary>
    public Dictionary<string, string?> Settings { get; } = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseSetting("Naisho:Mongo:ConnectionString", MongoUrl);
        builder.UseSetting("Naisho:Mongo:Database", DatabaseName);
        builder.UseSetting("Naisho:Mongo:KeysDatabase", KeysDatabaseName);
        builder.UseSetting("Naisho:DataPath", DataPath);
        builder.UseSetting("Naisho:PublicUrl", "https://naisho.test");
        builder.UseSetting("Naisho:Cors:Origins:0", "http://localhost:5173");
        // An attempt to lower the log floor through configuration, which the server must ignore.
        builder.UseSetting("Logging:LogLevel:Default", "Trace");
        foreach (var (key, value) in Settings) builder.UseSetting(key, value);
        builder.ConfigureLogging(l => l.AddProvider(Logs));
        builder.ConfigureServices(s =>
        {
            if (!RealPush)
            {
                s.RemoveAll<IPushSender>();
                s.AddSingleton<IPushSender>(Push);
            }
            s.AddSingleton<IStartupFilter, TestAddressFilter>();
        });
    }

    public ValueTask InitializeAsync()
    {
        _ = Server; // starts the host
        return ValueTask.CompletedTask;
    }

    public T Get<T>() where T : notnull => Services.GetRequiredService<T>();

    public Db Db => Get<Db>();

    public override async ValueTask DisposeAsync()
    {
        var client = new MongoClient(MongoUrl);
        await base.DisposeAsync();
        await client.DropDatabaseAsync(DatabaseName);
        await client.DropDatabaseAsync(KeysDatabaseName);
        try { Directory.Delete(DataPath, recursive: true); }
        catch (DirectoryNotFoundException) { }
    }
}

/// <summary>Gives each request the client address named in <c>X-Test-Client</c>, or a fresh one, so the
/// per-address rate limits apply only where a test means them to.</summary>
public sealed class TestAddressFilter : IStartupFilter
{
    public const string Header = "X-Test-Client";

    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use((context, n) =>
        {
            context.Connection.RemoteIpAddress = context.Request.Headers[Header] is { Count: > 0 } h && IPAddress.TryParse(h[0], out var ip)
                ? ip
                : new IPAddress(Random.Shared.NextInt64(0x0100_0000, 0xDF00_0000) & 0xFFFF_FFFF);
            return n(context);
        });
        next(app);
    };
}

public sealed class RecordingPushSender : IPushSender
{
    public ConcurrentQueue<PushTarget> Sent { get; } = new();

    /// <summary>What the push service answers.</summary>
    public PushOutcome Outcome { get; set; } = PushOutcome.Sent;

    public Task<PushOutcome> SendAsync(PushTarget target, CancellationToken ct)
    {
        Sent.Enqueue(target);
        return Task.FromResult(Outcome);
    }
}

/// <summary>Every line any logger writes, formatted with its exception, for the canary test.</summary>
public sealed class CapturedLogs : ILoggerProvider
{
    private readonly ConcurrentQueue<string> lines = new();

    public IReadOnlyCollection<string> Lines => lines;

    public string All => string.Join('\n', lines);

    public ILogger CreateLogger(string categoryName) => new Logger(categoryName, lines);

    public void Dispose() { }

    private sealed class Logger(string category, ConcurrentQueue<string> lines) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            var text = $"{logLevel} {category}: {formatter(state, exception)}";
            if (state is IEnumerable<KeyValuePair<string, object?>> values)
                text += " | " + string.Join("; ", values.Select(v => $"{v.Key}={v.Value}"));
            if (exception is not null) text += "\n" + exception;
            lines.Enqueue(text);
        }
    }
}
