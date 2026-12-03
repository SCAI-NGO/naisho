// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using MongoDB.Bson;
using MongoDB.Driver;
using Naisho.Server.Auth;
using Naisho.Server.Data;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>Audit M8: the server's secrets are stored sealed with a key that is not in the database.</summary>
public sealed class KeyTests
{
    private static string NewKek() => Convert.ToBase64String(TestApi.Random(32));

    [Fact]
    public async Task The_server_secrets_are_sealed_with_a_key_from_outside_the_database()
    {
        var kek = NewKek();
        await using var factory = new NaishoFactory();
        factory.Settings["Naisho:Keys:Kek"] = kek;
        await factory.InitializeAsync();
        var api = new TestApi(factory);
        var (_, user) = await api.AdminAndUserAsync();

        // What a copy of naisho-keys holds: a sealed blob, no secret in the clear.
        var stored = await factory.Db.ServerKeys.Find(FilterDefinition<ServerKeysDoc>.Empty).FirstAsync();
        var secrets = factory.Get<ServerSecrets>().Keys;
        Assert.Empty(stored.OpaqueSetup);
        Assert.Empty(stored.LoginSalt);
        Assert.Empty(stored.HmacKey);
        Assert.NotNull(stored.Sealed);
        var raw = (await factory.Db.Keys.GetCollection<BsonDocument>("server").Find(FilterDefinition<BsonDocument>.Empty).FirstAsync()).ToBson();
        Assert.NotEmpty(secrets.VapidKey);
        foreach (var secret in new[] { secrets.OpaqueSetup, secrets.LoginSalt, secrets.HmacKey, secrets.VapidKey })
            Assert.True(raw.AsSpan().IndexOf(secret) < 0);
        var vapidPublic = factory.Get<Push.Vapid>().PublicKey;

        // The same KEK opens them again: the account still logs in.
        await using (var again = SharingDatabases(factory, kek))
        {
            await again.InitializeAsync();
            var (login, _) = await new TestApi(again).LoginAsync(user.LoginName, user.Password, user.DeviceId, user.DeviceKey);
            Assert.Equal(HttpStatusCode.OK, login.StatusCode);
            // The VAPID key is made once: browsers' subscriptions stay valid across restarts.
            Assert.Equal(vapidPublic, again.Get<Push.Vapid>().PublicKey);
        }

        // Another KEK does not: the server refuses to start.
        await using var wrong = SharingDatabases(factory, NewKek());
        var thrown = await Assert.ThrowsAnyAsync<Exception>(async () => await wrong.InitializeAsync());
        Assert.Contains("key-encryption key", thrown.ToString());
    }

    [Fact]
    public async Task Secrets_stored_in_the_clear_are_sealed_at_the_next_start()
    {
        var kek = NewKek();
        await using var factory = new NaishoFactory();
        factory.Settings["Naisho:Keys:Kek"] = kek;
        var legacy = new ServerKeysDoc { OpaqueSetup = Crypto.Opaque.CreateSetup(), LoginSalt = TestApi.Random(32), HmacKey = TestApi.Random(32) };
        await new MongoClient(NaishoFactory.MongoUrl).GetDatabase(factory.KeysDatabaseName).GetCollection<ServerKeysDoc>("server").InsertOneAsync(legacy);
        await factory.InitializeAsync();

        var secrets = factory.Get<ServerSecrets>().Keys;
        Assert.Equal(legacy.LoginSalt, secrets.LoginSalt);
        Assert.Equal(legacy.HmacKey, secrets.HmacKey);
        Assert.Equal(legacy.OpaqueSetup, secrets.OpaqueSetup);
        var stored = await factory.Db.ServerKeys.Find(FilterDefinition<ServerKeysDoc>.Empty).FirstAsync();
        Assert.Empty(stored.LoginSalt);
        Assert.NotNull(stored.Sealed);
        // A VAPID key was added on the way and sealed with the rest.
        Assert.NotEmpty(secrets.VapidKey);
        Assert.Equal(secrets.VapidKey, Kek.Open(Convert.FromBase64String(kek), stored.Sealed!).VapidKey);
    }

    [Fact]
    public void Without_a_configured_kek_one_is_made_in_the_data_directory_for_the_owner_only()
    {
        var dir = Path.Combine(Path.GetTempPath(), "naisho-kek-" + Guid.NewGuid().ToString("N"));
        try
        {
            var options = new NaishoOptions { DataPath = dir };
            var first = Kek.Load(options, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance);
            Assert.Equal(32, first.Length);
            Assert.Equal(first, Kek.Load(options, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance));
            if (!OperatingSystem.IsWindows())
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(dir, "kek")));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    private static NaishoFactory SharingDatabases(NaishoFactory original, string kek)
    {
        var other = new NaishoFactory();
        other.Settings["Naisho:Mongo:Database"] = original.DatabaseName;
        other.Settings["Naisho:Mongo:KeysDatabase"] = original.KeysDatabaseName;
        other.Settings["Naisho:Keys:Kek"] = kek;
        return other;
    }
}
