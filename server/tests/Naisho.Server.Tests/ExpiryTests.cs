// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using MessagePack;
using MongoDB.Bson;
using MongoDB.Driver;
using Naisho.Server.Data;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>Per-message expiry <c>x</c> and retention (additions spec C, spec §12).</summary>
public sealed class ExpiryTests(NaishoFactory factory) : IClassFixture<NaishoFactory>
{
    private readonly TestApi api = new(factory);

    private async Task<MessageDoc> StoredAsync(byte[] route, long seq) =>
        await factory.Db.Messages.Find(m => m.Route == route && m.Seq == seq).SingleAsync();

    [Fact]
    public async Task X_on_an_http_post_sets_expire_at_capped_by_the_retention()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var route = TestApi.Random(32);

        async Task<HttpResponseMessage> PostAsync(object? x) => await client.PostAsync($"/api/v1/routes/{TestApi.B64(route)}",
            x is null ? TestApi.Body(new { k = "app", b = TestApi.B64([1]) }) : TestApi.Body(new { k = "app", b = TestApi.B64([1]), x }));

        async Task<MessageDoc> PostedAsync(object? x)
        {
            var response = await PostAsync(x);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await StoredAsync(route, (long)(await TestApi.Json(response))["s"]!);
        }

        var fiveMinutes = await PostedAsync(300);
        Assert.Equal(TimeSpan.FromMinutes(5), fiveMinutes.ExpireAt - fiveMinutes.CreatedAt);
        var minute = await PostedAsync(60);
        Assert.Equal(TimeSpan.FromMinutes(1), minute.ExpireAt - minute.CreatedAt);
        var tooLong = await PostedAsync(long.MaxValue);
        Assert.Equal(TimeSpan.FromDays(30), tooLong.ExpireAt - tooLong.CreatedAt);
        var none = await PostedAsync(null);
        Assert.Equal(TimeSpan.FromDays(30), none.ExpireAt - none.CreatedAt);

        foreach (var bad in new object[] { 59, 0, -60, 60.5, "300", true })
        {
            var response = await PostAsync(bad);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }
    }

    [Fact]
    public async Task X_on_a_pub_frame_sets_expire_at_and_a_short_one_is_refused()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var route = TestApi.Random(32);
        await using var ws = await WsClient.AuthenticatedAsync(factory, user.Session);

        Task PubAsync(int id, long? x = null, bool stringX = false) => ws.SendAsync((ref MessagePackWriter w) =>
        {
            w.WriteMapHeader(x is null && !stringX ? 5 : 6);
            w.Write("t"); w.Write("pub");
            w.Write("id"); w.Write(id);
            w.Write("r"); w.Write(route);
            w.Write("k"); w.Write("app");
            w.Write("b"); w.Write(new byte[] { 1 });
            if (stringX) { w.Write("x"); w.Write("3600"); }
            else if (x is { } value) { w.Write("x"); w.Write(value); }
        });

        await PubAsync(1, x: 3600);
        var ack = await ws.ReceiveAsync();
        Assert.Equal("ack", ack["t"]);
        var stored = await StoredAsync(route, Convert.ToInt64(ack["s"]));
        Assert.Equal(TimeSpan.FromHours(1), stored.ExpireAt - stored.CreatedAt);

        await PubAsync(2, x: 30);
        var nack = await ws.ReceiveAsync();
        Assert.Equal("nack", nack["t"]);
        Assert.Equal("bad-request", nack["e"]);

        await PubAsync(3, stringX: true);
        Assert.Equal("bad-request", (await ws.ReceiveAsync())["e"]);

        await PubAsync(4);
        var plain = await ws.ReceiveAsync();
        var plainDoc = await StoredAsync(route, Convert.ToInt64(plain["s"]));
        Assert.Equal(TimeSpan.FromDays(30), plainDoc.ExpireAt - plainDoc.CreatedAt);
    }

    [Fact]
    public async Task An_expired_message_is_not_served_before_the_ttl_monitor_removes_it()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var route = TestApi.Random(32);
        var response = await client.PostAsync($"/api/v1/routes/{TestApi.B64(route)}", TestApi.Body(new { k = "app", b = TestApi.B64([7]), x = 60 }));
        var seq = (long)(await TestApi.Json(response))["s"]!;
        Assert.Single((await TestApi.Json(await client.GetAsync($"/api/v1/routes/{TestApi.B64(route)}"))).AsArray());
        await factory.Db.Messages.UpdateOneAsync(m => m.Route == route && m.Seq == seq, Builders<MessageDoc>.Update.Set(m => m.ExpireAt, DateTime.UtcNow.AddSeconds(-1)));
        Assert.Empty((await TestApi.Json(await client.GetAsync($"/api/v1/routes/{TestApi.B64(route)}"))).AsArray());
    }

    /// <summary>Lowering the retention moves every expiry beyond the new limit back to it (older content goes at
    /// once); shorter expiries stay; raising it changes nothing stored. Records of earlier versions without an
    /// expiry get one.</summary>
    [Fact]
    public async Task Lowering_the_retention_clamps_expire_at_and_purges_older_messages()
    {
        await using var fresh = new NaishoFactory();
        await fresh.InitializeAsync();
        var api = new TestApi(fresh);
        var admin = await api.RegisterAdminAsync();
        using var client = api.Client(admin.Session);
        var route = TestApi.Random(32);

        async Task<long> PostAsync(long? x)
        {
            var body = x is null ? TestApi.Body(new { k = "app", b = TestApi.B64([1]) }) : TestApi.Body(new { k = "app", b = TestApi.B64([1]), x });
            return (long)(await TestApi.Json(await client.PostAsync($"/api/v1/routes/{TestApi.B64(route)}", body)))["s"]!;
        }
        async Task<MessageDoc?> FindAsync(long seq) => await fresh.Db.Messages.Find(m => m.Route == route && m.Seq == seq).FirstOrDefaultAsync();

        var old = await PostAsync(null);
        var recent = await PostAsync(null);
        var shortLived = await PostAsync(3600);
        var legacy = await PostAsync(null);
        var tenDaysAgo = DateTime.UtcNow.AddDays(-10);
        await fresh.Db.Messages.UpdateOneAsync(m => m.Route == route && m.Seq == old,
            Builders<MessageDoc>.Update.Set(m => m.CreatedAt, tenDaysAgo).Set(m => m.ExpireAt, tenDaysAgo.AddDays(30)));
        // A record from before expireAt existed.
        await fresh.Db.Main.GetCollection<BsonDocument>("messages").UpdateOneAsync(
            new BsonDocument { { "route", new BsonBinaryData(route) }, { "seq", legacy } }, new BsonDocument("$unset", new BsonDocument("expireAt", "")));

        async Task PutRetentionAsync(int days) => Assert.Equal(HttpStatusCode.OK, (await client.PutAsync("/api/v1/admin/settings", TestApi.Body(new
        {
            messageRetentionDays = days, attachmentRetentionDays = 30, defaultQuotaBytes = 1L << 30, instanceCapBytes = 50L << 30,
            maxFileBytes = 100L << 20, maxAccounts = 500, maxGroupMembers = 64,
        }))).StatusCode);

        await PutRetentionAsync(7);
        var oldDoc = (await FindAsync(old))!;
        Assert.Equal(oldDoc.CreatedAt.AddDays(7), oldDoc.ExpireAt);
        Assert.True(oldDoc.ExpireAt < DateTime.UtcNow);
        var recentDoc = (await FindAsync(recent))!;
        Assert.Equal(recentDoc.CreatedAt.AddDays(7), recentDoc.ExpireAt);
        var shortDoc = (await FindAsync(shortLived))!;
        Assert.Equal(shortDoc.CreatedAt.AddHours(1), shortDoc.ExpireAt);
        var legacyDoc = (await FindAsync(legacy))!;
        Assert.Equal(legacyDoc.CreatedAt.AddDays(7), legacyDoc.ExpireAt);
        // Older content is gone for clients at once (and for the database at the TTL monitor's next pass).
        var page = (await TestApi.Json(await client.GetAsync($"/api/v1/routes/{TestApi.B64(route)}"))).AsArray();
        Assert.Equal([recent, shortLived, legacy], page.Select(m => (long)m!["s"]!).ToArray());

        await PutRetentionAsync(30);
        Assert.Equal(recentDoc.ExpireAt, (await FindAsync(recent))!.ExpireAt);
        var after = await PostAsync(null);
        var afterDoc = (await FindAsync(after))!;
        Assert.Equal(afterDoc.CreatedAt.AddDays(30), afterDoc.ExpireAt);
    }
}
