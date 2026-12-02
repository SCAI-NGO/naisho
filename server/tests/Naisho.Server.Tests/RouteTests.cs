// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using System.Net.WebSockets;
using MessagePack;
using MongoDB.Bson;
using MongoDB.Driver;
using Naisho.Server.Push;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>Routes, the WebSocket and push (spec §5).</summary>
public sealed class RouteTests(NaishoFactory factory) : IClassFixture<NaishoFactory>
{
    private readonly TestApi api = new(factory);

    private async Task<TestAccount> UserAsync() => (await api.AdminAndUserAsync()).User;

    private static async Task<HttpResponseMessage> PostAsync(HttpClient client, byte[] route, string kind, byte[] body) =>
        await client.PostAsync($"/api/v1/routes/{TestApi.B64(route)}", TestApi.Body(new { k = kind, b = TestApi.B64(body) }));

    [Fact]
    public async Task Messages_come_back_after_a_cursor()
    {
        var user = await UserAsync();
        using var client = api.Client(user.Session);
        var route = TestApi.Random(32);
        var seqs = new List<long>();
        for (var i = 1; i <= 5; i++)
        {
            var posted = await TestApi.Json(await PostAsync(client, route, "app", [(byte)i]));
            seqs.Add((long)posted["s"]!);
        }
        Assert.Equal(Enumerable.Range(0, 5).Select(i => seqs[0] + i), seqs);
        var after2 = (await TestApi.Json(await client.GetAsync($"/api/v1/routes/{TestApi.B64(route)}?after={seqs[1]}"))).AsArray();
        Assert.Equal(seqs[2..], after2.Select(m => (long)m!["s"]!).ToArray());
        Assert.Equal(TestApi.B64([3]), (string)after2[0]!["b"]!);
        Assert.Equal("app", (string)after2[0]!["k"]!);
        Assert.True((long)after2[0]!["at"]! > 0);
    }

    [Fact]
    public async Task A_route_takes_one_commit_and_then_closes()
    {
        var user = await UserAsync();
        using var client = api.Client(user.Session);
        var route = TestApi.Random(32);
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, route, "app", [1])).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, route, "commit", [2])).StatusCode);
        var second = await PostAsync(client, route, "commit", [3]);
        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
        Assert.Equal("epoch-closed", (string)(await TestApi.Json(second))["error"]!);
        var late = await PostAsync(client, route, "app", [4]);
        Assert.Equal(HttpStatusCode.Conflict, late.StatusCode);
        // Neither was stored.
        var stored = (await TestApi.Json(await client.GetAsync($"/api/v1/routes/{TestApi.B64(route)}"))).AsArray();
        Assert.Equal(["app", "commit"], stored.Select(m => (string)m!["k"]!).ToArray());
    }

    [Fact]
    public async Task Concurrent_commits_leave_exactly_one()
    {
        var user = await UserAsync();
        var route = TestApi.Random(32);
        var tasks = Enumerable.Range(0, 8).Select(async i =>
        {
            using var client = api.Client(user.Session);
            return (await PostAsync(client, route, "commit", [(byte)i])).StatusCode;
        });
        var results = await Task.WhenAll(tasks);
        Assert.Single(results, s => s == HttpStatusCode.OK);
        Assert.All(results.Where(s => s != HttpStatusCode.OK), s => Assert.Equal(HttpStatusCode.Conflict, s));
    }

    /// <summary>Audit M2: welcome and signal are a namespace of their own. Someone who knows a group route cannot
    /// freeze it with a signal, and nobody can close an inbox with a commit.</summary>
    [Fact]
    public async Task Welcome_and_signal_neither_block_a_commit_nor_are_closed_by_one()
    {
        var user = await UserAsync();
        using var client = api.Client(user.Session);
        var group = TestApi.Random(32);
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, group, "app", [1])).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, group, "signal", [2])).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, group, "commit", [3])).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await PostAsync(client, group, "app", [4])).StatusCode);

        var inbox = TestApi.Random(32);
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, inbox, "welcome", [1])).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, inbox, "commit", [2])).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, inbox, "welcome", [3])).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, inbox, "signal", [4])).StatusCode);
        var stored = (await TestApi.Json(await client.GetAsync($"/api/v1/routes/{TestApi.B64(inbox)}"))).AsArray();
        Assert.Equal(["welcome", "commit", "welcome", "signal"], stored.Select(m => (string)m!["k"]!).ToArray());
    }

    /// <summary>Audit L4: a head removed by its TTL comes back with numbers above every earlier one, so a client's
    /// cursor never skips a new message.</summary>
    [Fact]
    public async Task A_head_that_expired_never_reuses_sequence_numbers()
    {
        var user = await UserAsync();
        using var client = api.Client(user.Session);
        var route = TestApi.Random(32);
        var first = (long)(await TestApi.Json(await PostAsync(client, route, "app", [1])))["s"]!;
        Assert.True(first > 1_000_000_000_000_000L);
        await factory.Db.RouteHeads.DeleteOneAsync(h => h.Id == route);
        await Task.Delay(5);
        var second = (long)(await TestApi.Json(await PostAsync(client, route, "app", [2])))["s"]!;
        Assert.True(second > first);
        var after = (await TestApi.Json(await client.GetAsync($"/api/v1/routes/{TestApi.B64(route)}?after={first}"))).AsArray();
        Assert.Single(after);
    }

    /// <summary>Audit M5: an account posts a bounded number of message bytes per day, over all its sessions.</summary>
    [Fact]
    public async Task Message_bytes_per_account_and_day_are_capped()
    {
        await using var limited = new NaishoFactory();
        limited.Settings["Naisho:Limits:MessageBytesPerDay"] = (1 << 20).ToString();
        await limited.InitializeAsync();
        var lapi = new TestApi(limited);
        var (_, user) = await lapi.AdminAndUserAsync();
        using var client = lapi.Client(user.Session);
        var route = TestApi.Random(32);
        for (var i = 0; i < 4; i++) Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, route, "app", TestApi.Random(256 * 1024))).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await PostAsync(client, route, "app", [1])).StatusCode);
        // The socket counts against the same allowance.
        await using var ws = await WsClient.AuthenticatedAsync(limited, user.Session);
        await ws.PublishAsync(1, route, "app", [1]);
        Assert.Equal("rate-limited", (await ws.ReceiveAsync())["e"]);
    }

    /// <summary>Audit M5: one page of a route carries at most 8 MiB of bodies, and never none.</summary>
    [Fact]
    public async Task A_page_is_bounded_by_bytes()
    {
        var user = await UserAsync();
        using var client = api.Client(user.Session);
        var route = TestApi.Random(32);
        var body = TestApi.Random(256 * 1024);
        for (var i = 0; i < 40; i++) Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, route, "app", body)).StatusCode);
        var page = (await TestApi.Json(await client.GetAsync($"/api/v1/routes/{TestApi.B64(route)}"))).AsArray();
        Assert.Equal(32, page.Count);
        var last = (long)page[^1]!["s"]!;
        var rest = (await TestApi.Json(await client.GetAsync($"/api/v1/routes/{TestApi.B64(route)}?after={last}"))).AsArray();
        Assert.Equal(8, rest.Count);
    }

    [Fact]
    public async Task Bodies_are_bounded_and_kinds_checked()
    {
        var user = await UserAsync();
        using var client = api.Client(user.Session);
        var route = TestApi.Random(32);
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, route, "app", TestApi.Random(256 * 1024))).StatusCode);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await PostAsync(client, route, "app", TestApi.Random(256 * 1024 + 1))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(client, route, "text", [1])).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(client, TestApi.Random(16), "app", [1])).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(client, route, "app", [])).StatusCode);
    }

    [Fact]
    public async Task Routes_need_a_session()
    {
        using var client = api.Client();
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync($"/api/v1/routes/{TestApi.B64(TestApi.Random(32))}")).StatusCode);
        using var bogus = api.Client(TestApi.B64(TestApi.Random(32)));
        Assert.Equal(HttpStatusCode.Unauthorized, (await bogus.GetAsync($"/api/v1/routes/{TestApi.B64(TestApi.Random(32))}")).StatusCode);
    }

    [Fact]
    public async Task The_socket_closes_unless_the_first_frame_authenticates()
    {
        await using (var ws = await WsClient.ConnectAsync(factory))
        {
            await ws.SendAsync((ref MessagePackWriter w) => { w.WriteMapHeader(1); w.Write("t"); w.Write("ping"); });
            Assert.True(await ws.ClosedAsync());
        }
        await using (var ws = await WsClient.ConnectAsync(factory))
        {
            await ws.SendAsync((ref MessagePackWriter w) => { w.WriteMapHeader(2); w.Write("t"); w.Write("auth"); w.Write("session"); w.Write(TestApi.B64(TestApi.Random(32))); });
            Assert.True(await ws.ClosedAsync());
        }
        await using (var ws = await WsClient.ConnectAsync(factory))
        {
            await ws.SendRawAsync("{\"t\":\"auth\"}"u8.ToArray(), WebSocketMessageType.Text);
            Assert.True(await ws.ClosedAsync());
        }
    }

    [Fact]
    public async Task A_page_from_another_origin_cannot_open_the_socket()
    {
        await Assert.ThrowsAnyAsync<Exception>(() => WsClient.ConnectAsync(factory, origin: "https://evil.example"));
        await using var ok = await WsClient.ConnectAsync(factory, origin: "capacitor://localhost");
    }

    [Fact]
    public async Task The_ok_frame_carries_the_retention()
    {
        var user = await UserAsync();
        await using var ws = await WsClient.ConnectAsync(factory);
        await ws.SendAsync((ref MessagePackWriter w) => { w.WriteMapHeader(2); w.Write("t"); w.Write("auth"); w.Write("session"); w.Write(user.Session); });
        var ok = await ws.ReceiveAsync();
        Assert.Equal("ok", ok["t"]);
        var retention = (Dictionary<string, object?>)ok["retention"]!;
        Assert.Equal(30L, retention["messagesDays"]);
        Assert.Equal(30L, retention["attachmentsDays"]);
        await ws.SendAsync((ref MessagePackWriter w) => { w.WriteMapHeader(1); w.Write("t"); w.Write("ping"); });
        Assert.Equal("pong", (await ws.ReceiveAsync())["t"]);
    }

    [Fact]
    public async Task Two_sockets_get_the_backlog_then_live_messages()
    {
        var user = await UserAsync();
        using var client = api.Client(user.Session);
        var route = TestApi.Random(32);
        var s1 = (long)(await TestApi.Json(await PostAsync(client, route, "app", [1])))["s"]!;
        await PostAsync(client, route, "app", [2]);

        await using var a = await WsClient.AuthenticatedAsync(factory, user.Session);
        await using var b = await WsClient.AuthenticatedAsync(factory, user.Session);
        await a.SubscribeAsync(route, after: 0);
        await b.SubscribeAsync(route, after: s1);
        Assert.Equal(s1, (await a.ReceiveAsync())["s"]);
        Assert.Equal(s1 + 1, (await a.ReceiveAsync())["s"]);
        Assert.Equal(s1 + 1, (await b.ReceiveAsync())["s"]);

        // Live: published over the socket by a, received by both; a gets its ack.
        await a.PublishAsync(7, route, "app", [3, 3, 3]);
        var gotA = new List<Dictionary<string, object?>> { await a.ReceiveAsync(), await a.ReceiveAsync() };
        var ack = gotA.Single(f => (string)f["t"]! == "ack");
        Assert.Equal(7L, ack["id"]);
        Assert.Equal(s1 + 2, ack["s"]);
        var msgA = gotA.Single(f => (string)f["t"]! == "msg");
        var msgB = await b.ReceiveAsync();
        foreach (var m in new[] { msgA, msgB })
        {
            Assert.Equal("msg", m["t"]);
            Assert.Equal(route, (byte[])m["r"]!);
            Assert.Equal(s1 + 2, m["s"]);
            Assert.Equal("app", m["k"]);
            Assert.Equal(new byte[] { 3, 3, 3 }, (byte[])m["b"]!);
        }

        // An HTTP post reaches the sockets as well.
        await PostAsync(client, route, "commit", [4]);
        Assert.Equal(s1 + 3, (await a.ReceiveAsync())["s"]);
        Assert.Equal(s1 + 3, (await b.ReceiveAsync())["s"]);
        // After the commit the socket answers epoch-closed.
        await b.PublishAsync(8, route, "app", [5]);
        var nack = await b.ReceiveAsync();
        Assert.Equal("nack", nack["t"]);
        Assert.Equal("epoch-closed", nack["e"]);
        Assert.Equal(8L, nack["id"]);
    }

    [Fact]
    public async Task Concurrent_posts_all_reach_a_subscriber_in_order()
    {
        // Sequence numbers are allocated before the insert: without ordering, a later message could be delivered
        // first and the subscriber's cursor would skip the earlier one for good.
        var user = await UserAsync();
        var route = TestApi.Random(32);
        await using var socket = await WsClient.AuthenticatedAsync(factory, user.Session);
        await socket.SubscribeAsync(route, after: 0);
        const int count = 40;
        var posts = Enumerable.Range(0, count).Select(async i =>
        {
            using var client = api.Client(user.Session);
            return (await PostAsync(client, route, "signal", [(byte)i])).StatusCode;
        });
        Assert.All(await Task.WhenAll(posts), s => Assert.Equal(HttpStatusCode.OK, s));
        var seqs = new List<long>();
        for (var i = 0; i < count; i++) seqs.Add((long)(await socket.ReceiveAsync())["s"]!);
        Assert.Equal(Enumerable.Range(0, count).Select(i => seqs[0] + i), seqs);
    }

    [Fact]
    public async Task Unsubscribed_routes_go_quiet()
    {
        var user = await UserAsync();
        using var client = api.Client(user.Session);
        var route = TestApi.Random(32);
        await using var ws = await WsClient.AuthenticatedAsync(factory, user.Session);
        await ws.SubscribeAsync(route);
        await ws.SendAsync((ref MessagePackWriter w) =>
        {
            w.WriteMapHeader(2); w.Write("t"); w.Write("unsub"); w.Write("routes"); w.WriteArrayHeader(1); w.Write(route);
        });
        await ws.SendAsync((ref MessagePackWriter w) => { w.WriteMapHeader(1); w.Write("t"); w.Write("ping"); });
        Assert.Equal("pong", (await ws.ReceiveAsync())["t"]);
        await PostAsync(client, route, "app", [1]);
        await ws.SendAsync((ref MessagePackWriter w) => { w.WriteMapHeader(1); w.Write("t"); w.Write("ping"); });
        Assert.Equal("pong", (await ws.ReceiveAsync())["t"]);
    }

    [Fact]
    public async Task Malformed_frames_get_a_nack_not_a_crash()
    {
        var user = await UserAsync();
        await using var ws = await WsClient.AuthenticatedAsync(factory, user.Session);
        await ws.SendRawAsync([0xc1]);
        Assert.Equal("bad-request", (await ws.ReceiveAsync())["e"]);
        await ws.SendAsync((ref MessagePackWriter w) => { w.WriteMapHeader(2); w.Write("t"); w.Write("ping"); w.Write("extra"); w.Write(1); });
        Assert.Equal("bad-request", (await ws.ReceiveAsync())["e"]);
        await ws.SendAsync((ref MessagePackWriter w) =>
        {
            w.WriteMapHeader(5); w.Write("t"); w.Write("pub"); w.Write("id"); w.Write(1); w.Write("r"); w.Write(new byte[5]); w.Write("k"); w.Write("app"); w.Write("b"); w.Write(new byte[1]);
        });
        Assert.Equal("bad-request", (await ws.ReceiveAsync())["e"]);
        await ws.PublishAsync(2, TestApi.Random(32), "app", TestApi.Random(256 * 1024 + 1));
        Assert.Equal("too-large", (await ws.ReceiveAsync())["e"]);
        await ws.SendAsync((ref MessagePackWriter w) => { w.WriteMapHeader(1); w.Write("t"); w.Write("ping"); });
        Assert.Equal("pong", (await ws.ReceiveAsync())["t"]);
    }

    [Fact]
    public async Task Deleting_an_ssk_wrap_tells_its_watchers()
    {
        var (admin, user) = await api.AdminAndUserAsync();
        var wrapId = TestApi.Random(32);
        using var owner = api.Client(user.Session);
        Assert.Equal(HttpStatusCode.NoContent, (await owner.PutAsync($"/api/v1/ssk/{TestApi.B64(wrapId)}", TestApi.Body(new { wrap = TestApi.B64(TestApi.Random(72)) }))).StatusCode);
        await using var watcher = await WsClient.AuthenticatedAsync(factory, admin.Session);
        await watcher.WatchAsync(wrapId);
        await watcher.SendAsync((ref MessagePackWriter w) => { w.WriteMapHeader(1); w.Write("t"); w.Write("ping"); });
        Assert.Equal("pong", (await watcher.ReceiveAsync())["t"]);
        Assert.Equal(HttpStatusCode.NoContent, (await owner.DeleteAsync($"/api/v1/ssk/{TestApi.B64(wrapId)}")).StatusCode);
        var revoked = await watcher.ReceiveAsync();
        Assert.Equal("revoked", revoked["t"]);
        Assert.Equal(wrapId, (byte[])revoked["w"]!);
    }

    [Fact]
    public async Task Push_wakes_a_device_at_most_once_a_minute_without_a_payload()
    {
        var user = await UserAsync();
        using var client = api.Client(user.Session);
        var route = TestApi.Random(32);
        var endpoint = "https://push.example.org/wake/" + Guid.NewGuid().ToString("N");
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync("/api/v1/devices/self/push",
            TestApi.Body(new { endpoint, routes = new[] { TestApi.B64(route) } }))).StatusCode);
        var push = factory.Get<PushService>();
        await push.WakeAsync(route);
        await push.WakeAsync(route);
        await push.WakeAsync(TestApi.Random(32));
        Assert.Single(factory.Push.Sent, u => u.ToString() == endpoint);
        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync("/api/v1/devices/self/push")).StatusCode);
        await push.WakeAsync(TestApi.Random(32));
    }

    /// <summary>Audit H3: a push registration links a device (and so an account) to its routes, so it must never be
    /// written to either database; it lives in the server's memory and goes with the device or the account.</summary>
    [Fact]
    public async Task Push_registrations_are_never_stored()
    {
        var user = await UserAsync();
        using var client = api.Client(user.Session);
        var route = TestApi.Random(32);
        var endpoint = "https://push.example.org/wake/" + Guid.NewGuid().ToString("N");
        var push = factory.Get<PushService>();
        var before = push.Count;
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync("/api/v1/devices/self/push",
            TestApi.Body(new { endpoint, routes = new[] { TestApi.B64(route) } }))).StatusCode);
        Assert.Equal(before + 1, push.Count);
        var endpointBytes = System.Text.Encoding.UTF8.GetBytes(endpoint);
        foreach (var (db, name) in await factory.Db.AllCollectionsAsync(CancellationToken.None))
        {
            foreach (var doc in await db.GetCollection<MongoDB.Bson.BsonDocument>(name).Find(FilterDefinition<MongoDB.Bson.BsonDocument>.Empty).ToListAsync())
            {
                var bytes = doc.ToBson();
                Assert.True(bytes.AsSpan().IndexOf(endpointBytes) < 0, $"endpoint stored in {name}");
                Assert.True(bytes.AsSpan().IndexOf(route) < 0, $"route stored in {name}");
            }
        }
        Assert.DoesNotContain("push", await (await factory.Db.Main.ListCollectionNamesAsync()).ToListAsync());

        // Jericho drops it with the account.
        using (var reauthed = await api.ReauthClientAsync(user))
            Assert.Equal(HttpStatusCode.OK, (await reauthed.PostAsync("/api/v1/account/jericho", null)).StatusCode);
        Assert.Equal(before, push.Count);
    }

    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("2606:4700::1111", true)]
    [InlineData("127.0.0.1", false)]
    [InlineData("10.0.0.1", false)]
    [InlineData("172.16.5.4", false)]
    [InlineData("192.168.1.1", false)]
    [InlineData("169.254.169.254", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("::1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fd00::1", false)]
    [InlineData("::ffff:127.0.0.1", false)]
    // Audit L8: IPv4 hidden in IPv6.
    [InlineData("::127.0.0.1", false)]
    [InlineData("::10.0.0.1", false)]
    [InlineData("64:ff9b::a00:1", false)]
    [InlineData("64:ff9b:1::a00:1", false)]
    [InlineData("2002:a00:1::1", false)]
    [InlineData("2001:0:4136:e378:8000:63bf:3fff:fdd2", false)]
    [InlineData("2001:db8::1", false)]
    [InlineData("100::1", false)]
    [InlineData("::", false)]
    [InlineData("192.0.2.1", false)]
    public void Push_targets_must_be_public(string address, bool expected) =>
        Assert.Equal(expected, PushService.IsPublic(IPAddress.Parse(address)));

    [Theory]
    [InlineData("https://push.example.org/wake/x", true)]
    [InlineData("https://push.example.org:443/wake/x", true)]
    [InlineData("https://push.example.org:8443/wake/x", false)]
    [InlineData("https://push.example.org:22/x", false)]
    [InlineData("http://push.example.org/x", false)]
    [InlineData("https://[::127.0.0.1]/x", false)]
    [InlineData("https://[2002:a00:1::1]/x", false)]
    public void Push_endpoints_are_https_on_port_443_to_public_hosts(string endpoint, bool valid) =>
        Assert.Equal(valid, PushService.ValidEndpoint(endpoint) is not null);
}
