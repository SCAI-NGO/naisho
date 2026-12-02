// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using MongoDB.Driver;
using Naisho.Server.Api;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>KeyPackage pools (spec §6.1) and SSK wraps (spec §9).</summary>
public sealed class PoolAndSskTests(NaishoFactory factory) : IClassFixture<NaishoFactory>
{
    private readonly TestApi api = new(factory);

    /// <summary>Uploads <paramref name="entries"/>: all but the last as consumable entries, the last as the
    /// last-resort one.</summary>
    private static Task<HttpResponseMessage> UploadAsync(HttpClient client, string poolId, string deviceId, params byte[][] entries) =>
        client.PostAsync($"/api/v1/pools/{poolId}/keypackages", TestApi.Body(new
        {
            deviceId,
            entries = entries[..^1].Select(TestApi.B64).ToArray(),
            lastResort = TestApi.B64(entries[^1]),
        }));

    /// <summary>A user with two active devices (the second linked through the normal flow).</summary>
    private async Task<(TestAccount User, string SecondDevice, string SecondSession)> UserWithTwoDevicesAsync()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (login, _) = await api.LoginAsync(user.LoginName, user.Password, newDeviceKey: TestApi.NewDeviceKey());
        var pending = await TestApi.Json(login);
        var session = (string)pending["session"]!;
        var deviceId = (string)pending["pendingDeviceId"]!;
        using (var newcomer = api.Client(session))
            await newcomer.PutAsync("/api/v1/devices/self/wrap", TestApi.Body(new { wrappedMk = TestApi.B64(TestApi.Random(112)) }));
        using (var existing = await api.ReauthClientAsync(user))
            Assert.Equal(HttpStatusCode.NoContent, (await existing.PostAsync($"/api/v1/devices/{deviceId}/approve", null)).StatusCode);
        return (user, deviceId, session);
    }

    [Fact]
    public async Task A_claim_gets_one_package_per_active_device_and_keeps_the_last_resort()
    {
        var (user, second, secondSession) = await UserWithTwoDevicesAsync();
        var poolId = TestApi.B64(TestApi.Random(32));
        using var a = api.Client(user.Session);
        using var b = api.Client(secondSession);
        Assert.Equal(HttpStatusCode.NoContent, (await a.PutAsync($"/api/v1/pools/{poolId}", null)).StatusCode);
        byte[] a1 = [1, 1], aLast = [1, 9], bLast = [2, 9];
        Assert.Equal(HttpStatusCode.NoContent, (await UploadAsync(a, poolId, user.DeviceId, a1, aLast)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await UploadAsync(b, poolId, second, bLast)).StatusCode);

        var (admin, _) = await api.AdminAndUserAsync();
        using var claimer = api.Client(admin.Session);
        async Task<Dictionary<string, string>> ClaimAsync()
        {
            var claimed = (await TestApi.Json(await claimer.PostAsync($"/api/v1/pools/{poolId}/claim", null))).AsArray();
            return claimed.ToDictionary(c => (string)c!["deviceId"]!, c => (string)c!["entry"]!);
        }
        var first = await ClaimAsync();
        Assert.Equal(TestApi.B64(a1), first[user.DeviceId]);
        Assert.Equal(TestApi.B64(bLast), first[second]);
        var again = await ClaimAsync();
        Assert.Equal(TestApi.B64(aLast), again[user.DeviceId]);
        Assert.Equal(TestApi.B64(bLast), again[second]);
        Assert.Equal(TestApi.B64(aLast), (await ClaimAsync())[user.DeviceId]);
    }

    [Fact]
    public async Task Only_the_owner_fills_a_pool()
    {
        var (admin, user) = await api.AdminAndUserAsync();
        var poolId = TestApi.B64(TestApi.Random(32));
        using var owner = api.Client(user.Session);
        using var other = api.Client(admin.Session);
        Assert.Equal(HttpStatusCode.NoContent, (await owner.PutAsync($"/api/v1/pools/{poolId}", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await owner.PutAsync($"/api/v1/pools/{poolId}", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await other.PutAsync($"/api/v1/pools/{poolId}", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await UploadAsync(other, poolId, admin.DeviceId, [1])).StatusCode);
        // The owner may only name its own active devices.
        Assert.Equal(HttpStatusCode.BadRequest, (await UploadAsync(owner, poolId, admin.DeviceId, [1])).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await other.PostAsync($"/api/v1/pools/{TestApi.B64(TestApi.Random(32))}/claim", null)).StatusCode);
    }

    /// <summary>Audit M7: a pool stores opaque entries only (no welcome route or other plaintext of the device), and
    /// an account owns one pool.</summary>
    [Fact]
    public async Task A_pool_holds_opaque_entries_and_an_account_owns_one()
    {
        var (admin, user) = await api.AdminAndUserAsync();
        var poolId = TestApi.B64(TestApi.Random(32));
        using var owner = api.Client(user.Session);
        Assert.Equal(HttpStatusCode.NoContent, (await owner.PutAsync($"/api/v1/pools/{poolId}", null)).StatusCode);
        var second = await owner.PutAsync($"/api/v1/pools/{TestApi.B64(TestApi.Random(32))}", null);
        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
        Assert.Equal("pool-full", (string)(await TestApi.Json(second))["error"]!);

        var entry = TestApi.Random(PoolEndpoints.MaxEntry);
        Assert.Equal(HttpStatusCode.NoContent, (await UploadAsync(owner, poolId, user.DeviceId, entry, [9])).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await UploadAsync(owner, poolId, user.DeviceId, TestApi.Random(PoolEndpoints.MaxEntry + 1), [9])).StatusCode);
        var stored = await factory.Db.Main.GetCollection<MongoDB.Bson.BsonDocument>("keyPackages")
            .Find(MongoDB.Driver.FilterDefinition<MongoDB.Bson.BsonDocument>.Empty).ToListAsync();
        Assert.All(stored, d => Assert.Equal(["_id", "poolId", "deviceId", "data", "lastResort", "createdAt"], d.Names.ToArray()));
        using var claimer = api.Client(admin.Session);
        var claimed = (await TestApi.Json(await claimer.PostAsync($"/api/v1/pools/{poolId}/claim", null))).AsArray();
        var only = Assert.Single(claimed)!;
        Assert.Equal(["deviceId", "entry"], only.AsObject().Select(p => p.Key).ToArray());
        Assert.Equal(TestApi.B64(entry), (string)only["entry"]!);
    }

    /// <summary>Audit L3: concurrent uploads cannot together pass the per-device limit.</summary>
    [Fact]
    public async Task Concurrent_uploads_keep_the_per_device_limit()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var poolId = TestApi.B64(TestApi.Random(32));
        using var owner = api.Client(user.Session);
        Assert.Equal(HttpStatusCode.NoContent, (await owner.PutAsync($"/api/v1/pools/{poolId}", null)).StatusCode);
        var batch = Enumerable.Range(0, 41).Select(_ => TestApi.Random(64)).ToArray();
        var results = await Task.WhenAll(Enumerable.Range(0, 4).Select(async _ =>
        {
            using var c = api.Client(user.Session);
            return (await UploadAsync(c, poolId, user.DeviceId, batch)).StatusCode;
        }));
        Assert.Equal(2, results.Count(s => s == HttpStatusCode.NoContent));
        var id = Server.B64.Exact(poolId, 32)!;
        Assert.Equal(80, await factory.Db.KeyPackages.CountDocumentsAsync(k => k.PoolId == id && !k.LastResort));
    }

    [Fact]
    public async Task Claims_are_rate_limited_per_session()
    {
        var (admin, user) = await api.AdminAndUserAsync();
        var poolId = TestApi.B64(TestApi.Random(32));
        using var owner = api.Client(user.Session);
        await owner.PutAsync($"/api/v1/pools/{poolId}", null);
        await UploadAsync(owner, poolId, user.DeviceId, [1]);
        var (login, _) = await api.LoginAsync(admin.LoginName, admin.Password, admin.DeviceId, admin.DeviceKey);
        using var claimer = api.Client((string)(await TestApi.Json(login))["session"]!);
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 31; i++) statuses.Add((await claimer.PostAsync($"/api/v1/pools/{poolId}/claim", null)).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, statuses[^1]);
    }

    [Fact]
    public async Task An_ssk_wrap_is_written_and_deleted_by_its_owner_only()
    {
        var (admin, user) = await api.AdminAndUserAsync();
        var wrapId = TestApi.B64(TestApi.Random(32));
        var wrap = TestApi.B64(TestApi.Random(72));
        using var owner = api.Client(user.Session);
        using var other = api.Client(admin.Session);
        Assert.Equal(HttpStatusCode.NotFound, (await other.GetAsync($"/api/v1/ssk/{wrapId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await owner.PutAsync($"/api/v1/ssk/{wrapId}", TestApi.Body(new { wrap }))).StatusCode);
        Assert.Equal(wrap, (string)(await TestApi.Json(await other.GetAsync($"/api/v1/ssk/{wrapId}")))["wrap"]!);
        Assert.Equal(HttpStatusCode.Forbidden, (await other.PutAsync($"/api/v1/ssk/{wrapId}", TestApi.Body(new { wrap = TestApi.B64([1]) }))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await other.DeleteAsync($"/api/v1/ssk/{wrapId}")).StatusCode);
        Assert.Equal(wrap, (string)(await TestApi.Json(await other.GetAsync($"/api/v1/ssk/{wrapId}")))["wrap"]!);
        var replaced = TestApi.B64(TestApi.Random(72));
        Assert.Equal(HttpStatusCode.NoContent, (await owner.PutAsync($"/api/v1/ssk/{wrapId}", TestApi.Body(new { wrap = replaced }))).StatusCode);
        Assert.Equal(replaced, (string)(await TestApi.Json(await other.GetAsync($"/api/v1/ssk/{wrapId}")))["wrap"]!);
        Assert.Equal(HttpStatusCode.NoContent, (await owner.DeleteAsync($"/api/v1/ssk/{wrapId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await other.GetAsync($"/api/v1/ssk/{wrapId}")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await owner.PutAsync($"/api/v1/ssk/{wrapId}", TestApi.Body(new { wrap = TestApi.B64(TestApi.Random(257)) }))).StatusCode);
    }
}
