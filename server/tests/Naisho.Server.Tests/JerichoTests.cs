// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using MongoDB.Bson;
using MongoDB.Driver;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>Spec §8: a duress login (or "Destroy my account now") leaves nothing that names the account.</summary>
public sealed class JerichoTests
{
    /// <summary>An account with a bit of everything the server stores for it: a second (pending) device with a
    /// wrap, a duress password, a pool with KeyPackages, an SSK wrap, a complete blob, a push registration, an
    /// open invite (the victim is the admin here, so it has invites) and a posted message.</summary>
    private static async Task<(TestAccount Victim, TestAccount Other, List<byte[]> Ids, byte[] WrapId, string BlobPath)> SeedAsync(NaishoFactory factory)
    {
        var api = new TestApi(factory);
        var victim = await api.RegisterAdminAsync();
        var other = await api.RegisterAsync(await api.InviteAsync(victim));
        await api.InviteAsync(victim);
        var ids = new List<byte[]> { Server.B64.Exact(victim.AccountId, 16)!, Server.B64.Exact(victim.DeviceId, 16)! };
        using var client = api.Client(victim.Session);

        Assert.Equal(HttpStatusCode.NoContent, (await api.SetPasswordAsync(victim, 1, "the duress words")).StatusCode);

        var (pendingLogin, _) = await api.LoginAsync(victim.LoginName, victim.Password, newDeviceKey: TestApi.NewDeviceKey());
        var pending = await TestApi.Json(pendingLogin);
        ids.Add(Server.B64.Exact((string)pending["pendingDeviceId"]!, 16)!);
        using (var pendingClient = api.Client((string)pending["session"]!))
            Assert.Equal(HttpStatusCode.NoContent, (await pendingClient.PutAsync("/api/v1/devices/self/wrap",
                TestApi.Body(new { wrappedMk = TestApi.B64(TestApi.Random(112)) }))).StatusCode);

        var poolId = TestApi.Random(32);
        ids.Add(poolId);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync($"/api/v1/pools/{TestApi.B64(poolId)}", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync($"/api/v1/pools/{TestApi.B64(poolId)}/keypackages", TestApi.Body(new
        {
            deviceId = victim.DeviceId,
            welcomeRoute = TestApi.B64(TestApi.Random(32)),
            keyPackages = new[] { TestApi.B64(TestApi.Random(300)), TestApi.B64(TestApi.Random(300)) },
        }))).StatusCode);

        var wrapId = TestApi.Random(32);
        ids.Add(wrapId);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync($"/api/v1/ssk/{TestApi.B64(wrapId)}",
            TestApi.Body(new { wrap = TestApi.B64(TestApi.Random(72)) }))).StatusCode);

        var blob = await TestApi.Json(await client.PostAsync("/api/v1/blobs", TestApi.Body(new { size = 2048, chunkSize = 1024 })));
        var blobId = (string)blob["blobId"]!;
        ids.Add(Server.B64.Exact(blobId, 32)!);
        for (var i = 0; i < 2; i++)
            Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync($"/api/v1/blobs/{blobId}/chunks/{i}", new ByteArrayContent(TestApi.Random(1024)))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync($"/api/v1/blobs/{blobId}/complete", null)).StatusCode);
        var blobPath = factory.Get<Blobs.BlobStore>().PathOf(Server.B64.Exact(blobId, 32)!);
        Assert.True(File.Exists(blobPath));

        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync("/api/v1/devices/self/push",
            TestApi.Body(new { endpoint = "https://push.example.org/wake/abc", routes = new[] { TestApi.B64(TestApi.Random(32)) } }))).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync($"/api/v1/routes/{TestApi.B64(TestApi.Random(32))}",
            TestApi.Body(new { k = "signal", b = TestApi.B64(TestApi.Random(64)) }))).StatusCode);

        // An unfinished login of the victim's leaves state naming the account.
        await api.LoginStartAsync(victim.LoginName, "anything");
        return (victim, other, ids, wrapId, blobPath);
    }

    private static async Task AssertNothingNamesAsync(NaishoFactory factory, IEnumerable<byte[]> ids)
    {
        await factory.Get<Accounts.AccountWiper>().DrainAsync();
        var found = new List<string>();
        foreach (var (db, name) in await factory.Db.AllCollectionsAsync(CancellationToken.None))
        {
            foreach (var doc in await db.GetCollection<BsonDocument>(name).Find(FilterDefinition<BsonDocument>.Empty).ToListAsync())
            {
                var bytes = doc.ToBson();
                foreach (var id in ids)
                {
                    if (bytes.AsSpan().IndexOf(id) >= 0) found.Add($"{db.DatabaseNamespace.DatabaseName}.{name}");
                }
            }
        }
        Assert.Empty(found);
    }

    [Fact]
    public async Task A_duress_login_wipes_everything_that_names_the_account()
    {
        await using var factory = new NaishoFactory();
        await factory.InitializeAsync();
        var api = new TestApi(factory);
        var (victim, other, ids, wrapId, blobPath) = await SeedAsync(factory);

        // Someone who holds the victim's SSK wrap is watching it.
        await using var watcher = await WsClient.AuthenticatedAsync(factory, other.Session);
        await watcher.WatchAsync(wrapId);
        await using var victimSocket = await WsClient.AuthenticatedAsync(factory, victim.Session);

        var (response, slot) = await api.LoginAsync(victim.LoginName, "the duress words");
        Assert.Equal(1, slot);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("{\"jericho\":true}", await response.Content.ReadAsStringAsync());

        await AssertNothingNamesAsync(factory, ids);
        Assert.False(File.Exists(blobPath));
        var revoked = await watcher.ReceiveAsync();
        Assert.Equal("revoked", revoked["t"]);
        Assert.Equal(wrapId, (byte[])revoked["w"]!);
        Assert.True(await victimSocket.ClosedAsync());

        // Afterwards the account is like one that never existed, and the other account is untouched.
        var (again, _) = await api.LoginAsync(victim.LoginName, victim.Password, victim.DeviceId, victim.DeviceKey);
        Assert.Equal(HttpStatusCode.Unauthorized, again.StatusCode);
        using var otherClient = api.Client(other.Session);
        Assert.Equal(HttpStatusCode.OK, (await otherClient.GetAsync("/api/v1/account")).StatusCode);
        var (otherLogin, _) = await api.LoginAsync(other.LoginName, other.Password, other.DeviceId, other.DeviceKey);
        Assert.Equal(HttpStatusCode.OK, otherLogin.StatusCode);
    }

    [Fact]
    public async Task Destroy_my_account_now_does_the_same()
    {
        await using var factory = new NaishoFactory();
        await factory.InitializeAsync();
        var api = new TestApi(factory);
        var (victim, _, ids, _, blobPath) = await SeedAsync(factory);
        using var client = await api.ReauthClientAsync(victim);
        var response = await client.PostAsync("/api/v1/account/jericho", null);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await AssertNothingNamesAsync(factory, ids);
        Assert.False(File.Exists(blobPath));
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/account")).StatusCode);
    }

    /// <summary>Audit H1: a duress client that hangs up while its login finish is being processed must not leave
    /// the account half wiped (login state consumed, records still there).</summary>
    [Fact]
    public async Task A_duress_login_cancelled_halfway_still_wipes()
    {
        await using var factory = new NaishoFactory();
        await factory.InitializeAsync();
        var api = new TestApi(factory);
        var (_, user) = await api.AdminAndUserAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await api.SetPasswordAsync(user, 1, "duress words here")).StatusCode);
        var id = Server.B64.Exact(user.AccountId, 16)!;
        var wiped = false;
        for (var step = 0; step < 400 && !wiped; step++)
        {
            var started = await api.LoginStartAsync(user.LoginName, "duress words here");
            var done = OpaqueClient.LoginFinish(started.States[1], "duress words here", started.Responses[1])!;
            using var client = api.Client();
            using var cts = new CancellationTokenSource();
            var task = client.PostAsync("/api/v1/login/finish",
                TestApi.Body(new { loginId = started.LoginId, slot = 1, finishLoginRequest = done.Value.Finish }), cts.Token);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            while (sw.Elapsed.TotalMilliseconds < step * 0.25) { }
            cts.Cancel();
            try { await task; }
            catch (OperationCanceledException) { }
            await Task.Delay(200);
            await factory.Get<Accounts.AccountWiper>().DrainAsync();
            var loginGone = !await factory.Db.Logins.Find(l => l.Id == Server.B64.Exact(started.LoginId, 16)!).AnyAsync();
            var exists = await factory.Db.Accounts.Find(a => a.Id == id).AnyAsync();
            var records = await factory.Db.OpaqueRecords.CountDocumentsAsync(r => r.AccountId == id);
            // Either the request never got to the login state, or the account is gone with its records.
            Assert.False(loginGone && (exists || records > 0), $"half-wiped after {step * 0.25} ms");
            wiped = !exists;
        }
        Assert.True(wiped);
        Assert.Equal(0, await factory.Db.Wipes.CountDocumentsAsync(FilterDefinition<Data.WipeDoc>.Empty));
    }

    /// <summary>Audit H1: a wipe whose second step did not run (a crash) is finished from its tombstone.</summary>
    [Fact]
    public async Task A_wipe_left_halfway_is_finished_from_its_tombstone()
    {
        await using var factory = new NaishoFactory();
        await factory.InitializeAsync();
        var api = new TestApi(factory);
        var (victim, _, ids, _, blobPath) = await SeedAsync(factory);
        var accountId = Server.B64.Exact(victim.AccountId, 16)!;
        // What the first step leaves when the process dies right after it.
        await factory.Db.Wipes.InsertOneAsync(new Data.WipeDoc { Id = accountId, CreatedAt = DateTime.UtcNow });
        await factory.Db.Accounts.DeleteOneAsync(a => a.Id == accountId);
        await factory.Db.OpaqueRecords.DeleteManyAsync(r => r.AccountId == accountId);
        await factory.Db.Wraps.DeleteManyAsync(w => w.AccountId == accountId);
        await factory.Db.SskWraps.DeleteManyAsync(w => w.Owner == accountId);
        await factory.Db.Sessions.DeleteManyAsync(s => s.AccountId == accountId);
        await factory.Get<Accounts.AccountWiper>().ResumeAsync(CancellationToken.None);
        await AssertNothingNamesAsync(factory, ids);
        Assert.False(File.Exists(blobPath));
        Assert.Equal(0, await factory.Db.Wipes.CountDocumentsAsync(FilterDefinition<Data.WipeDoc>.Empty));
    }

    [Fact]
    public async Task The_admin_removes_an_account_the_same_way()
    {
        await using var factory = new NaishoFactory();
        await factory.InitializeAsync();
        var api = new TestApi(factory);
        var admin = await api.RegisterAdminAsync();
        var user = await api.RegisterAsync(await api.InviteAsync(admin));
        using var client = api.Client(admin.Session);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.DeleteAsync($"/api/v1/admin/accounts/{admin.AccountId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync($"/api/v1/admin/accounts/{user.AccountId}")).StatusCode);
        await AssertNothingNamesAsync(factory, [Server.B64.Exact(user.AccountId, 16)!, Server.B64.Exact(user.DeviceId, 16)!]);
    }
}
