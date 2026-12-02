// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net.WebSockets;
using System.Text;
using MessagePack;
using MongoDB.Bson;
using MongoDB.Driver;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>Spec §14 and §16: a canary planted in every field a client sends, on good paths and bad ones, never
/// reaches a log line; and a login name is never stored, only its hash.</summary>
public sealed class CanaryTests
{
    private static readonly string Canary = "CANARY" + Guid.NewGuid().ToString("N")[..20].ToUpperInvariant();
    private static readonly byte[] CanaryBytes = Encoding.UTF8.GetBytes(Canary);

    /// <summary>n bytes that start with the canary (or as much of it as fits).</summary>
    private static byte[] Seeded(int n)
    {
        var bytes = TestApi.Random(n);
        CanaryBytes.AsSpan(0, Math.Min(n, CanaryBytes.Length)).CopyTo(bytes);
        return bytes;
    }

    /// <summary>Every form in which a seeded value could show up in text.</summary>
    private static List<string> Forms(IEnumerable<byte[]> values)
    {
        var forms = new List<string> { Canary, Canary.ToLowerInvariant() };
        foreach (var v in values)
        {
            forms.Add(TestApi.B64(v));
            forms.Add(Convert.ToBase64String(v));
            forms.Add(Convert.ToHexString(v));
            forms.Add(Convert.ToHexStringLower(v));
            forms.Add(BitConverter.ToString(v));
        }
        return forms;
    }

    [Fact]
    public async Task Planted_values_never_reach_the_log_and_login_names_are_never_stored()
    {
        await using var factory = new NaishoFactory();
        await factory.InitializeAsync();
        var api = new TestApi(factory);
        var seeded = new List<byte[]>();
        byte[] Seed(int n) { var b = Seeded(n); seeded.Add(b); return b; }

        var admin = await api.RegisterAdminAsync();
        var loginName = Canary + "-Login";
        var user = await api.RegisterAsync(await api.InviteAsync(admin), loginName, "pw " + Canary);
        using var client = api.Client(user.Session);
        using var anonymous = api.Client();

        // Login with the name, both as a known device and as a new one, and a failed attempt.
        await api.LoginAsync(loginName, user.Password, user.DeviceId, user.DeviceKey);
        await api.LoginAsync(loginName, "wrong " + Canary, user.DeviceId, user.DeviceKey);
        var (pendingLogin, _) = await api.LoginAsync(loginName, user.Password, newDeviceKey: TestApi.NewDeviceKey());
        var pending = await TestApi.Json(pendingLogin);
        using (var newcomer = api.Client((string)pending["session"]!))
            await newcomer.PutAsync("/api/v1/devices/self/wrap", TestApi.Body(new { wrappedMk = TestApi.B64(Seed(112)) }));

        // Routes, over HTTP and the socket.
        var route = Seed(32);
        await client.PostAsync($"/api/v1/routes/{TestApi.B64(route)}", TestApi.Body(new { k = "app", b = TestApi.B64(Seed(500)) }));
        await client.PostAsync($"/api/v1/routes/{TestApi.B64(route)}", TestApi.Body(new { k = "commit", b = TestApi.B64(Seed(500)) }));
        await client.PostAsync($"/api/v1/routes/{TestApi.B64(route)}", TestApi.Body(new { k = "commit", b = TestApi.B64(Seed(500)) }));
        await client.GetAsync($"/api/v1/routes/{TestApi.B64(route)}?after=0");
        await using (var ws = await WsClient.AuthenticatedAsync(factory, user.Session))
        {
            await ws.SubscribeAsync(route);
            await ws.PublishAsync(1, Seed(32), "signal", Seed(300));
            await ws.WatchAsync(Seed(32));
            await ws.SendRawAsync(Seed(64));
            await ws.SendRawAsync(CanaryBytes, WebSocketMessageType.Text);
        }
        await using (var ws = await WsClient.ConnectAsync(factory))
        {
            await ws.SendAsync((ref MessagePackWriter w) => { w.WriteMapHeader(2); w.Write("t"); w.Write("auth"); w.Write("session"); w.Write(Canary); });
            await ws.ClosedAsync(3000);
        }

        // Pools, SSK wraps, blobs, push.
        var pool = Seed(32);
        await client.PutAsync($"/api/v1/pools/{TestApi.B64(pool)}", null);
        await client.PostAsync($"/api/v1/pools/{TestApi.B64(pool)}/keypackages", TestApi.Body(new
        {
            deviceId = user.DeviceId, entries = new[] { TestApi.B64(Seed(400)) }, lastResort = TestApi.B64(Seed(400)),
        }));
        await client.PostAsync($"/api/v1/pools/{TestApi.B64(pool)}/claim", null);
        var wrapId = Seed(32);
        await client.PutAsync($"/api/v1/ssk/{TestApi.B64(wrapId)}", TestApi.Body(new { wrap = TestApi.B64(Seed(72)) }));
        await client.GetAsync($"/api/v1/ssk/{TestApi.B64(wrapId)}");
        await client.DeleteAsync($"/api/v1/ssk/{TestApi.B64(wrapId)}");
        var blob = await TestApi.Json(await client.PostAsync("/api/v1/blobs", TestApi.Body(new { size = 1024, chunkSize = 1024 })));
        var blobId = (string)blob["blobId"]!;
        await client.PutAsync($"/api/v1/blobs/{blobId}/chunks/0", new ByteArrayContent(Seed(1024)));
        await client.PutAsync($"/api/v1/blobs/{blobId}/chunks/0", new ByteArrayContent(Seed(1025)));
        await client.PostAsync($"/api/v1/blobs/{blobId}/complete", null);
        await client.GetAsync($"/api/v1/blobs/{blobId}/chunks/0");
        var pushKey = Seed(32);
        await client.PutAsync($"/api/v1/push/{TestApi.B64(pushKey)}", TestApi.Body(new { kind = "webpush", endpoint = $"https://push.example.org/{Canary}", p256dh = TestApi.B64([4, .. Seed(64)]), auth = TestApi.B64(Seed(16)) }));
        await client.PutAsync($"/api/v1/push/{TestApi.B64(Seed(32))}", TestApi.Body(new { kind = "unifiedpush", endpoint = $"http://{Canary}.example/" }));
        await client.PutAsync($"/api/v1/push/{Canary}", TestApi.Body(new { kind = Canary, endpoint = Canary }));
        await client.PostAsync("/api/v1/push/wake", TestApi.Body(new { tokens = new[] { TestApi.B64(Push.PushService.WakeToken(pushKey)), TestApi.B64(Seed(32)), Canary } }));
        await client.PostAsync("/api/v1/push/wake", TestApi.Body(new { tokens = new[] { TestApi.B64(Push.PushService.WakeToken(pushKey)), TestApi.B64(Seed(32)) } }));
        await client.DeleteAsync($"/api/v1/push/{TestApi.B64(pushKey)}");
        await client.PostAsync($"/api/v1/routes/{TestApi.B64(route)}", TestApi.Body(new { k = "welcome", b = TestApi.B64(Seed(10)) }));

        // Password and duress changes, with seeded wraps.
        await api.SetPasswordAsync(user, 1, "duress " + Canary);
        await api.SetPasswordAsync(user, 0, "new " + Canary, new[] { new { deviceId = user.DeviceId, wrappedMk = TestApi.B64(Seed(112)) } });

        // Bad input of every kind: unknown fields, broken base64, wrong types, ids in paths, duplicates, oversize.
        await anonymous.PostAsync("/api/v1/login/start", TestApi.RawJson($"{{\"loginName\":\"{Canary}\",\"{Canary}\":\"{Canary}\"}}"));
        await anonymous.PostAsync("/api/v1/login/start", TestApi.RawJson($"{{\"loginName\":\"{Canary}\",\"startLoginRequests\":[\"{Canary}!\",\"x\"]}}"));
        await anonymous.PostAsync("/api/v1/login/finish", TestApi.RawJson($"{{\"loginId\":\"{Canary}\",\"slot\":0,\"finishLoginRequest\":\"{Canary}\"}}"));
        await anonymous.PostAsync("/api/v1/register/start", TestApi.RawJson($"{{\"code\":\"{Canary}\",\"loginName\":\"{Canary}\",\"registrationRequests\":[\"{Canary}\",\"{Canary}\"]}}"));
        await anonymous.PostAsync("/api/v1/register/start", TestApi.RawJson($"{{\"code\":{CanaryBytes.Length},\"loginName\":\"{Canary}\"}}"));
        await anonymous.PostAsync("/api/v1/register/start", TestApi.RawJson("{\"code\":\"" + new string('A', 70_000) + Canary + "\"}"));
        await anonymous.GetAsync($"/api/v1/routes/{Canary}?after={Canary}");
        await client.GetAsync($"/api/v1/routes/{Canary}?after={Canary}");
        await client.PostAsync($"/api/v1/devices/{Canary}/approve", null);
        await client.DeleteAsync($"/api/v1/devices/{TestApi.B64(Seed(16))}");
        await client.GetAsync($"/api/v1/blobs/{TestApi.B64(Seed(32))}/chunks/0");
        await client.PostAsync("/api/v1/register/start", TestApi.RawJson($"{{\"code\":\"{TestApi.B64(Seed(32))}\",\"loginName\":\"{loginName}\",\"registrationRequests\":[\"AAAA\",\"AAAA\"]}}"));
        // A duplicate login name reaches the unique index (its error quotes the key).
        await anonymous.PostAsync("/api/v1/register/start", TestApi.Body(new { code = await api.InviteAsync(admin), loginName, registrationRequests = TestApi.RegistrationRequests("pw").Requests }));
        using (var badAuth = api.Client(Canary))
            await badAuth.GetAsync("/api/v1/account");

        // Admin views and Jericho of the canary account.
        using (var adminClient = api.Client(admin.Session))
        {
            await adminClient.GetAsync("/api/v1/admin/accounts");
            await adminClient.DeleteAsync($"/api/v1/admin/accounts/{TestApi.B64(Seed(16))}");
        }
        // Let background work (push wake-ups) finish before reading the log.
        await Task.Delay(500);

        var log = factory.Logs.All;
        var leaked = Forms(seeded).Concat([loginName, loginName.ToLowerInvariant()]).Where(f => log.Contains(f, StringComparison.Ordinal)).ToList();
        Assert.Empty(leaked);

        // The login name is nowhere in either database, in any spelling; its hash is.
        var nameForms = new[] { loginName, loginName.ToLowerInvariant(), loginName.ToUpperInvariant() }.Select(Encoding.UTF8.GetBytes).ToList();
        foreach (var (db, name) in await factory.Db.AllCollectionsAsync(CancellationToken.None))
        {
            foreach (var doc in await db.GetCollection<BsonDocument>(name).Find(FilterDefinition<BsonDocument>.Empty).ToListAsync())
            {
                var bytes = doc.ToBson();
                Assert.DoesNotContain(nameForms, f => bytes.AsSpan().IndexOf(f) >= 0);
            }
        }

        // Jericho of the canary account, then the log again.
        await api.LoginAsync(loginName, "duress " + Canary);
        Assert.DoesNotContain(Canary, factory.Logs.All);
    }
}
