// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using MongoDB.Bson;
using MongoDB.Driver;
using Naisho.Server.Data;
using Naisho.Server.Push;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>Push with content-free wake tokens (additions spec A.4).</summary>
public sealed class PushTests(NaishoFactory factory) : IClassFixture<NaishoFactory>
{
    private readonly TestApi api = new(factory);

    private static (byte[] PushKey, byte[] WakeToken) NewKey()
    {
        var key = TestApi.Random(32);
        return (key, SHA256.HashData(key));
    }

    private static StringContent Registration(string kind, string endpoint) => TestApi.Body(new { kind, endpoint });

    private static StringContent WakeBody(params byte[][] tokens) => TestApi.Body(new { tokens = tokens.Select(TestApi.B64).ToArray() });

    private static async Task WaitForAsync(Func<bool> condition, string what, int ms = 5000)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (!condition())
        {
            if (DateTime.UtcNow > until) Assert.Fail("timed out waiting for " + what);
            await Task.Delay(20);
        }
    }

    private static async Task WaitForAsync(Func<Task<bool>> condition, string what, int ms = 5000)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (!await condition())
        {
            if (DateTime.UtcNow > until) Assert.Fail("timed out waiting for " + what);
            await Task.Delay(20);
        }
    }

    private static (JsonElement Header, JsonElement Claims, byte[] SigningInput, byte[] Signature) ParseJwt(string jwt)
    {
        var parts = jwt.Split('.');
        Assert.Equal(3, parts.Length);
        return (JsonDocument.Parse(Server.B64.Decode(parts[0], 1, 4096)!).RootElement,
            JsonDocument.Parse(Server.B64.Decode(parts[1], 1, 4096)!).RootElement,
            Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]),
            Server.B64.Decode(parts[2], 64, 64)!);
    }

    private static ECDsa PublicKeyOf(byte[] point)
    {
        Assert.Equal(65, point.Length);
        Assert.Equal(0x04, point[0]);
        return ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = point[1..33], Y = point[33..] } });
    }

    [Fact]
    public async Task The_vapid_jwt_verifies_with_the_published_key_and_names_the_endpoint_origin()
    {
        using var anonymous = api.Client();
        var response = await anonymous.GetAsync("/api/v1/push/vapid");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await TestApi.Json(response);
        Assert.Equal(["publicKey"], json.AsObject().Select(p => p.Key).ToArray());
        var publicKey = Server.B64.Exact((string)json["publicKey"]!, 65)!;
        using var verifier = PublicKeyOf(publicKey);

        var vapid = factory.Get<Vapid>();
        var before = DateTimeOffset.UtcNow;
        var (header, claims, input, signature) = ParseJwt(vapid.Token(new Uri("https://fcm.googleapis.com/fcm/send/abc?x=1")));
        Assert.Equal("ES256", header.GetProperty("alg").GetString());
        Assert.Equal("JWT", header.GetProperty("typ").GetString());
        Assert.True(verifier.VerifyData(input, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        Assert.Equal("https://fcm.googleapis.com", claims.GetProperty("aud").GetString());
        var exp = claims.GetProperty("exp").GetInt64();
        Assert.InRange(exp, (before + TimeSpan.FromHours(12)).ToUnixTimeSeconds() - 5, (DateTimeOffset.UtcNow + TimeSpan.FromHours(12)).ToUnixTimeSeconds());
        Assert.Equal("https://naisho.test", claims.GetProperty("sub").GetString());
        Assert.Equal(["aud", "exp", "sub"], claims.EnumerateObject().Select(p => p.Name).Order().ToArray());

        // A tampered token does not verify.
        signature[5] ^= 1;
        Assert.False(verifier.VerifyData(input, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

        Assert.Equal("https://updates.push.services.mozilla.com", Vapid.Audience(new Uri("https://Updates.Push.Services.Mozilla.com/wpush/v2/x")));
        Assert.Equal("https://web.push.apple.com", Vapid.Audience(new Uri("https://web.push.apple.com:443/x")));
        Assert.StartsWith("vapid t=", vapid.Authorization(new Uri("https://web.push.apple.com/x")));
        Assert.EndsWith(", k=" + TestApi.B64(publicKey), vapid.Authorization(new Uri("https://web.push.apple.com/x")));
    }

    [Theory]
    [InlineData("mailto:ops@example.org", "https://naisho.example.org", "mailto:ops@example.org")]
    [InlineData("https://example.org/contact", null, "https://example.org/contact")]
    [InlineData(null, "https://naisho.example.org", "https://naisho.example.org")]
    [InlineData("javascript:alert(1)", "https://naisho.example.org", "https://naisho.example.org")]
    [InlineData("mailto:", "https://naisho.example.org", "https://naisho.example.org")]
    [InlineData(null, "http://naisho.lan", null)]
    [InlineData(null, null, null)]
    public void The_vapid_subject_is_a_mailto_or_https_contact(string? configured, string? publicUrl, string? expected) =>
        Assert.Equal(expected, Vapid.SubjectOf(new NaishoOptions { PublicUrl = publicUrl, Push = new PushOptions { Subject = configured } }));

    [Fact]
    public async Task A_wake_reaches_the_registered_endpoint_once_per_30_seconds()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var (key, token) = NewKey();
        var endpoint = "https://push.example.org/wake/" + Guid.NewGuid().ToString("N");
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync($"/api/v1/push/{TestApi.B64(key)}", Registration("unifiedpush", endpoint))).StatusCode);

        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync("/api/v1/push/wake", WakeBody(token))).StatusCode);
        await WaitForAsync(() => factory.Push.Sent.Any(t => t.Endpoint.AbsoluteUri == endpoint), "the wake-up");
        // Again at once, and with the token twice in one call: dropped, still 204.
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync("/api/v1/push/wake", WakeBody(token, token))).StatusCode);
        await Task.Delay(300);
        var sent = Assert.Single(factory.Push.Sent, t => t.Endpoint.AbsoluteUri == endpoint);
        Assert.Equal("unifiedpush", sent.Kind);

        // An unknown token answers the same.
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync("/api/v1/push/wake", WakeBody(TestApi.Random(32)))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync("/api/v1/push/wake", WakeBody())).StatusCode);

        // Deleted, it is not woken again (a fresh token: the 30 s limit would hide it otherwise).
        var (key2, token2) = NewKey();
        var endpoint2 = endpoint + "-2";
        await client.PutAsync($"/api/v1/push/{TestApi.B64(key2)}", Registration("webpush", endpoint2));
        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync($"/api/v1/push/{TestApi.B64(key2)}")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync($"/api/v1/push/{TestApi.B64(key2)}")).StatusCode);
        await client.PostAsync("/api/v1/push/wake", WakeBody(token2));
        await Task.Delay(300);
        Assert.DoesNotContain(factory.Push.Sent, t => t.Endpoint.AbsoluteUri == endpoint2);
    }

    /// <summary>Members know a device's wake token, not its push key: they can wake it but not move or delete its
    /// registration.</summary>
    [Fact]
    public async Task Knowing_a_wake_token_does_not_let_anyone_take_over_its_registration()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (_, other) = await api.AdminAndUserAsync();
        using var victim = api.Client(user.Session);
        using var member = api.Client(other.Session);
        var (key, token) = NewKey();
        var endpoint = "https://push.example.org/victim/" + Guid.NewGuid().ToString("N");
        await victim.PutAsync($"/api/v1/push/{TestApi.B64(key)}", Registration("webpush", endpoint));

        // The member uses the token where the key belongs.
        Assert.Equal(HttpStatusCode.NoContent, (await member.PutAsync($"/api/v1/push/{TestApi.B64(token)}", Registration("webpush", "https://evil.example.org/steal"))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await member.DeleteAsync($"/api/v1/push/{TestApi.B64(token)}")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await member.PostAsync("/api/v1/push/wake", WakeBody(token))).StatusCode);
        await WaitForAsync(() => factory.Push.Sent.Any(t => t.Endpoint.AbsoluteUri == endpoint), "the victim's wake-up");
        Assert.DoesNotContain(factory.Push.Sent, t => t.Endpoint.Host == "evil.example.org");
    }

    [Fact]
    public async Task A_session_wakes_at_most_120_tokens_a_minute_and_64_per_call()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var (key, token) = NewKey();
        var endpoint = "https://push.example.org/limited/" + Guid.NewGuid().ToString("N");
        await client.PutAsync($"/api/v1/push/{TestApi.B64(key)}", Registration("webpush", endpoint));

        var tooMany = Enumerable.Range(0, 65).Select(_ => TestApi.Random(32)).ToArray();
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/push/wake", WakeBody(tooMany))).StatusCode);
        // 64 + 56 = 120 tokens are within the limit; the next call is dropped silently.
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync("/api/v1/push/wake", WakeBody(tooMany[..64]))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync("/api/v1/push/wake", WakeBody(Enumerable.Range(0, 56).Select(_ => TestApi.Random(32)).ToArray()))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync("/api/v1/push/wake", WakeBody(token))).StatusCode);
        await Task.Delay(300);
        Assert.DoesNotContain(factory.Push.Sent, t => t.Endpoint.AbsoluteUri == endpoint);

        // Another session still can.
        var (_, other) = await api.AdminAndUserAsync();
        using var otherClient = api.Client(other.Session);
        Assert.Equal(HttpStatusCode.NoContent, (await otherClient.PostAsync("/api/v1/push/wake", WakeBody(token))).StatusCode);
        await WaitForAsync(() => factory.Push.Sent.Any(t => t.Endpoint.AbsoluteUri == endpoint), "the other session's wake-up");
    }

    /// <summary>Audit 2: more sessions do not buy an account more wake-ups (a member flooding the shared queue).</summary>
    [Fact]
    public async Task An_account_wakes_at_most_twice_a_sessions_tokens_a_minute_across_its_sessions()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (registrar, _) = await api.AdminAndUserAsync();
        using var owner = api.Client(registrar.Session);
        var (key, token) = NewKey();
        var endpoint = "https://push.example.org/account-limited/" + Guid.NewGuid().ToString("N");
        await owner.PutAsync($"/api/v1/push/{TestApi.B64(key)}", Registration("webpush", endpoint));

        var sessions = new List<string> { user.Session };
        for (var i = 0; i < 2; i++)
        {
            var (login, _) = await api.LoginAsync(user.LoginName, user.Password, user.DeviceId, user.DeviceKey);
            sessions.Add((string)(await TestApi.Json(login))["session"]!);
        }
        // Two sessions use up the account's 240 tokens; the third session's wake is dropped.
        foreach (var session in sessions.Take(2))
        {
            using var c = api.Client(session);
            for (var call = 0; call < 2; call++)
                Assert.Equal(HttpStatusCode.NoContent, (await c.PostAsync("/api/v1/push/wake", WakeBody(Enumerable.Range(0, 60).Select(_ => TestApi.Random(32)).ToArray()))).StatusCode);
        }
        using var third = api.Client(sessions[2]);
        Assert.Equal(HttpStatusCode.NoContent, (await third.PostAsync("/api/v1/push/wake", WakeBody(token))).StatusCode);
        await Task.Delay(300);
        Assert.DoesNotContain(factory.Push.Sent, t => t.Endpoint.AbsoluteUri == endpoint);
    }

    [Theory]
    [InlineData("webpush", "http://push.example.org/x")]
    [InlineData("webpush", "https://push.example.org:8443/x")]
    [InlineData("webpush", "https://127.0.0.1/x")]
    [InlineData("webpush", "https://10.1.2.3/x")]
    [InlineData("webpush", "https://[::1]/x")]
    [InlineData("webpush", "https://[64:ff9b::a00:1]/x")]
    [InlineData("webpush", "https://user:pw@push.example.org/x")]
    [InlineData("webpush", "https://push.example.org/x#f")]
    [InlineData("unifiedpush", "not a url")]
    [InlineData("unifiedpush", "")]
    public async Task A_push_endpoint_must_be_public_https_on_port_443(string kind, string endpoint)
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var response = await client.PutAsync($"/api/v1/push/{TestApi.B64(TestApi.Random(32))}", Registration(kind, endpoint));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid-endpoint", (string)(await TestApi.Json(response))["error"]!);
    }

    [Fact]
    public async Task Registrations_and_wakes_are_validated()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var key = TestApi.B64(TestApi.Random(32));
        var ok = "https://push.example.org/ok";
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync($"/api/v1/push/{key}",
            TestApi.Body(new { kind = "webpush", endpoint = ok, p256dh = TestApi.B64([4, .. TestApi.Random(64)]), auth = TestApi.B64(TestApi.Random(16)) }))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync($"/api/v1/push/{key}", Registration("unifiedpush", ok))).StatusCode);

        var bad = new object[]
        {
            new { kind = "apns", endpoint = ok },
            new { endpoint = ok },
            new { kind = "webpush", endpoint = ok, p256dh = TestApi.B64([3, .. TestApi.Random(64)]) },
            new { kind = "webpush", endpoint = ok, p256dh = TestApi.B64([4, .. TestApi.Random(63)]) },
            new { kind = "webpush", endpoint = ok, auth = TestApi.B64(TestApi.Random(15)) },
            new { kind = "webpush", endpoint = "https://push.example.org/" + new string('a', 2100) },
        };
        foreach (var body in bad)
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync($"/api/v1/push/{key}", TestApi.Body(body))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync("/api/v1/push/" + TestApi.B64(TestApi.Random(16)), Registration("webpush", ok))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync($"/api/v1/push/{key}", TestApi.RawJson("{\"kind\":\"webpush\",\"endpoint\":\"" + ok + "\",\"routes\":[]}"))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.DeleteAsync("/api/v1/push/abc")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/push/wake", TestApi.Body(new { tokens = new[] { "abc" } }))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/push/wake", TestApi.Body(new { }))).StatusCode);

        using var anonymous = api.Client();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.PutAsync($"/api/v1/push/{key}", Registration("webpush", ok))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.DeleteAsync($"/api/v1/push/{key}")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.PostAsync("/api/v1/push/wake", WakeBody(TestApi.Random(32)))).StatusCode);

        // The old route-based registration is gone.
        Assert.Equal(HttpStatusCode.NotFound, (await client.PutAsync("/api/v1/devices/self/push", TestApi.Body(new { endpoint = ok, routes = Array.Empty<string>() }))).StatusCode);
    }

    [Fact]
    public async Task A_gone_subscription_deletes_its_registration()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var (key, token) = NewKey();
        await client.PutAsync($"/api/v1/push/{TestApi.B64(key)}", Registration("webpush", "https://push.example.org/gone"));
        var id = SHA256.HashData(token);
        Assert.True(await factory.Db.PushRegistrations.Find(r => r.Id == id).AnyAsync());
        var push = factory.Get<PushService>();
        var sender = factory.Push;
        sender.Outcome = PushOutcome.Failed;
        await push.SendOneAsync(id, CancellationToken.None);
        Assert.True(await factory.Db.PushRegistrations.Find(r => r.Id == id).AnyAsync());
        sender.Outcome = PushOutcome.Gone;
        try { await push.SendOneAsync(id, CancellationToken.None); }
        finally { sender.Outcome = PushOutcome.Sent; }
        Assert.False(await factory.Db.PushRegistrations.Find(r => r.Id == id).AnyAsync());
    }

    /// <summary>The canary: the push collection holds no value that names an account, a device, a session or a
    /// route, in any encoding; and neither the push key nor the wake token itself.</summary>
    [Fact]
    public async Task Push_registrations_store_nothing_that_names_their_owner()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var route = TestApi.Random(32);
        await client.PostAsync($"/api/v1/routes/{TestApi.B64(route)}", TestApi.Body(new { k = "app", b = TestApi.B64([1]) }));
        var (key, token) = NewKey();
        var endpoint = "https://push.example.org/canary/" + Guid.NewGuid().ToString("N");
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync($"/api/v1/push/{TestApi.B64(key)}",
            TestApi.Body(new { kind = "webpush", endpoint, p256dh = TestApi.B64([4, .. TestApi.Random(64)]), auth = TestApi.B64(TestApi.Random(16)) }))).StatusCode);
        await client.PostAsync("/api/v1/push/wake", WakeBody(token));
        await WaitForAsync(() => factory.Push.Sent.Any(t => t.Endpoint.AbsoluteUri == endpoint), "the wake-up");

        var accountId = Server.B64.Exact(user.AccountId, 16)!;
        var deviceId = Server.B64.Exact(user.DeviceId, 16)!;
        var sessionHash = SHA256.HashData(Encoding.UTF8.GetBytes(user.Session));
        var values = new List<byte[]> { accountId, deviceId, sessionHash, route, key, token, Encoding.UTF8.GetBytes(user.Session) };
        var forms = values.SelectMany(v => new[]
        {
            v, Encoding.UTF8.GetBytes(TestApi.B64(v)), Encoding.UTF8.GetBytes(Convert.ToBase64String(v)),
            Encoding.UTF8.GetBytes(Convert.ToHexString(v)), Encoding.UTF8.GetBytes(Convert.ToHexStringLower(v)),
        }).ToList();

        var docs = await factory.Db.Main.GetCollection<BsonDocument>("pushRegistrations").Find(FilterDefinition<BsonDocument>.Empty).ToListAsync();
        Assert.NotEmpty(docs);
        foreach (var doc in docs)
        {
            Assert.All(doc.Names, n => Assert.Contains(n, new[] { "_id", "auth", "endpoint", "expiresAt", "kind", "p256dh" }));
            var bytes = doc.ToBson();
            foreach (var form in forms) Assert.True(bytes.AsSpan().IndexOf(form) < 0, "an owner's value is stored with a push registration");
        }
        var mine = docs.Single(d => d["endpoint"].AsString == endpoint);
        Assert.Equal(SHA256.HashData(token), mine["_id"].AsByteArray);
        var expires = mine["expiresAt"].ToUniversalTime();
        Assert.InRange(expires, DateTime.UtcNow.AddDays(30).AddMinutes(-1), DateTime.UtcNow.AddDays(30).AddMinutes(1));
        var ttl = (await (await factory.Db.PushRegistrations.Indexes.ListAsync()).ToListAsync()).Single(i => i.Contains("expireAfterSeconds"));
        Assert.Equal(0, ttl["expireAfterSeconds"].ToInt64());
        Assert.Equal("expiresAt", ttl["key"].AsBsonDocument.Names.Single());
    }

    /// <summary>The real sender against a fake push service on the loopback (the address guard bypassed by the test
    /// hook only): an empty POST with the Web Push headers and a VAPID token for the registered endpoint's origin,
    /// an empty POST for UnifiedPush, and a 410 deletes the registration.</summary>
    [Fact]
    public async Task The_web_push_request_is_empty_and_signed()
    {
        await using var fresh = new NaishoFactory { RealPush = true };
        await fresh.InitializeAsync();
        var freshApi = new TestApi(fresh);
        var (_, user) = await freshApi.AdminAndUserAsync();
        using var client = freshApi.Client(user.Session);

        var received = new ConcurrentQueue<(string Method, string Path, Dictionary<string, string> Headers, int BodyLength)>();
        var status = StatusCodes.Status201Created;
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var fake = builder.Build();
        fake.Run(async context =>
        {
            using var body = new MemoryStream();
            await context.Request.Body.CopyToAsync(body);
            received.Enqueue((context.Request.Method, context.Request.Path.Value!,
                context.Request.Headers.ToDictionary(h => h.Key.ToLowerInvariant(), h => h.Value.ToString()), (int)body.Length));
            context.Response.StatusCode = status;
            await context.Response.WriteAsync("ignored body");
        });
        await fake.StartAsync();
        var port = new Uri(fake.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First()).Port;
        var sender = (HttpPushSender)fresh.Get<IPushSender>();
        sender.RedirectForTests = u => new Uri($"http://127.0.0.1:{port}{u.PathAndQuery}");

        var (webKey, webToken) = NewKey();
        await client.PutAsync($"/api/v1/push/{TestApi.B64(webKey)}", Registration("webpush", "https://push.example.org/web/1?a=b"));
        var (upKey, upToken) = NewKey();
        await client.PutAsync($"/api/v1/push/{TestApi.B64(upKey)}", Registration("unifiedpush", "https://up.example.net/up/2"));
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync("/api/v1/push/wake", WakeBody(webToken, upToken))).StatusCode);
        await WaitForAsync(() => received.Count >= 2, "two requests at the fake push service");

        var web = received.Single(r => r.Path == "/web/1");
        Assert.Equal("POST", web.Method);
        Assert.Equal(0, web.BodyLength);
        Assert.Equal("3600", web.Headers["ttl"]);
        Assert.Equal("high", web.Headers["urgency"]);
        Assert.Equal("naisho", web.Headers["topic"]);
        Assert.False(web.Headers.ContainsKey("content-encoding"));
        Assert.False(web.Headers.ContainsKey("cookie"));
        var authorization = web.Headers["authorization"];
        Assert.StartsWith("vapid t=", authorization);
        var parts = authorization["vapid ".Length..].Split(", ");
        var jwt = parts.Single(p => p.StartsWith("t="))[2..];
        var k = Server.B64.Exact(parts.Single(p => p.StartsWith("k="))[2..], 65)!;
        Assert.Equal(fresh.Get<Vapid>().PublicKey, k);
        var (_, claims, input, signature) = ParseJwt(jwt);
        using (var verifier = PublicKeyOf(k))
            Assert.True(verifier.VerifyData(input, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        Assert.Equal("https://push.example.org", claims.GetProperty("aud").GetString());

        var up = received.Single(r => r.Path == "/up/2");
        Assert.Equal("POST", up.Method);
        Assert.Equal(0, up.BodyLength);
        Assert.False(up.Headers.ContainsKey("authorization"));

        // The push service says the subscription is gone: the registration goes.
        status = StatusCodes.Status410Gone;
        var (goneKey, goneToken) = NewKey();
        await client.PutAsync($"/api/v1/push/{TestApi.B64(goneKey)}", Registration("webpush", "https://push.example.org/gone/3"));
        var goneId = SHA256.HashData(goneToken);
        Assert.True(await fresh.Db.PushRegistrations.Find(r => r.Id == goneId).AnyAsync());
        await client.PostAsync("/api/v1/push/wake", WakeBody(goneToken));
        await WaitForAsync(async () => !await fresh.Db.PushRegistrations.Find(r => r.Id == goneId).AnyAsync(), "the registration to go");
        // Others stay.
        Assert.True(await fresh.Db.PushRegistrations.Find(r => r.Id == SHA256.HashData(webToken)).AnyAsync());
        await fake.StopAsync();
    }
}
