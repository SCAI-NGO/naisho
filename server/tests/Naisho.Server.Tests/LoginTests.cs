// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using System.Text.Json.Nodes;
using MongoDB.Driver;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

public sealed class LoginTests(NaishoFactory factory) : IClassFixture<NaishoFactory>
{
    private readonly TestApi api = new(factory);

    [Fact]
    public async Task A_known_device_gets_its_wrapped_master_key()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (response, slot) = await api.LoginAsync(user.LoginName, user.Password, user.DeviceId, user.DeviceKey);
        Assert.Equal(0, slot);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await TestApi.Json(response);
        Assert.Equal(user.AccountId, (string)json["accountId"]!);
        Assert.Equal(user.DeviceId, (string)json["deviceId"]!);
        Assert.Equal(TestApi.B64(user.WrappedMk), (string)json["wrappedMk"]!);
        Assert.False((bool)json["isAdmin"]!);
        using var client = api.Client((string)json["session"]!);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/account")).StatusCode);
    }

    [Fact]
    public async Task The_admin_learns_it_is_admin()
    {
        var admin = await api.RegisterAdminAsync();
        var (response, _) = await api.LoginAsync(admin.LoginName, admin.Password, admin.DeviceId, admin.DeviceKey);
        Assert.True((bool)(await TestApi.Json(response))["isAdmin"]!);
    }

    [Fact]
    public async Task A_new_device_gets_a_pending_session_for_linking_only()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (response, _) = await api.LoginAsync(user.LoginName, user.Password, newDeviceKey: TestApi.NewDeviceKey());
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await TestApi.Json(response);
        Assert.NotNull(json["pendingDeviceId"]);
        Assert.Null(json["wrappedMk"]);
        using var pending = api.Client((string)json["session"]!);
        Assert.Equal(HttpStatusCode.Forbidden, (await pending.GetAsync("/api/v1/account")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await pending.GetAsync("/api/v1/devices")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await pending.GetAsync("/api/v1/account/wraps")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await pending.GetAsync($"/api/v1/routes/{TestApi.B64(TestApi.Random(32))}")).StatusCode);
    }

    [Fact]
    public async Task A_new_device_must_name_its_public_key()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (response, _) = await api.LoginAsync(user.LoginName, user.Password);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task A_wrong_password_fails_generically()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (response, _) = await api.LoginAsync(user.LoginName, "not the password", user.DeviceId, user.DeviceKey);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_wrong_device_signature_fails()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (response, _) = await api.LoginAsync(user.LoginName, user.Password, user.DeviceId, TestApi.NewDeviceKey());
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var (unsigned, _) = await api.LoginAsync(user.LoginName, user.Password, user.DeviceId);
        Assert.Equal(HttpStatusCode.Unauthorized, unsigned.StatusCode);
    }

    private static void AssertSameShape(JsonNode a, JsonNode b)
    {
        Assert.Equal(a.AsObject().Select(p => p.Key).Order(), b.AsObject().Select(p => p.Key).Order());
        Assert.Equal(((string)a["loginId"]!).Length, ((string)b["loginId"]!).Length);
        var ra = a["loginResponses"]!.AsArray().Select(r => ((string)r!).Length).ToArray();
        var rb = b["loginResponses"]!.AsArray().Select(r => ((string)r!).Length).ToArray();
        Assert.Equal(ra, rb);
    }

    [Fact]
    public async Task An_unknown_login_name_looks_like_a_wrong_password()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var known = await api.LoginStartAsync(user.LoginName, "whatever");
        var unknown = await api.LoginStartAsync("nobody-" + Guid.NewGuid().ToString("N"), "whatever");
        Assert.Equal(HttpStatusCode.OK, known.Raw.StatusCode);
        Assert.Equal(HttpStatusCode.OK, unknown.Raw.StatusCode);
        AssertSameShape(await TestApi.Json(known.Raw), await TestApi.Json(unknown.Raw));
        // Neither slot opens for the unknown name; the finish fails exactly like a wrong password.
        Assert.Null(OpaqueClient.LoginFinish(unknown.States[0], "whatever", unknown.Responses[0]));
        Assert.Null(OpaqueClient.LoginFinish(unknown.States[1], "whatever", unknown.Responses[1]));
        var (wrong, _) = await api.LoginAsync(user.LoginName, "whatever", user.DeviceId, user.DeviceKey);
        var (missing, _) = await api.LoginAsync("nobody-" + Guid.NewGuid().ToString("N"), "whatever");
        Assert.Equal(wrong.StatusCode, missing.StatusCode);
        Assert.Equal(await wrong.Content.ReadAsStringAsync(), await missing.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_missing_duress_slot_looks_like_an_existing_one()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (_, other) = await api.AdminAndUserAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await api.SetPasswordAsync(other, 1, "duress words")).StatusCode);
        var without = await api.LoginStartAsync(user.LoginName, "x");
        var with = await api.LoginStartAsync(other.LoginName, "x");
        AssertSameShape(await TestApi.Json(without.Raw), await TestApi.Json(with.Raw));
    }

    /// <summary>Audit H2: whether a duress password is set must not show in the keys database. Every account has two
    /// records from its registration on, and nothing deletes one short of Jericho or account removal.</summary>
    [Fact]
    public async Task Every_account_holds_two_opaque_records_whether_or_not_a_duress_password_is_set()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var id = Server.B64.Exact(user.AccountId, 16)!;
        var ct = TestContext.Current.CancellationToken;
        Assert.Equal(2, await factory.Db.OpaqueRecords.CountDocumentsAsync(r => r.AccountId == id, cancellationToken: ct));
        Assert.Equal(HttpStatusCode.NoContent, (await api.SetPasswordAsync(user, 1, "duress words here")).StatusCode);
        Assert.Equal(2, await factory.Db.OpaqueRecords.CountDocumentsAsync(r => r.AccountId == id, cancellationToken: ct));
        using var client = api.Client(user.Session);
        var delete = await client.DeleteAsync("/api/v1/account/opaque/1", ct);
        Assert.True(delete.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed);
        Assert.Equal(2, await factory.Db.OpaqueRecords.CountDocumentsAsync(r => r.AccountId == id, cancellationToken: ct));
    }

    /// <summary>Audit L6: a duress login's answer has the length of a normal one, and both slots' finish requests
    /// can be sent at one size (an ignored <c>pad</c>).</summary>
    [Fact]
    public async Task Duress_and_normal_login_answers_have_the_same_size()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (normal, _) = await api.LoginAsync(user.LoginName, user.Password, user.DeviceId, user.DeviceKey);
        var (pending, _) = await api.LoginAsync(user.LoginName, user.Password, newDeviceKey: TestApi.NewDeviceKey());
        var (_, victim) = await api.AdminAndUserAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await api.SetPasswordAsync(victim, 1, "duress words")).StatusCode);
        var started = await api.LoginStartAsync(victim.LoginName, "duress words");
        var finish = OpaqueClient.LoginFinish(started.States[1], "duress words", started.Responses[1])!.Value.Finish;
        using var client = api.Client();
        var duress = await client.PostAsync("/api/v1/login/finish", TestApi.Body(new
        {
            loginId = started.LoginId, slot = 1, finishLoginRequest = finish, pad = new string('x', 900),
        }), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, duress.StatusCode);
        var sizes = new List<int>();
        foreach (var r in new[] { normal, pending, duress }) sizes.Add((await r.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken)).Length);
        Assert.All(sizes, s => Assert.Equal(2048, s));
        Assert.True((bool)(await TestApi.Json(duress))["jericho"]!);

        var tooLong = await api.LoginStartAsync(user.LoginName, user.Password);
        var bad = await client.PostAsync("/api/v1/login/finish", TestApi.Body(new
        {
            loginId = tooLong.LoginId, slot = 0, finishLoginRequest = TestApi.B64(TestApi.Random(64)), pad = new string('x', 1025),
        }), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
    }

    [Fact]
    public async Task A_login_state_is_used_once()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var started = await api.LoginStartAsync(user.LoginName, user.Password);
        var finish = OpaqueClient.LoginFinish(started.States[0], user.Password, started.Responses[0])!.Value.Finish;
        var loginId = Server.B64.Exact(started.LoginId, 16)!;
        var signature = TestApi.B64(NSec.Cryptography.SignatureAlgorithm.Ed25519.Sign(user.DeviceKey,
            [.. System.Text.Encoding.UTF8.GetBytes("naisho/v1/login"), .. loginId]));
        using var client = api.Client();
        var body = new { loginId = started.LoginId, slot = 0, finishLoginRequest = finish, deviceId = user.DeviceId, deviceSignature = signature };
        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/api/v1/login/finish", TestApi.Body(body))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsync("/api/v1/login/finish", TestApi.Body(body))).StatusCode);
    }

    [Fact]
    public async Task Login_attempts_are_limited_per_login_name()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 11; i++) statuses.Add((await api.LoginStartAsync(user.LoginName, "guess " + i)).Raw.StatusCode);
        Assert.All(statuses.Take(10), s => Assert.Equal(HttpStatusCode.OK, s));
        Assert.Equal(HttpStatusCode.TooManyRequests, statuses[10]);
        // Audit L2: a wait, not a lockout. After a second the owner gets in, and a success starts the count over.
        await Task.Delay(1100);
        var (ok, _) = await api.LoginAsync(user.LoginName, user.Password, user.DeviceId, user.DeviceKey);
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        for (var i = 0; i < 9; i++) Assert.Equal(HttpStatusCode.OK, (await api.LoginStartAsync(user.LoginName, "again " + i)).Raw.StatusCode);
    }

    [Fact]
    public void The_login_wait_doubles_up_to_a_minute()
    {
        var clock = new ManualClock();
        var backoff = new Auth.LoginBackoff(clock);
        var name = TestApi.Random(32);
        for (var i = 0; i < Auth.LoginBackoff.FreeAttempts; i++) Assert.True(backoff.Allow(name));
        var waits = new List<double>();
        for (var i = 0; i < 12; i++)
        {
            var waited = 0.0;
            while (!backoff.Allow(name))
            {
                clock.Advance(TimeSpan.FromMilliseconds(250));
                waited += 0.25;
            }
            waits.Add(waited);
        }
        Assert.Equal([1, 2, 4, 8, 16, 32, 60, 60, 60, 60, 60, 60], waits.Select(Math.Ceiling).ToArray());
        backoff.Reset(name);
        Assert.True(backoff.Allow(name));
    }

    [Fact]
    public void A_flood_of_keys_evicts_the_oldest_windows_not_all()
    {
        var clock = new ManualClock();
        var limiter = new Auth.RateLimiter(clock);
        // Old keys first, then a limited client, then the flood that fills the table.
        for (var i = 0; i < 199_990; i++) limiter.Allow("login", BitConverter.GetBytes(i), 3, TimeSpan.FromMinutes(5));
        clock.Advance(TimeSpan.FromSeconds(1));
        var limited = TestApi.Random(8);
        for (var i = 0; i < 3; i++) Assert.True(limiter.Allow("login", limited, 3, TimeSpan.FromMinutes(5)));
        Assert.False(limiter.Allow("login", limited, 3, TimeSpan.FromMinutes(5)));
        for (var i = 0; i < 1000; i++) limiter.Allow("login", BitConverter.GetBytes(-i - 1), 3, TimeSpan.FromMinutes(5));
        // The oldest windows went, not the limited client's: it is still refused.
        Assert.False(limiter.Allow("login", limited, 3, TimeSpan.FromMinutes(5)));
        Assert.True(limiter.Count <= 200_001);
    }

    [Fact]
    public async Task Login_attempts_are_limited_per_address()
    {
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 31; i++)
            statuses.Add((await api.LoginStartAsync("someone-" + Guid.NewGuid().ToString("N"), "pw", clientAddress: "203.0.113.77")).Raw.StatusCode);
        Assert.All(statuses.Take(30), s => Assert.Equal(HttpStatusCode.OK, s));
        Assert.Equal(HttpStatusCode.TooManyRequests, statuses[30]);
        // Another address is not affected.
        Assert.Equal(HttpStatusCode.OK, (await api.LoginStartAsync("someone", "pw", clientAddress: "203.0.113.78")).Raw.StatusCode);
    }

    [Fact]
    public async Task A_disabled_account_cannot_log_in()
    {
        var (admin, user) = await api.AdminAndUserAsync();
        using var adminClient = api.Client(admin.Session);
        var patch = new HttpRequestMessage(HttpMethod.Patch, $"/api/v1/admin/accounts/{user.AccountId}") { Content = TestApi.Body(new { disabled = true }) };
        Assert.Equal(HttpStatusCode.NoContent, (await adminClient.SendAsync(patch)).StatusCode);
        var (response, _) = await api.LoginAsync(user.LoginName, user.Password, user.DeviceId, user.DeviceKey);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        using var old = api.Client(user.Session);
        Assert.Equal(HttpStatusCode.Unauthorized, (await old.GetAsync("/api/v1/account")).StatusCode);
    }

    [Fact]
    public async Task Logout_ends_the_session()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync("/api/v1/logout", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/account")).StatusCode);
    }

    [Fact]
    public async Task A_password_change_needs_a_rewrap_for_every_active_device()
    {
        var (_, user) = await api.AdminAndUserAsync();
        Assert.Equal(HttpStatusCode.BadRequest, (await api.SetPasswordAsync(user, 0, "new password")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await api.SetPasswordAsync(user, 0, "new password",
            new[] { new { deviceId = TestApi.B64(TestApi.Random(16)), wrappedMk = TestApi.B64(TestApi.Random(112)) } })).StatusCode);

        using var client = api.Client(user.Session);
        var wraps = (await TestApi.Json(await client.GetAsync("/api/v1/account/wraps"))).AsArray();
        Assert.Single(wraps);
        Assert.Equal(user.DeviceId, (string)wraps[0]!["deviceId"]!);
        var rewrapped = TestApi.Random(112);
        Assert.Equal(HttpStatusCode.NoContent, (await api.SetPasswordAsync(user, 0, "new password",
            new[] { new { deviceId = user.DeviceId, wrappedMk = TestApi.B64(rewrapped) } })).StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await api.LoginAsync(user.LoginName, user.Password, user.DeviceId, user.DeviceKey)).Response.StatusCode);
        var (ok, _) = await api.LoginAsync(user.LoginName, "new password", user.DeviceId, user.DeviceKey);
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Equal(TestApi.B64(rewrapped), (string)(await TestApi.Json(ok))["wrappedMk"]!);
    }

    [Fact]
    public async Task A_removed_duress_password_no_longer_triggers_anything()
    {
        var (_, user) = await api.AdminAndUserAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await api.SetPasswordAsync(user, 1, "duress words")).StatusCode);
        // "Remove" = slot 1 re-registered with a random password the client discards (spec §4.4).
        Assert.Equal(HttpStatusCode.NoContent, (await api.SetPasswordAsync(user, 1, TestApi.B64(TestApi.Random(24)))).StatusCode);
        var (response, _) = await api.LoginAsync(user.LoginName, "duress words", user.DeviceId, user.DeviceKey);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var (still, _) = await api.LoginAsync(user.LoginName, user.Password, user.DeviceId, user.DeviceKey);
        Assert.Equal(HttpStatusCode.OK, still.StatusCode);
    }

    [Fact]
    public async Task Malformed_login_input_is_refused()
    {
        using var client = api.Client();
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/login/start",
            TestApi.Body(new { loginName = "x", startLoginRequests = new[] { "AAAA" } }))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/login/start",
            TestApi.Body(new { loginName = "x", startLoginRequests = new[] { "AAAA", "AAAA" } }))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/login/start",
            TestApi.Body(new { loginName = new string('x', 65), startLoginRequests = new[] { "AAAA", "AAAA" } }))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/login/finish",
            TestApi.Body(new { loginId = TestApi.B64(TestApi.Random(16)), slot = 2, finishLoginRequest = "AAAA" }))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsync("/api/v1/login/finish",
            TestApi.Body(new { loginId = TestApi.B64(TestApi.Random(16)), slot = 0, finishLoginRequest = "AAAA" }))).StatusCode);
    }
}
