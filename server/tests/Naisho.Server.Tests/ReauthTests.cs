// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using MongoDB.Driver;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>Audit M1: a stolen full session alone must not change the password, set a duress password, destroy the
/// account or manage devices (spec §4.5).</summary>
public sealed class ReauthTests(NaishoFactory factory) : IClassFixture<NaishoFactory>
{
    private readonly TestApi api = new(factory);

    private static async Task<string?> ErrorOf(HttpResponseMessage response) => (string?)(await TestApi.Json(response))["error"];

    [Fact]
    public async Task A_session_alone_cannot_change_the_password()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var (state, request) = OpaqueClient.RegistrationStart("attacker chosen");
        var start = await client.PostAsync("/api/v1/account/opaque/start", TestApi.Body(new { slot = 0, registrationRequest = request }));
        Assert.Equal(HttpStatusCode.Forbidden, start.StatusCode);
        Assert.Equal("reauth-required", await ErrorOf(start));

        // Even with a response from somewhere, the finish is refused without a token.
        using var reauthed = await api.ReauthClientAsync(user);
        var response = (string)(await TestApi.Json(await reauthed.PostAsync("/api/v1/account/opaque/start",
            TestApi.Body(new { slot = 0, registrationRequest = request }))))["registrationResponse"]!;
        var (record, _) = OpaqueClient.RegistrationFinish(state, "attacker chosen", response);
        var finish = await client.PostAsync("/api/v1/account/opaque/finish", TestApi.Body(new
        {
            slot = 0, registrationRecord = record, rewraps = new[] { new { deviceId = user.DeviceId, wrappedMk = TestApi.B64(new byte[48]) } },
        }));
        Assert.Equal(HttpStatusCode.Forbidden, finish.StatusCode);
        var (old, _) = await api.LoginAsync(user.LoginName, user.Password, user.DeviceId, user.DeviceKey);
        Assert.Equal(HttpStatusCode.OK, old.StatusCode);
    }

    [Fact]
    public async Task Jericho_and_device_management_need_a_token()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        Assert.Equal("reauth-required", await ErrorOf(await client.PostAsync("/api/v1/account/jericho", null)));
        Assert.Equal("reauth-required", await ErrorOf(await client.DeleteAsync($"/api/v1/devices/{user.DeviceId}")));
        Assert.Equal("reauth-required", await ErrorOf(await client.PostAsync($"/api/v1/devices/{TestApi.B64(TestApi.Random(16))}/approve", null)));
        var id = Server.B64.Exact(user.AccountId, 16)!;
        Assert.True(await factory.Db.Accounts.Find(a => a.Id == id).AnyAsync());
    }

    [Fact]
    public async Task A_token_is_single_use_for_the_finish_and_bound_to_its_session()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (second, _) = await api.LoginAsync(user.LoginName, user.Password, user.DeviceId, user.DeviceKey);
        var otherSession = (string)(await TestApi.Json(second))["session"]!;
        var token = await api.ReauthAsync(user);

        using (var other = api.Client(otherSession))
        {
            other.DefaultRequestHeaders.Add("X-Naisho-Reauth", token);
            Assert.Equal(HttpStatusCode.Forbidden, (await other.PostAsync("/api/v1/account/jericho", null)).StatusCode);
        }

        using var client = api.Client(user.Session);
        client.DefaultRequestHeaders.Add("X-Naisho-Reauth", token);
        async Task<HttpResponseMessage> SetDuress()
        {
            var (state, request) = OpaqueClient.RegistrationStart("duress words");
            var start = await client.PostAsync("/api/v1/account/opaque/start", TestApi.Body(new { slot = 1, registrationRequest = request }));
            if (start.StatusCode != HttpStatusCode.OK) return start;
            var (record, _) = OpaqueClient.RegistrationFinish(state, "duress words", (string)(await TestApi.Json(start))["registrationResponse"]!);
            return await client.PostAsync("/api/v1/account/opaque/finish", TestApi.Body(new { slot = 1, registrationRecord = record }));
        }
        Assert.Equal(HttpStatusCode.NoContent, (await SetDuress()).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await SetDuress()).StatusCode);
    }

    [Fact]
    public async Task A_reauth_needs_the_right_password_and_a_full_session_of_the_account()
    {
        var (admin, user) = await api.AdminAndUserAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, (await api.ReauthLoginAsync(user.Session, user.LoginName, "wrong password")).StatusCode);
        // Another account's session with this account's password.
        Assert.Equal(HttpStatusCode.Unauthorized, (await api.ReauthLoginAsync(admin.Session, user.LoginName, user.Password)).StatusCode);
        // No session at all.
        Assert.Equal(HttpStatusCode.Unauthorized, (await api.ReauthLoginAsync(TestApi.B64(TestApi.Random(32)), user.LoginName, user.Password)).StatusCode);
    }

    [Fact]
    public async Task The_duress_password_during_a_reauth_is_jericho()
    {
        var (_, user) = await api.AdminAndUserAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await api.SetPasswordAsync(user, 1, "duress words here")).StatusCode);
        var response = await api.ReauthLoginAsync(user.Session, user.LoginName, "duress words here");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True((bool)(await TestApi.Json(response))["jericho"]!);
        var id = Server.B64.Exact(user.AccountId, 16)!;
        Assert.False(await factory.Db.Accounts.Find(a => a.Id == id).AnyAsync());
    }

    [Fact]
    public async Task A_new_password_ends_every_other_session_and_socket()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (second, _) = await api.LoginAsync(user.LoginName, user.Password, user.DeviceId, user.DeviceKey);
        var otherSession = (string)(await TestApi.Json(second))["session"]!;
        await using var socket = await WsClient.AuthenticatedAsync(factory, otherSession);
        var change = await api.SetPasswordAsync(user, 0, "a brand new password",
            new[] { new { deviceId = user.DeviceId, wrappedMk = TestApi.B64(TestApi.Random(112)) } });
        Assert.Equal(HttpStatusCode.NoContent, change.StatusCode);
        using var other = api.Client(otherSession);
        Assert.Equal(HttpStatusCode.Unauthorized, (await other.GetAsync("/api/v1/account")).StatusCode);
        Assert.True(await socket.ClosedAsync());
        using var own = api.Client(user.Session);
        Assert.Equal(HttpStatusCode.OK, (await own.GetAsync("/api/v1/account")).StatusCode);
    }
}
