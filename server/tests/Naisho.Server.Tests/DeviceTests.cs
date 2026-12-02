// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using System.Text.Json.Nodes;
using MongoDB.Driver;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>Device linking (spec §7) and removal.</summary>
public sealed class DeviceTests(NaishoFactory factory) : IClassFixture<NaishoFactory>
{
    private readonly TestApi api = new(factory);

    private async Task<(string Session, string DeviceId, NSec.Cryptography.Key Key)> NewDeviceAsync(TestAccount user)
    {
        var key = TestApi.NewDeviceKey();
        var (response, _) = await api.LoginAsync(user.LoginName, user.Password, newDeviceKey: key);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await TestApi.Json(response);
        return ((string)json["session"]!, (string)json["pendingDeviceId"]!, key);
    }

    [Fact]
    public async Task A_device_is_linked_by_an_existing_one()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (pendingSession, pendingId, key) = await NewDeviceAsync(user);
        using var existing = await api.ReauthClientAsync(user);
        using var newcomer = api.Client(pendingSession);

        // A sees the pending device with its public key and can compare it with what came over the link channel.
        var devices = (await TestApi.Json(await existing.GetAsync("/api/v1/devices"))).AsArray();
        var listed = devices.Single(d => (string)d!["deviceId"]! == pendingId)!;
        Assert.Equal("pending", (string)listed["state"]!);
        Assert.Equal(TestApi.PublicKey(key), (string)listed["publicKey"]!);

        // Approval needs B's wrap first.
        Assert.Equal(HttpStatusCode.Conflict, (await existing.PostAsync($"/api/v1/devices/{pendingId}/approve", null)).StatusCode);
        var wrap = TestApi.Random(112);
        Assert.Equal(HttpStatusCode.NoContent, (await newcomer.PutAsync("/api/v1/devices/self/wrap", TestApi.Body(new { wrappedMk = TestApi.B64(wrap) }))).StatusCode);
        // A full session cannot use the pending endpoint, and a pending one cannot approve.
        Assert.Equal(HttpStatusCode.Forbidden, (await existing.PutAsync("/api/v1/devices/self/wrap", TestApi.Body(new { wrappedMk = TestApi.B64(wrap) }))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await newcomer.PostAsync($"/api/v1/devices/{pendingId}/approve", null)).StatusCode);

        Assert.Equal(HttpStatusCode.NoContent, (await existing.PostAsync($"/api/v1/devices/{pendingId}/approve", null)).StatusCode);
        // B's session is full now, and B logs in as a known device from here on.
        Assert.Equal(HttpStatusCode.OK, (await newcomer.GetAsync("/api/v1/account")).StatusCode);
        var (login, _) = await api.LoginAsync(user.LoginName, user.Password, pendingId, key);
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.Equal(TestApi.B64(wrap), (string)(await TestApi.Json(login))["wrappedMk"]!);
        var wraps = (await TestApi.Json(await existing.GetAsync("/api/v1/account/wraps"))).AsArray();
        Assert.Equal(2, wraps.Count);
    }

    [Fact]
    public async Task Another_account_cannot_approve_or_delete_a_device()
    {
        var (admin, user) = await api.AdminAndUserAsync();
        var (pendingSession, pendingId, _) = await NewDeviceAsync(user);
        using var newcomer = api.Client(pendingSession);
        await newcomer.PutAsync("/api/v1/devices/self/wrap", TestApi.Body(new { wrappedMk = TestApi.B64(TestApi.Random(112)) }));
        using var stranger = await api.ReauthClientAsync(admin);
        Assert.Equal(HttpStatusCode.NotFound, (await stranger.PostAsync($"/api/v1/devices/{pendingId}/approve", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await stranger.DeleteAsync($"/api/v1/devices/{user.DeviceId}")).StatusCode);
    }

    [Fact]
    public async Task Removing_a_device_ends_its_sessions_and_its_wrap()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (pendingSession, pendingId, key) = await NewDeviceAsync(user);
        using var existing = await api.ReauthClientAsync(user);
        using var newcomer = api.Client(pendingSession);
        await newcomer.PutAsync("/api/v1/devices/self/wrap", TestApi.Body(new { wrappedMk = TestApi.B64(TestApi.Random(112)) }));
        await existing.PostAsync($"/api/v1/devices/{pendingId}/approve", null);
        await using var socket = await WsClient.AuthenticatedAsync(factory, pendingSession);

        Assert.Equal(HttpStatusCode.NoContent, (await existing.DeleteAsync($"/api/v1/devices/{pendingId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await newcomer.GetAsync("/api/v1/account")).StatusCode);
        Assert.True(await socket.ClosedAsync());
        var wraps = (await TestApi.Json(await existing.GetAsync("/api/v1/account/wraps"))).AsArray();
        Assert.Single(wraps);
        // The removed device is a stranger now: its login gets a pending session at most.
        var (login, _) = await api.LoginAsync(user.LoginName, user.Password, pendingId, key, newDeviceKey: TestApi.NewDeviceKey());
        Assert.NotNull((await TestApi.Json(login))["pendingDeviceId"]);
    }

    /// <summary>Audit M3: a pending session ends with its pending device (TTL, password change, the pending limit),
    /// and never outlives the device's hour however busy it is.</summary>
    [Fact]
    public async Task A_pending_session_ends_with_its_device_and_at_its_hard_end()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (pendingSession, pendingId, _) = await NewDeviceAsync(user);
        using var newcomer = api.Client(pendingSession);
        var route = TestApi.B64(TestApi.Random(32));
        Assert.Equal(HttpStatusCode.OK, (await newcomer.GetAsync($"/api/v1/routes/{route}")).StatusCode);
        // What the TTL monitor does after an hour.
        var id = Server.B64.Exact(pendingId, 16)!;
        await factory.Db.Devices.DeleteOneAsync(d => d.Id == id);
        Assert.Equal(HttpStatusCode.Unauthorized, (await newcomer.GetAsync($"/api/v1/routes/{route}")).StatusCode);

        // A second pending session: sliding never takes it past its hard end.
        var (second, _, _) = await NewDeviceAsync(user);
        var hash = System.Security.Cryptography.SHA256.HashData(Server.B64.Exact(second, 32)!);
        var hardEnd = DateTime.UtcNow.AddMinutes(1);
        await factory.Db.Sessions.UpdateOneAsync(s => s.Id == hash, MongoDB.Driver.Builders<Data.SessionDoc>.Update
            .Set(s => s.HardExpiresAt, hardEnd).Set(s => s.ExpiresAt, DateTime.UtcNow.AddSeconds(30)));
        using var busy = api.Client(second);
        Assert.Equal(HttpStatusCode.OK, (await busy.GetAsync($"/api/v1/routes/{route}")).StatusCode);
        var stored = await factory.Db.Sessions.Find(s => s.Id == hash).FirstAsync();
        Assert.True(stored.ExpiresAt <= hardEnd.AddMilliseconds(1));
        await factory.Db.Sessions.UpdateOneAsync(s => s.Id == hash, MongoDB.Driver.Builders<Data.SessionDoc>.Update
            .Set(s => s.HardExpiresAt, DateTime.UtcNow.AddSeconds(-1)));
        Assert.Equal(HttpStatusCode.Unauthorized, (await busy.GetAsync($"/api/v1/routes/{route}")).StatusCode);
    }

    [Fact]
    public async Task A_password_change_drops_devices_still_being_linked()
    {
        var (_, user) = await api.AdminAndUserAsync();
        var (pendingSession, _, _) = await NewDeviceAsync(user);
        var response = await api.SetPasswordAsync(user, 0, "fresh password",
            new[] { new { deviceId = user.DeviceId, wrappedMk = TestApi.B64(TestApi.Random(112)) } });
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        using var newcomer = api.Client(pendingSession);
        Assert.Equal(HttpStatusCode.Unauthorized, (await newcomer.PutAsync("/api/v1/devices/self/wrap",
            TestApi.Body(new { wrappedMk = TestApi.B64(TestApi.Random(112)) }))).StatusCode);
        using var existing = api.Client(user.Session);
        Assert.Single((await TestApi.Json(await existing.GetAsync("/api/v1/devices"))).AsArray());
    }

    [Fact]
    public async Task Pending_devices_per_account_are_bounded()
    {
        var (_, user) = await api.AdminAndUserAsync();
        for (var i = 0; i < 7; i++) await NewDeviceAsync(user);
        using var existing = api.Client(user.Session);
        var devices = (await TestApi.Json(await existing.GetAsync("/api/v1/devices"))).AsArray();
        Assert.Equal(5, devices.Count(d => (string)d!["state"]! == "pending"));
    }

    [Theory]
    [InlineData("http://push.example.org/x")]
    [InlineData("https://127.0.0.1/x")]
    [InlineData("https://10.1.2.3/x")]
    [InlineData("https://[::1]/x")]
    [InlineData("https://user:pw@push.example.org/x")]
    [InlineData("not a url")]
    public async Task A_push_endpoint_must_be_public_https(string endpoint)
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var response = await client.PutAsync("/api/v1/devices/self/push", TestApi.Body(new { endpoint, routes = Array.Empty<string>() }));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task The_device_list_names_no_one_else()
    {
        var (admin, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var devices = (await TestApi.Json(await client.GetAsync("/api/v1/devices"))).AsArray();
        Assert.DoesNotContain(devices, d => (string)d!["deviceId"]! == admin.DeviceId);
        Assert.Equal(["createdAt", "deviceId", "publicKey", "state"], devices[0]!.AsObject().Select(p => p.Key).Order().ToArray());
    }
}
