// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>Spec §13.</summary>
public sealed class AdminTests(NaishoFactory factory) : IClassFixture<NaishoFactory>
{
    private readonly TestApi api = new(factory);

    [Theory]
    [InlineData("GET", "/api/v1/admin/invites")]
    [InlineData("POST", "/api/v1/admin/invites")]
    [InlineData("GET", "/api/v1/admin/accounts")]
    [InlineData("GET", "/api/v1/admin/settings")]
    [InlineData("PUT", "/api/v1/admin/settings")]
    [InlineData("DELETE", "/api/v1/admin/accounts/AAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("PATCH", "/api/v1/admin/accounts/AAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("DELETE", "/api/v1/admin/invites/AAAAAAAAAAAAAAAAAAAAAA")]
    public async Task Admin_endpoints_need_an_admin(string method, string path)
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var request = new HttpRequestMessage(new HttpMethod(method), path);
        if (method is "POST" or "PUT" or "PATCH") request.Content = TestApi.Body(new { });
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(request)).StatusCode);
        using var anonymous = api.Client();
        var again = new HttpRequestMessage(new HttpMethod(method), path);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.SendAsync(again)).StatusCode);
    }

    [Fact]
    public async Task Invites_are_created_listed_and_revoked()
    {
        var admin = await api.RegisterAdminAsync();
        using var client = api.Client(admin.Session);
        var created = await TestApi.Json(await client.PostAsync("/api/v1/admin/invites", TestApi.Body(new { expiresHours = 2 })));
        var inviteId = (string)created["inviteId"]!;
        var code = (string)created["code"]!;
        Assert.Matches("^naisho-invite:https://naisho\\.test#[A-Za-z0-9_-]{43}$", code);
        Assert.InRange((DateTime)created["expiresAt"]!, DateTime.UtcNow.AddHours(1.9), DateTime.UtcNow.AddHours(2.1));
        var listed = (await TestApi.Json(await client.GetAsync("/api/v1/admin/invites"))).AsArray();
        var entry = listed.Single(i => (string)i!["inviteId"]! == inviteId)!;
        Assert.Equal("", (string)entry["code"]!);
        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync($"/api/v1/admin/invites/{inviteId}")).StatusCode);
        using var anonymous = api.Client();
        var (_, request) = OpaqueClient.RegistrationStart("pw");
        var start = await anonymous.PostAsync("/api/v1/register/start", TestApi.Body(new { code = code[(code.IndexOf('#') + 1)..], loginName = "late", registrationRequest = request }));
        Assert.Equal(HttpStatusCode.Forbidden, start.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/admin/invites", TestApi.Body(new { expiresHours = 169 }))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/admin/invites", TestApi.Body(new { expiresHours = 0 }))).StatusCode);
    }

    [Fact]
    public async Task Accounts_are_listed_without_names()
    {
        var (admin, user) = await api.AdminAndUserAsync();
        using var client = api.Client(admin.Session);
        var accounts = (await TestApi.Json(await client.GetAsync("/api/v1/admin/accounts"))).AsArray();
        var entry = accounts.Single(a => (string)a!["accountId"]! == user.AccountId)!;
        Assert.Equal(["accountId", "createdAt", "devices", "disabled", "isAdmin", "quotaBytes", "usageBytes"],
            entry.AsObject().Select(p => p.Key).Order().ToArray());
        Assert.Equal(1, (int)entry["devices"]!);
        Assert.DoesNotContain(user.LoginName, accounts.ToJsonString());
    }

    [Fact]
    public async Task The_admin_cannot_disable_itself()
    {
        var admin = await api.RegisterAdminAsync();
        using var client = api.Client(admin.Session);
        var patch = new HttpRequestMessage(HttpMethod.Patch, $"/api/v1/admin/accounts/{admin.AccountId}") { Content = TestApi.Body(new { disabled = true }) };
        Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(patch)).StatusCode);
    }

    [Fact]
    public async Task Settings_are_validated()
    {
        var admin = await api.RegisterAdminAsync();
        using var client = api.Client(admin.Session);
        var current = await TestApi.Json(await client.GetAsync("/api/v1/admin/settings"));
        Assert.Equal(30, (int)current["messageRetentionDays"]!);
        Assert.Equal(64, (int)current["maxGroupMembers"]!);
        Assert.Equal(500, (int)current["maxAccounts"]!);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync("/api/v1/admin/settings", TestApi.Body(new
        {
            messageRetentionDays = 0, attachmentRetentionDays = 30, defaultQuotaBytes = 1, instanceCapBytes = 1, maxFileBytes = 1, maxAccounts = 1, maxGroupMembers = 2,
        }))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync("/api/v1/admin/settings", TestApi.Body(new { messageRetentionDays = 10 }))).StatusCode);
    }
}
