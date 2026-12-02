// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using MongoDB.Driver;
using Naisho.Server.Accounts;
using Naisho.Server.Data;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

public sealed class RegistrationTests(NaishoFactory factory) : IClassFixture<NaishoFactory>
{
    private readonly TestApi api = new(factory);

    private async Task<HttpResponseMessage> StartAsync(string code, string loginName)
    {
        using var client = api.Client();
        return await client.PostAsync("/api/v1/register/start", TestApi.Body(new { code, loginName, registrationRequests = TestApi.RegistrationRequests("pw").Requests }));
    }

    [Fact]
    public async Task The_setup_token_makes_an_admin_once()
    {
        await using var fresh = new NaishoFactory();
        await fresh.InitializeAsync();
        var api = new TestApi(fresh);
        var setup = api.SetupCode();
        var admin = await api.RegisterAsync(setup);
        var account = await fresh.Db.Accounts.Find(a => a.Id == Server.B64.Exact(admin.AccountId, 16)).FirstAsync(TestContext.Current.CancellationToken);
        Assert.True(account.IsAdmin);
        Assert.True(admin.IsAdmin);
        Assert.False(fresh.Get<SetupToken>().IsActive);
        using var client = api.Client();
        var again = await client.PostAsync("/api/v1/register/start", TestApi.Body(new { code = setup, loginName = "someone-else", registrationRequests = TestApi.RegistrationRequests("pw").Requests }));
        Assert.Equal(HttpStatusCode.Forbidden, again.StatusCode);
        // A new start makes no new token once an admin exists.
        await fresh.Get<SetupToken>().InitialiseAsync(TestContext.Current.CancellationToken);
        Assert.False(fresh.Get<SetupToken>().IsActive);
    }

    [Fact]
    public async Task The_setup_token_is_printed_as_an_invite_code_while_no_admin_exists()
    {
        await using var fresh = new NaishoFactory();
        await fresh.InitializeAsync();
        var token = fresh.Get<SetupToken>();
        var output = new StringWriter();
        var original = Console.Out;
        Console.SetOut(output);
        try { await token.InitialiseAsync(TestContext.Current.CancellationToken); }
        finally { Console.SetOut(original); }
        // Other tests' instances may print at the same time: one of the lines is this instance's token.
        var lines = output.ToString().Split('\n').Select(l => l.Trim()).Where(l => l.StartsWith("naisho-invite:")).ToList();
        Assert.All(lines, l => Assert.Matches("^naisho-invite:https://naisho\\.test#[A-Za-z0-9_-]{43}$", l));
        Assert.Contains(lines, l => token.Matches(Server.B64.Exact(l[(l.IndexOf('#') + 1)..], 32)!));
    }

    [Fact]
    public async Task An_invite_works_exactly_once()
    {
        var admin = await api.RegisterAdminAsync();
        var invite = await api.InviteAsync(admin);
        await api.RegisterAsync(invite);
        var second = await StartAsync(invite, "another-name");
        Assert.Equal(HttpStatusCode.Forbidden, second.StatusCode);
    }

    [Fact]
    public async Task Two_registrations_racing_for_one_invite_leave_one_account()
    {
        var admin = await api.RegisterAdminAsync();
        var invite = await api.InviteAsync(admin);
        using var client = api.Client();
        async Task<HttpResponseMessage> Attempt(string name)
        {
            var requests = TestApi.RegistrationRequests("pw");
            var start = await client.PostAsync("/api/v1/register/start", TestApi.Body(new { code = invite, loginName = name, registrationRequests = requests.Requests }));
            var started = await TestApi.Json(start);
            var records = TestApi.RegistrationRecords(requests, started["registrationResponses"]!);
            return await client.PostAsync("/api/v1/register/finish", TestApi.Body(new
            {
                registrationId = (string)started["registrationId"]!,
                registrationRecords = records,
                devicePublicKey = TestApi.PublicKey(TestApi.NewDeviceKey()),
                wrappedMk = TestApi.B64(TestApi.Random(112)),
            }));
        }
        var a = Guid.NewGuid().ToString("N");
        var b = Guid.NewGuid().ToString("N");
        // Both starts succeed (the code is not consumed yet); only one finish may.
        var results = await Task.WhenAll(Attempt(a), Attempt(b));
        Assert.Single(results, r => r.StatusCode == HttpStatusCode.OK);
        Assert.Single(results, r => r.StatusCode == HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task An_expired_or_unknown_code_is_refused()
    {
        var admin = await api.RegisterAdminAsync();
        var invite = await api.InviteAsync(admin);
        await factory.Db.Invites.UpdateManyAsync(FilterDefinition<InviteDoc>.Empty,
            Builders<InviteDoc>.Update.Set(i => i.ExpiresAt, DateTime.UtcNow.AddMinutes(-1)), cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Forbidden, (await StartAsync(invite, "late")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await StartAsync(TestApi.B64(TestApi.Random(32)), "nobody")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await StartAsync("not-a-code", "nobody")).StatusCode);
    }

    [Fact]
    public async Task A_taken_login_name_is_refused_case_insensitively()
    {
        var admin = await api.RegisterAdminAsync();
        var name = "Taken-" + Guid.NewGuid().ToString("N")[..8];
        await api.RegisterAsync(await api.InviteAsync(admin), name);
        var invite = await api.InviteAsync(admin);
        // Audit L1: the start does not say whether a name is taken; the finish refuses it and the invite stays usable.
        using var client = api.Client();
        var requests = TestApi.RegistrationRequests("pw");
        var start = await client.PostAsync("/api/v1/register/start", TestApi.Body(new { code = invite, loginName = name.ToUpperInvariant(), registrationRequests = requests.Requests }));
        Assert.Equal(HttpStatusCode.OK, start.StatusCode);
        var started = await TestApi.Json(start);
        var finish = await client.PostAsync("/api/v1/register/finish", TestApi.Body(new
        {
            registrationId = (string)started["registrationId"]!, registrationRecords = TestApi.RegistrationRecords(requests, started["registrationResponses"]!),
            devicePublicKey = TestApi.PublicKey(TestApi.NewDeviceKey()), wrappedMk = TestApi.B64(TestApi.Random(112)),
        }));
        Assert.Equal(HttpStatusCode.Conflict, finish.StatusCode);
        Assert.Equal("login-name-taken", (string)(await TestApi.Json(finish))["error"]!);
        await api.RegisterAsync(invite);
    }

    [Fact]
    public async Task The_account_limit_holds()
    {
        var admin = await api.RegisterAdminAsync();
        var settings = factory.Get<InstanceSettings>();
        var count = (int)await factory.Db.Accounts.CountDocumentsAsync(FilterDefinition<AccountDoc>.Empty, cancellationToken: TestContext.Current.CancellationToken);
        var original = settings.Current;
        var limited = new SettingsDoc
        {
            MessageRetentionDays = original.MessageRetentionDays, AttachmentRetentionDays = original.AttachmentRetentionDays,
            DefaultQuotaBytes = original.DefaultQuotaBytes, InstanceCapBytes = original.InstanceCapBytes, MaxFileBytes = original.MaxFileBytes,
            MaxAccounts = count, MaxGroupMembers = original.MaxGroupMembers,
        };
        await settings.SaveAsync(limited, TestContext.Current.CancellationToken);
        try
        {
            var response = await StartAsync(await api.InviteAsync(admin), "one-too-many");
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            Assert.Equal("instance-full", (string)(await TestApi.Json(response))["error"]!);
        }
        finally
        {
            limited.MaxAccounts = 500;
            await settings.SaveAsync(limited, TestContext.Current.CancellationToken);
        }
    }

    [Fact]
    public async Task Malformed_registration_input_is_refused()
    {
        var admin = await api.RegisterAdminAsync();
        var invite = await api.InviteAsync(admin);
        using var client = api.Client();
        var requests = TestApi.RegistrationRequests("pw");
        var start = await client.PostAsync("/api/v1/register/start", TestApi.Body(new { code = invite, loginName = "malformed", registrationRequests = requests.Requests }));
        var started = await TestApi.Json(start);
        var record = TestApi.RegistrationRecords(requests, started["registrationResponses"]!);
        var id = (string)started["registrationId"]!;
        // A public key that is not a point, a broken record, a wrap that is too short: all 400, nothing consumed.
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/register/finish", TestApi.Body(new
        { registrationId = id, registrationRecords = record, devicePublicKey = TestApi.B64(new byte[32]), wrappedMk = TestApi.B64(TestApi.Random(112)) }))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/register/finish", TestApi.Body(new
        { registrationId = id, registrationRecords = new[] { "AAAA", record[1] }, devicePublicKey = TestApi.PublicKey(TestApi.NewDeviceKey()), wrappedMk = TestApi.B64(TestApi.Random(112)) }))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/register/finish", TestApi.Body(new
        { registrationId = id, registrationRecords = record, devicePublicKey = TestApi.PublicKey(TestApi.NewDeviceKey()), wrappedMk = TestApi.B64(TestApi.Random(8)) }))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/api/v1/register/finish", TestApi.Body(new
        { registrationId = id, registrationRecords = record, devicePublicKey = TestApi.PublicKey(TestApi.NewDeviceKey()), wrappedMk = TestApi.B64(TestApi.Random(112)) }))).StatusCode);
    }
}
