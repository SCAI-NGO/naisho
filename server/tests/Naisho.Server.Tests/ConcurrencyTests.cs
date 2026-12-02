// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using MongoDB.Driver;
using Naisho.Server.Api;
using Naisho.Server.Data;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>Audit L3: limits that are counted before an insert hold when requests race.</summary>
public sealed class ConcurrencyTests
{
    [Fact]
    public async Task Racing_registrations_keep_the_account_limit()
    {
        await using var factory = new NaishoFactory();
        await factory.InitializeAsync();
        var api = new TestApi(factory);
        var admin = await api.RegisterAdminAsync();
        var settings = factory.Get<InstanceSettings>();
        var s = settings.Current;
        await settings.SaveAsync(new SettingsDoc
        {
            MessageRetentionDays = s.MessageRetentionDays, AttachmentRetentionDays = s.AttachmentRetentionDays,
            DefaultQuotaBytes = s.DefaultQuotaBytes, InstanceCapBytes = s.InstanceCapBytes, MaxFileBytes = s.MaxFileBytes,
            MaxAccounts = 2, MaxGroupMembers = s.MaxGroupMembers,
        }, CancellationToken.None);

        // Several registrations, each with its own invite, started before any finishes.
        var started = new List<(HttpClient Client, string RegistrationId, string[] Records)>();
        for (var i = 0; i < 6; i++)
        {
            var client = api.Client();
            var requests = TestApi.RegistrationRequests("pw");
            var start = await client.PostAsync("/api/v1/register/start", TestApi.Body(new
            {
                code = await api.InviteAsync(admin), loginName = "racer-" + Guid.NewGuid().ToString("N")[..8], registrationRequests = requests.Requests,
            }));
            Assert.Equal(HttpStatusCode.OK, start.StatusCode);
            var json = await TestApi.Json(start);
            started.Add((client, (string)json["registrationId"]!, TestApi.RegistrationRecords(requests, json["registrationResponses"]!)));
        }
        var results = await Task.WhenAll(started.Select(r => r.Client.PostAsync("/api/v1/register/finish", TestApi.Body(new
        {
            registrationId = r.RegistrationId, registrationRecords = r.Records,
            devicePublicKey = TestApi.PublicKey(TestApi.NewDeviceKey()), wrappedMk = TestApi.B64(TestApi.Random(112)),
        }))));
        Assert.Single(results, r => r.StatusCode == HttpStatusCode.OK);
        Assert.Equal(2, await factory.Db.Accounts.CountDocumentsAsync(FilterDefinition<AccountDoc>.Empty));
    }

    [Fact]
    public async Task Racing_approvals_keep_the_device_limit()
    {
        await using var factory = new NaishoFactory();
        await factory.InitializeAsync();
        var api = new TestApi(factory);
        var (_, user) = await api.AdminAndUserAsync();
        var accountId = Server.B64.Exact(user.AccountId, 16)!;
        // The account is one device short of the limit.
        await factory.Db.Devices.InsertManyAsync(Enumerable.Range(0, AccountEndpoints.MaxDevices - 2).Select(_ => new DeviceDoc
        {
            Id = TestApi.Random(16), AccountId = accountId, PublicKey = TestApi.Random(32), Active = true, CreatedAt = DateTime.UtcNow,
        }));
        var pending = new List<string>();
        for (var i = 0; i < 4; i++)
        {
            var (login, _) = await api.LoginAsync(user.LoginName, user.Password, newDeviceKey: TestApi.NewDeviceKey());
            var json = await TestApi.Json(login);
            using var newcomer = api.Client((string)json["session"]!);
            Assert.Equal(HttpStatusCode.NoContent, (await newcomer.PutAsync("/api/v1/devices/self/wrap",
                TestApi.Body(new { wrappedMk = TestApi.B64(TestApi.Random(112)) }))).StatusCode);
            pending.Add((string)json["pendingDeviceId"]!);
        }
        using var existing = await api.ReauthClientAsync(user);
        var results = await Task.WhenAll(pending.Select(id => existing.PostAsync($"/api/v1/devices/{id}/approve", null)));
        Assert.Single(results, r => r.StatusCode == HttpStatusCode.NoContent);
        Assert.Equal(AccountEndpoints.MaxDevices, await factory.Db.Devices.CountDocumentsAsync(d => d.AccountId == accountId && d.Active));
    }
}
