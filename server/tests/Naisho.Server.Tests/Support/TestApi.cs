// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Naisho.Server.Accounts;
using NSec.Cryptography;

namespace Naisho.Server.Tests.Support;

/// <summary>An account as a client holds it after registration or login.</summary>
public sealed class TestAccount
{
    public required string LoginName { get; init; }
    public required string Password { get; init; }
    public required string AccountId { get; init; }
    public required string DeviceId { get; set; }
    public required Key DeviceKey { get; init; }
    public required string Session { get; set; }
    public byte[] WrappedMk { get; set; } = [];
    public bool IsAdmin { get; init; }
}

/// <summary>The client side of the API, enough to drive every endpoint from a test.</summary>
public sealed class TestApi(NaishoFactory factory)
{
    public NaishoFactory Factory => factory;

    public HttpClient Client(string? session = null)
    {
        var client = factory.CreateClient();
        if (session is not null) client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", session);
        return client;
    }

    public static string B64(byte[] bytes) => Server.B64.Encode(bytes);

    public static byte[] Random(int n) => System.Security.Cryptography.RandomNumberGenerator.GetBytes(n);

    public static Key NewDeviceKey() => Key.Create(SignatureAlgorithm.Ed25519, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });

    public static string PublicKey(Key key) => B64(key.PublicKey.Export(KeyBlobFormat.RawPublicKey));

    public static async Task<JsonNode> Json(HttpResponseMessage response)
    {
        var text = await response.Content.ReadAsStringAsync();
        return JsonNode.Parse(text) ?? throw new InvalidOperationException("empty body");
    }

    public static StringContent Body(object value) =>
        new(JsonSerializer.Serialize(value, new JsonSerializerOptions(JsonSerializerDefaults.Web)), Encoding.UTF8, "application/json");

    public static StringContent RawJson(string json) => new(json, Encoding.UTF8, "application/json");

    public string SetupCode() => factory.Get<SetupToken>().Issue();

    /// <summary>The two registration requests of spec §4.1: slot 0 with <paramref name="password"/>, slot 1 with a
    /// random password (as the app does when no duress password is set).</summary>
    public static (byte[][] States, string[] Requests, string[] Passwords) RegistrationRequests(string password)
    {
        var duress = B64(Random(24));
        var s0 = OpaqueClient.RegistrationStart(password);
        var s1 = OpaqueClient.RegistrationStart(duress);
        return ([s0.State, s1.State], [s0.Request, s1.Request], [password, duress]);
    }

    /// <summary>Finishes both slots of <see cref="RegistrationRequests"/> against the server's responses.</summary>
    public static string[] RegistrationRecords((byte[][] States, string[] Requests, string[] Passwords) started, JsonNode responses) =>
        [.. Enumerable.Range(0, 2).Select(i => OpaqueClient.RegistrationFinish(started.States[i], started.Passwords[i], (string)responses[i]!).Record)];

    /// <summary>Registers an account with <paramref name="code"/> (an invite secret or the setup token).</summary>
    public async Task<TestAccount> RegisterAsync(string code, string? loginName = null, string password = "correct horse battery")
    {
        loginName ??= "user-" + Guid.NewGuid().ToString("N")[..10];
        using var client = Client();
        var requests = RegistrationRequests(password);
        var start = await client.PostAsync("/api/v1/register/start", Body(new { code, loginName, registrationRequests = requests.Requests }));
        Assert.Equal(HttpStatusCode.OK, start.StatusCode);
        var started = await Json(start);
        var records = RegistrationRecords(requests, started["registrationResponses"]!);
        var key = NewDeviceKey();
        var wrappedMk = Random(112);
        var finish = await client.PostAsync("/api/v1/register/finish", Body(new
        {
            registrationId = (string)started["registrationId"]!,
            registrationRecords = records,
            devicePublicKey = PublicKey(key),
            wrappedMk = B64(wrappedMk),
        }));
        Assert.Equal(HttpStatusCode.OK, finish.StatusCode);
        var finished = await Json(finish);
        Assert.Equal((string)started["accountId"]!, (string)finished["accountId"]!);
        return new TestAccount
        {
            LoginName = loginName,
            Password = password,
            AccountId = (string)finished["accountId"]!,
            DeviceId = (string)finished["deviceId"]!,
            DeviceKey = key,
            Session = (string)finished["session"]!,
            WrappedMk = wrappedMk,
            IsAdmin = (bool)finished["isAdmin"]!,
        };
    }

    /// <summary>The instance's admin: registered with the setup token on first use, then shared by the tests of
    /// one factory (there is only one setup token per instance).</summary>
    public Task<TestAccount> RegisterAdminAsync()
    {
        lock (factory) return factory.Admin ??= RegisterAsync(SetupCode());
    }

    public async Task<string> InviteAsync(TestAccount admin)
    {
        using var client = Client(admin.Session);
        var response = await client.PostAsync("/api/v1/admin/invites", Body(new { expiresHours = 1 }));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var code = (string)(await Json(response))["code"]!;
        Assert.StartsWith("naisho-invite:https://naisho.test#", code);
        return code[(code.IndexOf('#') + 1)..];
    }

    /// <summary>An admin and a user invited by them.</summary>
    public async Task<(TestAccount Admin, TestAccount User)> AdminAndUserAsync()
    {
        var admin = await RegisterAdminAsync();
        var user = await RegisterAsync(await InviteAsync(admin));
        return (admin, user);
    }

    public sealed record LoginStarted(string LoginId, string[] Responses, byte[][] States, string[] Passwords, HttpResponseMessage Raw);

    /// <summary>Login start with both slots tried with <paramref name="password"/>, as the app does (spec §4.2).</summary>
    public async Task<LoginStarted> LoginStartAsync(string loginName, string password, string? clientAddress = null)
    {
        using var client = Client();
        var s0 = OpaqueClient.LoginStart(password);
        var s1 = OpaqueClient.LoginStart(password);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/login/start")
        {
            Content = Body(new { loginName, startLoginRequests = new[] { s0.Request, s1.Request } }),
        };
        if (clientAddress is not null) request.Headers.Add(TestAddressFilter.Header, clientAddress);
        var response = await client.SendAsync(request);
        if (response.StatusCode != HttpStatusCode.OK) return new LoginStarted("", [], [], [], response);
        var json = await Json(response);
        var responses = json["loginResponses"]!.AsArray().Select(r => (string)r!).ToArray();
        return new LoginStarted((string)json["loginId"]!, responses, [s0.State, s1.State], [password, password], response);
    }

    /// <summary>Tries both slots, finishes the one that opens (or slot 0 with a bogus finish when none does), as
    /// the device <paramref name="deviceId"/> signing with <paramref name="key"/>, or as a new device.</summary>
    public async Task<(HttpResponseMessage Response, int Slot)> LoginAsync(string loginName, string password, string? deviceId = null,
        Key? key = null, Key? newDeviceKey = null)
    {
        var started = await LoginStartAsync(loginName, password);
        Assert.Equal(HttpStatusCode.OK, started.Raw.StatusCode);
        var slot = 0;
        string finish = B64(Random(64));
        for (var s = 0; s < 2; s++)
        {
            if (OpaqueClient.LoginFinish(started.States[s], password, started.Responses[s]) is { } done)
            {
                slot = s;
                finish = done.Finish;
                break;
            }
        }
        var loginIdBytes = Server.B64.Exact(started.LoginId, 16)!;
        string? signature = null;
        if (key is not null)
            signature = B64(SignatureAlgorithm.Ed25519.Sign(key, [.. Encoding.UTF8.GetBytes("naisho/v1/login"), .. loginIdBytes]));
        using var client = Client();
        var response = await client.PostAsync("/api/v1/login/finish", Body(new Dictionary<string, object?>
        {
            ["loginId"] = started.LoginId,
            ["slot"] = slot,
            ["finishLoginRequest"] = finish,
            ["deviceId"] = deviceId,
            ["deviceSignature"] = signature,
            ["devicePublicKey"] = newDeviceKey is null ? null : PublicKey(newDeviceKey),
        }.Where(kv => kv.Value is not null).ToDictionary()));
        return (response, slot);
    }

    /// <summary>A re-authentication (spec §4.5): a login with the account's password from its own full session.</summary>
    public async Task<HttpResponseMessage> ReauthLoginAsync(string session, string loginName, string password)
    {
        var started = await LoginStartAsync(loginName, password);
        Assert.Equal(HttpStatusCode.OK, started.Raw.StatusCode);
        var slot = 0;
        string finish = B64(Random(64));
        for (var s = 0; s < 2; s++)
        {
            if (OpaqueClient.LoginFinish(started.States[s], password, started.Responses[s]) is { } done)
            {
                slot = s;
                finish = done.Finish;
                break;
            }
        }
        using var client = Client(session);
        return await client.PostAsync("/api/v1/login/finish", Body(new { loginId = started.LoginId, slot, finishLoginRequest = finish, reauth = true }));
    }

    /// <summary>A fresh re-authentication token of <paramref name="account"/>'s session.</summary>
    public async Task<string> ReauthAsync(TestAccount account)
    {
        var response = await ReauthLoginAsync(account.Session, account.LoginName, account.Password);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (string)(await Json(response))["reauthToken"]!;
    }

    /// <summary>A client with <paramref name="account"/>'s session and a fresh re-authentication token.</summary>
    public async Task<HttpClient> ReauthClientAsync(TestAccount account)
    {
        var client = Client(account.Session);
        client.DefaultRequestHeaders.Add("X-Naisho-Reauth", await ReauthAsync(account));
        return client;
    }

    /// <summary>Sets a password for <paramref name="slot"/> through the logged-in account (slot 1 = duress).</summary>
    public async Task<HttpResponseMessage> SetPasswordAsync(TestAccount account, int slot, string password, object? rewraps = null)
    {
        using var client = await ReauthClientAsync(account);
        var (state, request) = OpaqueClient.RegistrationStart(password);
        var start = await client.PostAsync("/api/v1/account/opaque/start", Body(new { slot, registrationRequest = request }));
        Assert.Equal(HttpStatusCode.OK, start.StatusCode);
        var (record, _) = OpaqueClient.RegistrationFinish(state, password, (string)(await Json(start))["registrationResponse"]!);
        var body = new Dictionary<string, object?> { ["slot"] = slot, ["registrationRecord"] = record };
        if (rewraps is not null) body["rewraps"] = rewraps;
        return await client.PostAsync("/api/v1/account/opaque/finish", Body(body));
    }
}
