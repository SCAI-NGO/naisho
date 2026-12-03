// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using System.Text;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>Spec §14: headers, CORS, strict JSON, body limits, health, logging floor, proxy trust.</summary>
public sealed class HardeningTests(NaishoFactory factory) : IClassFixture<NaishoFactory>
{
    private readonly TestApi api = new(factory);

    [Theory]
    [InlineData("/healthz")]
    [InlineData("/api/v1/instance")]
    [InlineData("/api/v1/account")]
    [InlineData("/nowhere")]
    public async Task Every_response_carries_the_security_headers(string path)
    {
        using var client = api.Client();
        var response = await client.GetAsync(path);
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
        Assert.StartsWith("default-src 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Equal("no-store", response.Headers.CacheControl!.ToString());
        Assert.False(response.Headers.Contains("Server"));
    }

    [Theory]
    [InlineData("capacitor://localhost", true)]
    [InlineData("https://localhost", true)]
    [InlineData("http://localhost", true)]
    [InlineData("http://localhost:5173", true)]
    [InlineData("https://naisho.tidesson.net", true)]
    [InlineData("https://naisho.tidesson.net.evil.example", false)]
    [InlineData("https://api.naisho.tidesson.net", false)]
    [InlineData("https://app.naisho.tidesson.net", false)]
    [InlineData("https://scai-ngo.github.io", false)]
    [InlineData("https://evil.github.io", false)]
    [InlineData("https://evil.example", false)]
    [InlineData("null", false)]
    public async Task Cors_allows_only_the_app(string origin, bool allowed)
    {
        using var client = api.Client();
        var preflight = new HttpRequestMessage(HttpMethod.Options, "/api/v1/login/start");
        preflight.Headers.Add("Origin", origin);
        preflight.Headers.Add("Access-Control-Request-Method", "POST");
        preflight.Headers.Add("Access-Control-Request-Headers", "content-type");
        var response = await client.SendAsync(preflight);
        var header = response.Headers.TryGetValues("Access-Control-Allow-Origin", out var values) ? values.Single() : null;
        Assert.Equal(allowed ? origin : null, header);
        Assert.False(response.Headers.Contains("Access-Control-Allow-Credentials"));
    }

    /// <summary>Additions A.1: the PWA calls the API from its own origin with a session and a re-auth token; the
    /// preflight allows exactly those headers and exposes nothing.</summary>
    [Fact]
    public async Task Cors_preflight_for_the_pwa_allows_its_headers_and_exposes_nothing()
    {
        using var client = api.Client();
        var preflight = new HttpRequestMessage(HttpMethod.Options, "/api/v1/devices/abc");
        preflight.Headers.Add("Origin", "https://naisho.tidesson.net");
        preflight.Headers.Add("Access-Control-Request-Method", "DELETE");
        preflight.Headers.Add("Access-Control-Request-Headers", "authorization,x-naisho-reauth,content-type");
        var response = await client.SendAsync(preflight);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal("https://naisho.tidesson.net", response.Headers.GetValues("Access-Control-Allow-Origin").Single());
        var headers = string.Join(",", response.Headers.GetValues("Access-Control-Allow-Headers")).ToLowerInvariant();
        Assert.Contains("authorization", headers);
        Assert.Contains("x-naisho-reauth", headers);
        Assert.Contains("DELETE", string.Join(",", response.Headers.GetValues("Access-Control-Allow-Methods")));
        Assert.False(response.Headers.Contains("Access-Control-Allow-Credentials"));
        Assert.False(response.Headers.Contains("Access-Control-Expose-Headers"));

        var other = new HttpRequestMessage(HttpMethod.Options, "/api/v1/devices/abc");
        other.Headers.Add("Origin", "https://naisho.tidesson.net");
        other.Headers.Add("Access-Control-Request-Method", "DELETE");
        other.Headers.Add("Access-Control-Request-Headers", "x-something-else");
        var refused = await client.SendAsync(other);
        var granted = refused.Headers.TryGetValues("Access-Control-Allow-Headers", out var g) ? string.Join(",", g).ToLowerInvariant() : "";
        Assert.DoesNotContain("x-something-else", granted);

        // An actual request from the PWA's origin carries the allow-origin header and nothing to expose.
        var get = new HttpRequestMessage(HttpMethod.Get, "/api/v1/instance");
        get.Headers.Add("Origin", "https://naisho.tidesson.net");
        var answer = await client.SendAsync(get);
        Assert.Equal("https://naisho.tidesson.net", answer.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.False(answer.Headers.Contains("Access-Control-Expose-Headers"));
    }

    [Theory]
    [InlineData("{\"loginName\":\"a\",\"startLoginRequests\":[\"AAAA\",\"AAAA\"],\"extra\":1}")]
    [InlineData("{\"loginName\":\"a\",\"loginName\":\"b\",\"startLoginRequests\":[\"AAAA\",\"AAAA\"]}")]
    [InlineData("{\"LoginName\":\"a\",\"startLoginRequests\":[\"AAAA\",\"AAAA\"]}")]
    [InlineData("{\"loginName\":\"a\",\"startLoginRequests\":")]
    [InlineData("[]")]
    public async Task Json_is_strict(string json)
    {
        using var client = api.Client();
        var response = await client.PostAsync("/api/v1/login/start", TestApi.RawJson(json));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Numbers_in_strings_are_refused()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/blobs", TestApi.RawJson("{\"size\":\"10\",\"chunkSize\":1024}"))).StatusCode);
    }

    [Fact]
    public async Task Oversized_bodies_are_refused_before_they_are_read()
    {
        using var client = api.Client();
        var big = "{\"loginName\":\"" + new string('a', 20_000) + "\",\"startLoginRequests\":[\"AAAA\",\"AAAA\"]}";
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await client.PostAsync("/api/v1/login/start", TestApi.RawJson(big))).StatusCode);
        // Without a declared length, the stream itself stops at the limit.
        var chunked = new StreamContent(new MemoryStream(Encoding.UTF8.GetBytes(big)));
        chunked.Headers.ContentType = new("application/json");
        var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/login/start") { Content = chunked };
        request.Headers.TransferEncodingChunked = true;
        var response = await client.SendAsync(request);
        Assert.NotEqual(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Health_and_instance_answer_without_a_session()
    {
        using var client = api.Client();
        var health = await client.GetAsync("/healthz");
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        Assert.Equal("ok", await health.Content.ReadAsStringAsync());
        var instance = await TestApi.Json(await client.GetAsync("/api/v1/instance"));
        Assert.Equal(["maxFileBytes", "maxGroupMembers", "retention", "version"], instance.AsObject().Select(p => p.Key).Order().ToArray());
        Assert.Equal(64, (int)instance["maxGroupMembers"]!);
    }

    [Theory]
    [InlineData(null, 8080)]
    [InlineData("http://+:8080", 8080)]
    [InlineData("http://0.0.0.0:5000;https://+:5001", 5000)]
    [InlineData("https://+:443;http://*:9000", 9000)]
    [InlineData("http://localhost", 80)]
    public void The_healthcheck_finds_the_port(string? urls, int port) => Assert.Equal(port, Healthcheck.Port(urls));

    [Fact]
    public async Task Nothing_below_warning_is_logged_whatever_the_configuration_says()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        await client.GetAsync($"/api/v1/routes/{TestApi.B64(TestApi.Random(32))}");
        await client.GetAsync("/nowhere");
        Assert.DoesNotContain(factory.Logs.Lines, l => l.StartsWith("Information") || l.StartsWith("Debug") || l.StartsWith("Trace"));
        Assert.DoesNotContain(factory.Logs.Lines, l => l.Contains("Request starting"));
    }

    [Fact]
    public async Task Forwarded_addresses_count_only_behind_a_trusted_proxy()
    {
        async Task<List<HttpStatusCode>> AttemptsAsync(NaishoFactory f)
        {
            var statuses = new List<HttpStatusCode>();
            using var client = f.CreateClient();
            for (var i = 0; i < 31; i++)
            {
                var (_, request) = OpaqueClient.LoginStart("pw");
                var (_, request2) = OpaqueClient.LoginStart("pw");
                var message = new HttpRequestMessage(HttpMethod.Post, "/api/v1/login/start")
                {
                    Content = TestApi.Body(new { loginName = "n" + i, startLoginRequests = new[] { request, request2 } }),
                };
                message.Headers.Add(TestAddressFilter.Header, "198.51.100.1");
                message.Headers.Add("X-Forwarded-For", $"192.0.2.{i + 1}");
                statuses.Add((await client.SendAsync(message)).StatusCode);
            }
            return statuses;
        }
        // Untrusted (the default): the header is ignored, the connection's address counts.
        Assert.Equal(HttpStatusCode.TooManyRequests, (await AttemptsAsync(factory))[^1]);
        await using var trusted = new NaishoFactory();
        trusted.Settings["Naisho:Proxy:Trusted"] = "true";
        await trusted.InitializeAsync();
        Assert.All(await AttemptsAsync(trusted), s => Assert.Equal(HttpStatusCode.OK, s));
    }
}
