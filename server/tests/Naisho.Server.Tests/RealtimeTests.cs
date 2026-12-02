// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using MongoDB.Driver;
using Naisho.Server.Data;
using Naisho.Server.Realtime;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>The WebSocket's resource limits and its tie to the session (audit H4, H5, M4).</summary>
public sealed class RealtimeTests
{
    private static async Task<NaishoFactory> FactoryAsync()
    {
        var factory = new NaishoFactory();
        factory.Settings["Naisho:Realtime:SessionCheckSeconds"] = "1";
        await factory.InitializeAsync();
        return factory;
    }

    /// <summary>Audit M4: a socket ends when its session does, not when the client next pings.</summary>
    [Fact]
    public async Task A_socket_closes_when_its_session_is_gone()
    {
        await using var factory = await FactoryAsync();
        var api = new TestApi(factory);
        var (_, user) = await api.AdminAndUserAsync();
        await using var ws = await WsClient.AuthenticatedAsync(factory, user.Session);
        // What the TTL monitor does at expiry.
        var accountId = Server.B64.Exact(user.AccountId, 16)!;
        await factory.Db.Sessions.DeleteManyAsync(s => s.AccountId == accountId);
        Assert.True(await ws.ClosedAsync(5000));
    }

    /// <summary>Audit M3/M4: a pending device removed by its TTL takes its socket with it.</summary>
    [Fact]
    public async Task A_pending_socket_closes_when_its_device_is_gone()
    {
        await using var factory = await FactoryAsync();
        var api = new TestApi(factory);
        var (_, user) = await api.AdminAndUserAsync();
        var (login, _) = await api.LoginAsync(user.LoginName, user.Password, newDeviceKey: TestApi.NewDeviceKey());
        var pending = await TestApi.Json(login);
        await using var ws = await WsClient.AuthenticatedAsync(factory, (string)pending["session"]!);
        var deviceId = Server.B64.Exact((string)pending["pendingDeviceId"]!, 16)!;
        await factory.Db.Devices.DeleteOneAsync(d => d.Id == deviceId);
        Assert.True(await ws.ClosedAsync(5000));
    }

    /// <summary>Spec §7: a device still being linked has no contacts and no business watching SSK wraps.</summary>
    [Fact]
    public async Task A_pending_session_cannot_watch_wraps()
    {
        await using var factory = await FactoryAsync();
        var api = new TestApi(factory);
        var (_, user) = await api.AdminAndUserAsync();
        var (login, _) = await api.LoginAsync(user.LoginName, user.Password, newDeviceKey: TestApi.NewDeviceKey());
        await using var ws = await WsClient.AuthenticatedAsync(factory, (string)(await TestApi.Json(login))["session"]!);
        await ws.WatchAsync(TestApi.Random(32));
        var nack = await ws.ReceiveAsync();
        Assert.Equal("nack", nack["t"]);
        Assert.Equal("forbidden", nack["e"]);
    }

    /// <summary>Audit H4: unauthenticated sockets are few per address.</summary>
    [Fact]
    public async Task Unauthenticated_sockets_are_capped_per_address()
    {
        await using var factory = await FactoryAsync();
        var open = new List<WsClient>();
        try
        {
            for (var i = 0; i < SocketLimits.MaxUnauthenticatedPerAddress; i++)
                open.Add(await WsClient.ConnectAsync(factory, clientAddress: "198.51.100.7"));
            await Assert.ThrowsAnyAsync<Exception>(() => WsClient.ConnectAsync(factory, clientAddress: "198.51.100.7"));
            // Another address is not affected.
            open.Add(await WsClient.ConnectAsync(factory, clientAddress: "198.51.100.8"));
        }
        finally
        {
            foreach (var ws in open) await ws.DisposeAsync();
        }
        // Once they are gone (closed by the client here), the address may connect again.
        await Task.Delay(500);
        await using var again = await WsClient.ConnectAsync(factory, clientAddress: "198.51.100.7");
    }

    [Fact]
    public void The_unauthenticated_total_is_capped()
    {
        var limits = new SocketLimits();
        var tickets = new List<IDisposable>();
        for (var i = 0; i < SocketLimits.MaxUnauthenticated; i++) tickets.Add(limits.EnterUnauthenticated([(byte)(i >> 8), (byte)i, 1])!);
        Assert.Null(limits.EnterUnauthenticated([9, 9, 9]));
        tickets[0].Dispose();
        tickets[0].Dispose();
        Assert.NotNull(limits.EnterUnauthenticated([9, 9, 9]));
        Assert.Null(limits.EnterUnauthenticated([9, 9, 8]));
    }

    /// <summary>Audit H4: the frame before authentication is tiny.</summary>
    [Fact]
    public async Task An_oversized_first_frame_closes_the_socket()
    {
        await using var factory = await FactoryAsync();
        await using var ws = await WsClient.ConnectAsync(factory);
        await ws.SendRawAsync(TestApi.Random(WebSocketEndpoint.MaxAuthFrame + 1));
        Assert.True(await ws.ClosedAsync(5000));
    }

    /// <summary>Audit H5: a session and an account hold a bounded number of sockets.</summary>
    [Fact]
    public async Task Sockets_per_session_are_capped()
    {
        await using var factory = await FactoryAsync();
        var api = new TestApi(factory);
        var (_, user) = await api.AdminAndUserAsync();
        var open = new List<WsClient>();
        try
        {
            for (var i = 0; i < Hub.MaxPerSession; i++) open.Add(await WsClient.AuthenticatedAsync(factory, user.Session));
            await using var extra = await WsClient.ConnectAsync(factory);
            await extra.AuthenticateAsync(user.Session);
            Assert.True(await extra.ClosedAsync(5000));
        }
        finally
        {
            foreach (var ws in open) await ws.DisposeAsync();
        }
    }

    private static SessionDoc Session(byte[]? account = null) => new()
    {
        Id = TestApi.Random(32), AccountId = account ?? TestApi.Random(16), DeviceId = TestApi.Random(16), Scope = Scopes.Full,
    };

    /// <summary>Audit H5: a socket that does not read is closed once its queue holds the budget, not buffered on.</summary>
    [Fact]
    public void A_slow_reader_is_closed_at_its_byte_budget()
    {
        var c = new Connection(Session());
        var frame = new byte[256 * 1024];
        var sent = 0;
        while (!c.Closed.IsCancellationRequested && sent < 1000)
        {
            c.Send(frame);
            sent++;
        }
        Assert.True(c.Closed.IsCancellationRequested);
        Assert.True((long)sent * frame.Length <= Connection.MaxQueuedBytes + frame.Length);
        Assert.True(c.QueuedBytes <= Connection.MaxQueuedBytes);
    }

    /// <summary>Audit H5: one message is encoded once, whatever the number of subscribers; messages waiting behind a
    /// backlog count against the budget too.</summary>
    [Fact]
    public void Delivery_shares_one_encoding_and_waiting_counts()
    {
        var hub = new Hub();
        var route = TestApi.Random(32);
        var key = Server.B64.Encode(route);
        var a = new Connection(Session());
        var b = new Connection(Session());
        foreach (var c in new[] { a, b })
        {
            Assert.True(hub.Add(c));
            c.Routes[key] = new RouteSubscription(0) { Syncing = false };
            hub.Subscribe(c, key);
        }
        hub.Deliver(new MessageDoc { Route = route, Seq = 1, Kind = "app", Body = TestApi.Random(100), CreatedAt = DateTime.UtcNow });
        Assert.True(a.Outgoing.Reader.TryRead(out var fa));
        Assert.True(b.Outgoing.Reader.TryRead(out var fb));
        Assert.Same(fa, fb);

        var syncing = new Connection(Session());
        Assert.True(hub.Add(syncing));
        syncing.Routes[key] = new RouteSubscription(0);
        hub.Subscribe(syncing, key);
        var big = TestApi.Random(200 * 1024);
        for (var seq = 2; seq < 100 && !syncing.Closed.IsCancellationRequested; seq++)
            hub.Deliver(new MessageDoc { Route = route, Seq = seq, Kind = "app", Body = big, CreatedAt = DateTime.UtcNow });
        Assert.True(syncing.Closed.IsCancellationRequested);
    }

    [Fact]
    public void An_account_holds_at_most_its_share_of_sockets()
    {
        var hub = new Hub();
        var account = TestApi.Random(16);
        for (var i = 0; i < Hub.MaxPerAccount; i++) Assert.True(hub.Add(new Connection(Session(account))));
        var extra = new Connection(Session(account));
        Assert.False(hub.Add(extra));
        Assert.True(hub.Add(new Connection(Session())));
    }
}
