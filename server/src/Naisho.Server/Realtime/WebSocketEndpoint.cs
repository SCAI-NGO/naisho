// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Buffers;
using System.Net.WebSockets;
using Microsoft.Extensions.Options;
using Naisho.Server.Api;
using Naisho.Server.Auth;
using Naisho.Server.Data;
using Naisho.Server.Http;
using Naisho.Server.Routes;

namespace Naisho.Server.Realtime;

/// <summary><c>/api/v1/ws</c> (spec §5.1): binary MessagePack frames; the first client frame authenticates.</summary>
public static class WebSocketEndpoint
{
    public static readonly TimeSpan AuthTimeout = TimeSpan.FromSeconds(10);
    public const int MaxRoutesPerConnection = 5000;
    public const int MaxWatchesPerConnection = 5000;
    /// <summary>The auth frame is a map of two short strings; anything larger before authentication closes the socket
    /// (audit H4: no full-size buffer for a socket that has not proved anything).</summary>
    public const int MaxAuthFrame = 256;
    /// <summary>The buffer every authenticated socket keeps; a larger frame borrows a pooled buffer while it lasts.</summary>
    public const int SmallBuffer = 4096;

    public static void Map(RouteGroupBuilder api) => api.Map("/ws", Accept);

    private static async Task Accept(HttpContext http, Sessions sessions, Hub hub, RouteStore store, RateLimiter limiter,
        InstanceSettings settings, CorsPolicy cors, SocketLimits limits, ClientAddress address, IOptions<NaishoOptions> options,
        ILoggerFactory logs, TimeProvider time)
    {
        if (!http.WebSockets.IsWebSocketRequest)
        {
            http.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }
        // A browser always names its origin; refuse pages other than the app's (no cookies are used, but still).
        var origin = http.Request.Headers.Origin.ToString();
        if (origin.Length > 0 && !cors.Allows(origin))
        {
            http.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }
        SessionDoc? session;
        WebSocket socket;
        // Sockets that have not authenticated yet are few per address and few in all (audit H4).
        using (var ticket = limits.EnterUnauthenticated(address.Of(http)))
        {
            if (ticket is null)
            {
                http.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                return;
            }
            socket = await http.WebSockets.AcceptWebSocketAsync();
            using var authTimeout = CancellationTokenSource.CreateLinkedTokenSource(http.RequestAborted);
            authTimeout.CancelAfter(AuthTimeout);
            try
            {
                using var first = await ReceiveAsync(socket, new byte[MaxAuthFrame], MaxAuthFrame, authTimeout.Token);
                var frame = first is { } f ? Frames.Parse(f.Data) : null;
                session = frame is { T: "auth", Session: not null } ? await sessions.ValidateAsync(frame.Session, authTimeout.Token) : null;
            }
            catch (OperationCanceledException) { session = null; }
            catch (WebSocketException)
            {
                socket.Dispose();
                return;
            }
        }
        using (socket)
        {
            if (session is null)
            {
                await CloseAsync(socket, WebSocketCloseStatus.PolicyViolation);
                return;
            }
            var connection = new Connection(session);
            if (!hub.Add(connection))
            {
                await CloseAsync(socket, WebSocketCloseStatus.PolicyViolation);
                return;
            }
            await RunAsync(http, socket, connection, sessions, hub, store, limiter, settings, options.Value.Realtime, logs, time);
        }
    }

    private static async Task RunAsync(HttpContext http, WebSocket socket, Connection connection, Sessions sessions, Hub hub,
        RouteStore store, RateLimiter limiter, InstanceSettings settings, RealtimeOptions options, ILoggerFactory logs, TimeProvider time)
    {
        var log = logs.CreateLogger("Naisho.Server.Realtime.WebSocket");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(http.RequestAborted, connection.Closed.Token);
        var ct = linked.Token;
        connection.Send(Frames.Ok(settings.Current.MessageRetentionDays, settings.Current.AttachmentRetentionDays, time.GetUtcNow().ToUnixTimeMilliseconds()));
        var writer = WriteLoopAsync(socket, connection, ct);
        // The socket lives only as long as its session (audit M4): re-checked on a timer, not just when the client
        // pings, so logout, expiry, device removal or a deleted pending device end it within one interval.
        var checker = CheckSessionLoopAsync(connection, sessions, TimeSpan.FromSeconds(options.SessionCheckSeconds), log, ct);
        var small = new byte[SmallBuffer];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                using var data = await ReceiveAsync(socket, small, Frames.MaxFrame, ct);
                if (data is null) break;
                var frame = Frames.Parse(data.Data);
                if (frame is null)
                {
                    connection.Send(Frames.Nack(null, "bad-request"));
                    continue;
                }
                switch (frame.T)
                {
                    case "ping":
                        connection.Send(Frames.Pong);
                        break;
                    case "sub" when frame.Subscriptions is not null || frame.Ids is { Count: 0 }:
                        foreach (var (route, after) in frame.Subscriptions ?? [])
                        {
                            if (connection.Routes.Count >= MaxRoutesPerConnection) { connection.Send(Frames.Nack(null, "rate-limited")); break; }
                            if (!await SubscribeAsync(connection, hub, store, route, after, ct)) break;
                        }
                        break;
                    case "unsub" when frame.Ids is not null:
                        foreach (var route in frame.Ids) hub.Unsubscribe(connection, B64.Encode(route));
                        break;
                    // SSK revocations are for full sessions: a device still being linked has no contacts (spec §7).
                    case "watch" when frame.Ids is not null && connection.Scope != Scopes.Full:
                        connection.Send(Frames.Nack(null, "forbidden"));
                        break;
                    case "watch" when frame.Ids is not null:
                        foreach (var wrap in frame.Ids)
                        {
                            if (connection.Watches.Count >= MaxWatchesPerConnection) break;
                            hub.Watch(connection, B64.Encode(wrap));
                        }
                        break;
                    case "pub" when frame is { RequestId: not null, Route: not null, Kind: not null, Body: not null }:
                        if (!limiter.Allow("publish", connection.SessionHash, RouteEndpoints.PublishLimitPerMinute, TimeSpan.FromMinutes(1)))
                        {
                            connection.Send(Frames.Nack(frame.RequestId, "rate-limited"));
                            break;
                        }
                        var (seq, error) = await store.PublishAsync(connection.AccountId, frame.Route, frame.Kind, frame.Body, frame.ExpireAfter, ct);
                        connection.Send(error is null ? Frames.Ack(frame.RequestId, seq) : Frames.Nack(frame.RequestId, error));
                        break;
                    default:
                        connection.Send(Frames.Nack(frame.RequestId, "bad-request"));
                        break;
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (WebSocketException) { }
        catch (Exception e)
        {
            log.LogWarning("WebSocket connection failed ({Type})", e.GetType().Name);
        }
        finally
        {
            hub.Remove(connection);
            connection.Close();
            try { await writer; }
            catch (Exception) { }
            try { await checker; }
            catch (Exception) { }
            await CloseAsync(socket, WebSocketCloseStatus.NormalClosure);
        }
    }

    private static async Task CheckSessionLoopAsync(Connection connection, Sessions sessions, TimeSpan interval, ILogger log, CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(interval);
            while (await timer.WaitForNextTickAsync(ct))
            {
                if (!await sessions.TouchAsync(connection.SessionHash, ct))
                {
                    connection.Close();
                    return;
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception e)
        {
            // When the check cannot run, the socket cannot be vouched for.
            log.LogWarning("WebSocket session check failed ({Type})", e.GetType().Name);
            connection.Close();
        }
    }

    /// <summary>Backlog after <paramref name="after"/>, then live messages, in order and without repeats. False when
    /// the connection closed meanwhile (a backlog it would not take).</summary>
    private static async Task<bool> SubscribeAsync(Connection connection, Hub hub, RouteStore store, byte[] route, long after, CancellationToken ct)
    {
        var key = B64.Encode(route);
        if (connection.Routes.ContainsKey(key)) hub.Unsubscribe(connection, key);
        var sub = new RouteSubscription(after);
        connection.Routes[key] = sub;
        hub.Subscribe(connection, key);
        var cursor = after;
        while (true)
        {
            var page = await store.ReadAsync(route, cursor, RouteStore.MaxBacklogPage, ct);
            foreach (var m in page)
            {
                cursor = m.Seq;
                byte[]? frame = null;
                lock (sub)
                {
                    if (m.Seq > sub.Last)
                    {
                        sub.Last = m.Seq;
                        frame = Frames.Message(m);
                    }
                }
                // The backlog waits for room in the queue, for a while; live delivery never does.
                if (frame is not null && !await connection.SendWhenRoomAsync(frame, ct)) return false;
            }
            if (page.Count == 0) break;
        }
        lock (sub)
        {
            sub.Syncing = false;
            foreach (var (seq, frame) in sub.Waiting.OrderBy(w => w.Seq))
            {
                if (seq <= sub.Last)
                {
                    connection.Release(frame.Length);
                    continue;
                }
                sub.Last = seq;
                connection.SendReserved(frame);
            }
            sub.Waiting.Clear();
        }
        return true;
    }

    private static async Task WriteLoopAsync(WebSocket socket, Connection connection, CancellationToken ct)
    {
        try
        {
            await foreach (var frame in connection.Outgoing.Reader.ReadAllAsync(ct))
            {
                // A client that stops reading stalls the send: it gets a bounded time, then the socket closes (audit H5).
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(Connection.SendTimeout);
                try { await socket.SendAsync(frame, WebSocketMessageType.Binary, true, timeout.Token); }
                finally { connection.Release(frame.Length); }
            }
        }
        catch (OperationCanceledException) { }
        catch (WebSocketException) { }
        finally
        {
            connection.Close();
            while (connection.Outgoing.Reader.TryRead(out var left)) connection.Release(left.Length);
        }
    }

    /// <summary>A received frame; a pooled buffer goes back to the pool when it is disposed.</summary>
    private sealed class Received(byte[] buffer, int length, bool pooled) : IDisposable
    {
        public ReadOnlyMemory<byte> Data => buffer.AsMemory(0, length);

        public void Dispose()
        {
            if (pooled) ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>One whole binary message of at most <paramref name="max"/> bytes; null when the client closed. A text
    /// or oversized message also gives null (the socket then closes). Small frames use <paramref name="small"/>;
    /// a larger one borrows a pooled buffer.</summary>
    private static async Task<Received?> ReceiveAsync(WebSocket socket, byte[] small, int max, CancellationToken ct)
    {
        var first = await socket.ReceiveAsync(small.AsMemory(), ct);
        if (first.MessageType != WebSocketMessageType.Binary) return null;
        if (first.EndOfMessage) return first.Count > max ? null : new Received(small, first.Count, pooled: false);
        if (max <= small.Length) return null;
        var buffer = ArrayPool<byte>.Shared.Rent(max + 1);
        try
        {
            small.AsSpan(0, first.Count).CopyTo(buffer);
            var length = first.Count;
            while (true)
            {
                if (length > max) break;
                var result = await socket.ReceiveAsync(buffer.AsMemory(length, max + 1 - length), ct);
                if (result.MessageType != WebSocketMessageType.Binary) break;
                length += result.Count;
                if (result.EndOfMessage)
                {
                    if (length > max) break;
                    var received = new Received(buffer, length, pooled: true);
                    buffer = null;
                    return received;
                }
            }
            return null;
        }
        finally
        {
            if (buffer is not null) ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task CloseAsync(WebSocket socket, WebSocketCloseStatus status)
    {
        if (socket.State is not (WebSocketState.Open or WebSocketState.CloseReceived)) return;
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await socket.CloseOutputAsync(status, null, timeout.Token);
        }
        catch (Exception) { }
    }
}

/// <summary>Sockets that have not authenticated yet: at most a few per client address and a bounded number in all
/// (audit H4). Addresses are the rate limiter's keys, held only while the socket waits.</summary>
public sealed class SocketLimits
{
    public const int MaxUnauthenticatedPerAddress = 8;
    public const int MaxUnauthenticated = 512;

    private readonly Dictionary<string, int> perAddress = new();
    private int total;
    private readonly Lock gate = new();

    public IDisposable? EnterUnauthenticated(byte[] address)
    {
        var key = Convert.ToHexString(Hashing.Sha256(address));
        lock (gate)
        {
            if (total >= MaxUnauthenticated || perAddress.GetValueOrDefault(key) >= MaxUnauthenticatedPerAddress) return null;
            total++;
            perAddress[key] = perAddress.GetValueOrDefault(key) + 1;
        }
        return new Ticket(this, key);
    }

    private void Leave(string key)
    {
        lock (gate)
        {
            total--;
            if (perAddress.TryGetValue(key, out var n) && n > 1) perAddress[key] = n - 1;
            else perAddress.Remove(key);
        }
    }

    private sealed class Ticket(SocketLimits owner, string key) : IDisposable
    {
        private int disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) == 0) owner.Leave(key);
        }
    }
}
