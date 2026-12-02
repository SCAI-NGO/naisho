// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net.WebSockets;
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
    public static readonly TimeSpan SessionCheckInterval = TimeSpan.FromMinutes(5);

    public static void Map(RouteGroupBuilder api) => api.Map("/ws", Accept);

    private static async Task Accept(HttpContext http, Sessions sessions, Hub hub, RouteStore store, RateLimiter limiter,
        InstanceSettings settings, CorsPolicy cors, TimeProvider time, ILoggerFactory logs)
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
        using var socket = await http.WebSockets.AcceptWebSocketAsync();
        var log = logs.CreateLogger("Naisho.Server.Realtime.WebSocket");
        var aborted = http.RequestAborted;
        var buffer = new byte[Frames.MaxFrame + 1];

        // Authentication: the first frame, within the timeout, or the socket closes.
        SessionDoc? session;
        using (var authTimeout = CancellationTokenSource.CreateLinkedTokenSource(aborted))
        {
            authTimeout.CancelAfter(AuthTimeout);
            try
            {
                var first = await ReceiveAsync(socket, buffer, authTimeout.Token);
                var frame = first is { } f ? Frames.Parse(f) : null;
                session = frame is { T: "auth", Session: not null } ? await sessions.ValidateAsync(frame.Session, authTimeout.Token) : null;
            }
            catch (OperationCanceledException) { session = null; }
            catch (WebSocketException) { return; }
        }
        if (session is null)
        {
            await CloseAsync(socket, WebSocketCloseStatus.PolicyViolation);
            return;
        }

        var connection = new Connection(session);
        hub.Add(connection);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(aborted, connection.Closed.Token);
        var ct = linked.Token;
        connection.Send(Frames.Ok(settings.Current.MessageRetentionDays, settings.Current.AttachmentRetentionDays));
        var writer = WriteLoopAsync(socket, connection, ct);
        var lastCheck = time.GetUtcNow();
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var data = await ReceiveAsync(socket, buffer, ct);
                if (data is not { } received) break;
                var frame = Frames.Parse(received);
                if (frame is null)
                {
                    connection.Send(Frames.Nack(null, "bad-request"));
                    continue;
                }
                switch (frame.T)
                {
                    case "ping":
                        // A long-lived socket keeps its session alive, and ends with it.
                        if (time.GetUtcNow() - lastCheck > SessionCheckInterval)
                        {
                            lastCheck = time.GetUtcNow();
                            if (!await sessions.TouchAsync(connection.SessionHash, ct)) return;
                        }
                        connection.Send(Frames.Pong);
                        break;
                    case "sub" when frame.Subscriptions is not null || frame.Ids is { Count: 0 }:
                        foreach (var (route, after) in frame.Subscriptions ?? [])
                        {
                            if (connection.Routes.Count >= MaxRoutesPerConnection) { connection.Send(Frames.Nack(null, "rate-limited")); break; }
                            await SubscribeAsync(connection, hub, store, route, after, ct);
                        }
                        break;
                    case "unsub" when frame.Ids is not null:
                        foreach (var route in frame.Ids) hub.Unsubscribe(connection, B64.Encode(route));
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
                        var (seq, error) = await store.PublishAsync(frame.Route, frame.Kind, frame.Body, ct);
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
            await CloseAsync(socket, WebSocketCloseStatus.NormalClosure);
        }
    }

    /// <summary>Backlog after <paramref name="after"/>, then live messages, in order and without repeats.</summary>
    private static async Task SubscribeAsync(Connection connection, Hub hub, RouteStore store, byte[] route, long after, CancellationToken ct)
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
                // The backlog waits for room in the queue; live delivery never does.
                if (frame is not null) await connection.Outgoing.Writer.WriteAsync(frame, ct);
            }
            if (page.Count < RouteStore.MaxBacklogPage) break;
        }
        lock (sub)
        {
            sub.Syncing = false;
            foreach (var m in sub.Waiting.OrderBy(m => m.Seq))
            {
                if (m.Seq <= sub.Last) continue;
                sub.Last = m.Seq;
                connection.Send(Frames.Message(m));
            }
            sub.Waiting.Clear();
        }
    }

    private static async Task WriteLoopAsync(WebSocket socket, Connection connection, CancellationToken ct)
    {
        try
        {
            await foreach (var frame in connection.Outgoing.Reader.ReadAllAsync(ct))
                await socket.SendAsync(frame, WebSocketMessageType.Binary, true, ct);
        }
        catch (OperationCanceledException) { }
        catch (WebSocketException) { }
        finally { connection.Close(); }
    }

    /// <summary>One whole binary message of at most <see cref="Frames.MaxFrame"/> bytes; null when the client
    /// closed. A text or oversized message closes the socket.</summary>
    private static async Task<ReadOnlyMemory<byte>?> ReceiveAsync(WebSocket socket, byte[] buffer, CancellationToken ct)
    {
        var length = 0;
        while (true)
        {
            if (length > Frames.MaxFrame) return null;
            var result = await socket.ReceiveAsync(buffer.AsMemory(length), ct);
            if (result.MessageType == WebSocketMessageType.Close) return null;
            if (result.MessageType != WebSocketMessageType.Binary) return null;
            length += result.Count;
            if (result.EndOfMessage) return length > Frames.MaxFrame ? null : buffer.AsMemory(0, length);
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
