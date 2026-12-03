// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Buffers;
using System.Net.WebSockets;
using MessagePack;

namespace Naisho.Server.Tests.Support;

/// <summary>A WebSocket client speaking the frames of spec §5.1.</summary>
public sealed class WsClient : IAsyncDisposable
{
    private readonly WebSocket socket;

    private WsClient(WebSocket socket) => this.socket = socket;

    public WebSocket Socket => socket;

    public static async Task<WsClient> ConnectAsync(NaishoFactory factory, string? origin = null, string? clientAddress = null)
    {
        var client = factory.Server.CreateWebSocketClient();
        client.ConfigureRequest = r =>
        {
            if (origin is not null) r.Headers.Origin = origin;
            if (clientAddress is not null) r.Headers[TestAddressFilter.Header] = clientAddress;
        };
        var socket = await client.ConnectAsync(new Uri(factory.Server.BaseAddress, "/api/v1/ws"), CancellationToken.None);
        return new WsClient(socket);
    }

    /// <summary>Connects and authenticates; asserts the <c>ok</c> frame.</summary>
    public static async Task<WsClient> AuthenticatedAsync(NaishoFactory factory, string session)
    {
        var ws = await ConnectAsync(factory);
        await ws.AuthenticateAsync(session);
        var ok = await ws.ReceiveAsync();
        Assert.Equal("ok", ok["t"]);
        return ws;
    }

    public Task AuthenticateAsync(string session) =>
        SendAsync((ref MessagePackWriter w) => { w.WriteMapHeader(2); w.Write("t"); w.Write("auth"); w.Write("session"); w.Write(session); });

    public delegate void Writer(ref MessagePackWriter w);

    public async Task SendAsync(Writer write)
    {
        var buffer = new ArrayBufferWriter<byte>();
        var w = new MessagePackWriter(buffer);
        write(ref w);
        w.Flush();
        await socket.SendAsync(buffer.WrittenMemory, WebSocketMessageType.Binary, true, CancellationToken.None);
    }

    public Task SendRawAsync(byte[] data, WebSocketMessageType type = WebSocketMessageType.Binary) =>
        socket.SendAsync(data.AsMemory(), type, true, CancellationToken.None).AsTask();

    public Task SubscribeAsync(byte[] route, long after = 0) => SendAsync((ref MessagePackWriter w) =>
    {
        w.WriteMapHeader(2);
        w.Write("t"); w.Write("sub");
        w.Write("routes"); w.WriteArrayHeader(1);
        w.WriteMapHeader(2); w.Write("r"); w.Write(route); w.Write("after"); w.Write(after);
    });

    public Task PublishAsync(int id, byte[] route, string kind, byte[] body) => SendAsync((ref MessagePackWriter w) =>
    {
        w.WriteMapHeader(5);
        w.Write("t"); w.Write("pub");
        w.Write("id"); w.Write(id);
        w.Write("r"); w.Write(route);
        w.Write("k"); w.Write(kind);
        w.Write("b"); w.Write(body);
    });

    public Task WatchAsync(byte[] wrapId) => SendAsync((ref MessagePackWriter w) =>
    {
        w.WriteMapHeader(2);
        w.Write("t"); w.Write("watch");
        w.Write("wraps"); w.WriteArrayHeader(1); w.Write(wrapId);
    });

    /// <summary>The next frame as a dictionary (bin as byte[], ints as long); throws on timeout or close.</summary>
    public async Task<Dictionary<string, object?>> ReceiveAsync(int timeoutMs = 5000)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        var buffer = new byte[1 << 20];
        var length = 0;
        while (true)
        {
            var result = await socket.ReceiveAsync(buffer.AsMemory(length), cts.Token);
            if (result.MessageType == WebSocketMessageType.Close) throw new WebSocketException("closed");
            length += result.Count;
            if (result.EndOfMessage) break;
        }
        return Read(buffer.AsMemory(0, length));
    }

    /// <summary>Whether the server closes the socket within the timeout (any frames before are skipped).</summary>
    public async Task<bool> ClosedAsync(int timeoutMs = 15000)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        var buffer = new byte[1 << 20];
        try
        {
            while (true)
            {
                var result = await socket.ReceiveAsync(buffer, cts.Token);
                if (result.MessageType == WebSocketMessageType.Close) return true;
            }
        }
        catch (OperationCanceledException) { return false; }
        catch (WebSocketException) { return true; }
        catch (IOException) { return true; }
    }

    private static Dictionary<string, object?> Read(ReadOnlyMemory<byte> data)
    {
        var reader = new MessagePackReader(data);
        return ReadMap(ref reader);
    }

    private static Dictionary<string, object?> ReadMap(ref MessagePackReader reader)
    {
        var map = new Dictionary<string, object?>();
        var n = reader.ReadMapHeader();
        for (var i = 0; i < n; i++)
        {
            var key = reader.ReadString()!;
            map[key] = reader.NextMessagePackType switch
            {
                MessagePackType.String => reader.ReadString(),
                MessagePackType.Binary => reader.ReadBytes()!.Value.ToArray(),
                MessagePackType.Integer => reader.ReadInt64(),
                MessagePackType.Map => ReadMap(ref reader),
                MessagePackType.Nil => ReadNil(ref reader),
                _ => throw new InvalidOperationException("unexpected type"),
            };
        }
        return map;
    }

    private static object? ReadNil(ref MessagePackReader reader)
    {
        reader.ReadNil();
        return null;
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (socket.State == WebSocketState.Open)
                await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, null, new CancellationTokenSource(1000).Token);
        }
        catch (Exception) { }
        socket.Dispose();
    }
}
