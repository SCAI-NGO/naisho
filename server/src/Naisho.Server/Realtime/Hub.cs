// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Collections.Concurrent;
using System.Threading.Channels;
using Naisho.Server.Data;

namespace Naisho.Server.Realtime;

/// <summary>One open WebSocket. Its outgoing frames go through a queue bounded by bytes (audit H5): a client that does
/// not keep up is disconnected rather than buffered without limit. Live messages that wait behind a backlog count
/// against the same budget.</summary>
public sealed class Connection(SessionDoc session)
{
    /// <summary>Bytes queued for one socket (frames not yet written, live messages waiting behind a backlog).</summary>
    public const long MaxQueuedBytes = 8L << 20;
    /// <summary>How long a backlog write waits for room, and how long one frame may take to send.</summary>
    public static readonly TimeSpan SendTimeout = TimeSpan.FromSeconds(30);

    public byte[] SessionHash { get; } = session.Id;
    public byte[] AccountId { get; } = session.AccountId;
    public byte[] DeviceId { get; } = session.DeviceId;
    public string Scope { get; } = session.Scope;
    public Channel<byte[]> Outgoing { get; } = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true });
    public CancellationTokenSource Closed { get; } = new();

    private long queued;

    public long QueuedBytes => Interlocked.Read(ref queued);

    /// <summary>Subscribed routes (canonical base64url) and their delivery state.</summary>
    public ConcurrentDictionary<string, RouteSubscription> Routes { get; } = new();
    public ConcurrentDictionary<string, byte> Watches { get; } = new();

    /// <summary>Counts <paramref name="bytes"/> against the budget; over it, the connection closes.</summary>
    public bool Reserve(long bytes)
    {
        if (Interlocked.Add(ref queued, bytes) <= MaxQueuedBytes) return true;
        Interlocked.Add(ref queued, -bytes);
        Close();
        return false;
    }

    /// <summary>A frame left the queue (written, or dropped).</summary>
    public void Release(long bytes) => Interlocked.Add(ref queued, -bytes);

    /// <summary>Queues a frame without waiting; a full budget closes the connection.</summary>
    public void Send(byte[] frame)
    {
        if (Reserve(frame.Length)) SendReserved(frame);
    }

    /// <summary>Queues a frame whose bytes are already reserved.</summary>
    public void SendReserved(byte[] frame)
    {
        if (!Outgoing.Writer.TryWrite(frame)) Release(frame.Length);
    }

    /// <summary>Queues a frame once there is room (a backlog); closes the connection when none comes within
    /// <see cref="SendTimeout"/>. False when the connection is closed.</summary>
    public async Task<bool> SendWhenRoomAsync(byte[] frame, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + SendTimeout;
        while (!Closed.IsCancellationRequested)
        {
            if (Interlocked.Add(ref queued, frame.Length) <= MaxQueuedBytes)
            {
                SendReserved(frame);
                return true;
            }
            Interlocked.Add(ref queued, -frame.Length);
            if (DateTime.UtcNow > deadline)
            {
                Close();
                return false;
            }
            await Task.Delay(20, ct);
        }
        return false;
    }

    public void Close()
    {
        try { Closed.Cancel(); }
        catch (ObjectDisposedException) { }
        Outgoing.Writer.TryComplete();
    }
}

/// <summary>Delivery state of one route on one connection: the backlog is sent first, live messages that arrive
/// meanwhile wait (their bytes reserved on the connection), then follow in order; nothing is sent twice.</summary>
public sealed class RouteSubscription(long after)
{
    public long Last = after;
    public bool Syncing = true;
    public readonly List<(long Seq, byte[] Frame)> Waiting = [];
}

/// <summary>Who listens to which route and SSK wrap, in RAM only (spec §1 C5: never stored, never logged).</summary>
public sealed class Hub
{
    /// <summary>Sockets per session and per account (audit H5): enough for reconnect overlaps and several devices.</summary>
    public const int MaxPerSession = 4;
    public const int MaxPerAccount = 16;

    private readonly ConcurrentDictionary<string, ConcurrentDictionary<Connection, byte>> routes = new();
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<Connection, byte>> watches = new();
    private readonly ConcurrentDictionary<Connection, byte> connections = new();
    private readonly Dictionary<string, int> perSession = new();
    private readonly Dictionary<string, int> perAccount = new();

    // Structural changes (adding a set, dropping an empty one, the socket counts) under one lock, so a set is never
    // dropped while another subscriber joins it. Delivery reads without it.
    private readonly Lock structure = new();

    /// <summary>Adds a connection; false when its session or account already has the most sockets allowed.</summary>
    public bool Add(Connection c)
    {
        var session = Convert.ToHexString(c.SessionHash);
        var account = Convert.ToHexString(c.AccountId);
        lock (structure)
        {
            if (perSession.GetValueOrDefault(session) >= MaxPerSession || perAccount.GetValueOrDefault(account) >= MaxPerAccount) return false;
            perSession[session] = perSession.GetValueOrDefault(session) + 1;
            perAccount[account] = perAccount.GetValueOrDefault(account) + 1;
            connections[c] = 0;
            return true;
        }
    }

    public void Remove(Connection c)
    {
        lock (structure)
        {
            if (!connections.TryRemove(c, out _)) return;
            Decrement(perSession, Convert.ToHexString(c.SessionHash));
            Decrement(perAccount, Convert.ToHexString(c.AccountId));
        }
        foreach (var r in c.Routes.Keys) Unsubscribe(c, r);
        foreach (var w in c.Watches.Keys) Unwatch(c, w);
    }

    private static void Decrement(Dictionary<string, int> counts, string key)
    {
        if (!counts.TryGetValue(key, out var n)) return;
        if (n <= 1) counts.Remove(key);
        else counts[key] = n - 1;
    }

    public void Subscribe(Connection c, string route) => Join(routes, route, c);

    public void Unsubscribe(Connection c, string route)
    {
        if (c.Routes.TryRemove(route, out var sub))
        {
            lock (sub)
            {
                foreach (var (_, frame) in sub.Waiting) c.Release(frame.Length);
                sub.Waiting.Clear();
            }
        }
        Leave(routes, route, c);
    }

    public void Watch(Connection c, string wrapId)
    {
        c.Watches[wrapId] = 0;
        Join(watches, wrapId, c);
    }

    private void Unwatch(Connection c, string wrapId) => Leave(watches, wrapId, c);

    private void Join(ConcurrentDictionary<string, ConcurrentDictionary<Connection, byte>> map, string key, Connection c)
    {
        lock (structure) map.GetOrAdd(key, _ => new())[c] = 0;
    }

    private void Leave(ConcurrentDictionary<string, ConcurrentDictionary<Connection, byte>> map, string key, Connection c)
    {
        lock (structure)
        {
            if (!map.TryGetValue(key, out var set)) return;
            set.TryRemove(c, out _);
            if (set.IsEmpty) map.TryRemove(key, out _);
        }
    }

    /// <summary>Hands a stored message to every connection subscribed to its route; the frame is encoded once and
    /// its bytes shared by all of them.</summary>
    public void Deliver(MessageDoc message)
    {
        var route = B64.Encode(message.Route);
        if (!routes.TryGetValue(route, out var set) || set.IsEmpty) return;
        var frame = Frames.Message(message);
        foreach (var c in set.Keys)
        {
            if (!c.Routes.TryGetValue(route, out var sub)) continue;
            lock (sub)
            {
                if (sub.Syncing)
                {
                    if (c.Reserve(frame.Length)) sub.Waiting.Add((message.Seq, frame));
                }
                else if (message.Seq > sub.Last)
                {
                    sub.Last = message.Seq;
                    c.Send(frame);
                }
            }
        }
    }

    public void Revoked(byte[] wrapId)
    {
        var key = B64.Encode(wrapId);
        if (!watches.TryGetValue(key, out var set)) return;
        var frame = Frames.Revoked(wrapId);
        foreach (var c in set.Keys) c.Send(frame);
    }

    public void CloseAccount(byte[] accountId) => CloseWhere(c => c.AccountId.AsSpan().SequenceEqual(accountId));

    public void CloseAccountExcept(byte[] accountId, byte[] sessionHash) =>
        CloseWhere(c => c.AccountId.AsSpan().SequenceEqual(accountId) && !c.SessionHash.AsSpan().SequenceEqual(sessionHash));

    public void CloseDevice(byte[] deviceId) => CloseWhere(c => c.DeviceId.AsSpan().SequenceEqual(deviceId));

    public void CloseSession(byte[] sessionHash) => CloseWhere(c => c.SessionHash.AsSpan().SequenceEqual(sessionHash));

    private void CloseWhere(Func<Connection, bool> match)
    {
        foreach (var c in connections.Keys)
        {
            if (match(c)) c.Close();
        }
    }
}
