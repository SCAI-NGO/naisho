// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Collections.Concurrent;
using System.Threading.Channels;
using Naisho.Server.Data;

namespace Naisho.Server.Realtime;

/// <summary>One open WebSocket. Its outgoing frames go through a bounded queue; a client that does not keep up is
/// disconnected rather than buffered without limit.</summary>
public sealed class Connection(SessionDoc session)
{
    public const int QueueCapacity = 1024;

    public byte[] SessionHash { get; } = session.Id;
    public byte[] AccountId { get; } = session.AccountId;
    public byte[] DeviceId { get; } = session.DeviceId;
    public Channel<byte[]> Outgoing { get; } = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(QueueCapacity)
    {
        SingleReader = true,
        FullMode = BoundedChannelFullMode.Wait,
    });
    public CancellationTokenSource Closed { get; } = new();

    /// <summary>Subscribed routes (canonical base64url) and their delivery state.</summary>
    public ConcurrentDictionary<string, RouteSubscription> Routes { get; } = new();
    public ConcurrentDictionary<string, byte> Watches { get; } = new();

    /// <summary>Queues a frame without waiting; a full queue closes the connection.</summary>
    public void Send(byte[] frame)
    {
        if (!Outgoing.Writer.TryWrite(frame)) Close();
    }

    public void Close()
    {
        try { Closed.Cancel(); }
        catch (ObjectDisposedException) { }
        Outgoing.Writer.TryComplete();
    }
}

/// <summary>Delivery state of one route on one connection: the backlog is sent first, live messages that arrive
/// meanwhile wait, then follow in order; nothing is sent twice.</summary>
public sealed class RouteSubscription(long after)
{
    public long Last = after;
    public bool Syncing = true;
    public readonly List<MessageDoc> Waiting = [];
}

/// <summary>Who listens to which route and SSK wrap, in RAM only (spec §1 C5: never stored, never logged).</summary>
public sealed class Hub
{
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<Connection, byte>> routes = new();
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<Connection, byte>> watches = new();
    private readonly ConcurrentDictionary<Connection, byte> connections = new();

    public void Add(Connection c) => connections[c] = 0;

    public void Remove(Connection c)
    {
        connections.TryRemove(c, out _);
        foreach (var r in c.Routes.Keys) Unsubscribe(c, r);
        foreach (var w in c.Watches.Keys) Unwatch(c, w);
    }

    // Structural changes (adding a set, dropping an empty one) under one lock, so a set is never dropped while
    // another subscriber joins it. Delivery reads without it.
    private readonly Lock structure = new();

    public void Subscribe(Connection c, string route) => Join(routes, route, c);

    public void Unsubscribe(Connection c, string route)
    {
        c.Routes.TryRemove(route, out _);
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

    /// <summary>Hands a stored message to every connection subscribed to its route.</summary>
    public void Deliver(MessageDoc message)
    {
        var route = B64.Encode(message.Route);
        if (!routes.TryGetValue(route, out var set)) return;
        foreach (var c in set.Keys)
        {
            if (!c.Routes.TryGetValue(route, out var sub)) continue;
            lock (sub)
            {
                if (sub.Syncing) sub.Waiting.Add(message);
                else if (message.Seq > sub.Last)
                {
                    sub.Last = message.Seq;
                    c.Send(Frames.Message(message));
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
