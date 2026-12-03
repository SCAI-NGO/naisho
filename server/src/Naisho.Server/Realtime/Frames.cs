// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Buffers;
using MessagePack;
using Naisho.Server.Data;

namespace Naisho.Server.Realtime;

/// <summary>A client frame (spec §5.1), read strictly: a map of known keys with the expected types and bounds;
/// anything else is not a frame.</summary>
public sealed class ClientFrame
{
    public string T = "";
    public string? Session;
    /// <summary><c>sub</c>: (route, after).</summary>
    public List<(byte[] Route, long After)>? Subscriptions;
    /// <summary><c>unsub</c>: routes; <c>watch</c>: wrap ids.</summary>
    public List<byte[]>? Ids;
    /// <summary><c>pub</c>: the client's request id, kept as its MessagePack encoding to echo it unchanged.</summary>
    public byte[]? RequestId;
    public byte[]? Route;
    public string? Kind;
    public byte[]? Body;
    /// <summary><c>pub</c>: the optional <c>x</c>, seconds after which the server deletes the message.</summary>
    public long? ExpireAfter;
}

public static class Frames
{
    public const int RouteLength = 32;
    public const int MaxBody = 256 * 1024;
    public const int MaxListItems = 1000;
    /// <summary>A whole client frame: a full body and its envelope.</summary>
    public const int MaxFrame = MaxBody + 4096;

    /// <summary>Parses a client frame; null for anything malformed. Never throws on input.</summary>
    public static ClientFrame? Parse(ReadOnlyMemory<byte> data)
    {
        if (data.Length is 0 or > MaxFrame) return null;
        try
        {
            var reader = new MessagePackReader(data);
            var frame = new ClientFrame();
            var count = reader.ReadMapHeader();
            if (count is < 1 or > 8) return null;
            var seen = new HashSet<string>();
            for (var i = 0; i < count; i++)
            {
                var key = ReadString(ref reader, 16);
                if (key is null || !seen.Add(key)) return null;
                switch (key)
                {
                    case "t": frame.T = ReadString(ref reader, 16) ?? ""; break;
                    case "session": frame.Session = ReadString(ref reader, 64); break;
                    case "routes" or "wraps": if (!ReadIdsOrSubscriptions(ref reader, frame)) return null; break;
                    case "id": frame.RequestId = ReadRequestId(ref reader); if (frame.RequestId is null) return null; break;
                    case "r": frame.Route = ReadBin(ref reader, RouteLength, RouteLength); if (frame.Route is null) return null; break;
                    case "k": frame.Kind = ReadString(ref reader, 16); break;
                    case "b": frame.Body = ReadBin(ref reader, 1, int.MaxValue); if (frame.Body is null) return null; break;
                    case "x": if (reader.NextMessagePackType != MessagePackType.Integer) return null; frame.ExpireAfter = reader.ReadInt64(); break;
                    default: return null;
                }
            }
            return reader.End ? frame : null;
        }
        catch (MessagePackSerializationException) { return null; }
        catch (EndOfStreamException) { return null; }
        catch (OverflowException) { return null; }
    }

    private static string? ReadString(ref MessagePackReader reader, int maxBytes)
    {
        if (reader.NextMessagePackType != MessagePackType.String) return null;
        var s = reader.ReadString();
        return s is not null && s.Length <= maxBytes ? s : null;
    }

    private static byte[]? ReadBin(ref MessagePackReader reader, int min, int max)
    {
        if (reader.NextMessagePackType != MessagePackType.Binary) return null;
        var seq = reader.ReadBytes();
        if (seq is not { } bytes || bytes.Length < min || bytes.Length > max) return null;
        return bytes.ToArray();
    }

    /// <summary>A request id: an integer or a string of at most 64 bytes, kept encoded.</summary>
    private static byte[]? ReadRequestId(ref MessagePackReader reader)
    {
        var type = reader.NextMessagePackType;
        if (type is not (MessagePackType.Integer or MessagePackType.String)) return null;
        var start = reader.Position;
        if (type == MessagePackType.Integer) reader.ReadInt64();
        else if (ReadString(ref reader, 64) is null) return null;
        return reader.Sequence.Slice(start, reader.Position).ToArray();
    }

    private static bool ReadIdsOrSubscriptions(ref MessagePackReader reader, ClientFrame frame)
    {
        var n = reader.ReadArrayHeader();
        if (n > MaxListItems) return false;
        for (var i = 0; i < n; i++)
        {
            if (reader.NextMessagePackType == MessagePackType.Map)
            {
                var fields = reader.ReadMapHeader();
                if (fields is < 1 or > 2) return false;
                byte[]? route = null;
                long after = 0;
                for (var f = 0; f < fields; f++)
                {
                    switch (ReadString(ref reader, 8))
                    {
                        case "r" when route is null: route = ReadBin(ref reader, RouteLength, RouteLength); if (route is null) return false; break;
                        case "after": if (reader.NextMessagePackType != MessagePackType.Integer) return false; after = reader.ReadInt64(); break;
                        default: return false;
                    }
                }
                if (route is null || after < 0) return false;
                (frame.Subscriptions ??= []).Add((route, after));
            }
            else
            {
                var id = ReadBin(ref reader, RouteLength, RouteLength);
                if (id is null) return false;
                (frame.Ids ??= []).Add(id);
            }
        }
        if (frame.Subscriptions is not null && frame.Ids is not null) return false;
        if (n == 0) frame.Ids = [];
        return true;
    }

    // ---- Server → client ----

    private delegate void Writer(ref MessagePackWriter w);

    private static byte[] Build(Writer write)
    {
        var buffer = new ArrayBufferWriter<byte>(64);
        var w = new MessagePackWriter(buffer);
        write(ref w);
        w.Flush();
        return buffer.WrittenSpan.ToArray();
    }

    /// <summary><c>now</c>: the server's time (ms since the epoch), so a client whose clock was set back still lets its
    /// disappearing messages go (audit 2).</summary>
    public static byte[] Ok(int messagesDays, int attachmentsDays, long now) => Build((ref MessagePackWriter w) =>
    {
        w.WriteMapHeader(3);
        w.Write("t"); w.Write("ok");
        w.Write("now"); w.Write(now);
        w.Write("retention");
        w.WriteMapHeader(2);
        w.Write("messagesDays"); w.Write(messagesDays);
        w.Write("attachmentsDays"); w.Write(attachmentsDays);
    });

    public static byte[] Message(MessageDoc m) => Build((ref MessagePackWriter w) =>
    {
        w.WriteMapHeader(6);
        w.Write("t"); w.Write("msg");
        w.Write("r"); w.Write(m.Route);
        w.Write("s"); w.Write(m.Seq);
        w.Write("k"); w.Write(m.Kind);
        w.Write("b"); w.Write(m.Body);
        w.Write("at"); w.Write(new DateTimeOffset(m.CreatedAt, TimeSpan.Zero).ToUnixTimeMilliseconds());
    });

    public static byte[] Ack(byte[] requestId, long seq) => Build((ref MessagePackWriter w) =>
    {
        w.WriteMapHeader(3);
        w.Write("t"); w.Write("ack");
        w.Write("id"); w.WriteRaw(requestId);
        w.Write("s"); w.Write(seq);
    });

    public static byte[] Nack(byte[]? requestId, string error) => Build((ref MessagePackWriter w) =>
    {
        w.WriteMapHeader(requestId is null ? 2 : 3);
        w.Write("t"); w.Write("nack");
        if (requestId is not null) { w.Write("id"); w.WriteRaw(requestId); }
        w.Write("e"); w.Write(error);
    });

    public static byte[] Revoked(byte[] wrapId) => Build((ref MessagePackWriter w) =>
    {
        w.WriteMapHeader(2);
        w.Write("t"); w.Write("revoked");
        w.Write("w"); w.Write(wrapId);
    });

    public static readonly byte[] Pong = Build((ref MessagePackWriter w) =>
    {
        w.WriteMapHeader(1);
        w.Write("t"); w.Write("pong");
    });
}
