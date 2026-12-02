// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Naisho.Server.Http;

/// <summary>JSON answers padded to one size with a trailing <c>pad</c> string (spec §4.2, audit L6): a duress login's
/// answer must not be told from a normal one by its length on the wire.</summary>
public static class Padded
{
    /// <summary>Every login finish answer is exactly this long: room for the largest MK wrap (1024 bytes, 1366
    /// characters of base64url) and a session.</summary>
    public const int Size = 2048;

    private static readonly JsonSerializerOptions Options = Create();

    private static JsonSerializerOptions Create()
    {
        var o = new JsonSerializerOptions();
        Json.Configure(o);
        return o;
    }

    public static string Serialise(object value)
    {
        var node = JsonSerializer.SerializeToNode(value, value.GetType(), Options)!.AsObject();
        node["pad"] = "";
        var bare = Encoding.UTF8.GetByteCount(node.ToJsonString(Options));
        node["pad"] = new string('0', Math.Max(0, Size - bare));
        return node.ToJsonString(Options);
    }

    public static IResult Ok(object value) => Results.Text(Serialise(value), "application/json; charset=utf-8", Encoding.UTF8, 200);
}
