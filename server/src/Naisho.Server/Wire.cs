// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Naisho.Server;

/// <summary>Binary values on the wire: base64url without padding (spec §14), strictly.</summary>
public static class B64
{
    public static string Encode(ReadOnlySpan<byte> bytes) => Base64Url.EncodeToString(bytes);

    /// <summary>Decodes <paramref name="text"/> if it is canonical base64url without padding and decodes to
    /// <paramref name="min"/>..<paramref name="max"/> bytes; otherwise null.</summary>
    public static byte[]? Decode(string? text, int min, int max)
    {
        if (text is null || text.Length == 0 && min > 0) return null;
        if (text.Length > ((long)max + 2) / 3 * 4) return null;
        foreach (var c in text)
        {
            if (c is not ((>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_')) return null;
        }
        if (text.Length % 4 == 1) return null;
        byte[] bytes;
        try { bytes = Base64Url.DecodeFromChars(text); }
        catch (FormatException) { return null; }
        if (bytes.Length < min || bytes.Length > max) return null;
        // Canonical only: one value, one spelling (so equal ids are equal strings, e.g. in subscriptions).
        return Encode(bytes) == text ? bytes : null;
    }

    public static byte[]? Exact(string? text, int length) => Decode(text, length, length);

    /// <summary>A serenity-kit OPAQUE message: base64url text of a bounded length, passed on as text.</summary>
    public static string? OpaqueMessage(string? text, int maxBytes = 1024) =>
        Decode(text, 1, maxBytes) is null ? null : text;
}

public static class Hashing
{
    public static byte[] Sha256(ReadOnlySpan<byte> data) => SHA256.HashData(data);

    public static byte[] Sha256(string prefix, params ReadOnlySpan<byte[]> parts)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(Encoding.UTF8.GetBytes(prefix));
        foreach (var part in parts) hash.AppendData(part);
        return hash.GetHashAndReset();
    }

    public static byte[] Hmac(byte[] key, string label, ReadOnlySpan<byte> data)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        hmac.AppendData(Encoding.UTF8.GetBytes(label));
        hmac.AppendData(data);
        return hmac.GetHashAndReset();
    }

    public static byte[] Random(int length) => RandomNumberGenerator.GetBytes(length);
}

/// <summary>Error bodies: <c>{ "error": "code" }</c>, never with a detail that names anything.</summary>
public static class Err
{
    public static IResult Status(int status, string code) => Results.Json(new ErrorBody(code), statusCode: status);
    public static IResult Bad(string code = "bad-request") => Status(400, code);
    public static IResult Unauthorised() => Status(401, "unauthorised");
    public static IResult Forbidden(string code = "forbidden") => Status(403, code);
    public static IResult NotFound() => Status(404, "not-found");
    public static IResult Conflict(string code) => Status(409, code);
    public static IResult TooLarge() => Status(413, "too-large");
    public static IResult RateLimited() => Status(429, "rate-limited");
}

public sealed record ErrorBody(string Error);
