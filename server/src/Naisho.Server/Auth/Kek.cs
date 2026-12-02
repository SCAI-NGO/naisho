// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Security.Cryptography;
using MongoDB.Bson;
using Naisho.Server.Data;

namespace Naisho.Server.Auth;

/// <summary>The key-encryption key that seals the server's secrets in <c>naisho-keys</c> (audit M8): a copy of the
/// database alone no longer yields the OPAQUE server setup, the login-name salt, the HMAC key or the VAPID key. It comes from
/// <c>Naisho__Keys__Kek</c> (base64, 32 bytes) or the file <c>Naisho__Keys__KekFile</c> names (a Docker secret);
/// failing both, from <c>{DataPath}/kek</c>, created on first start with mode 0600.</summary>
public static class Kek
{
    public const int Size = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private static readonly byte[] Aad = "naisho/v1/server-keys"u8.ToArray();

    public static byte[] Load(NaishoOptions options, ILogger logger)
    {
        if (!string.IsNullOrWhiteSpace(options.Keys.Kek)) return Decode(options.Keys.Kek, "Naisho__Keys__Kek");
        if (!string.IsNullOrWhiteSpace(options.Keys.KekFile)) return Decode(File.ReadAllText(options.Keys.KekFile), "Naisho__Keys__KekFile");
        var path = Path.Combine(options.DataPath, "kek");
        if (!File.Exists(path))
        {
            Directory.CreateDirectory(options.DataPath);
            var fresh = RandomNumberGenerator.GetBytes(Size);
            var stream = OperatingSystem.IsWindows()
                ? new FileStream(path, FileMode.CreateNew, FileAccess.Write)
                : new FileStream(path, new FileStreamOptions
                {
                    Mode = FileMode.CreateNew, Access = FileAccess.Write,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                });
            using (var writer = new StreamWriter(stream)) writer.Write(Convert.ToBase64String(fresh));
            CryptographicOperations.ZeroMemory(fresh);
        }
        logger.LogWarning("The key-encryption key lives in the data directory; set Naisho__Keys__KekFile to keep it apart from the data");
        return Decode(File.ReadAllText(path), "the data directory's kek");
    }

    private static byte[] Decode(string text, string source)
    {
        byte[] key;
        try { key = Convert.FromBase64String(text.Trim()); }
        catch (FormatException) { throw new InvalidOperationException(source + " is not base64"); }
        if (key.Length != Size) throw new InvalidOperationException(source + " must hold 32 bytes");
        return key;
    }

    /// <summary>nonce ‖ AES-256-GCM(secrets as BSON) ‖ tag.</summary>
    public static byte[] Seal(byte[] kek, ServerKeysDoc keys)
    {
        var plainDoc = new BsonDocument
        {
            { "opaqueSetup", new BsonBinaryData(keys.OpaqueSetup) },
            { "loginSalt", new BsonBinaryData(keys.LoginSalt) },
            { "hmacKey", new BsonBinaryData(keys.HmacKey) },
        };
        if (keys.VapidKey.Length > 0) plainDoc.Add("vapidKey", new BsonBinaryData(keys.VapidKey));
        var plain = plainDoc.ToBson();
        var sealedBytes = new byte[NonceSize + plain.Length + TagSize];
        var nonce = sealedBytes.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        using (var gcm = new AesGcm(kek, TagSize))
            gcm.Encrypt(nonce, plain, sealedBytes.AsSpan(NonceSize, plain.Length), sealedBytes.AsSpan(NonceSize + plain.Length), Aad);
        CryptographicOperations.ZeroMemory(plain);
        return sealedBytes;
    }

    /// <summary>The secrets of a sealed document; throws when the KEK is not the one they were sealed with.</summary>
    public static ServerKeysDoc Open(byte[] kek, byte[] sealedBytes)
    {
        if (sealedBytes.Length < NonceSize + TagSize) throw new InvalidOperationException("sealed server keys are malformed");
        var length = sealedBytes.Length - NonceSize - TagSize;
        var plain = new byte[length];
        try
        {
            using var gcm = new AesGcm(kek, TagSize);
            gcm.Decrypt(sealedBytes.AsSpan(0, NonceSize), sealedBytes.AsSpan(NonceSize, length), sealedBytes.AsSpan(NonceSize + length), plain, Aad);
        }
        catch (AuthenticationTagMismatchException)
        {
            throw new InvalidOperationException("the server keys do not open with this key-encryption key");
        }
        try
        {
            var doc = MongoDB.Bson.Serialization.BsonSerializer.Deserialize<BsonDocument>(plain);
            return new ServerKeysDoc
            {
                OpaqueSetup = doc["opaqueSetup"].AsByteArray,
                LoginSalt = doc["loginSalt"].AsByteArray,
                HmacKey = doc["hmacKey"].AsByteArray,
                VapidKey = doc.TryGetValue("vapidKey", out var vapid) ? vapid.AsByteArray : [],
            };
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }
}
