// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Text;
using Naisho.Server.Data;

namespace Naisho.Server.Auth;

/// <summary>The secrets from <c>naisho-keys</c>, loaded once at start.</summary>
public sealed class ServerSecrets
{
    private ServerKeysDoc? keys;

    public ServerKeysDoc Keys => keys ?? throw new InvalidOperationException("server keys not loaded");

    public void Set(ServerKeysDoc value) => keys = value;

    public const int MaxLoginNameLength = 64;

    /// <summary>The stored form of a login name (spec §1 C2); null for a name out of bounds. Names are compared
    /// case-insensitively after Unicode normalisation (NFC), so the app need not care how a keyboard composed them.</summary>
    public byte[]? LoginHash(string? loginName)
    {
        if (loginName is null) return null;
        string normal;
        try { normal = loginName.Normalize(NormalizationForm.FormC).ToLowerInvariant(); }
        catch (ArgumentException) { return null; }
        if (normal.Length is < 1 or > MaxLoginNameLength || normal.Any(char.IsControl)) return null;
        return Hashing.Sha256("naisho/v1/login", Keys.LoginSalt, Encoding.UTF8.GetBytes(normal));
    }

    /// <summary>The stable fake OPAQUE identifier of an unknown login name: <c>HMAC(serverKey, loginNameHash)</c>,
    /// 16 bytes like a real account id.</summary>
    public byte[] FakeAccountId(byte[] loginHash) => Hashing.Hmac(Keys.HmacKey, "naisho/v1/fake-account", loginHash)[..16];

    public byte[] RouteTag(byte[] route) => Hashing.Hmac(Keys.HmacKey, "naisho/v1/push-route", route);
}
