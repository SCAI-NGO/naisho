// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using MongoDB.Driver;
using Naisho.Server.Data;

namespace Naisho.Server.Accounts;

/// <summary>The setup token (spec §13): while no admin exists, every start makes a new one and prints it once to
/// the console as an invite code. It lives in memory only; registering with it creates the admin account.</summary>
public sealed class SetupToken(Db db, IOptions<NaishoOptions> options)
{
    private byte[]? hash;

    /// <summary>Serialises admin creation, so two registrations with the token cannot both become admin.</summary>
    public SemaphoreSlim Lock { get; } = new(1, 1);

    public async Task InitialiseAsync(CancellationToken ct)
    {
        if (await db.Accounts.Find(a => a.IsAdmin).AnyAsync(ct)) return;
        var secret = Hashing.Random(32);
        hash = Hashing.Sha256(secret);
        var publicUrl = options.Value.PublicUrl;
        // Console, not the logger: the operator needs it once, and log collectors should never hold it.
        Console.WriteLine("Naisho has no admin yet. Join with this invite code in the app to become the admin:");
        Console.WriteLine($"naisho-invite:{options.Value.EffectivePublicUrl}#{B64.Encode(secret)}");
        if (string.IsNullOrWhiteSpace(publicUrl))
            Console.WriteLine("Warning: Naisho__PublicUrl is not set; the code above names http://localhost:8080. Set it to where the app reaches this instance.");
    }

    /// <summary>Whether <paramref name="secret"/> is the current setup token (constant time).</summary>
    public bool Matches(byte[] secret) =>
        hash is { } h && CryptographicOperations.FixedTimeEquals(h, Hashing.Sha256(secret));

    public bool IsActive => hash is not null;

    public void Consume() => hash = null;

    /// <summary>For tests: a token for this process, as if printed.</summary>
    internal string Issue()
    {
        var secret = Hashing.Random(32);
        hash = Hashing.Sha256(secret);
        return B64.Encode(secret);
    }
}
