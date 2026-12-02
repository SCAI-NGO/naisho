// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;

namespace Naisho.Server.Data;

// Documents of the `naisho` database. Identifiers are raw bytes (BinData); nothing here holds a login name,
// a display name or any content in plaintext (spec §1 C2, C5).

public sealed class AccountDoc
{
    [BsonId] public byte[] Id { get; set; } = [];
    /// <summary>SHA-256("naisho/v1/login" ‖ instanceSalt ‖ lowercase(loginName)); never the name itself.</summary>
    public byte[] LoginHash { get; set; } = [];
    public DateTime CreatedAt { get; set; }
    public bool IsAdmin { get; set; }
    public bool Disabled { get; set; }
    /// <summary>Null: the instance default.</summary>
    public long? QuotaBytes { get; set; }
    /// <summary>Bumped inside transactions that count something of the account first (its active devices), so two
    /// of them conflict instead of both passing the count (audit L3).</summary>
    public long Rev { get; set; }
}

/// <summary>A document that transactions bump to serialise a count-then-insert (audit L3), e.g. <c>accounts</c>.</summary>
public sealed class CounterDoc
{
    [BsonId] public string Id { get; set; } = "";
    public long N { get; set; }
}

public sealed class DeviceDoc
{
    [BsonId] public byte[] Id { get; set; } = [];
    public byte[] AccountId { get; set; } = [];
    /// <summary>The device auth key (Ed25519).</summary>
    public byte[] PublicKey { get; set; } = [];
    public bool Active { get; set; }
    public DateTime CreatedAt { get; set; }
    /// <summary>Set while pending: a TTL index removes a device that was never approved.</summary>
    [BsonIgnoreIfNull] public DateTime? PendingExpiresAt { get; set; }
}

public static class Scopes
{
    public const string Full = "full";
    public const string PendingDevice = "pending-device";
}

public sealed class SessionDoc
{
    /// <summary>SHA-256 of the bearer token.</summary>
    [BsonId] public byte[] Id { get; set; } = [];
    public byte[] AccountId { get; set; } = [];
    public byte[] DeviceId { get; set; } = [];
    public string Scope { get; set; } = Scopes.Full;
    public DateTime ExpiresAt { get; set; }
    /// <summary>A pending-device session's end, which sliding never passes.</summary>
    [BsonIgnoreIfNull] public DateTime? HardExpiresAt { get; set; }
}

public sealed class InviteDoc
{
    [BsonId] public byte[] Id { get; set; } = [];
    public byte[] SecretHash { get; set; } = [];
    public byte[] CreatedBy { get; set; } = [];
    public DateTime CreatedAt { get; set; }
    public DateTime ExpiresAt { get; set; }
}

public sealed class RegistrationDoc
{
    [BsonId] public byte[] Id { get; set; } = [];
    public byte[] AccountId { get; set; } = [];
    public byte[] LoginHash { get; set; } = [];
    [BsonIgnoreIfNull] public byte[]? InviteId { get; set; }
    public bool Setup { get; set; }
    public DateTime ExpiresAt { get; set; }
}

public sealed class LoginDoc
{
    [BsonId] public byte[] Id { get; set; } = [];
    /// <summary>Null for an unknown login name; the client cannot tell (spec §4.2).</summary>
    public byte[]? AccountId { get; set; }
    public byte[][] States { get; set; } = [];
    public DateTime ExpiresAt { get; set; }
}

[BsonIgnoreExtraElements]
public sealed class RouteHeadDoc
{
    [BsonId] public byte[] Id { get; set; } = [];
    /// <summary>The last sequence number; a new head starts at Unix milliseconds × 1000 (audit L4).</summary>
    public long Seq { get; set; }
    /// <summary>The route took its one commit (spec §5): no further app message or commit. Welcome and signal are
    /// not affected (audit M2).</summary>
    public bool Committed { get; set; }
    public DateTime UpdatedAt { get; set; }
}

public sealed class MessageDoc
{
    [BsonId] public ObjectId Id { get; set; }
    public byte[] Route { get; set; } = [];
    public long Seq { get; set; }
    public string Kind { get; set; } = "";
    public byte[] Body { get; set; } = [];
    public DateTime CreatedAt { get; set; }
    /// <summary>When the TTL index removes it: <c>createdAt + min(x, retention)</c> (additions spec C).</summary>
    public DateTime ExpireAt { get; set; }
}

public sealed class PoolDoc
{
    [BsonId] public byte[] Id { get; set; } = [];
    /// <summary>Unique: an account owns one pool.</summary>
    public byte[] Owner { get; set; } = [];
    public DateTime CreatedAt { get; set; }
    /// <summary>Bumped by every upload, which serialises uploads to the pool.</summary>
    public long Rev { get; set; }
}

/// <summary>A pool entry: opaque ciphertext sealed by the client (spec §6.1).</summary>
[BsonIgnoreExtraElements]
public sealed class KeyPackageDoc
{
    [BsonId] public ObjectId Id { get; set; }
    public byte[] PoolId { get; set; } = [];
    public byte[] DeviceId { get; set; } = [];
    public byte[] Data { get; set; } = [];
    public bool LastResort { get; set; }
    public DateTime CreatedAt { get; set; }
}

public sealed class BlobDoc
{
    [BsonId] public byte[] Id { get; set; } = [];
    public byte[] Owner { get; set; } = [];
    public long Size { get; set; }
    /// <summary>What the quota counts: the size, but at least BlobStore.MinCharge.</summary>
    public long Charged { get; set; }
    public int ChunkSize { get; set; }
    public int ChunkCount { get; set; }
    public List<int> Received { get; set; } = [];
    public bool Complete { get; set; }
    public DateTime CreatedAt { get; set; }
    /// <summary>When the TTL index removes the record (and the sweeper the file): <c>createdAt + min(x, retention)</c>.</summary>
    public DateTime ExpireAt { get; set; }
}

/// <summary>An account whose wipe has begun (its keys are gone) but whose remaining records are not yet deleted
/// (Accounts/AccountWiper.cs). Deleted when the wipe is done.</summary>
public sealed class WipeDoc
{
    [BsonId] public byte[] Id { get; set; } = [];
    public DateTime CreatedAt { get; set; }
}

public sealed class SettingsDoc
{
    public const string InstanceId = "instance";

    [BsonId] public string Id { get; set; } = InstanceId;
    public int MessageRetentionDays { get; set; } = 30;
    public int AttachmentRetentionDays { get; set; } = 30;
    public long DefaultQuotaBytes { get; set; } = 1L << 30;
    public long InstanceCapBytes { get; set; } = 50L << 30;
    public long MaxFileBytes { get; set; } = 100L << 20;
    public int MaxAccounts { get; set; } = 500;
    public int MaxGroupMembers { get; set; } = 64;
}

/// <summary>A push registration (additions spec A.4): where to send the wake-ups of one wake token. Holds no
/// account, device, session or route: nothing here says whose it is.</summary>
public sealed class PushRegistrationDoc
{
    /// <summary>SHA-256 of the wake token (the "wakeTokenId").</summary>
    [BsonId] public byte[] Id { get; set; } = [];
    /// <summary><c>webpush</c> or <c>unifiedpush</c>.</summary>
    public string Kind { get; set; } = "";
    public string Endpoint { get; set; } = "";
    [BsonIgnoreIfNull] public byte[]? P256dh { get; set; }
    [BsonIgnoreIfNull] public byte[]? Auth { get; set; }
    /// <summary>30 days after the last registration; a TTL index removes it then.</summary>
    public DateTime ExpiresAt { get; set; }
}

// Documents of the `naisho-keys` database.

public sealed class ServerKeysDoc
{
    public const string ServerId = "server";

    [BsonId] public string Id { get; set; } = ServerId;
    public byte[] OpaqueSetup { get; set; } = [];
    /// <summary>The instance salt of login name hashes (spec §1 C2).</summary>
    public byte[] LoginSalt { get; set; } = [];
    /// <summary>Keys the fake OPAQUE identifier of unknown login names.</summary>
    public byte[] HmacKey { get; set; } = [];
    /// <summary>The VAPID signing key of Web Push (additions spec A.4): P-256, PKCS#8. Empty in documents sealed by
    /// versions before it; made and sealed in at the next start.</summary>
    public byte[] VapidKey { get; set; } = [];
    /// <summary>The secrets above, sealed with the KEK (audit M8); the stored document holds only this, and the
    /// fields above stay empty there.</summary>
    [BsonIgnoreIfNull] public byte[]? Sealed { get; set; }
}

public sealed class OpaqueRecordDoc
{
    /// <summary>accountId ‖ slot.</summary>
    [BsonId] public byte[] Id { get; set; } = [];
    public byte[] AccountId { get; set; } = [];
    public int Slot { get; set; }
    /// <summary>The serenity-kit registration record (base64url text, as the client sent it).</summary>
    public string Record { get; set; } = "";
}

public sealed class WrapDoc
{
    /// <summary>The device.</summary>
    [BsonId] public byte[] Id { get; set; } = [];
    public byte[] AccountId { get; set; } = [];
    public byte[] WrappedMk { get; set; } = [];
    [BsonIgnoreIfNull] public DateTime? PendingExpiresAt { get; set; }
}

public sealed class SskWrapDoc
{
    [BsonId] public byte[] Id { get; set; } = [];
    public byte[] Owner { get; set; } = [];
    public byte[] Wrap { get; set; } = [];
    public DateTime UpdatedAt { get; set; }
}
