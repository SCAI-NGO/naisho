// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Bson;
using MongoDB.Bson.Serialization.Conventions;
using MongoDB.Driver;

namespace Naisho.Server.Data;

/// <summary>The two databases (spec §14): <c>naisho</c> and <c>naisho-keys</c>.</summary>
public sealed class Db
{
    static Db()
    {
        var pack = new ConventionPack { new CamelCaseElementNameConvention() };
        ConventionRegistry.Register("naisho", pack, t => t.Namespace == typeof(Db).Namespace);
    }

    public Db(IMongoClient client, string database, string keysDatabase)
    {
        Client = client;
        Main = client.GetDatabase(database);
        Keys = client.GetDatabase(keysDatabase);
        Accounts = Main.GetCollection<AccountDoc>("accounts");
        Devices = Main.GetCollection<DeviceDoc>("devices");
        Sessions = Main.GetCollection<SessionDoc>("sessions");
        Invites = Main.GetCollection<InviteDoc>("invites");
        Registrations = Main.GetCollection<RegistrationDoc>("registrations");
        Logins = Main.GetCollection<LoginDoc>("logins");
        RouteHeads = Main.GetCollection<RouteHeadDoc>("routeHeads");
        Messages = Main.GetCollection<MessageDoc>("messages");
        Pools = Main.GetCollection<PoolDoc>("pools");
        KeyPackages = Main.GetCollection<KeyPackageDoc>("keyPackages");
        Blobs = Main.GetCollection<BlobDoc>("blobs");
        Settings = Main.GetCollection<SettingsDoc>("settings");
        Wipes = Main.GetCollection<WipeDoc>("wipes");
        Counters = Main.GetCollection<CounterDoc>("counters");
        ServerKeys = Keys.GetCollection<ServerKeysDoc>("server");
        OpaqueRecords = Keys.GetCollection<OpaqueRecordDoc>("opaqueRecords");
        Wraps = Keys.GetCollection<WrapDoc>("wraps");
        SskWraps = Keys.GetCollection<SskWrapDoc>("sskWraps");
        PushRegistrations = Main.GetCollection<PushRegistrationDoc>("pushRegistrations");
    }

    public IMongoClient Client { get; }
    public IMongoDatabase Main { get; }
    public IMongoDatabase Keys { get; }

    public IMongoCollection<AccountDoc> Accounts { get; }
    public IMongoCollection<DeviceDoc> Devices { get; }
    public IMongoCollection<SessionDoc> Sessions { get; }
    public IMongoCollection<InviteDoc> Invites { get; }
    public IMongoCollection<RegistrationDoc> Registrations { get; }
    public IMongoCollection<LoginDoc> Logins { get; }
    public IMongoCollection<RouteHeadDoc> RouteHeads { get; }
    public IMongoCollection<MessageDoc> Messages { get; }
    public IMongoCollection<PoolDoc> Pools { get; }
    public IMongoCollection<KeyPackageDoc> KeyPackages { get; }
    public IMongoCollection<BlobDoc> Blobs { get; }
    public IMongoCollection<SettingsDoc> Settings { get; }
    public IMongoCollection<WipeDoc> Wipes { get; }
    public IMongoCollection<CounterDoc> Counters { get; }
    public IMongoCollection<PushRegistrationDoc> PushRegistrations { get; }

    /// <summary>Bumps counter <paramref name="id"/> inside <paramref name="tx"/>: two transactions that both do this
    /// conflict, and the driver retries the loser, which then sees the winner's writes.</summary>
    public Task BumpAsync(IClientSessionHandle tx, string id, CancellationToken ct) =>
        Counters.UpdateOneAsync(tx, c => c.Id == id, Builders<CounterDoc>.Update.Inc(c => c.N, 1), new UpdateOptions { IsUpsert = true }, ct);
    public IMongoCollection<ServerKeysDoc> ServerKeys { get; }
    public IMongoCollection<OpaqueRecordDoc> OpaqueRecords { get; }
    public IMongoCollection<WrapDoc> Wraps { get; }
    public IMongoCollection<SskWrapDoc> SskWraps { get; }

    /// <summary>The indexes that do not depend on settings (the retention TTLs are <see cref="Retention"/>'s).</summary>
    public async Task CreateIndexesAsync(CancellationToken ct)
    {
        static CreateIndexModel<T> Asc<T>(string field, bool unique = false) =>
            new(Builders<T>.IndexKeys.Ascending(field), new CreateIndexOptions { Unique = unique });
        static CreateIndexModel<T> Ttl<T>(string field) =>
            new(Builders<T>.IndexKeys.Ascending(field), new CreateIndexOptions { ExpireAfter = TimeSpan.Zero });

        await Accounts.Indexes.CreateManyAsync([Asc<AccountDoc>("loginHash", unique: true), Asc<AccountDoc>("isAdmin")], ct);
        await Devices.Indexes.CreateManyAsync([Asc<DeviceDoc>("accountId"), Ttl<DeviceDoc>("pendingExpiresAt")], ct);
        await Sessions.Indexes.CreateManyAsync([Asc<SessionDoc>("accountId"), Asc<SessionDoc>("deviceId"), Ttl<SessionDoc>("expiresAt")], ct);
        await Invites.Indexes.CreateManyAsync(
            [Asc<InviteDoc>("secretHash", unique: true), Asc<InviteDoc>("createdBy"), Ttl<InviteDoc>("expiresAt")], ct);
        await Registrations.Indexes.CreateManyAsync([Ttl<RegistrationDoc>("expiresAt")], ct);
        await Logins.Indexes.CreateManyAsync([Asc<LoginDoc>("accountId"), Ttl<LoginDoc>("expiresAt")], ct);
        await Messages.Indexes.CreateManyAsync([
            new CreateIndexModel<MessageDoc>(Builders<MessageDoc>.IndexKeys.Ascending(m => m.Route).Ascending(m => m.Seq), new CreateIndexOptions { Unique = true }),
            Ttl<MessageDoc>("expireAt"),
        ], ct);
        await EnsureUniqueAsync(Pools, "owner", ct);
        await KeyPackages.Indexes.CreateManyAsync([
            new CreateIndexModel<KeyPackageDoc>(Builders<KeyPackageDoc>.IndexKeys
                .Ascending(k => k.PoolId).Ascending(k => k.DeviceId).Ascending(k => k.LastResort).Ascending(k => k.CreatedAt)),
            Asc<KeyPackageDoc>("deviceId"),
        ], ct);
        await Blobs.Indexes.CreateOneAsync(Asc<BlobDoc>("owner"), cancellationToken: ct);
        await EnsureBlobTtlAsync(ct);
        // Route-based push registrations of an earlier version (spec §5.2 before additions A.4); never used now.
        await Main.DropCollectionAsync("push", ct);
        await PushRegistrations.Indexes.CreateManyAsync([Ttl<PushRegistrationDoc>("expiresAt")], ct);
        await OpaqueRecords.Indexes.CreateManyAsync([Asc<OpaqueRecordDoc>("accountId")], ct);
        await Wraps.Indexes.CreateManyAsync([Asc<WrapDoc>("accountId"), Ttl<WrapDoc>("pendingExpiresAt")], ct);
        await SskWraps.Indexes.CreateManyAsync([Asc<SskWrapDoc>("owner")], ct);
    }

    /// <summary>How long a blob record outlives its <c>expireAt</c> before the TTL monitor removes it (audit 2). The
    /// sweeper's minute pass deletes the file and then the record; were the TTL monitor first, the file would have no
    /// record left to be found by and would wait for the hourly orphan scan. Expired records are never served.</summary>
    public static readonly TimeSpan BlobRecordGrace = TimeSpan.FromHours(1);

    /// <summary>The blobs' TTL index on <c>expireAt</c> with <see cref="BlobRecordGrace"/>; one of an earlier version
    /// (no delay) is changed in place.</summary>
    private async Task EnsureBlobTtlAsync(CancellationToken ct)
    {
        var model = new CreateIndexModel<BlobDoc>(Builders<BlobDoc>.IndexKeys.Ascending("expireAt"), new CreateIndexOptions { ExpireAfter = BlobRecordGrace });
        try { await Blobs.Indexes.CreateOneAsync(model, cancellationToken: ct); }
        catch (MongoCommandException e) when (e.Code is 85 or 86)
        {
            await Main.RunCommandAsync<BsonDocument>(new BsonDocument
            {
                { "collMod", Blobs.CollectionNamespace.CollectionName },
                { "index", new BsonDocument { { "name", "expireAt_1" }, { "expireAfterSeconds", (long)BlobRecordGrace.TotalSeconds } } },
            }, cancellationToken: ct);
        }
    }

    /// <summary>A unique ascending index on <paramref name="field"/>; an older non-unique one of the same name is
    /// replaced.</summary>
    private static async Task EnsureUniqueAsync<T>(IMongoCollection<T> collection, string field, CancellationToken ct)
    {
        var model = new CreateIndexModel<T>(Builders<T>.IndexKeys.Ascending(field), new CreateIndexOptions { Unique = true });
        try { await collection.Indexes.CreateOneAsync(model, cancellationToken: ct); }
        catch (MongoCommandException e) when (e.Code is 85 or 86)
        {
            await collection.Indexes.DropOneAsync(field + "_1", ct);
            await collection.Indexes.CreateOneAsync(model, cancellationToken: ct);
        }
    }

    /// <summary>The server's secrets, created once: the first writer wins, so concurrent starts agree. They are stored
    /// sealed with the KEK (audit M8); secrets stored in the clear by an older version are sealed on the way.</summary>
    public async Task<ServerKeysDoc> LoadOrCreateServerKeysAsync(byte[] kek, CancellationToken ct)
    {
        var existing = await ServerKeys.Find(k => k.Id == ServerKeysDoc.ServerId).FirstOrDefaultAsync(ct);
        if (existing is { Sealed: { Length: > 0 } stored })
        {
            var opened = Auth.Kek.Open(kek, stored);
            if (opened.VapidKey.Length > 0) return opened;
            // Sealed by a version without Web Push: add the VAPID key; the first writer wins.
            opened.VapidKey = Push.Vapid.CreateKey();
            await ServerKeys.ReplaceOneAsync(k => k.Id == ServerKeysDoc.ServerId && k.Sealed == stored,
                new ServerKeysDoc { Sealed = Auth.Kek.Seal(kek, opened) }, cancellationToken: ct);
            return await LoadOrCreateServerKeysAsync(kek, ct);
        }
        if (existing is not null)
        {
            var sealedDoc = new ServerKeysDoc { Sealed = Auth.Kek.Seal(kek, existing) };
            await ServerKeys.ReplaceOneAsync(k => k.Id == ServerKeysDoc.ServerId && k.Sealed == null, sealedDoc, cancellationToken: ct);
            return await LoadOrCreateServerKeysAsync(kek, ct);
        }
        var keys = new ServerKeysDoc
        {
            OpaqueSetup = Crypto.Opaque.CreateSetup(),
            LoginSalt = Hashing.Random(32),
            HmacKey = Hashing.Random(32),
            VapidKey = Push.Vapid.CreateKey(),
        };
        try { await ServerKeys.InsertOneAsync(new ServerKeysDoc { Sealed = Auth.Kek.Seal(kek, keys) }, cancellationToken: ct); }
        catch (MongoWriteException e) when (e.WriteError.Category == ServerErrorCategory.DuplicateKey) { }
        return await LoadOrCreateServerKeysAsync(kek, ct);
    }

    /// <summary>Runs <paramref name="work"/> in a transaction across both databases (one replica set).</summary>
    public async Task<T> InTransactionAsync<T>(Func<IClientSessionHandle, CancellationToken, Task<T>> work, CancellationToken ct)
    {
        using var session = await Client.StartSessionAsync(cancellationToken: ct);
        return await session.WithTransactionAsync((s, c) => work(s, c), cancellationToken: ct);
    }

    public static bool IsDuplicateKey(MongoException e) => e switch
    {
        MongoWriteException w => w.WriteError.Category == ServerErrorCategory.DuplicateKey,
        MongoCommandException c => c.Code == 11000,
        MongoBulkWriteException b => b.WriteErrors.Any(x => x.Category == ServerErrorCategory.DuplicateKey),
        _ => false,
    };

    /// <summary>All collection names of both databases, for tests and the Jericho check.</summary>
    public async Task<IReadOnlyList<(IMongoDatabase Db, string Name)>> AllCollectionsAsync(CancellationToken ct)
    {
        var list = new List<(IMongoDatabase, string)>();
        foreach (var db in new[] { Main, Keys })
        {
            foreach (var name in await (await db.ListCollectionNamesAsync(cancellationToken: ct)).ToListAsync(ct))
                list.Add((db, name));
        }
        return list;
    }

    public static BsonBinaryData Bin(byte[] bytes) => new(bytes, BsonBinarySubType.Binary);
}
