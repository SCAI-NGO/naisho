// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Bson;
using MongoDB.Driver;

namespace Naisho.Server.Data;

/// <summary>The instance settings (spec §13) and the retention they drive (spec §12, additions spec C).
///
/// Messages and blob records carry their own <c>expireAt</c> (a TTL index with no delay removes them then), set at
/// creation to <c>createdAt + min(x, retention)</c>. Lowering a retention moves every <c>expireAt</c> that lies beyond
/// <c>createdAt + new retention</c> back to it, so older content goes at once, as before; raising one leaves stored
/// content with the expiry it had.</summary>
public sealed class InstanceSettings(Db db)
{
    private volatile SettingsDoc current = new();

    public SettingsDoc Current => current;

    public async Task LoadAsync(CancellationToken ct)
    {
        try { await db.Settings.InsertOneAsync(new SettingsDoc(), cancellationToken: ct); }
        catch (MongoWriteException e) when (Db.IsDuplicateKey(e)) { }
        current = await db.Settings.Find(s => s.Id == SettingsDoc.InstanceId).FirstAsync(ct);
        await ApplyRetentionAsync(current, ct);
    }

    public async Task SaveAsync(SettingsDoc settings, CancellationToken ct)
    {
        settings.Id = SettingsDoc.InstanceId;
        await db.Settings.ReplaceOneAsync(s => s.Id == SettingsDoc.InstanceId, settings, new ReplaceOptions { IsUpsert = true }, ct);
        current = settings;
        await ApplyRetentionAsync(settings, ct);
    }

    private async Task ApplyRetentionAsync(SettingsDoc settings, CancellationToken ct)
    {
        var messages = TimeSpan.FromDays(settings.MessageRetentionDays);
        var attachments = TimeSpan.FromDays(settings.AttachmentRetentionDays);
        await EnsureTtlAsync(db.Main, "routeHeads", "updatedAt", messages, ct);
        // The TTL indexes on createdAt of earlier versions; expireAt's own index is in Db.CreateIndexesAsync.
        await DropIndexIfPresentAsync(db.Main, "messages", "createdAt" + TtlIndexSuffix, ct);
        await DropIndexIfPresentAsync(db.Main, "blobs", "createdAt" + TtlIndexSuffix, ct);
        await ClampExpiryAsync(db.Main, "messages", messages, ct);
        await ClampExpiryAsync(db.Main, "blobs", attachments, ct);
    }

    /// <summary>Sets <c>expireAt = createdAt + retention</c> wherever it is missing (records of earlier versions) or
    /// later than that.</summary>
    internal static Task ClampExpiryAsync(IMongoDatabase database, string collection, TimeSpan retention, CancellationToken ct)
    {
        var limit = new BsonDocument("$add", new BsonArray { "$createdAt", (long)retention.TotalMilliseconds });
        var filter = new BsonDocument("$or", new BsonArray
        {
            new BsonDocument("expireAt", BsonNull.Value),
            new BsonDocument("$expr", new BsonDocument("$gt", new BsonArray { "$expireAt", limit })),
        });
        var update = new PipelineUpdateDefinition<BsonDocument>(new[] { new BsonDocument("$set", new BsonDocument("expireAt", limit)) });
        return database.GetCollection<BsonDocument>(collection).UpdateManyAsync(filter, update, cancellationToken: ct);
    }

    private static async Task DropIndexIfPresentAsync(IMongoDatabase database, string collection, string name, CancellationToken ct)
    {
        var coll = database.GetCollection<BsonDocument>(collection);
        if ((await (await coll.Indexes.ListAsync(ct)).ToListAsync(ct)).Any(i => i["name"].AsString == name))
            await coll.Indexes.DropOneAsync(name, ct);
    }

    /// <summary>The expiry of a record created at <paramref name="createdAt"/> that asks to be gone after
    /// <paramref name="seconds"/> (null: no wish), capped by <paramref name="retention"/>.</summary>
    public static DateTime ExpiryOf(DateTime createdAt, long? seconds, TimeSpan retention) =>
        createdAt + (seconds is { } x && x < (long)retention.TotalSeconds ? TimeSpan.FromSeconds(x) : retention);

    /// <summary>The shortest <c>x</c> a client may ask for (additions spec C): a minute, the TTL monitor's pace.</summary>
    public const long MinExpireAfterSeconds = 60;

    /// <summary>Whether <paramref name="seconds"/> is an acceptable <c>x</c>: absent, or at least a minute.</summary>
    public static bool ValidExpireAfter(long? seconds) => seconds is null or >= MinExpireAfterSeconds;

    public const string TtlIndexSuffix = "_ttl";

    /// <summary>Creates the TTL index, or changes its expiry in place (<c>collMod</c>) when it exists.</summary>
    internal static async Task EnsureTtlAsync(IMongoDatabase database, string collection, string field, TimeSpan expireAfter, CancellationToken ct)
    {
        var name = field + TtlIndexSuffix;
        var coll = database.GetCollection<BsonDocument>(collection);
        var exists = (await (await coll.Indexes.ListAsync(ct)).ToListAsync(ct)).Any(i => i["name"].AsString == name);
        if (!exists)
        {
            await coll.Indexes.CreateOneAsync(new CreateIndexModel<BsonDocument>(Builders<BsonDocument>.IndexKeys.Ascending(field),
                new CreateIndexOptions { Name = name, ExpireAfter = expireAfter }), cancellationToken: ct);
            return;
        }
        await database.RunCommandAsync<BsonDocument>(new BsonDocument
        {
            { "collMod", collection },
            { "index", new BsonDocument { { "name", name }, { "expireAfterSeconds", (long)expireAfter.TotalSeconds } } },
        }, cancellationToken: ct);
    }
}
