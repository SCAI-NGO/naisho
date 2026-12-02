// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Bson;
using MongoDB.Driver;

namespace Naisho.Server.Data;

/// <summary>The instance settings (spec §13) and the retention TTL indexes they drive (spec §12).</summary>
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
        await EnsureTtlAsync(db.Main, "messages", "createdAt", messages, ct);
        await EnsureTtlAsync(db.Main, "routeHeads", "updatedAt", messages, ct);
        await EnsureTtlAsync(db.Main, "blobs", "createdAt", attachments, ct);
    }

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
