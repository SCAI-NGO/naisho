// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Driver;
using Naisho.Server.Blobs;
using Naisho.Server.Data;
using Naisho.Server.Realtime;

namespace Naisho.Server.Accounts;

/// <summary>Jericho's server side (spec §8 step 1), also the admin's account removal (spec §13): deletes
/// everything that names the account, in one transaction across both databases, then the blob files.
/// Messages in routes stay until their TTL: routes are not linked to accounts.</summary>
public sealed class AccountWiper(Db db, Hub hub, BlobStore blobs)
{
    public async Task WipeAsync(byte[] accountId, CancellationToken ct)
    {
        var (sskWrapIds, blobIds) = await db.InTransactionAsync(async (tx, c) =>
        {
            var sskWrapIds = await db.SskWraps.Find(tx, w => w.Owner == accountId).Project(w => w.Id).ToListAsync(c);
            await db.SskWraps.DeleteManyAsync(tx, w => w.Owner == accountId, cancellationToken: c);
            await db.OpaqueRecords.DeleteManyAsync(tx, r => r.AccountId == accountId, cancellationToken: c);
            await db.Wraps.DeleteManyAsync(tx, w => w.AccountId == accountId, cancellationToken: c);

            var poolIds = await db.Pools.Find(tx, p => p.Owner == accountId).Project(p => p.Id).ToListAsync(c);
            var deviceIds = await db.Devices.Find(tx, d => d.AccountId == accountId).Project(d => d.Id).ToListAsync(c);
            await db.KeyPackages.DeleteManyAsync(tx,
                Builders<KeyPackageDoc>.Filter.In(k => k.PoolId, poolIds) | Builders<KeyPackageDoc>.Filter.In(k => k.DeviceId, deviceIds),
                cancellationToken: c);
            await db.Pools.DeleteManyAsync(tx, p => p.Owner == accountId, cancellationToken: c);

            var blobIds = await db.Blobs.Find(tx, b => b.Owner == accountId).Project(b => b.Id).ToListAsync(c);
            await db.Blobs.DeleteManyAsync(tx, b => b.Owner == accountId, cancellationToken: c);

            await db.Sessions.DeleteManyAsync(tx, s => s.AccountId == accountId, cancellationToken: c);
            await db.Push.DeleteManyAsync(tx, p => p.AccountId == accountId, cancellationToken: c);
            await db.Devices.DeleteManyAsync(tx, d => d.AccountId == accountId, cancellationToken: c);
            await db.Invites.DeleteManyAsync(tx, i => i.CreatedBy == accountId, cancellationToken: c);
            await db.Logins.DeleteManyAsync(tx, l => l.AccountId == accountId, cancellationToken: c);
            await db.Registrations.DeleteManyAsync(tx, r => r.AccountId == accountId, cancellationToken: c);
            await db.Accounts.DeleteOneAsync(tx, a => a.Id == accountId, cancellationToken: c);
            return (sskWrapIds, blobIds);
        }, ct);

        foreach (var id in blobIds) blobs.DeleteFile(id);
        foreach (var id in sskWrapIds) hub.Revoked(id);
        hub.CloseAccount(accountId);
    }
}
