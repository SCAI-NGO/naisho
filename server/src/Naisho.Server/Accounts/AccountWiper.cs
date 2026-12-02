// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Collections.Concurrent;
using MongoDB.Driver;
using Naisho.Server.Blobs;
using Naisho.Server.Data;
using Naisho.Server.Realtime;

namespace Naisho.Server.Accounts;

/// <summary>Jericho's server side (spec §8 step 1), also the admin's account removal (spec §13).
///
/// Two steps, so that nothing the client does can stop a wipe halfway (audit H1). The first is one small transaction
/// that nothing cancels: it deletes what opens the account (both OPAQUE records, every MK wrap, the SSK wraps, the
/// sessions, open logins and the account record) and leaves a tombstone. The answer goes out after it. The second
/// deletes everything else that names the account (devices, pools, KeyPackages, blobs and their files, invites,
/// registrations), then the tombstone, in the background; a tombstone left by a crash or a failure is finished by
/// <see cref="WipeResumer"/> at the next start and every ten minutes. Messages in routes stay until their TTL: routes
/// are not linked to accounts.</summary>
public sealed class AccountWiper(Db db, Hub hub, BlobStore blobs, TimeProvider time, ILogger<AccountWiper> log)
{
    private readonly ConcurrentDictionary<Task, byte> running = new();

    /// <summary>The first step; returns once it is durable, and starts the second.</summary>
    public async Task WipeAsync(byte[] accountId)
    {
        var sskWrapIds = await db.InTransactionAsync(async (tx, c) =>
        {
            await db.Wipes.ReplaceOneAsync(tx, w => w.Id == accountId, new WipeDoc { Id = accountId, CreatedAt = time.GetUtcNow().UtcDateTime },
                new ReplaceOptions { IsUpsert = true }, c);
            var sskWrapIds = await db.SskWraps.Find(tx, w => w.Owner == accountId).Project(w => w.Id).ToListAsync(c);
            await db.SskWraps.DeleteManyAsync(tx, w => w.Owner == accountId, cancellationToken: c);
            await db.OpaqueRecords.DeleteManyAsync(tx, r => r.AccountId == accountId, cancellationToken: c);
            await db.Wraps.DeleteManyAsync(tx, w => w.AccountId == accountId, cancellationToken: c);
            await db.Sessions.DeleteManyAsync(tx, s => s.AccountId == accountId, cancellationToken: c);
            await db.Logins.DeleteManyAsync(tx, l => l.AccountId == accountId, cancellationToken: c);
            await db.Accounts.DeleteOneAsync(tx, a => a.Id == accountId, cancellationToken: c);
            return sskWrapIds;
        }, CancellationToken.None);

        foreach (var id in sskWrapIds) hub.Revoked(id);
        hub.CloseAccount(accountId);
        Track(FinishWithRetriesAsync(accountId));
    }

    private void Track(Task task)
    {
        running[task] = 0;
        _ = task.ContinueWith(t => running.TryRemove(t, out _), TaskScheduler.Default);
    }

    /// <summary>Waits until every second step started so far has ended (for tests and shutdown).</summary>
    public async Task DrainAsync()
    {
        while (!running.IsEmpty) await Task.WhenAll(running.Keys);
    }

    private async Task FinishWithRetriesAsync(byte[] accountId)
    {
        await Task.Yield();
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await FinishAsync(accountId);
                return;
            }
            catch (Exception e) when (attempt < 3)
            {
                log.LogWarning("Account wipe step failed, retrying ({Type})", e.GetType().Name);
                await Task.Delay(TimeSpan.FromSeconds(attempt * 2));
            }
            catch (Exception e)
            {
                // The tombstone stays; the resumer finishes it.
                log.LogWarning("Account wipe step failed ({Type})", e.GetType().Name);
                return;
            }
        }
    }

    /// <summary>The second step: everything else that names the account, then its tombstone.</summary>
    private async Task FinishAsync(byte[] accountId)
    {
        var ct = CancellationToken.None;
        var blobIds = await db.InTransactionAsync(async (tx, c) =>
        {
            // Again, in case a session or login appeared between the steps.
            await db.Sessions.DeleteManyAsync(tx, s => s.AccountId == accountId, cancellationToken: c);
            await db.Logins.DeleteManyAsync(tx, l => l.AccountId == accountId, cancellationToken: c);
            await db.Wraps.DeleteManyAsync(tx, w => w.AccountId == accountId, cancellationToken: c);

            var poolIds = await db.Pools.Find(tx, p => p.Owner == accountId).Project(p => p.Id).ToListAsync(c);
            var deviceIds = await db.Devices.Find(tx, d => d.AccountId == accountId).Project(d => d.Id).ToListAsync(c);
            await db.KeyPackages.DeleteManyAsync(tx,
                Builders<KeyPackageDoc>.Filter.In(k => k.PoolId, poolIds) | Builders<KeyPackageDoc>.Filter.In(k => k.DeviceId, deviceIds),
                cancellationToken: c);
            await db.Pools.DeleteManyAsync(tx, p => p.Owner == accountId, cancellationToken: c);

            var blobIds = await db.Blobs.Find(tx, b => b.Owner == accountId).Project(b => b.Id).ToListAsync(c);
            await db.Blobs.DeleteManyAsync(tx, b => b.Owner == accountId, cancellationToken: c);

            await db.Push.DeleteManyAsync(tx, p => p.AccountId == accountId, cancellationToken: c);
            await db.Devices.DeleteManyAsync(tx, d => d.AccountId == accountId, cancellationToken: c);
            await db.Invites.DeleteManyAsync(tx, i => i.CreatedBy == accountId, cancellationToken: c);
            await db.Registrations.DeleteManyAsync(tx, r => r.AccountId == accountId, cancellationToken: c);
            return blobIds;
        }, ct);

        foreach (var id in blobIds) blobs.DeleteFile(id);
        hub.CloseAccount(accountId);
        await db.Wipes.DeleteOneAsync(w => w.Id == accountId, ct);
    }

    /// <summary>Finishes every wipe whose tombstone is still there (a crash, a failed second step).</summary>
    public async Task ResumeAsync(CancellationToken ct)
    {
        var ids = await db.Wipes.Find(FilterDefinition<WipeDoc>.Empty).Project(w => w.Id).ToListAsync(ct);
        foreach (var id in ids)
        {
            ct.ThrowIfCancellationRequested();
            await FinishAsync(id);
        }
    }
}

/// <summary>Runs <see cref="AccountWiper.ResumeAsync"/> at start and every ten minutes.</summary>
public sealed class WipeResumer(AccountWiper wiper, ILogger<WipeResumer> log) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(10);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval);
        do
        {
            try { await wiper.ResumeAsync(stoppingToken); }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            catch (Exception e) { log.LogWarning("Resuming account wipes failed ({Type})", e.GetType().Name); }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
