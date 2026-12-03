// SPDX-License-Identifier: AGPL-3.0-or-later
using Microsoft.Extensions.Options;
using MongoDB.Bson;
using MongoDB.Driver;
using Naisho.Server.Data;

namespace Naisho.Server.Blobs;

/// <summary>Attachment ciphertext on disk (spec §10.1) and the byte quota (spec §10.2).
///
/// Usage is the sum of the sizes of an account's blob records, not a counter: a record that the retention TTL
/// removes frees its bytes at once, and nothing can drift.</summary>
public sealed class BlobStore(Db db, InstanceSettings settings, IOptions<NaishoOptions> options, TimeProvider time)
{
    public const int IdLength = 32;
    public const int MaxChunkSize = 1 << 20;
    public const int MinChunkSize = 1 << 10;
    /// <summary>Every blob is charged at least this much (audit M5): thousands of tiny blobs cost records, files
    /// and index entries far beyond their bytes.</summary>
    public const long MinCharge = 64 * 1024;
    /// <summary>Blobs one account may hold at a time (audit M5).</summary>
    public const int MaxBlobsPerAccount = 10_000;
    /// <summary>How long the instance-wide usage, a sum over every blob, may be reused before it is summed again
    /// (audit M5: not one full scan per upload). Reservations made meanwhile are added to it.</summary>
    public static readonly TimeSpan InstanceUsageMaxAge = TimeSpan.FromMinutes(1);

    private long instanceUsage;
    private DateTimeOffset instanceUsageAt = DateTimeOffset.MinValue;

    public static long Charge(long size) => Math.Max(size, MinCharge);

    // One process serves an instance; reservations are checked and made under this lock, so two uploads cannot
    // both fit into the last free bytes.
    private readonly SemaphoreSlim reserve = new(1, 1);

    public string Root => Path.Combine(options.Value.DataPath, "blobs");

    public string PathOf(byte[] blobId)
    {
        var hex = Convert.ToHexStringLower(blobId);
        return Path.Combine(Root, hex[..2], hex);
    }

    public async Task<long> UsageAsync(byte[] accountId, CancellationToken ct) => await SumAsync(Builders<BlobDoc>.Filter.Eq(b => b.Owner, accountId), ct);

    private async Task<long> SumAsync(FilterDefinition<BlobDoc> filter, CancellationToken ct)
    {
        var result = await db.Blobs.Aggregate().Match(filter)
            .Group(new BsonDocument { { "_id", BsonNull.Value }, { "total", new BsonDocument("$sum", new BsonDocument("$ifNull", new BsonArray { "$charged", "$size" })) } })
            .FirstOrDefaultAsync(ct);
        return result is null ? 0 : result["total"].ToInt64();
    }

    public async Task<long> QuotaAsync(byte[] accountId, CancellationToken ct)
    {
        var account = await db.Accounts.Find(a => a.Id == accountId).Project(a => a.QuotaBytes).FirstOrDefaultAsync(ct);
        return account ?? settings.Current.DefaultQuotaBytes;
    }

    /// <summary>Creates a blob record, charging its size once. Error codes: <c>too-large</c>, <c>quota</c>,
    /// <c>instance-full</c>.</summary>
    public async Task<(byte[]? BlobId, string? Error)> CreateAsync(byte[] owner, long size, int chunkSize, long? expireAfter, CancellationToken ct)
    {
        var s = settings.Current;
        if (size > s.MaxFileBytes) return (null, "too-large");
        await reserve.WaitAsync(ct);
        try
        {
            var charged = Charge(size);
            // Both sums run over the owner index, bounded by the per-account blob limit.
            if (await db.Blobs.CountDocumentsAsync(b => b.Owner == owner, cancellationToken: ct) >= MaxBlobsPerAccount) return (null, "quota");
            if (await UsageAsync(owner, ct) + charged > await QuotaAsync(owner, ct)) return (null, "quota");
            var now = time.GetUtcNow();
            if (now - instanceUsageAt > InstanceUsageMaxAge)
            {
                instanceUsage = await SumAsync(Builders<BlobDoc>.Filter.Empty, ct);
                instanceUsageAt = now;
            }
            if (instanceUsage + charged > s.InstanceCapBytes) return (null, "instance-full");
            var blob = new BlobDoc
            {
                Id = Hashing.Random(IdLength),
                Owner = owner,
                Size = size,
                Charged = charged,
                ChunkSize = chunkSize,
                ChunkCount = checked((int)((size + chunkSize - 1) / chunkSize)),
                CreatedAt = now.UtcDateTime,
                ExpireAt = InstanceSettings.ExpiryOf(now.UtcDateTime, expireAfter, TimeSpan.FromDays(s.AttachmentRetentionDays)),
            };
            await db.Blobs.InsertOneAsync(blob, cancellationToken: ct);
            // The file exists from here on; chunk writes only ever open it (audit L5).
            var path = PathOf(blob.Id);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            using (File.OpenHandle(path, FileMode.CreateNew, FileAccess.Write)) { }
            instanceUsage += charged;
            return (blob.Id, null);
        }
        finally { reserve.Release(); }
    }

    /// <summary>Writes a chunk; false when the blob was deleted meanwhile (its file is not brought back).</summary>
    public async Task<bool> WriteChunkAsync(BlobDoc blob, int index, byte[] data, CancellationToken ct)
    {
        var path = PathOf(blob.Id);
        // Open, never create (audit L5): a chunk racing a deletion must not leave a file without a record behind.
        try
        {
            using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
            await RandomAccess.WriteAsync(handle, data, (long)index * blob.ChunkSize, ct);
        }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
        var updated = await db.Blobs.UpdateOneAsync(b => b.Id == blob.Id, Builders<BlobDoc>.Update.AddToSet(b => b.Received, index), cancellationToken: ct);
        if (updated.MatchedCount == 0)
        {
            // Deleted while the chunk was written: the record is gone, so the file goes too.
            DeleteFile(blob.Id);
            return false;
        }
        return true;
    }

    public async Task<byte[]> ReadChunkAsync(BlobDoc blob, int index, CancellationToken ct)
    {
        var length = ChunkLength(blob, index);
        var buffer = new byte[length];
        using var handle = File.OpenHandle(PathOf(blob.Id), FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var read = 0;
        while (read < length)
        {
            var n = await RandomAccess.ReadAsync(handle, buffer.AsMemory(read), (long)index * blob.ChunkSize + read, ct);
            if (n == 0) throw new IOException("blob file shorter than its record");
            read += n;
        }
        return buffer;
    }

    public static int ChunkLength(BlobDoc blob, int index) =>
        index == blob.ChunkCount - 1 ? (int)(blob.Size - (long)index * blob.ChunkSize) : blob.ChunkSize;

    public void DeleteFile(byte[] blobId)
    {
        try { File.Delete(PathOf(blobId)); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    /// <summary>The sweeper's minute pass (additions spec C, audit 2): the file of every expired blob, then its record,
    /// so a disappearing attachment's ciphertext does not outlive its timer by more than a minute. (A lowered retention
    /// has moved expiries back already.)</summary>
    public async Task DeleteExpiredAsync(CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var expired = await db.Blobs.Find(b => b.ExpireAt <= now).Project(b => b.Id).Limit(10_000).ToListAsync(ct);
        foreach (var id in expired)
        {
            DeleteFile(id);
            await db.Blobs.DeleteOneAsync(b => b.Id == id && b.ExpireAt <= now, ct);
        }
    }

    /// <summary>The sweeper's hourly pass (spec §12): expired blobs, then files without a record.</summary>
    public async Task SweepAsync(CancellationToken ct)
    {
        await DeleteExpiredAsync(ct);
        if (!Directory.Exists(Root)) return;
        // A file written in the last minutes may belong to a record being created: leave it for the next pass.
        var graceCutoff = time.GetUtcNow().UtcDateTime - TimeSpan.FromMinutes(10);
        foreach (var file in Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories))
        {
            ct.ThrowIfCancellationRequested();
            var name = Path.GetFileName(file);
            byte[] id;
            try { id = Convert.FromHexString(name); }
            catch (FormatException) { continue; }
            if (id.Length != IdLength) continue;
            if (File.GetLastWriteTimeUtc(file) > graceCutoff) continue;
            if (!await db.Blobs.Find(b => b.Id == id).AnyAsync(ct)) DeleteFile(id);
        }
    }
}

/// <summary>Runs <see cref="BlobStore.DeleteExpiredAsync"/> every minute and <see cref="BlobStore.SweepAsync"/>
/// (with the orphan scan) every hour.</summary>
public sealed class BlobSweeper(BlobStore blobs, ILogger<BlobSweeper> log) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromHours(1);
    public static readonly TimeSpan ExpiryInterval = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(ExpiryInterval);
        var passes = 0;
        do
        {
            try
            {
                if (passes++ % (int)(Interval / ExpiryInterval) == 0) await blobs.SweepAsync(stoppingToken);
                else await blobs.DeleteExpiredAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            catch (Exception e) { log.LogWarning("Blob sweep failed ({Type})", e.GetType().Name); }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
