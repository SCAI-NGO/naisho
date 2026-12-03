// SPDX-License-Identifier: AGPL-3.0-or-later
using MongoDB.Driver;
using Naisho.Server.Auth;
using Naisho.Server.Blobs;
using Naisho.Server.Data;
using Naisho.Server.Http;

namespace Naisho.Server.Api;

public sealed record CreateBlobRequest(long? Size, int? ChunkSize, long? X = null);
public sealed record CreateBlobResponse(string BlobId);
public sealed record BlobStatus(long Size, int ChunkSize, int[] Received, bool Complete);

/// <summary>Encrypted attachments (spec §10.1): chunked, resumable upload; download once complete.</summary>
public static class BlobEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var full = api.MapGroup("/blobs").RequireSession(Access.Full);
        full.MapPost("", Create).WithSmallBody();
        full.MapPut("/{blobId}/chunks/{index:int}", PutChunk).WithBodyLimit(BlobStore.MaxChunkSize);
        full.MapGet("/{blobId}", Status);
        full.MapPost("/{blobId}/complete", Complete);
        full.MapGet("/{blobId}/chunks/{index:int}", GetChunk);
        full.MapDelete("/{blobId}", Delete);
    }

    private static async Task<IResult> Create(CreateBlobRequest body, HttpContext http, BlobStore blobs, CancellationToken ct)
    {
        if (body.Size is not (> 0 and var size) || body.ChunkSize is not (>= BlobStore.MinChunkSize and <= BlobStore.MaxChunkSize and var chunkSize))
            return Err.Bad();
        if (!InstanceSettings.ValidExpireAfter(body.X)) return Err.Bad();
        var (blobId, error) = await blobs.CreateAsync(http.Session().AccountId, size, chunkSize, body.X, ct);
        return error switch
        {
            null => Results.Ok(new CreateBlobResponse(B64.Encode(blobId!))),
            "too-large" => Err.TooLarge(),
            _ => Err.Forbidden(error),
        };
    }

    /// <summary>The blob, unless it is unknown or expired (the TTL monitor and the sweeper may lag behind).</summary>
    private static async Task<BlobDoc?> FindAsync(Db db, TimeProvider time, string blobId, CancellationToken ct)
    {
        if (B64.Exact(blobId, BlobStore.IdLength) is not { } id) return null;
        var now = time.GetUtcNow().UtcDateTime;
        return await db.Blobs.Find(b => b.Id == id && b.ExpireAt > now).FirstOrDefaultAsync(ct);
    }

    private static bool Owns(HttpContext http, BlobDoc blob) => blob.Owner.AsSpan().SequenceEqual(http.Session().AccountId);

    private static async Task<IResult> PutChunk(string blobId, int index, HttpContext http, Db db, BlobStore blobs, TimeProvider time, CancellationToken ct)
    {
        var blob = await FindAsync(db, time, blobId, ct);
        if (blob is null || !Owns(http, blob)) return Err.NotFound();
        if (blob.Complete) return Err.Conflict("complete");
        if (index < 0 || index >= blob.ChunkCount) return Err.Bad();
        var expected = BlobStore.ChunkLength(blob, index);
        if (http.Request.ContentLength is { } declared && declared != expected) return Err.Bad("chunk-length");

        // Read exactly the expected length; one byte more is refused.
        var data = new byte[expected];
        var read = 0;
        var body = http.Request.Body;
        while (read < expected)
        {
            var n = await body.ReadAsync(data.AsMemory(read), ct);
            if (n == 0) return Err.Bad("chunk-length");
            read += n;
        }
        if (await body.ReadAsync(new byte[1], ct) != 0) return Err.Bad("chunk-length");
        return await blobs.WriteChunkAsync(blob, index, data, ct) ? Results.NoContent() : Err.NotFound();
    }

    private static async Task<IResult> Status(string blobId, HttpContext http, Db db, TimeProvider time, CancellationToken ct)
    {
        var blob = await FindAsync(db, time, blobId, ct);
        if (blob is null || !Owns(http, blob)) return Err.NotFound();
        return Results.Ok(new BlobStatus(blob.Size, blob.ChunkSize, [.. blob.Received.Order()], blob.Complete));
    }

    private static async Task<IResult> Complete(string blobId, HttpContext http, Db db, TimeProvider time, CancellationToken ct)
    {
        var blob = await FindAsync(db, time, blobId, ct);
        if (blob is null || !Owns(http, blob)) return Err.NotFound();
        if (blob.Received.Distinct().Count() != blob.ChunkCount) return Err.Conflict("incomplete");
        await db.Blobs.UpdateOneAsync(b => b.Id == blob.Id, Builders<BlobDoc>.Update.Set(b => b.Complete, true), cancellationToken: ct);
        return Results.NoContent();
    }

    /// <summary>Any full session may download: the blob id (32 random bytes) is the capability, like a route.</summary>
    private static async Task<IResult> GetChunk(string blobId, int index, Db db, BlobStore blobs, TimeProvider time, CancellationToken ct)
    {
        var blob = await FindAsync(db, time, blobId, ct);
        if (blob is null || !blob.Complete) return Err.NotFound();
        if (index < 0 || index >= blob.ChunkCount) return Err.Bad();
        byte[] data;
        try { data = await blobs.ReadChunkAsync(blob, index, ct); }
        catch (IOException) { return Err.NotFound(); }
        return Results.Bytes(data, "application/octet-stream");
    }

    private static async Task<IResult> Delete(string blobId, HttpContext http, Db db, BlobStore blobs, TimeProvider time, CancellationToken ct)
    {
        var blob = await FindAsync(db, time, blobId, ct);
        if (blob is null || !Owns(http, blob)) return Err.NotFound();
        await db.Blobs.DeleteOneAsync(b => b.Id == blob.Id, ct);
        blobs.DeleteFile(blob.Id);
        return Results.NoContent();
    }
}
