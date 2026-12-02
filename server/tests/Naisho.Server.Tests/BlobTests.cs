// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Net;
using MongoDB.Bson;
using MongoDB.Driver;
using Naisho.Server.Blobs;
using Naisho.Server.Data;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>Attachments and quota (spec §10), retention (spec §12).</summary>
public sealed class BlobTests(NaishoFactory factory) : IClassFixture<NaishoFactory>
{
    private readonly TestApi api = new(factory);

    private static async Task<string> CreateAsync(HttpClient client, long size, int chunkSize = 1024)
    {
        var response = await client.PostAsync("/api/v1/blobs", TestApi.Body(new { size, chunkSize }));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (string)(await TestApi.Json(response))["blobId"]!;
    }

    private static async Task<long> UsageAsync(HttpClient client) => (long)(await TestApi.Json(await client.GetAsync("/api/v1/account")))["usageBytes"]!;

    [Fact]
    public async Task An_interrupted_upload_resumes_and_is_charged_once()
    {
        var (admin, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var data = TestApi.Random(2500);
        var blobId = await CreateAsync(client, data.Length);
        // A small blob is charged the minimum (audit M5).
        Assert.Equal(BlobStore.MinCharge, await UsageAsync(client));

        // Chunks 0 and 2 arrive, then the connection drops.
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync($"/api/v1/blobs/{blobId}/chunks/0", new ByteArrayContent(data[..1024]))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync($"/api/v1/blobs/{blobId}/chunks/2", new ByteArrayContent(data[2048..]))).StatusCode);
        var status = await TestApi.Json(await client.GetAsync($"/api/v1/blobs/{blobId}"));
        Assert.Equal([0, 2], status["received"]!.AsArray().Select(n => (int)n!).ToArray());
        Assert.False((bool)status["complete"]!);
        Assert.Equal(HttpStatusCode.Conflict, (await client.PostAsync($"/api/v1/blobs/{blobId}/complete", null)).StatusCode);

        // Resume: the missing chunk, a repeated one, then complete. Usage does not move.
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync($"/api/v1/blobs/{blobId}/chunks/1", new ByteArrayContent(data[1024..2048]))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PutAsync($"/api/v1/blobs/{blobId}/chunks/0", new ByteArrayContent(data[..1024]))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync($"/api/v1/blobs/{blobId}/complete", null)).StatusCode);
        Assert.Equal(BlobStore.MinCharge, await UsageAsync(client));
        Assert.Equal(HttpStatusCode.Conflict, (await client.PutAsync($"/api/v1/blobs/{blobId}/chunks/0", new ByteArrayContent(data[..1024]))).StatusCode);

        // Anyone with a session and the id downloads it.
        using var other = api.Client(admin.Session);
        var downloaded = new List<byte>();
        for (var i = 0; i < 3; i++)
        {
            var chunk = await other.GetAsync($"/api/v1/blobs/{blobId}/chunks/{i}");
            Assert.Equal("application/octet-stream", chunk.Content.Headers.ContentType!.MediaType);
            downloaded.AddRange(await chunk.Content.ReadAsByteArrayAsync());
        }
        Assert.Equal(data, downloaded.ToArray());
        // Only the owner sees the upload state or deletes it.
        Assert.Equal(HttpStatusCode.NotFound, (await other.GetAsync($"/api/v1/blobs/{blobId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await other.DeleteAsync($"/api/v1/blobs/{blobId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync($"/api/v1/blobs/{blobId}")).StatusCode);
        Assert.Equal(0, await UsageAsync(client));
        Assert.False(File.Exists(factory.Get<BlobStore>().PathOf(Server.B64.Exact(blobId, 32)!)));
    }

    /// <summary>Audit L5: a chunk that arrives after (or while) its blob is deleted does not bring the file back.</summary>
    [Fact]
    public async Task A_late_chunk_does_not_recreate_a_deleted_blob()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var blobId = await CreateAsync(client, 2048);
        var id = Server.B64.Exact(blobId, 32)!;
        var store = factory.Get<BlobStore>();
        Assert.True(File.Exists(store.PathOf(id)));
        var record = await factory.Db.Blobs.Find(b => b.Id == id).FirstAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync($"/api/v1/blobs/{blobId}")).StatusCode);
        // What the chunk endpoint does with the record it read before the deletion.
        Assert.False(await store.WriteChunkAsync(record, 0, TestApi.Random(1024), CancellationToken.None));
        Assert.False(File.Exists(store.PathOf(id)));
        // Deleted between the write and the record update: the file goes again.
        var second = Server.B64.Exact(await CreateAsync(client, 2048), 32)!;
        var secondRecord = await factory.Db.Blobs.Find(b => b.Id == second).FirstAsync();
        await factory.Db.Blobs.DeleteOneAsync(b => b.Id == second);
        Assert.False(await store.WriteChunkAsync(secondRecord, 0, TestApi.Random(1024), CancellationToken.None));
        Assert.False(File.Exists(store.PathOf(second)));
    }

    [Fact]
    public async Task Chunks_must_have_their_exact_length()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var blobId = await CreateAsync(client, 1500);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync($"/api/v1/blobs/{blobId}/chunks/0", new ByteArrayContent(TestApi.Random(1000)))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync($"/api/v1/blobs/{blobId}/chunks/1", new ByteArrayContent(TestApi.Random(1024)))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync($"/api/v1/blobs/{blobId}/chunks/2", new ByteArrayContent(TestApi.Random(1)))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/v1/blobs/{blobId}/chunks/0")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/blobs", TestApi.Body(new { size = 10, chunkSize = 2 << 20 }))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/blobs", TestApi.Body(new { size = 0, chunkSize = 1024 }))).StatusCode);
    }

    [Fact]
    public async Task The_quota_holds()
    {
        var (admin, user) = await api.AdminAndUserAsync();
        using var adminClient = api.Client(admin.Session);
        var patch = new HttpRequestMessage(HttpMethod.Patch, $"/api/v1/admin/accounts/{user.AccountId}") { Content = TestApi.Body(new { quotaBytes = 300_000 }) };
        Assert.Equal(HttpStatusCode.NoContent, (await adminClient.SendAsync(patch)).StatusCode);
        using var client = api.Client(user.Session);
        await CreateAsync(client, 200_000);
        var over = await client.PostAsync("/api/v1/blobs", TestApi.Body(new { size = 100_001, chunkSize = 1024 }));
        Assert.Equal(HttpStatusCode.Forbidden, over.StatusCode);
        Assert.Equal("quota", (string)(await TestApi.Json(over))["error"]!);
        await CreateAsync(client, 100_000);
        var account = await TestApi.Json(await client.GetAsync("/api/v1/account"));
        Assert.Equal(300_000, (long)account["usageBytes"]!);
        Assert.Equal(300_000, (long)account["quotaBytes"]!);
    }

    /// <summary>Audit M5: tiny blobs are charged the minimum, and an account holds a bounded number of blobs.</summary>
    [Fact]
    public async Task Tiny_blobs_cost_the_minimum_and_their_number_is_capped()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        await CreateAsync(client, 10);
        Assert.Equal(BlobStore.MinCharge, await UsageAsync(client));
        var owner = Server.B64.Exact(user.AccountId, 16)!;
        await factory.Db.Blobs.InsertManyAsync(Enumerable.Range(0, BlobStore.MaxBlobsPerAccount - 1).Select(_ => new Data.BlobDoc
        {
            Id = TestApi.Random(32), Owner = owner, Size = 1, Charged = 0, ChunkSize = 1024, ChunkCount = 1, CreatedAt = DateTime.UtcNow,
        }));
        var refused = await client.PostAsync("/api/v1/blobs", TestApi.Body(new { size = 10, chunkSize = 1024 }));
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal("quota", (string)(await TestApi.Json(refused))["error"]!);
        await factory.Db.Blobs.DeleteManyAsync(b => b.Owner == owner);
    }

    [Fact]
    public async Task The_file_size_limit_and_the_instance_cap_hold()
    {
        await using var fresh = new NaishoFactory();
        await fresh.InitializeAsync();
        var api = new TestApi(fresh);
        var admin = await api.RegisterAdminAsync();
        using var client = api.Client(admin.Session);
        var put = await client.PutAsync("/api/v1/admin/settings", TestApi.Body(new
        {
            messageRetentionDays = 30, attachmentRetentionDays = 30, defaultQuotaBytes = 1_000_000, instanceCapBytes = 200_000,
            maxFileBytes = 150_000, maxAccounts = 500, maxGroupMembers = 64,
        }));
        Assert.Equal(HttpStatusCode.OK, put.StatusCode);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await client.PostAsync("/api/v1/blobs", TestApi.Body(new { size = 150_001, chunkSize = 1024 }))).StatusCode);
        await CreateAsync(client, 150_000);
        var full = await client.PostAsync("/api/v1/blobs", TestApi.Body(new { size = 1001, chunkSize = 1024 }));
        Assert.Equal(HttpStatusCode.Forbidden, full.StatusCode);
        Assert.Equal("instance-full", (string)(await TestApi.Json(full))["error"]!);
    }

    [Fact]
    public async Task A_retention_change_updates_the_ttl_indexes_and_purges_older_blobs()
    {
        await using var fresh = new NaishoFactory();
        await fresh.InitializeAsync();
        var api = new TestApi(fresh);
        var admin = await api.RegisterAdminAsync();
        using var client = api.Client(admin.Session);

        async Task<Dictionary<string, (string Field, long Seconds)>> TtlsAsync()
        {
            var result = new Dictionary<string, (string, long)>();
            foreach (var name in new[] { "messages", "routeHeads", "blobs" })
            {
                var indexes = await (await fresh.Db.Main.GetCollection<BsonDocument>(name).Indexes.ListAsync()).ToListAsync();
                var ttl = indexes.Single(i => i.Contains("expireAfterSeconds"));
                result[name] = (ttl["key"].AsBsonDocument.Names.Single(), ttl["expireAfterSeconds"].ToInt64());
            }
            return result;
        }
        // Messages and blobs expire at their own expireAt (additions spec C); route heads after the retention.
        Assert.Equal(("expireAt", 0L), (await TtlsAsync())["messages"]);
        // Blob records stay an hour past their expiry as a backstop: the sweeper deletes file and record first.
        Assert.Equal(("expireAt", 3600L), (await TtlsAsync())["blobs"]);
        Assert.Equal(("updatedAt", 30L * 86400), (await TtlsAsync())["routeHeads"]);

        // An old blob with its file, and a new one.
        var oldId = await CreateAsync(client, 1024);
        await client.PutAsync($"/api/v1/blobs/{oldId}/chunks/0", new ByteArrayContent(TestApi.Random(1024)));
        var newId = await CreateAsync(client, 1024);
        await client.PutAsync($"/api/v1/blobs/{newId}/chunks/0", new ByteArrayContent(TestApi.Random(1024)));
        var oldBytes = Server.B64.Exact(oldId, 32)!;
        await fresh.Db.Blobs.UpdateOneAsync(b => b.Id == oldBytes, Builders<BlobDoc>.Update.Set(b => b.CreatedAt, DateTime.UtcNow.AddDays(-10)));
        var oldPath = fresh.Get<BlobStore>().PathOf(oldBytes);
        File.SetLastWriteTimeUtc(oldPath, DateTime.UtcNow.AddDays(-10));

        var put = await client.PutAsync("/api/v1/admin/settings", TestApi.Body(new
        {
            messageRetentionDays = 7, attachmentRetentionDays = 5, defaultQuotaBytes = 1L << 30, instanceCapBytes = 50L << 30,
            maxFileBytes = 100L << 20, maxAccounts = 500, maxGroupMembers = 64,
        }));
        Assert.Equal(HttpStatusCode.OK, put.StatusCode);
        var ttls = await TtlsAsync();
        Assert.Equal(("expireAt", 0L), ttls["messages"]);
        Assert.Equal(("updatedAt", 7L * 86400), ttls["routeHeads"]);
        Assert.Equal(("expireAt", 3600L), ttls["blobs"]);
        Assert.False(File.Exists(oldPath));
        Assert.False(await fresh.Db.Blobs.Find(b => b.Id == oldBytes).AnyAsync());
        Assert.True(File.Exists(fresh.Get<BlobStore>().PathOf(Server.B64.Exact(newId, 32)!)));

        // Clients learn it.
        using var anonymous = api.Client();
        var instance = await TestApi.Json(await anonymous.GetAsync("/api/v1/instance"));
        Assert.Equal(7, (int)instance["retention"]!["messagesDays"]!);
        Assert.Equal(5, (int)instance["retention"]!["attachmentsDays"]!);
    }

    /// <summary>Additions spec C: a blob may ask to expire earlier than the retention.</summary>
    [Fact]
    public async Task A_blob_with_x_expires_at_created_plus_x_capped_by_the_retention()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);

        async Task<BlobDoc> CreateWithAsync(object x)
        {
            var response = await client.PostAsync("/api/v1/blobs", TestApi.Body(new { size = 100, chunkSize = 1024, x }));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var id = Server.B64.Exact((string)(await TestApi.Json(response))["blobId"]!, 32)!;
            return await factory.Db.Blobs.Find(b => b.Id == id).SingleAsync();
        }

        var hour = await CreateWithAsync(3600);
        Assert.Equal(TimeSpan.FromHours(1), hour.ExpireAt - hour.CreatedAt);
        var forever = await CreateWithAsync(10L * 365 * 86400);
        Assert.Equal(TimeSpan.FromDays(30), forever.ExpireAt - forever.CreatedAt);
        var plain = await CreateAsync(client, 100);
        var plainBytes = Server.B64.Exact(plain, 32)!;
        var stored = await factory.Db.Blobs.Find(b => b.Id == plainBytes).SingleAsync();
        Assert.Equal(TimeSpan.FromDays(30), stored.ExpireAt - stored.CreatedAt);

        foreach (var bad in new object[] { 59, 0, -1, 1.5, "3600" })
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync("/api/v1/blobs", TestApi.Body(new { size = 100, chunkSize = 1024, x = bad }))).StatusCode);

        // Past its expiry, a blob is gone for clients at once, before the TTL monitor or the sweeper get to it.
        await client.PutAsync($"/api/v1/blobs/{Server.B64.Encode(hour.Id)}/chunks/0", new ByteArrayContent(TestApi.Random(100)));
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync($"/api/v1/blobs/{Server.B64.Encode(hour.Id)}/complete", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync($"/api/v1/blobs/{Server.B64.Encode(hour.Id)}/chunks/0")).StatusCode);
        await factory.Db.Blobs.UpdateOneAsync(b => b.Id == hour.Id, Builders<BlobDoc>.Update.Set(b => b.ExpireAt, DateTime.UtcNow.AddSeconds(-1)));
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/v1/blobs/{Server.B64.Encode(hour.Id)}/chunks/0")).StatusCode);
        File.SetLastWriteTimeUtc(factory.Get<BlobStore>().PathOf(hour.Id), DateTime.UtcNow.AddHours(-1));
        await factory.Get<BlobStore>().SweepAsync(CancellationToken.None);
        Assert.False(await factory.Db.Blobs.Find(b => b.Id == hour.Id).AnyAsync());
        Assert.False(File.Exists(factory.Get<BlobStore>().PathOf(hour.Id)));
    }

    /// <summary>Audit 2: the ciphertext of an expired blob goes within a minute, not at the hourly orphan scan, even
    /// though its file was written moments ago and its owner's DELETE (which comes after the expiry) finds nothing.</summary>
    [Fact]
    public async Task An_expired_blob_loses_its_file_at_the_next_minute_pass()
    {
        var (_, user) = await api.AdminAndUserAsync();
        using var client = api.Client(user.Session);
        var response = await client.PostAsync("/api/v1/blobs", TestApi.Body(new { size = 100, chunkSize = 1024, x = 300 }));
        var blobId = (string)(await TestApi.Json(response))["blobId"]!;
        var id = Server.B64.Exact(blobId, 32)!;
        await client.PutAsync($"/api/v1/blobs/{blobId}/chunks/0", new ByteArrayContent(TestApi.Random(100)));
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync($"/api/v1/blobs/{blobId}/complete", null)).StatusCode);
        var store = factory.Get<BlobStore>();
        Assert.True(File.Exists(store.PathOf(id)));

        await factory.Db.Blobs.UpdateOneAsync(b => b.Id == id, Builders<BlobDoc>.Update.Set(b => b.ExpireAt, DateTime.UtcNow.AddSeconds(-1)));
        Assert.Equal(HttpStatusCode.NotFound, (await client.DeleteAsync($"/api/v1/blobs/{blobId}")).StatusCode);
        await store.DeleteExpiredAsync(CancellationToken.None);
        Assert.False(File.Exists(store.PathOf(id)));
        Assert.False(await factory.Db.Blobs.Find(b => b.Id == id).AnyAsync());
        Assert.True(BlobSweeper.ExpiryInterval <= TimeSpan.FromMinutes(1));
    }

    [Fact]
    public async Task The_sweeper_removes_files_without_a_record()
    {
        var store = factory.Get<BlobStore>();
        var orphan = TestApi.Random(32);
        var path = store.PathOf(orphan);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        await File.WriteAllBytesAsync(path, [1, 2, 3]);
        await store.SweepAsync(CancellationToken.None);
        Assert.True(File.Exists(path)); // too fresh: it may belong to an upload being created
        File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddHours(-1));
        await store.SweepAsync(CancellationToken.None);
        Assert.False(File.Exists(path));
    }
}
