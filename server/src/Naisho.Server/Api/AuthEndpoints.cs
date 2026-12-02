// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Text;
using MongoDB.Driver;
using Naisho.Server.Accounts;
using Naisho.Server.Auth;
using Naisho.Server.Crypto;
using Naisho.Server.Data;
using Naisho.Server.Http;
using Naisho.Server.Realtime;

namespace Naisho.Server.Api;

public sealed record RegisterStartRequest(string? Code, string? LoginName, string[]? RegistrationRequests);
public sealed record RegisterStartResponse(string RegistrationId, string AccountId, string[] RegistrationResponses);
public sealed record RegisterFinishRequest(string? RegistrationId, string[]? RegistrationRecords, string? DevicePublicKey, string? WrappedMk);
public sealed record RegisterFinishResponse(string AccountId, string DeviceId, string Session, bool IsAdmin);
public sealed record LoginStartRequest(string? LoginName, string[]? StartLoginRequests);
public sealed record LoginStartResponse(string LoginId, string[] LoginResponses);
public sealed record LoginFinishRequest(string? LoginId, int? Slot, string? FinishLoginRequest, string? DeviceId, string? DeviceSignature, string? DevicePublicKey,
    bool? Reauth, string? Pad);
public sealed record ReauthResponse(string ReauthToken);
public sealed record LoginFullResponse(string Session, string AccountId, string DeviceId, string WrappedMk, bool IsAdmin);
public sealed record LoginPendingResponse(string Session, string AccountId, string PendingDeviceId);
public sealed record JerichoResponse(bool Jericho);

/// <summary>Registration, login and logout (spec §4.1–§4.3).</summary>
public static class AuthEndpoints
{
    public const int IdLength = 16;
    public const int MinWrap = 48;
    public const int MaxWrap = 1024;
    public const int MaxPendingDevices = 5;
    public const int MaxPad = 1024;
    public static readonly TimeSpan RegistrationLifetime = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan LoginLifetime = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan PendingDeviceLifetime = TimeSpan.FromHours(1);
    public static readonly byte[] LoginSignatureContext = Encoding.UTF8.GetBytes("naisho/v1/login");

    public static void Map(RouteGroupBuilder api)
    {
        api.MapPost("/register/start", RegisterStart).WithSmallBody();
        api.MapPost("/register/finish", RegisterFinish).WithSmallBody();
        api.MapPost("/login/start", LoginStart).WithSmallBody();
        api.MapPost("/login/finish", LoginFinish).WithSmallBody();
        api.MapGroup("").RequireSession(Access.Any).MapPost("/logout", Logout);
    }

    private static bool AddressAllowed(HttpContext http, string bucket, int limit, TimeSpan window) =>
        http.RequestServices.GetRequiredService<RateLimiter>()
            .Allow(bucket, http.RequestServices.GetRequiredService<ClientAddress>().Of(http), limit, window);

    private static async Task<IResult> RegisterStart(RegisterStartRequest body, HttpContext http, Db db, ServerSecrets secrets,
        SetupToken setup, InstanceSettings settings, TimeProvider time, CancellationToken ct)
    {
        if (!AddressAllowed(http, "register", 10, TimeSpan.FromMinutes(5))) return Err.RateLimited();
        if (B64.Exact(body.Code, 32) is not { } code) return Err.Forbidden("invalid-code");
        if (secrets.LoginHash(body.LoginName) is not { } loginHash) return Err.Bad("invalid-login-name");
        // Both slots, always: slot 1 with a random password the client discards unless the user sets a duress
        // password, so the keys database holds two records for every account (spec §4.1, §4.4).
        if (body.RegistrationRequests is not { Length: 2 } requests || requests.Any(r => B64.OpaqueMessage(r) is null)) return Err.Bad();

        var now = time.GetUtcNow().UtcDateTime;
        var secretHash = Hashing.Sha256(code);
        var invite = await db.Invites.Find(i => i.SecretHash == secretHash && i.ExpiresAt > now).FirstOrDefaultAsync(ct);
        var isSetup = invite is null && setup.Matches(code);
        if (invite is null && !isSetup) return Err.Forbidden("invalid-code");
        if (await db.Accounts.CountDocumentsAsync(FilterDefinition<AccountDoc>.Empty, cancellationToken: ct) >= settings.Current.MaxAccounts)
            return Err.Forbidden("instance-full");
        // Whether the name is taken is not said here (audit L1: a cheap existence probe for anyone with a code); the
        // unique index answers in register/finish, after a full OPAQUE registration.

        var accountId = Hashing.Random(IdLength);
        var responses = new string[2];
        for (var slot = 0; slot < 2; slot++)
        {
            if (Opaque.RegistrationResponse(secrets.Keys.OpaqueSetup, B64.Encode(accountId), requests[slot]) is not { } response) return Err.Bad();
            responses[slot] = response;
        }
        var registration = new RegistrationDoc
        {
            Id = Hashing.Random(IdLength),
            AccountId = accountId,
            LoginHash = loginHash,
            InviteId = invite?.Id,
            Setup = isSetup,
            ExpiresAt = now + RegistrationLifetime,
        };
        await db.Registrations.InsertOneAsync(registration, cancellationToken: ct);
        return Results.Ok(new RegisterStartResponse(B64.Encode(registration.Id), B64.Encode(accountId), responses));
    }

    private static async Task<IResult> RegisterFinish(RegisterFinishRequest body, HttpContext http, Db db, Sessions sessions,
        SetupToken setup, InstanceSettings settings, TimeProvider time, CancellationToken ct)
    {
        if (!AddressAllowed(http, "register", 10, TimeSpan.FromMinutes(5))) return Err.RateLimited();
        if (B64.Exact(body.RegistrationId, IdLength) is not { } registrationId) return Err.Bad();
        if (body.RegistrationRecords is not { Length: 2 } records || records.Any(r => B64.OpaqueMessage(r) is null || !Opaque.RecordIsValid(r!)))
            return Err.Bad();
        if (B64.Exact(body.DevicePublicKey, Ed25519.PublicKeyLength) is not { } devicePublicKey || !Ed25519.IsValidPublicKey(devicePublicKey)) return Err.Bad();
        if (B64.Decode(body.WrappedMk, MinWrap, MaxWrap) is not { } wrappedMk) return Err.Bad();

        var now = time.GetUtcNow().UtcDateTime;
        var registration = await db.Registrations.FindOneAndDeleteAsync(r => r.Id == registrationId && r.ExpiresAt > now, cancellationToken: ct);
        if (registration is null) return Err.Status(410, "registration-expired");

        if (registration.Setup) await setup.Lock.WaitAsync(ct);
        try
        {
            if (registration.Setup && !setup.IsActive) return Err.Forbidden("invalid-code");
            var deviceId = Hashing.Random(IdLength);
            var token = await db.InTransactionAsync(async (tx, c) =>
            {
                // Serialises registrations, so the account count below holds when the insert happens (audit L3).
                await db.BumpAsync(tx, "accounts", c);
                if (registration.Setup)
                {
                    if (await db.Accounts.Find(tx, a => a.IsAdmin).AnyAsync(c)) throw new Refused(403, "invalid-code");
                }
                else
                {
                    // One use: the invite is gone with this registration, or the whole registration fails.
                    var consumed = await db.Invites.DeleteOneAsync(tx, i => i.Id == registration.InviteId && i.ExpiresAt > now, cancellationToken: c);
                    if (consumed.DeletedCount != 1) throw new Refused(403, "invalid-code");
                }
                if (await db.Accounts.CountDocumentsAsync(tx, FilterDefinition<AccountDoc>.Empty, cancellationToken: c) >= settings.Current.MaxAccounts)
                    throw new Refused(403, "instance-full");
                try
                {
                    await db.Accounts.InsertOneAsync(tx, new AccountDoc
                    {
                        Id = registration.AccountId,
                        LoginHash = registration.LoginHash,
                        CreatedAt = now,
                        IsAdmin = registration.Setup,
                    }, cancellationToken: c);
                }
                catch (MongoException e) when (Db.IsDuplicateKey(e)) { throw new Refused(409, "login-name-taken"); }
                await db.OpaqueRecords.InsertManyAsync(tx,
                    [Records.Doc(registration.AccountId, 0, records[0]), Records.Doc(registration.AccountId, 1, records[1])], cancellationToken: c);
                await db.Devices.InsertOneAsync(tx, new DeviceDoc
                {
                    Id = deviceId, AccountId = registration.AccountId, PublicKey = devicePublicKey, Active = true, CreatedAt = now,
                }, cancellationToken: c);
                await db.Wraps.InsertOneAsync(tx, new WrapDoc { Id = deviceId, AccountId = registration.AccountId, WrappedMk = wrappedMk }, cancellationToken: c);
                return await sessions.IssueAsync(registration.AccountId, deviceId, Scopes.Full, c, tx);
            }, ct);
            if (registration.Setup) setup.Consume();
            return Results.Ok(new RegisterFinishResponse(B64.Encode(registration.AccountId), B64.Encode(deviceId), token, registration.Setup));
        }
        catch (Refused r) { return r.Result; }
        finally
        {
            if (registration.Setup) setup.Lock.Release();
        }
    }

    private static async Task<IResult> LoginStart(LoginStartRequest body, HttpContext http, Db db, ServerSecrets secrets,
        LoginBackoff backoff, TimeProvider time, CancellationToken ct)
    {
        if (!AddressAllowed(http, "login", 30, TimeSpan.FromMinutes(5))) return Err.RateLimited();
        if (secrets.LoginHash(body.LoginName) is not { } loginHash) return Err.Bad("invalid-login-name");
        if (body.StartLoginRequests is not { Length: 2 } requests || requests.Any(r => B64.OpaqueMessage(r) is null)) return Err.Bad();
        if (!backoff.Allow(loginHash)) return Err.RateLimited();

        // The same work for every name: one account lookup, one record lookup (under a fake identifier when the
        // name is unknown, which finds nothing), two OPAQUE starts (spec §4.2).
        var account = await db.Accounts.Find(a => a.LoginHash == loginHash).Project(a => a.Id).FirstOrDefaultAsync(ct);
        var userId = account ?? secrets.FakeAccountId(loginHash);
        var records = await db.OpaqueRecords.Find(r => r.AccountId == userId).ToListAsync(ct);
        var responses = new string[2];
        var states = new byte[2][];
        for (var slot = 0; slot < 2; slot++)
        {
            var record = records.FirstOrDefault(r => r.Slot == slot)?.Record;
            if (Opaque.LoginStart(secrets.Keys.OpaqueSetup, record, B64.Encode(userId), requests[slot]) is not { } started) return Err.Bad();
            responses[slot] = started.Response;
            states[slot] = started.State;
        }
        var login = new LoginDoc
        {
            Id = Hashing.Random(IdLength),
            AccountId = account,
            States = states,
            ExpiresAt = time.GetUtcNow().UtcDateTime + LoginLifetime,
        };
        await db.Logins.InsertOneAsync(login, cancellationToken: ct);
        return Results.Ok(new LoginStartResponse(B64.Encode(login.Id), responses));
    }

    private static async Task<IResult> LoginFinish(LoginFinishRequest body, HttpContext http, Db db, Sessions sessions,
        AccountWiper wiper, ReauthTokens reauthTokens, Hub hub, LoginBackoff backoff, TimeProvider time)
    {
        // Not the request's token: once the login state is consumed, a client that hangs up must not be able to stop
        // what follows halfway, least of all a Jericho (audit H1).
        var ct = CancellationToken.None;
        if (!AddressAllowed(http, "login", 30, TimeSpan.FromMinutes(5))) return Err.RateLimited();
        if (B64.Exact(body.LoginId, IdLength) is not { } loginId) return Err.Bad();
        // Ignored filler, so that both slots' finishes can be sent at one size (audit L6).
        if (body.Pad is { Length: > MaxPad }) return Err.Bad();
        if (body.Slot is not (0 or 1) || B64.OpaqueMessage(body.FinishLoginRequest) is not { } finish) return Err.Bad();
        byte[]? deviceId = null, signature = null, devicePublicKey = null;
        if (body.DeviceId is not null && (deviceId = B64.Exact(body.DeviceId, IdLength)) is null) return Err.Bad();
        if (body.DeviceSignature is not null && (signature = B64.Exact(body.DeviceSignature, Ed25519.SignatureLength)) is null) return Err.Bad();
        if (body.DevicePublicKey is not null
            && ((devicePublicKey = B64.Exact(body.DevicePublicKey, Ed25519.PublicKeyLength)) is null || !Ed25519.IsValidPublicKey(devicePublicKey)))
            return Err.Bad();

        var now = time.GetUtcNow().UtcDateTime;
        // One attempt per login: the state is gone whatever happens next.
        var login = await db.Logins.FindOneAndDeleteAsync(l => l.Id == loginId && l.ExpiresAt > now, cancellationToken: ct);
        if (login is null || login.States.Length != 2) return Err.Unauthorised();
        if (!Opaque.LoginFinish(login.States[body.Slot.Value], finish) || login.AccountId is null) return Err.Unauthorised();
        var accountId = login.AccountId;
        var account = await db.Accounts.Find(a => a.Id == accountId).FirstOrDefaultAsync(ct);
        if (account is null) return Err.Unauthorised();

        if (body.Slot == 1)
        {
            // Also during a re-authentication: the duress password always means Jericho.
            await wiper.WipeAsync(accountId);
            return Padded.Ok(new JerichoResponse(true));
        }
        if (account.Disabled) return Err.Unauthorised();
        // The password was right: the name's attempts start over (audit L2).
        backoff.Reset(account.LoginHash);

        if (body.Reauth == true)
        {
            // A re-authentication (spec §4.5): the caller's own full session, and the password of its account.
            var current = await sessions.ValidateAsync(Sessions.BearerToken(http), ct);
            if (current is not { Scope: Scopes.Full } || !current.AccountId.AsSpan().SequenceEqual(accountId)) return Err.Unauthorised();
            return Padded.Ok(new ReauthResponse(reauthTokens.Issue(current.Id)));
        }

        var device = deviceId is null ? null
            : await db.Devices.Find(d => d.Id == deviceId && d.AccountId == accountId && d.Active).FirstOrDefaultAsync(ct);
        if (device is not null)
        {
            var signed = LoginSignatureContext.Concat(loginId).ToArray();
            if (signature is null || !Ed25519.Verify(device.PublicKey, signed, signature)) return Err.Unauthorised();
            var wrap = await db.Wraps.Find(w => w.Id == device.Id && w.AccountId == accountId).FirstOrDefaultAsync(ct);
            if (wrap is null) return Err.Unauthorised();
            var token = await sessions.IssueAsync(accountId, device.Id, Scopes.Full, ct);
            return Padded.Ok(new LoginFullResponse(token, B64.Encode(accountId), B64.Encode(device.Id), B64.Encode(wrap.WrappedMk), account.IsAdmin));
        }

        // A device this account does not know (yet): it may only be linked by an existing device (spec §7).
        if (devicePublicKey is null) return Err.Bad("device-public-key-required");
        var pendingId = Hashing.Random(IdLength);
        var evicted = new List<byte[]>();
        await db.InTransactionAsync(async (tx, c) =>
        {
            evicted.Clear();
            var pending = await db.Devices.Find(tx, d => d.AccountId == accountId && !d.Active).SortByDescending(d => d.CreatedAt).ToListAsync(c);
            foreach (var old in pending.Skip(MaxPendingDevices - 1))
            {
                await db.Devices.DeleteOneAsync(tx, d => d.Id == old.Id, cancellationToken: c);
                await db.Wraps.DeleteOneAsync(tx, w => w.Id == old.Id, cancellationToken: c);
                await db.Sessions.DeleteManyAsync(tx, s => s.DeviceId == old.Id, cancellationToken: c);
                evicted.Add(old.Id);
            }
            await db.Devices.InsertOneAsync(tx, new DeviceDoc
            {
                Id = pendingId, AccountId = accountId, PublicKey = devicePublicKey, Active = false, CreatedAt = now,
                PendingExpiresAt = now + PendingDeviceLifetime,
            }, cancellationToken: c);
            return true;
        }, ct);
        foreach (var id in evicted) hub.CloseDevice(id);
        var pendingToken = await sessions.IssueAsync(accountId, pendingId, Scopes.PendingDevice, ct);
        return Padded.Ok(new LoginPendingResponse(pendingToken, B64.Encode(accountId), B64.Encode(pendingId)));
    }

    private static async Task<IResult> Logout(HttpContext http, Db db, Hub hub, CancellationToken ct)
    {
        var session = http.Session();
        await db.Sessions.DeleteOneAsync(s => s.Id == session.Id, ct);
        hub.CloseSession(session.Id);
        return Results.NoContent();
    }
}

public static class Records
{
    public static OpaqueRecordDoc Doc(byte[] accountId, int slot, string record) => new()
    {
        Id = [.. accountId, (byte)slot],
        AccountId = accountId,
        Slot = slot,
        Record = record,
    };
}
