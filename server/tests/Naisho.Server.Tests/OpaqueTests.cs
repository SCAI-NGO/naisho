// SPDX-License-Identifier: AGPL-3.0-or-later
using Naisho.Server.Crypto;
using Naisho.Server.Tests.Support;

namespace Naisho.Server.Tests;

/// <summary>The P/Invoke layer over libnaisho_opaque (Task 1).</summary>
public sealed class OpaqueTests
{
    private static string Register(byte[] setup, string user, string password)
    {
        var (state, request) = OpaqueClient.RegistrationStart(password);
        var response = Opaque.RegistrationResponse(setup, user, request);
        Assert.NotNull(response);
        var (record, _) = OpaqueClient.RegistrationFinish(state, password, response);
        Assert.True(Opaque.RecordIsValid(record));
        return record;
    }

    private static bool Login(byte[] setup, string? record, string user, string password)
    {
        var (state, request) = OpaqueClient.LoginStart(password);
        var started = Opaque.LoginStart(setup, record, user, request);
        Assert.NotNull(started);
        var finished = OpaqueClient.LoginFinish(state, password, started.Value.Response);
        return finished is { } f && Opaque.LoginFinish(started.Value.State, f.Finish);
    }

    [Fact]
    public void Round_trip_register_and_login()
    {
        var setup = Opaque.CreateSetup();
        var record = Register(setup, "AAECAwQFBgcICQoLDA0ODw", "a password");
        Assert.True(Login(setup, record, "AAECAwQFBgcICQoLDA0ODw", "a password"));
        Assert.False(Login(setup, record, "AAECAwQFBgcICQoLDA0ODw", "another password"));
    }

    [Fact]
    public void A_dummy_record_answers_but_never_opens()
    {
        var setup = Opaque.CreateSetup();
        Assert.False(Login(setup, null, "AAECAwQFBgcICQoLDA0ODw", "anything"));
    }

    [Fact]
    public void Malformed_input_is_refused_without_crashing()
    {
        var setup = Opaque.CreateSetup();
        Assert.Null(Opaque.RegistrationResponse(setup, "u", "AAAA"));
        Assert.Null(Opaque.RegistrationResponse([1, 2, 3], "u", "AAAA"));
        Assert.Null(Opaque.LoginStart(setup, "AAAA", "u", "AAAA"));
        Assert.False(Opaque.RecordIsValid("not base64!"));
        Assert.False(Opaque.LoginFinish([0, 1, 2], "AAAA"));
        Assert.False(Opaque.LoginFinish([], ""));
    }

    [Fact]
    public void A_finish_cannot_be_replayed_against_another_login()
    {
        var setup = Opaque.CreateSetup();
        var record = Register(setup, "user", "pw");
        var (state, request) = OpaqueClient.LoginStart("pw");
        var first = Opaque.LoginStart(setup, record, "user", request)!.Value;
        var finish = OpaqueClient.LoginFinish(state, "pw", first.Response)!.Value.Finish;
        var (_, request2) = OpaqueClient.LoginStart("pw");
        var second = Opaque.LoginStart(setup, record, "user", request2)!.Value;
        Assert.False(Opaque.LoginFinish(second.State, finish));
        Assert.True(Opaque.LoginFinish(first.State, finish));
    }

    /// <summary>Audit (info): an empty stored record is an error, never silently the dummy record of an unknown name.</summary>
    [Fact]
    public void An_empty_record_is_refused_not_taken_for_none()
    {
        var setup = Opaque.CreateSetup();
        var (_, request) = OpaqueClient.LoginStart("pw");
        Assert.NotNull(Opaque.LoginStart(setup, null, "user", request));
        Assert.Null(Opaque.LoginStart(setup, "", "user", request));
    }
}
