// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Naisho.Server.Crypto;

/// <summary>The OPAQUE server role (spec §4) from <c>libnaisho_opaque.so</c> (crypto/naisho-opaque). OPAQUE
/// messages are serenity-kit's base64url strings; the server setup and the login state are raw bytes.</summary>
public static unsafe class Opaque
{
    internal const string Library = "naisho_opaque";

    private const int Ok = 0;

    /// <summary>The library is found through <c>NAISHO_OPAQUE_LIB</c> (a full path) or next to the assembly
    /// (the image copies it to /app).</summary>
    public static void RegisterResolver(Assembly assembly) =>
        NativeLibrary.SetDllImportResolver(assembly, (name, asm, path) =>
        {
            if (name != Library) return IntPtr.Zero;
            var configured = Environment.GetEnvironmentVariable("NAISHO_OPAQUE_LIB");
            if (!string.IsNullOrEmpty(configured)) return NativeLibrary.Load(configured);
            var beside = Path.Combine(AppContext.BaseDirectory, "libnaisho_opaque.so");
            return File.Exists(beside) ? NativeLibrary.Load(beside) : IntPtr.Zero;
        });

    static Opaque() => RegisterResolver(typeof(Opaque).Assembly);

    [DllImport(Library)] private static extern void naisho_free(byte* ptr, nuint len);
    [DllImport(Library)] private static extern int naisho_server_setup_new(byte** output, nuint* outputLen);
    [DllImport(Library)] private static extern int naisho_registration_response(
        byte* setup, nuint setupLen, byte* userId, nuint userIdLen, byte* request, nuint requestLen, byte** output, nuint* outputLen);
    [DllImport(Library)] private static extern int naisho_record_check(byte* record, nuint recordLen);
    [DllImport(Library)] private static extern int naisho_login_start(
        byte* setup, nuint setupLen, byte* record, nuint recordLen, byte* userId, nuint userIdLen, byte* request, nuint requestLen,
        byte** response, nuint* responseLen, byte** state, nuint* stateLen);
    [DllImport(Library)] private static extern int naisho_login_finish(
        byte* state, nuint stateLen, byte* finish, nuint finishLen, byte** output, nuint* outputLen);

    /// <summary>Copies a library buffer out and frees it (the library zeroes it first).</summary>
    internal static byte[] Take(byte* ptr, nuint len)
    {
        try { return new ReadOnlySpan<byte>(ptr, checked((int)len)).ToArray(); }
        finally { naisho_free(ptr, len); }
    }

    public static byte[] CreateSetup()
    {
        byte* output; nuint len;
        if (naisho_server_setup_new(&output, &len) != Ok) throw new InvalidOperationException("OPAQUE setup failed");
        return Take(output, len);
    }

    /// <summary>The registration response, or null for a malformed request.</summary>
    public static string? RegistrationResponse(byte[] setup, string userId, string request)
    {
        var user = Encoding.UTF8.GetBytes(userId);
        var req = Encoding.ASCII.GetBytes(request);
        fixed (byte* s = setup, u = user, r = req)
        {
            byte* output; nuint len;
            return naisho_registration_response(s, (nuint)setup.Length, u, (nuint)user.Length, r, (nuint)req.Length, &output, &len) == Ok
                ? Encoding.ASCII.GetString(Take(output, len))
                : null;
        }
    }

    public static bool RecordIsValid(string record)
    {
        var rec = Encoding.ASCII.GetBytes(record);
        fixed (byte* r = rec) return naisho_record_check(r, (nuint)rec.Length) == Ok;
    }

    /// <summary>Starts a login; a null <paramref name="record"/> answers with opaque-ke's dummy record. Null for a
    /// malformed request.</summary>
    public static (string Response, byte[] State)? LoginStart(byte[] setup, string? record, string userId, string request)
    {
        // An empty record is refused, not passed on: `fixed` would turn its empty array into a null pointer, which
        // the library reads as "no record" and answers with a dummy one.
        if (record is { Length: 0 }) return null;
        var user = Encoding.UTF8.GetBytes(userId);
        var req = Encoding.ASCII.GetBytes(request);
        var rec = record is null ? null : Encoding.ASCII.GetBytes(record);
        fixed (byte* s = setup, u = user, q = req, r = rec)
        {
            byte* response, state; nuint responseLen, stateLen;
            var status = naisho_login_start(s, (nuint)setup.Length, rec is null ? null : r, (nuint)(rec?.Length ?? 0),
                u, (nuint)user.Length, q, (nuint)req.Length, &response, &responseLen, &state, &stateLen);
            if (status != Ok) return null;
            return (Encoding.ASCII.GetString(Take(response, responseLen)), Take(state, stateLen));
        }
    }

    /// <summary>True when the client proved the password; false for a failed or malformed finish.</summary>
    public static bool LoginFinish(byte[] state, string finish)
    {
        var fin = Encoding.ASCII.GetBytes(finish);
        fixed (byte* s = state, f = fin)
        {
            byte* output; nuint len;
            var status = naisho_login_finish(s, (nuint)state.Length, f, (nuint)fin.Length, &output, &len);
            if (status != Ok) return false;
            CryptographicOperations.ZeroMemory(Take(output, len));
            return true;
        }
    }
}
