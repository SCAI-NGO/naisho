// SPDX-License-Identifier: AGPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Text;

namespace Naisho.Server.Tests.Support;

/// <summary>The OPAQUE client role for tests, from the `test-client` build of crypto/naisho-opaque
/// (libnaisho_opaque_test.so next to the tests, or NAISHO_OPAQUE_TEST_LIB). Its Argon2 cost is low: the server
/// never runs the KSF, so the protocol is the same.</summary>
public static unsafe class OpaqueClient
{
    private const string Library = "naisho_opaque_test";

    static OpaqueClient() => NativeLibrary.SetDllImportResolver(typeof(OpaqueClient).Assembly, (name, _, _) =>
    {
        if (name != Library) return IntPtr.Zero;
        var configured = Environment.GetEnvironmentVariable("NAISHO_OPAQUE_TEST_LIB");
        return NativeLibrary.Load(!string.IsNullOrEmpty(configured) ? configured : Path.Combine(AppContext.BaseDirectory, "libnaisho_opaque_test.so"));
    });

    [DllImport(Library)] private static extern void naisho_free(byte* ptr, nuint len);
    [DllImport(Library)] private static extern int naisho_client_registration_start(byte* pw, nuint pwLen, byte** state, nuint* stateLen, byte** req, nuint* reqLen);
    [DllImport(Library)] private static extern int naisho_client_registration_finish(byte* state, nuint stateLen, byte* pw, nuint pwLen,
        byte* resp, nuint respLen, byte** record, nuint* recordLen, byte** export, nuint* exportLen);
    [DllImport(Library)] private static extern int naisho_client_login_start(byte* pw, nuint pwLen, byte** state, nuint* stateLen, byte** req, nuint* reqLen);
    [DllImport(Library)] private static extern int naisho_client_login_finish(byte* state, nuint stateLen, byte* pw, nuint pwLen,
        byte* resp, nuint respLen, byte** finish, nuint* finishLen, byte** export, nuint* exportLen);

    private static byte[] Take(byte* ptr, nuint len)
    {
        try { return new ReadOnlySpan<byte>(ptr, (int)len).ToArray(); }
        finally { naisho_free(ptr, len); }
    }

    public static (byte[] State, string Request) RegistrationStart(string password)
    {
        var pw = Encoding.UTF8.GetBytes(password);
        fixed (byte* p = pw)
        {
            byte* s, r; nuint sl, rl;
            if (naisho_client_registration_start(p, (nuint)pw.Length, &s, &sl, &r, &rl) != 0) throw new InvalidOperationException();
            return (Take(s, sl), Encoding.ASCII.GetString(Take(r, rl)));
        }
    }

    public static (string Record, byte[] ExportKey) RegistrationFinish(byte[] state, string password, string response)
    {
        var pw = Encoding.UTF8.GetBytes(password);
        var resp = Encoding.ASCII.GetBytes(response);
        fixed (byte* s = state, p = pw, q = resp)
        {
            byte* rec, exp; nuint recl, expl;
            if (naisho_client_registration_finish(s, (nuint)state.Length, p, (nuint)pw.Length, q, (nuint)resp.Length, &rec, &recl, &exp, &expl) != 0)
                throw new InvalidOperationException();
            return (Encoding.ASCII.GetString(Take(rec, recl)), Take(exp, expl));
        }
    }

    public static (byte[] State, string Request) LoginStart(string password)
    {
        var pw = Encoding.UTF8.GetBytes(password);
        fixed (byte* p = pw)
        {
            byte* s, r; nuint sl, rl;
            if (naisho_client_login_start(p, (nuint)pw.Length, &s, &sl, &r, &rl) != 0) throw new InvalidOperationException();
            return (Take(s, sl), Encoding.ASCII.GetString(Take(r, rl)));
        }
    }

    /// <summary>The finish request and export key, or null when the password does not open the response.</summary>
    public static (string Finish, byte[] ExportKey)? LoginFinish(byte[] state, string password, string response)
    {
        var pw = Encoding.UTF8.GetBytes(password);
        var resp = Encoding.ASCII.GetBytes(response);
        fixed (byte* s = state, p = pw, q = resp)
        {
            byte* fin, exp; nuint finl, expl;
            var status = naisho_client_login_finish(s, (nuint)state.Length, p, (nuint)pw.Length, q, (nuint)resp.Length, &fin, &finl, &exp, &expl);
            if (status == 2) return null;
            if (status != 0) throw new InvalidOperationException($"status {status}");
            return (Encoding.ASCII.GetString(Take(fin, finl)), Take(exp, expl));
        }
    }
}
