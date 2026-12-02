// SPDX-License-Identifier: AGPL-3.0-or-later
using NSec.Cryptography;

namespace Naisho.Server.Crypto;

/// <summary>Device signatures at login (spec §4.2).
///
/// NSec over BouncyCastle: NSec is a thin layer over libsodium, the library the client uses for everything else,
/// whose Ed25519 verification is strict (it refuses non-canonical encodings and small-order public keys and
/// R values), and its API makes misuse hard (keys are imported once, explicitly, in a named format).
/// BouncyCastle would add a large managed crypto library for a single function.</summary>
public static class Ed25519
{
    public const int PublicKeyLength = 32;
    public const int SignatureLength = 64;

    private static readonly SignatureAlgorithm Algorithm = SignatureAlgorithm.Ed25519;

    /// <summary>Whether <paramref name="publicKey"/> is a usable Ed25519 public key.</summary>
    public static bool IsValidPublicKey(ReadOnlySpan<byte> publicKey) =>
        publicKey.Length == PublicKeyLength && PublicKey.TryImport(Algorithm, publicKey, KeyBlobFormat.RawPublicKey, out _);

    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != PublicKeyLength || signature.Length != SignatureLength) return false;
        if (!PublicKey.TryImport(Algorithm, publicKey, KeyBlobFormat.RawPublicKey, out var key) || key is null) return false;
        return Algorithm.Verify(key, data, signature);
    }
}
