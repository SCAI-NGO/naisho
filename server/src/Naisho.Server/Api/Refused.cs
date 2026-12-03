// SPDX-License-Identifier: AGPL-3.0-or-later
namespace Naisho.Server.Api;

/// <summary>Aborts a transaction with an answer for the client.</summary>
public sealed class Refused(int status, string code) : Exception(code)
{
    public int Status { get; } = status;
    public string Code { get; } = code;

    public IResult Result => Err.Status(Status, Code);
}
