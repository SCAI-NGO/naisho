// SPDX-License-Identifier: AGPL-3.0-or-later
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Options;

namespace Naisho.Server.Http;

/// <summary>The origins the API answers to (spec §14): the app's WebView origins and configured extras.</summary>
public sealed class CorsPolicy
{
    public static readonly string[] AppOrigins = ["capacitor://localhost", "https://localhost", "http://localhost"];

    private readonly HashSet<string> origins;

    public CorsPolicy(IOptions<NaishoOptions> options) =>
        origins = new HashSet<string>(AppOrigins.Concat(options.Value.Cors.Origins.Select(o => o.Trim().TrimEnd('/')).Where(o => o.Length > 0)),
            StringComparer.Ordinal);

    public bool Allows(string origin) => origins.Contains(origin);

    public IEnumerable<string> Origins => origins;
}

public static class Hardening
{
    public const int SmallBody = 16 * 1024;

    public static RouteHandlerBuilder WithSmallBody(this RouteHandlerBuilder builder) => builder.WithBodyLimit(SmallBody);

    /// <summary>The default for endpoints that declare nothing.</summary>
    public const long DefaultBodyLimit = 64 * 1024;

    public static RouteHandlerBuilder WithBodyLimit(this RouteHandlerBuilder builder, long bytes) => builder.WithMetadata(new BodyLimit(bytes));

    /// <summary>Enforces each endpoint's body limit (<see cref="BodyLimit"/>, else <see cref="DefaultBodyLimit"/>):
    /// a declared length over it is refused at once with 413, and the body stream stops at the limit whatever the
    /// headers say. Kestrel's own limit is set to match, so both agree; the check here also holds on servers
    /// without that feature (the test server).</summary>
    public static IApplicationBuilder UseBodyLimits(this IApplicationBuilder app) => app.Use((context, next) =>
    {
        var limit = context.GetEndpoint()?.Metadata.GetMetadata<BodyLimit>()?.Bytes ?? DefaultBodyLimit;
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } feature) feature.MaxRequestBodySize = limit;
        if (context.Request.ContentLength > limit)
        {
            context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
            return Task.CompletedTask;
        }
        context.Request.Body = new LimitedStream(context.Request.Body, limit);
        return next(context);
    });

    /// <summary>Security headers on every response, before anything else can write one.</summary>
    public static IApplicationBuilder UseSecurityHeaders(this IApplicationBuilder app) => app.Use((context, next) =>
    {
        SetSecurityHeaders(context.Response.Headers);
        return next(context);
    });

    private static void SetSecurityHeaders(IHeaderDictionary headers)
    {
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = "DENY";
        headers["Referrer-Policy"] = "no-referrer";
        headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
        headers["Cross-Origin-Opener-Policy"] = "same-origin";
        headers["Cross-Origin-Resource-Policy"] = "cross-origin";
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), interest-cohort=()";
        headers["Cache-Control"] = "no-store";
        headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains";
    }

    /// <summary>Unhandled exceptions become a bare 500. Only the exception's type is logged: a message can carry
    /// an identifier (a MongoDB duplicate key error quotes the key).</summary>
    public static IApplicationBuilder UseQuietErrors(this IApplicationBuilder app) => app.Use(async (context, next) =>
    {
        try
        {
            await next(context);
        }
        catch (Exception e) when (!context.RequestAborted.IsCancellationRequested)
        {
            if (e is not BadHttpRequestException)
            {
                context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Naisho.Server.Errors")
                    .LogError("Request failed ({Type})", e.GetType().Name);
            }
            if (!context.Response.HasStarted)
            {
                context.Response.Clear();
                SetSecurityHeaders(context.Response.Headers);
                context.Response.StatusCode = e is BadHttpRequestException bad ? bad.StatusCode : StatusCodes.Status500InternalServerError;
            }
        }
        catch (Exception)
        {
            // The client went away; nobody is left to answer.
        }
    });
}

public sealed record BodyLimit(long Bytes);

/// <summary>A request body that fails as too large once more than <c>limit</c> bytes were read.</summary>
public sealed class LimitedStream(Stream inner, long limit) : Stream
{
    private long read;

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => read; set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count) => Count(inner.Read(buffer, offset, count));

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        Count(await inner.ReadAsync(buffer, cancellationToken));

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    private int Count(int n)
    {
        read += n;
        if (read > limit) throw new BadHttpRequestException("Request body too large.", StatusCodes.Status413PayloadTooLarge);
        return n;
    }

    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
