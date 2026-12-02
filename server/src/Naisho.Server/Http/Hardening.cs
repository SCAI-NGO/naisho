// SPDX-License-Identifier: AGPL-3.0-or-later
using Microsoft.AspNetCore.Mvc;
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

    public static RouteHandlerBuilder WithBodyLimit(this RouteHandlerBuilder builder, long bytes) =>
        builder.WithMetadata(new RequestSizeLimitAttribute(bytes));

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
