package io.github.hectorvent.floci.core.common;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.UriInfo;
import org.jboss.logging.Logger;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URLDecoder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The parameters of a Query-protocol request, read from a JAX-RS filter.
 *
 * <p>AWS SDKs send Query-protocol calls (EC2, ELBv2, IAM, STS, SQS, SNS, ...) as a POST with
 * an {@code application/x-www-form-urlencoded} body, not a URL query string, so a filter that
 * wants to look at a request parameter has to decode that body. Both users of this are on the
 * IAM enforcement path, which runs before the resource method: {@code ResourceArnBuilder}
 * reads the ARN a request names and {@code IamConditionContextResolver} reads its tags.
 *
 * <p>The entity stream is read once and put back, which is what {@code IamActionRegistry}
 * already does to find {@code Action}, so every later reader still sees the body.
 */
public final class QueryRequestParameters {

    private static final Logger LOG = Logger.getLogger(QueryRequestParameters.class);

    private QueryRequestParameters() {
    }

    /**
     * Query-string and form-body parameters merged, first value per name. The query string
     * wins on a name present in both, which cannot happen in an SDK-generated request.
     * Returns an empty map for a request that carries neither.
     */
    public static Map<String, String> of(ContainerRequestContext ctx) {
        Map<String, String> params = new LinkedHashMap<>();
        UriInfo uriInfo = ctx.getUriInfo();
        MultivaluedMap<String, String> query = uriInfo == null ? null : uriInfo.getQueryParameters();
        if (query != null) {
            query.forEach((name, values) -> {
                if (name != null && values != null && !values.isEmpty()) {
                    params.putIfAbsent(name, values.getFirst());
                }
            });
        }
        formParameters(ctx).forEach(params::putIfAbsent);
        return params;
    }

    private static Map<String, String> formParameters(ContainerRequestContext ctx) {
        MediaType mediaType = ctx.getMediaType();
        if (mediaType == null
                || !"application".equalsIgnoreCase(mediaType.getType())
                || !"x-www-form-urlencoded".equalsIgnoreCase(mediaType.getSubtype())) {
            return Map.of();
        }
        byte[] body = readBody(ctx);
        if (body.length == 0) {
            return Map.of();
        }
        Charset charset = resolveCharset(mediaType);
        Map<String, String> params = new LinkedHashMap<>();
        for (String pair : new String(body, charset).split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            try {
                params.putIfAbsent(URLDecoder.decode(pair.substring(0, eq), charset),
                        URLDecoder.decode(pair.substring(eq + 1), charset));
            } catch (IllegalArgumentException e) {
                LOG.debugv(e, "Undecodable form parameter on the IAM enforcement path");
            }
        }
        return params;
    }

    /** Reads the entity stream and puts it back, so every later reader still sees the body. */
    public static byte[] readBody(ContainerRequestContext ctx) {
        InputStream in = ctx.getEntityStream();
        if (in == null) {
            return new byte[0];
        }
        try {
            byte[] body = in.readAllBytes();
            ctx.setEntityStream(new ByteArrayInputStream(body));
            return body;
        } catch (IOException e) {
            ctx.setEntityStream(new ByteArrayInputStream(new byte[0]));
            LOG.debugv(e, "Failed to buffer the request body on the IAM enforcement path");
            return new byte[0];
        }
    }

    private static Charset resolveCharset(MediaType mediaType) {
        String name = mediaType.getParameters().get("charset");
        if (name == null || name.isBlank()) {
            return StandardCharsets.UTF_8;
        }
        try {
            return Charset.forName(name);
        } catch (RuntimeException e) {
            return StandardCharsets.UTF_8;
        }
    }
}
