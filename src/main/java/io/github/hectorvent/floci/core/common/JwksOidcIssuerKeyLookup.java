package io.github.hectorvent.floci.core.common;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.hectorvent.floci.config.EmulatorConfig;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Resolves an OIDC issuer's signing key the way a real relying party does: fetch
 * {@code {issuer}/.well-known/openid-configuration}, follow {@code jwks_uri}, and pick the JWK
 * matching the token's {@code kid}. This is how a token minted outside Floci — for example by a
 * Kubernetes cluster's own service-account issuer — becomes verifiable by STS.
 *
 * <p>Mechanically the same fetch/parse/cache as {@code services.apigatewayv2.JwtSignatureVerifier},
 * narrowed to key lookup: signature checking stays with the caller.
 *
 * <p>Per-issuer JWK sets are cached for {@link #CACHE_TTL}, with one refetch allowed when a cached
 * set has no key for the requested {@code kid} (the issuer rotated keys).
 *
 * <p>An issuer URL must be HTTPS to be usable as an IAM OIDC provider, so a locally published
 * issuer is typically served with a self-signed certificate. Point
 * {@code services.eks.oidc-issuer-jwks-ca-file} at that certificate to trust it; otherwise the
 * JDK's default trust store applies.
 *
 * <p>Every failure — unreachable issuer, non-200, malformed document, no matching key — returns
 * {@link Optional#empty()} rather than throwing, because this is one link in a lookup chain and an
 * empty result already means "this issuer's key is unknown to Floci". Whether an unknown key denies
 * the call is the caller's decision, not this class's.
 */
@ApplicationScoped
public class JwksOidcIssuerKeyLookup implements OidcIssuerKeyLookup {

    private static final Logger LOG = Logger.getLogger(JwksOidcIssuerKeyLookup.class);

    private static final Duration CACHE_TTL = Duration.ofMinutes(10);
    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(10);

    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final Map<String, CachedJwks> jwksCache = new ConcurrentHashMap<>();

    @Inject
    public JwksOidcIssuerKeyLookup(ObjectMapper objectMapper, EmulatorConfig config) {
        this(objectMapper, config.services().eks().oidcIssuerJwksCaFile().orElse(null));
    }

    /** Package-private for tests: builds the same client from an explicit CA file (or none). */
    JwksOidcIssuerKeyLookup(ObjectMapper objectMapper, String caFile) {
        this(objectMapper, buildHttpClient(caFile));
    }

    /** Package-private for tests: injects a client pointed at a local fixture server. */
    JwksOidcIssuerKeyLookup(ObjectMapper objectMapper, HttpClient httpClient) {
        this.objectMapper = objectMapper;
        this.httpClient = httpClient;
    }

    private static HttpClient buildHttpClient(String caFile) {
        HttpClient.Builder builder = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(HTTP_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NORMAL);
        if (caFile != null && !caFile.isBlank()) {
            SSLContext sslContext = trustOnly(caFile);
            if (sslContext != null) {
                builder.sslContext(sslContext);
            }
        }
        return builder.build();
    }

    /**
     * An {@link SSLContext} trusting exactly the certificates in {@code caFile}, so an issuer
     * served with a self-signed or private-CA certificate can be fetched. Returns null when the
     * file cannot be read or parsed; the caller then keeps the default trust store, and the fetch
     * fails at connection time rather than silently trusting anything.
     */
    private static SSLContext trustOnly(String caFile) {
        try (InputStream pem = Files.newInputStream(Path.of(caFile))) {
            KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(null, null);
            int index = 0;
            for (Certificate certificate : CertificateFactory.getInstance("X.509")
                    .generateCertificates(pem)) {
                trustStore.setCertificateEntry("oidc-issuer-ca-" + index++, certificate);
            }
            if (index == 0) {
                LOG.errorv("No certificate found in {0}; falling back to the default trust store",
                        caFile);
                return null;
            }
            TrustManagerFactory trustManagers = TrustManagerFactory.getInstance(
                    TrustManagerFactory.getDefaultAlgorithm());
            trustManagers.init(trustStore);
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, trustManagers.getTrustManagers(), null);
            return sslContext;
        } catch (Exception e) {
            LOG.errorv("Could not load OIDC issuer JWKS CA file {0}: {1}", caFile, e.getMessage());
            return null;
        }
    }

    /** One RSA JWK. {@code kid} is null for a key set that does not identify its keys. */
    private record Jwk(String kid, RSAPublicKey key) {}

    private record CachedJwks(List<Jwk> keys, Instant fetchedAt) {
        boolean isExpired() {
            return Instant.now().isAfter(fetchedAt.plus(CACHE_TTL));
        }
    }

    @Override
    public Optional<RSAPublicKey> findVerificationKey(String issuer) {
        return findVerificationKey(issuer, null);
    }

    @Override
    public Optional<RSAPublicKey> findVerificationKey(String issuer, String kid) {
        if (issuer == null || issuer.isBlank()) {
            return Optional.empty();
        }

        CachedJwks cached = jwksCache.get(issuer);
        if (cached != null && !cached.isExpired()) {
            Optional<RSAPublicKey> key = select(cached.keys(), kid);
            if (key.isPresent()) {
                return key;
            }
            // A cached set with no key for this kid is worth one refetch (the issuer may have
            // rotated) rather than waiting out the full TTL.
        }

        List<Jwk> fetched = fetchJwks(issuer);
        if (fetched == null) {
            return Optional.empty();
        }
        jwksCache.put(issuer, new CachedJwks(fetched, Instant.now()));
        return select(fetched, kid);
    }

    /**
     * Picks the key for {@code kid}. With no {@code kid} — the token header carried none — a key
     * set with exactly one key is unambiguous and is used; anything else is a guess and returns
     * empty.
     */
    private Optional<RSAPublicKey> select(List<Jwk> keys, String kid) {
        if (kid == null || kid.isBlank()) {
            return keys.size() == 1 ? Optional.of(keys.get(0).key()) : Optional.empty();
        }
        return keys.stream().filter(jwk -> kid.equals(jwk.kid())).findFirst().map(Jwk::key);
    }

    /** Returns null when the issuer's documents could not be fetched or parsed. */
    private List<Jwk> fetchJwks(String issuer) {
        String discoveryUrl = issuer.replaceAll("/+$", "") + "/.well-known/openid-configuration";
        JsonNode discovery = httpGetJson(discoveryUrl, "OIDC discovery document");
        if (discovery == null) {
            return null;
        }
        String jwksUri = discovery.path("jwks_uri").asText(null);
        if (jwksUri == null || jwksUri.isBlank()) {
            LOG.debugv("OIDC discovery document at {0} has no jwks_uri", discoveryUrl);
            return null;
        }

        JsonNode jwks = httpGetJson(jwksUri, "JWKS document");
        if (jwks == null) {
            return null;
        }
        JsonNode keys = jwks.path("keys");
        if (!keys.isArray()) {
            LOG.debugv("JWKS document at {0} has no keys array", jwksUri);
            return null;
        }

        List<Jwk> result = new ArrayList<>();
        for (JsonNode jwk : keys) {
            if (!"RSA".equals(jwk.path("kty").asText(""))) {
                continue; // a non-RSA key cannot back the RS256 check STS performs
            }
            String n = jwk.path("n").asText(null);
            String e = jwk.path("e").asText(null);
            if (n == null || e == null) {
                continue;
            }
            String kid = jwk.path("kid").asText(null);
            try {
                result.add(new Jwk(kid == null || kid.isBlank() ? null : kid, toRsaPublicKey(n, e)));
            } catch (GeneralSecurityException | IllegalArgumentException ex) {
                LOG.debugv("Skipping unparsable JWKS entry for issuer {0}, kid {1}: {2}",
                        issuer, kid, ex.getMessage());
            }
        }
        return result;
    }

    /** Returns null on any transport, status, or parse failure. */
    private JsonNode httpGetJson(String url, String description) {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(HTTP_TIMEOUT)
                    .GET()
                    .build();
            HttpResponse<byte[]> response = httpClient.send(request, HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) {
                LOG.debugv("Fetching {0} from {1} returned HTTP {2}",
                        description, url, response.statusCode());
                return null;
            }
            return objectMapper.readTree(response.body());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            LOG.debugv("Interrupted fetching {0} from {1}", description, url);
            return null;
        } catch (Exception e) {
            LOG.debugv("Failed to fetch {0} from {1}: {2}", description, url, e.getMessage());
            return null;
        }
    }

    private RSAPublicKey toRsaPublicKey(String n, String e) throws GeneralSecurityException {
        BigInteger modulus = new BigInteger(1, Base64.getUrlDecoder().decode(padBase64(n)));
        BigInteger exponent = new BigInteger(1, Base64.getUrlDecoder().decode(padBase64(e)));
        RSAPublicKeySpec spec = new RSAPublicKeySpec(modulus, exponent);
        return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(spec);
    }

    private static String padBase64(String base64) {
        return switch (base64.length() % 4) {
            case 2 -> base64 + "==";
            case 3 -> base64 + "=";
            default -> base64;
        };
    }
}
