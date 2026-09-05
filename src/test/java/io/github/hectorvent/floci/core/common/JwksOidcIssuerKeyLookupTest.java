package io.github.hectorvent.floci.core.common;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import io.github.hectorvent.floci.services.acm.CertificateGenerator;
import io.github.hectorvent.floci.services.acm.model.KeyAlgorithm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Drives {@link JwksOidcIssuerKeyLookup} against a real local OIDC discovery + JWKS server, the
 * same fixture shape {@code JwtSignatureVerifierTest} uses, since the class exists to talk to a
 * live issuer rather than to a mock.
 */
class JwksOidcIssuerKeyLookupTest {

    private HttpServer server;
    private String issuer;
    private RSAPublicKey publicKey;
    private RSAPublicKey rotatedKey;
    private JwksOidcIssuerKeyLookup lookup;

    /** Body served at {@code /jwks}; tests swap it to simulate rotation and odd key sets. */
    private volatile String jwksBody;
    /** Body served at the discovery path, or null to answer 500. */
    private volatile String discoveryBody;

    private final AtomicInteger discoveryHits = new AtomicInteger();
    private final AtomicInteger jwksHits = new AtomicInteger();
    private final ObjectMapper objectMapper = new ObjectMapper();

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair pair = gen.generateKeyPair();
        publicKey = (RSAPublicKey) pair.getPublic();
        rotatedKey = (RSAPublicKey) gen.generateKeyPair().getPublic();

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        issuer = "http://127.0.0.1:" + server.getAddress().getPort();
        discoveryBody = "{\"issuer\":\"" + issuer + "\",\"jwks_uri\":\"" + issuer + "/jwks\"}";
        jwksBody = "{\"keys\":[" + jwk("test-key-1", publicKey) + "]}";

        server.createContext("/.well-known/openid-configuration", exchange -> {
            discoveryHits.incrementAndGet();
            String body = discoveryBody;
            if (body == null) {
                exchange.sendResponseHeaders(500, -1);
                exchange.close();
                return;
            }
            respond(exchange, body);
        });
        server.createContext("/jwks", exchange -> {
            jwksHits.incrementAndGet();
            respond(exchange, jwksBody);
        });
        server.start();

        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        lookup = new JwksOidcIssuerKeyLookup(objectMapper, client);
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
    }

    @Test
    void findsTheKeyMatchingTheKid() {
        Optional<RSAPublicKey> key = lookup.findVerificationKey(issuer, "test-key-1");

        assertTrue(key.isPresent());
        assertEquals(publicKey.getModulus(), key.get().getModulus());
    }

    @Test
    void returnsEmptyWhenNoKeyMatchesTheKid() {
        assertTrue(lookup.findVerificationKey(issuer, "some-other-kid").isEmpty());
    }

    @Test
    void returnsEmptyWhenDiscoveryHasNoJwksUri() {
        discoveryBody = "{\"issuer\":\"" + issuer + "\"}";

        assertTrue(lookup.findVerificationKey(issuer, "test-key-1").isEmpty());
    }

    @Test
    void returnsEmptyWhenDiscoveryFailsWithHttp500() {
        discoveryBody = null;

        assertTrue(lookup.findVerificationKey(issuer, "test-key-1").isEmpty());
    }

    @Test
    void returnsEmptyWhenTheIssuerIsUnreachable() {
        // Empty, not an exception: an issuer Floci cannot reach is one whose key is unknown, and
        // the caller decides what that means.
        assertTrue(lookup.findVerificationKey("http://127.0.0.1:1", "test-key-1").isEmpty());
    }

    @Test
    void skipsNonRsaKeys() {
        jwksBody = "{\"keys\":[{\"kty\":\"EC\",\"kid\":\"ec-key\",\"crv\":\"P-256\",\"x\":\"AA\",\"y\":\"AA\"},"
                + jwk("test-key-1", publicKey) + "]}";

        assertTrue(lookup.findVerificationKey(issuer, "ec-key").isEmpty());
        assertTrue(lookup.findVerificationKey(issuer, "test-key-1").isPresent());
    }

    @Test
    void usesTheOnlyKeyWhenTheTokenHeaderHasNoKid() {
        Optional<RSAPublicKey> key = lookup.findVerificationKey(issuer, null);

        assertTrue(key.isPresent());
        assertEquals(publicKey.getModulus(), key.get().getModulus());
    }

    @Test
    void returnsEmptyWithNoKidWhenTheIssuerPublishesSeveralKeys() {
        // Picking one of two keys would be a guess, and a wrong guess reads as a forged token.
        jwksBody = "{\"keys\":[" + jwk("test-key-1", publicKey) + "," + jwk("test-key-2", rotatedKey) + "]}";

        assertTrue(lookup.findVerificationKey(issuer, null).isEmpty());
    }

    @Test
    void servesRepeatLookupsFromCacheWithoutRefetching() {
        assertTrue(lookup.findVerificationKey(issuer, "test-key-1").isPresent());
        int discoveryAfterFirst = discoveryHits.get();
        int jwksAfterFirst = jwksHits.get();

        assertTrue(lookup.findVerificationKey(issuer, "test-key-1").isPresent());

        assertEquals(discoveryAfterFirst, discoveryHits.get());
        assertEquals(jwksAfterFirst, jwksHits.get());
    }

    @Test
    void refetchesOnceWhenTheIssuerRotatesToANewKid() {
        assertTrue(lookup.findVerificationKey(issuer, "test-key-1").isPresent());
        int jwksAfterFirst = jwksHits.get();

        jwksBody = "{\"keys\":[" + jwk("test-key-2", rotatedKey) + "]}";
        Optional<RSAPublicKey> rotated = lookup.findVerificationKey(issuer, "test-key-2");

        assertTrue(rotated.isPresent());
        assertEquals(rotatedKey.getModulus(), rotated.get().getModulus());
        assertEquals(jwksAfterFirst + 1, jwksHits.get());
        // The retired kid is gone from the refreshed set, and that answer is now cached.
        assertFalse(lookup.findVerificationKey(issuer, "test-key-1").isPresent());
    }

    @Test
    void fetchesOverHttpsFromAnIssuerServedWithASelfSignedCertificate() throws Exception {
        // An issuer URL must be https:// to be usable as an IAM OIDC provider, so a locally
        // published issuer is normally self-signed. The configured CA file is what makes it
        // fetchable.
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair serverKeyPair = generator.generateKeyPair();
        CertificateGenerator.GeneratedCertificate certificate = new CertificateGenerator()
                .generateSelfSignedCertificate("localhost", List.of("127.0.0.1"),
                        KeyAlgorithm.RSA_2048, serverKeyPair);
        Path caFile = Files.createTempFile("jwks-ca", ".crt");
        Files.writeString(caFile, certificate.certificatePem());

        HttpsServer https = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        https.setHttpsConfigurator(new HttpsConfigurator(
                serverSslContext(certificate.certificatePem(), serverKeyPair)));
        String httpsIssuer = "https://localhost:" + https.getAddress().getPort();
        https.createContext("/.well-known/openid-configuration", exchange -> respond(exchange,
                "{\"issuer\":\"" + httpsIssuer + "\",\"jwks_uri\":\"" + httpsIssuer + "/jwks\"}"));
        https.createContext("/jwks", exchange -> respond(exchange, jwksBody));
        https.start();

        try {
            JwksOidcIssuerKeyLookup trusting =
                    new JwksOidcIssuerKeyLookup(objectMapper, caFile.toString());
            Optional<RSAPublicKey> key = trusting.findVerificationKey(httpsIssuer, "test-key-1");
            assertTrue(key.isPresent());
            assertEquals(publicKey.getModulus(), key.get().getModulus());

            // Without the CA file the certificate is untrusted, so the handshake fails and the
            // key stays unresolved rather than being trusted blindly.
            JwksOidcIssuerKeyLookup defaultTrust =
                    new JwksOidcIssuerKeyLookup(objectMapper, (String) null);
            assertTrue(defaultTrust.findVerificationKey(httpsIssuer, "test-key-1").isEmpty());
        } finally {
            https.stop(0);
            Files.deleteIfExists(caFile);
        }
    }

    private static SSLContext serverSslContext(String certificatePem, KeyPair keyPair) throws Exception {
        Certificate certificate = CertificateFactory.getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(certificatePem.getBytes(StandardCharsets.UTF_8)));
        char[] password = "changeit".toCharArray();
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setKeyEntry("server", keyPair.getPrivate(), password, new Certificate[] { certificate });

        KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(
                KeyManagerFactory.getDefaultAlgorithm());
        keyManagers.init(keyStore, password);
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(keyManagers.getKeyManagers(), null, null);
        return sslContext;
    }

    private static void respond(HttpExchange exchange, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private static String jwk(String kid, RSAPublicKey key) {
        return "{\"kty\":\"RSA\",\"kid\":\"" + kid + "\",\"alg\":\"RS256\",\"use\":\"sig\","
                + "\"n\":\"" + base64UrlUnsigned(key.getModulus()) + "\","
                + "\"e\":\"" + base64UrlUnsigned(key.getPublicExponent()) + "\"}";
    }

    private static String base64UrlUnsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            bytes = Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
