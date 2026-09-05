package io.github.hectorvent.floci.services.iam;

import io.github.hectorvent.floci.core.common.OidcIssuerKeyLookup;
import io.quarkus.arc.Arc;
import io.quarkus.arc.ClientProxy;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * Pins the CDI resolution STS depends on. {@code StsQueryHandler} injects a bare
 * {@link OidcIssuerKeyLookup}, and two beans implement it, so the {@code @Alternative}/
 * {@code @Priority} on {@link CompositeOidcIssuerKeyLookup} is what decides which one it gets.
 * Drop those annotations in a rebase and STS silently loses the JWKS fallback while every other
 * test still passes.
 */
@QuarkusTest
class OidcIssuerKeyLookupWiringIntegrationTest {

    @Test
    void theCompositeIsTheResolvedLookup() {
        OidcIssuerKeyLookup resolved = Arc.container().instance(OidcIssuerKeyLookup.class).get();

        assertInstanceOf(CompositeOidcIssuerKeyLookup.class, ClientProxy.unwrap(resolved));
    }
}
