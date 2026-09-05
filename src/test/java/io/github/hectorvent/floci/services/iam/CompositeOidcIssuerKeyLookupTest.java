package io.github.hectorvent.floci.services.iam;

import io.github.hectorvent.floci.config.EmulatorConfig;
import io.github.hectorvent.floci.core.common.JwksOidcIssuerKeyLookup;
import io.github.hectorvent.floci.services.eks.EksOidcService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class CompositeOidcIssuerKeyLookupTest {

    private static final String FLOCI_ISSUER = "https://oidc.eks.us-east-1.amazonaws.com/id/ABC";
    private static final String FOREIGN_ISSUER = "https://oidc.kind.test/cluster";

    private EksOidcService eksOidcService;
    private JwksOidcIssuerKeyLookup jwksLookup;
    private EmulatorConfig.EksServiceConfig eksConfig;
    private CompositeOidcIssuerKeyLookup lookup;
    private RSAPublicKey key;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        key = (RSAPublicKey) generator.generateKeyPair().getPublic();

        eksOidcService = mock(EksOidcService.class);
        jwksLookup = mock(JwksOidcIssuerKeyLookup.class);
        eksConfig = mock(EmulatorConfig.EksServiceConfig.class);
        EmulatorConfig.ServicesConfig services = mock(EmulatorConfig.ServicesConfig.class);
        EmulatorConfig config = mock(EmulatorConfig.class);
        when(services.eks()).thenReturn(eksConfig);
        when(config.services()).thenReturn(services);

        lookup = new CompositeOidcIssuerKeyLookup(eksOidcService, jwksLookup, config);
    }

    @Test
    void resolvesAFlociHostedIssuerWithoutTouchingTheNetwork() {
        when(eksConfig.oidcIssuerJwksFetch()).thenReturn(true);
        when(eksOidcService.findVerificationKey(FLOCI_ISSUER)).thenReturn(Optional.of(key));

        assertSame(key, lookup.findVerificationKey(FLOCI_ISSUER, "kid-1").orElseThrow());
        verifyNoInteractions(jwksLookup);
    }

    @Test
    void fallsBackToTheJwksFetchWithTheTokenKid() {
        when(eksConfig.oidcIssuerJwksFetch()).thenReturn(true);
        when(eksOidcService.findVerificationKey(FOREIGN_ISSUER)).thenReturn(Optional.empty());
        when(jwksLookup.findVerificationKey(FOREIGN_ISSUER, "kid-1")).thenReturn(Optional.of(key));

        assertSame(key, lookup.findVerificationKey(FOREIGN_ISSUER, "kid-1").orElseThrow());
        verify(jwksLookup).findVerificationKey(FOREIGN_ISSUER, "kid-1");
    }

    @Test
    void doesNotFetchWhenTheFlagIsOff() {
        // The default has to be the historical behaviour: an issuer Floci does not host stays
        // unresolved, and nothing dials out.
        when(eksConfig.oidcIssuerJwksFetch()).thenReturn(false);
        when(eksOidcService.findVerificationKey(FOREIGN_ISSUER)).thenReturn(Optional.empty());

        assertTrue(lookup.findVerificationKey(FOREIGN_ISSUER, "kid-1").isEmpty());
        verify(jwksLookup, never()).findVerificationKey(any(), any());
    }

    @Test
    void theSingleArgumentLookupPassesANullKid() {
        when(eksConfig.oidcIssuerJwksFetch()).thenReturn(true);
        when(eksOidcService.findVerificationKey(FOREIGN_ISSUER)).thenReturn(Optional.empty());
        when(jwksLookup.findVerificationKey(eq(FOREIGN_ISSUER), eq(null))).thenReturn(Optional.of(key));

        assertEquals(Optional.of(key), lookup.findVerificationKey(FOREIGN_ISSUER));
    }
}
