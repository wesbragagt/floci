package io.github.hectorvent.floci.services.iam;

import io.github.hectorvent.floci.config.EmulatorConfig;
import io.github.hectorvent.floci.core.common.JwksOidcIssuerKeyLookup;
import io.github.hectorvent.floci.core.common.OidcIssuerKeyLookup;
import io.github.hectorvent.floci.services.eks.EksOidcService;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Alternative;
import jakarta.inject.Inject;

import java.security.interfaces.RSAPublicKey;
import java.util.Optional;

/**
 * The {@link OidcIssuerKeyLookup} STS uses: Floci's own EKS cluster keys first, then — when
 * {@code services.eks.oidc-issuer-jwks-fetch} is on — the issuer's published JWK set over HTTP.
 *
 * <p>Order matters. A Floci-hosted issuer resolves in-process with no network call, so turning the
 * fetch on costs nothing for tokens Floci minted itself; only an issuer Floci does not host reaches
 * the HTTP path.
 *
 * <p>Lives in {@code services.iam} rather than {@code core.common} because it imports
 * {@code services.eks}, and the port exists precisely so {@code core.common} does not.
 *
 * <p>Declared {@link Alternative} with a {@link Priority} so it wins over the two implementations
 * it delegates to, which would otherwise make a bare {@code OidcIssuerKeyLookup} injection point
 * ambiguous at build time. The delegates are injected as their concrete types on purpose: an
 * {@code Instance<OidcIssuerKeyLookup>} would include this bean itself and recurse.
 */
@ApplicationScoped
@Alternative
@Priority(1)
public class CompositeOidcIssuerKeyLookup implements OidcIssuerKeyLookup {

    private final EksOidcService eksOidcService;
    private final JwksOidcIssuerKeyLookup jwksLookup;
    private final EmulatorConfig config;

    @Inject
    public CompositeOidcIssuerKeyLookup(EksOidcService eksOidcService,
                                        JwksOidcIssuerKeyLookup jwksLookup,
                                        EmulatorConfig config) {
        this.eksOidcService = eksOidcService;
        this.jwksLookup = jwksLookup;
        this.config = config;
    }

    @Override
    public Optional<RSAPublicKey> findVerificationKey(String issuer) {
        return findVerificationKey(issuer, null);
    }

    @Override
    public Optional<RSAPublicKey> findVerificationKey(String issuer, String kid) {
        Optional<RSAPublicKey> local = eksOidcService.findVerificationKey(issuer);
        if (local.isPresent() || !config.services().eks().oidcIssuerJwksFetch()) {
            return local;
        }
        return jwksLookup.findVerificationKey(issuer, kid);
    }
}
