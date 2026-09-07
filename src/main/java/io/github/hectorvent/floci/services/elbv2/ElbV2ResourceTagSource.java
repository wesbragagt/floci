package io.github.hectorvent.floci.services.elbv2;

import io.github.hectorvent.floci.core.common.ResourceTagSource;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.List;
import java.util.Map;

/**
 * Serves {@code aws:ResourceTag/<key>} for ELBv2 from the tags {@code AddTags} and the
 * create calls store. Load balancers, target groups, listeners and rules are all named by
 * ARN in the requests that change them, and the ELBv2 tag store is keyed by that same ARN,
 * so the reference needs no translation.
 */
@ApplicationScoped
public class ElbV2ResourceTagSource implements ResourceTagSource {

    private static final String ARN_PREFIX = "arn:aws:elasticloadbalancing:";

    private final ElbV2Service elbV2Service;

    @Inject
    public ElbV2ResourceTagSource(ElbV2Service elbV2Service) {
        this.elbV2Service = elbV2Service;
    }

    @Override
    public String credentialScope() {
        return "elasticloadbalancing";
    }

    @Override
    public Map<String, String> resourceTags(String reference, String region) {
        if (reference == null || !reference.startsWith(ARN_PREFIX)) {
            return Map.of();
        }
        return elbV2Service.describeTags(List.of(reference)).getOrDefault(reference, Map.of());
    }
}
