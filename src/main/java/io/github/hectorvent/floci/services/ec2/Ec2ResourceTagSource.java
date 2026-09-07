package io.github.hectorvent.floci.services.ec2;

import io.github.hectorvent.floci.core.common.ResourceTagSource;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.Map;
import java.util.regex.Pattern;

/**
 * Serves {@code aws:ResourceTag/<key>} for EC2. EC2 names resources by id rather than by
 * ARN ({@code GroupId} on the security-group calls, {@code ResourceId.N} on
 * {@code CreateTags} and {@code DeleteTags}), and its tag store is keyed by that id.
 */
@ApplicationScoped
public class Ec2ResourceTagSource implements ResourceTagSource {

    /**
     * An EC2 resource id: a lowercase type prefix and a hex-ish suffix ({@code sg-0a1b2c},
     * {@code vpc-9a6abed5}). Checked before the store lookup so the other things a
     * {@code ...Id} parameter can hold — an account id, an AMI name, a client token — never
     * reach it.
     */
    private static final Pattern RESOURCE_ID = Pattern.compile("[a-z][a-z0-9]*(?:-[a-z0-9]+)+");

    private final Ec2Service ec2Service;

    @Inject
    public Ec2ResourceTagSource(Ec2Service ec2Service) {
        this.ec2Service = ec2Service;
    }

    @Override
    public String credentialScope() {
        return "ec2";
    }

    @Override
    public Map<String, String> resourceTags(String reference, String region) {
        if (reference == null || !RESOURCE_ID.matcher(reference).matches()) {
            return Map.of();
        }
        return ec2Service.tagsForResource(reference);
    }
}
