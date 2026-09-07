package io.github.hectorvent.floci.core.common;

import java.util.Map;

/**
 * Per-service lookup of the tags already stored on a resource, so
 * {@link IamConditionContextResolver} can populate {@code aws:ResourceTag/<key>} for the
 * resource a request targets.
 *
 * <p>One implementation per credential scope. {@code IamConditionContextResolver} injects
 * them as an {@code Instance<ResourceTagSource>} and picks the one whose
 * {@link #credentialScope()} matches the signing scope of the request being enforced, so a
 * service gains {@code aws:ResourceTag} support by adding an implementation and nothing else.
 * A scope with no implementation gets no {@code aws:ResourceTag} keys, which leaves a policy
 * that scopes access through them denying the request rather than allowing an unproven one.
 */
public interface ResourceTagSource {

    /** The SigV4 credential-scope service name this source answers for, e.g. {@code "ec2"}. */
    String credentialScope();

    /**
     * Tags on the resource the reference names, or an empty map when this service does not
     * know the reference. The reference is a raw request parameter value, so it may be an
     * ARN, a resource id, or something that names no resource at all: an implementation
     * filters for the shapes it stores rather than assuming.
     */
    Map<String, String> resourceTags(String reference, String region);
}
