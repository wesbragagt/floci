package io.github.hectorvent.floci.core.common;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.hectorvent.floci.config.EmulatorConfig;
import io.github.hectorvent.floci.services.dynamodb.DynamoDbConditionKeys;
import io.github.hectorvent.floci.services.dynamodb.DynamoDbService;
import io.github.hectorvent.floci.services.dynamodb.model.TableDefinition;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Builds the IAM request context: the condition keys a policy's Condition block can match,
 * for the request currently being enforced.
 */
@ApplicationScoped
public class IamConditionContextResolver {

    private static final Logger LOG = Logger.getLogger(IamConditionContextResolver.class);

    /** Set by {@code ResourceArnBuilder.readJsonBody}, which runs earlier in the same filter pass. */
    private static final String BUFFERED_JSON_BODY = "floci.bufferedJsonBody";

    private final Instance<DynamoDbService> dynamoDbService;
    private final RequestContext requestContext;
    private final EmulatorConfig config;
    private final Instance<ResourceTagSource> resourceTagSources;
    private final ObjectMapper objectMapper = new ObjectMapper();

    @Inject
    public IamConditionContextResolver(Instance<DynamoDbService> dynamoDbService,
                                       RequestContext requestContext,
                                       EmulatorConfig config,
                                       Instance<ResourceTagSource> resourceTagSources) {
        this.dynamoDbService = dynamoDbService;
        this.requestContext = requestContext;
        this.config = config;
        this.resourceTagSources = resourceTagSources;
    }

    public Map<String, List<String>> resolve(String credentialScope, String action,
                                             ContainerRequestContext ctx) {
        return switch (credentialScope) {
            case "s3" -> s3ConditionContext(action, ctx);
            case "dynamodb" -> dynamoDbConditionContext(action, ctx);
            default -> tagConditionContext(credentialScope, ctx);
        };
    }

    // ── S3 ──────────────────────────────────────────────────────────────────────

    private Map<String, List<String>> s3ConditionContext(String action, ContainerRequestContext ctx) {
        return switch (action) {
            case "s3:ListBucket" -> s3BucketListConditionContext(ctx.getUriInfo().getQueryParameters());
            default -> null;
        };
    }

    Map<String, List<String>> s3BucketListConditionContext(MultivaluedMap<String, String> queryParameters) {
        Map<String, List<String>> conditions = new LinkedHashMap<>();
        addQueryCondition(conditions, "s3:prefix", queryParameters, "prefix");
        addQueryCondition(conditions, "s3:delimiter", queryParameters, "delimiter");
        addQueryCondition(conditions, "s3:max-keys", queryParameters, "max-keys");
        return conditions.isEmpty() ? null : conditions;
    }

    private static void addQueryCondition(Map<String, List<String>> conditions, String conditionKey,
                                          MultivaluedMap<String, String> queryParameters, String queryParameter) {
        String value = queryParameters.getFirst(queryParameter);
        if (value != null) {
            conditions.put(conditionKey, List.of(value));
        }
    }

    // ── DynamoDB ────────────────────────────────────────────────────────────────

    /**
     * Populates {@code dynamodb:LeadingKeys}, {@code dynamodb:Attributes} and
     * {@code dynamodb:Select} from the buffered request body.
     *
     * <p>A key that cannot be resolved (unknown table, a Key that omits the partition
     * attribute, an unparseable KeyConditionExpression) is omitted rather than guessed. A
     * policy scoping access through the missing key then does not match, so the request is
     * denied: a request that cannot be proven in scope is treated as out of scope.
     */
    Map<String, List<String>> dynamoDbConditionContext(String action, ContainerRequestContext ctx) {
        JsonNode body = bufferedJsonBody(ctx);
        if (body == null || !body.isObject()) {
            return null;
        }
        TableDefinition table = describeTargetTable(body);
        DynamoDbConditionKeys.Result keys = DynamoDbConditionKeys.extract(action, body, table);

        Map<String, List<String>> conditions = new LinkedHashMap<>();
        if (!keys.leadingKeys().isEmpty()) {
            conditions.put("dynamodb:LeadingKeys", keys.leadingKeys());
        }
        if (!keys.attributes().isEmpty()) {
            conditions.put("dynamodb:Attributes", keys.attributes());
        }
        if (keys.select() != null) {
            conditions.put("dynamodb:Select", List.of(keys.select()));
        }
        return conditions.isEmpty() ? null : conditions;
    }

    private JsonNode bufferedJsonBody(ContainerRequestContext ctx) {
        Object cached = ctx.getProperty(BUFFERED_JSON_BODY);
        return cached instanceof JsonNode node ? node : null;
    }

    /**
     * Looks up the table whose key schema names the partition key. Resolved lazily through
     * Instance so core.common keeps no hard dependency on the DynamoDB service, and via
     * {@code findTable} rather than {@code describeTable} so the O(items) item-count refresh
     * never runs on the enforcement hot path.
     */
    private TableDefinition describeTargetTable(JsonNode body) {
        String tableName = targetTableName(body);
        if (tableName == null || !dynamoDbService.isResolvable()) {
            return null;
        }
        String region = requestContext.getRegion() == null
                ? config.defaultRegion() : requestContext.getRegion();
        return dynamoDbService.get().findTable(tableName, region).orElse(null);
    }

    /**
     * The single table this request targets: the TableName field, or the sole RequestItems
     * entry for the batch operations. A multi-table batch has no single key schema, so it
     * gets no leading keys and fails closed.
     */
    private String targetTableName(JsonNode body) {
        if (body.hasNonNull("TableName")) {
            String tableName = body.get("TableName").asText().trim();
            if (!tableName.isEmpty()) {
                return tableName;
            }
        }
        JsonNode requestItems = body.get("RequestItems");
        if (requestItems != null && requestItems.isObject() && requestItems.size() == 1) {
            return requestItems.fieldNames().next();
        }
        return null;
    }

    // ── Tags, for every other service ────────────────────────────────────────────

    /** The Key member of a tag list: {@code Tags.member.1.Key}, {@code Tag.1.Key}, {@code TagSpecification.1.Tag.1.Key}. */
    private static final Pattern TAG_KEY_PARAM =
            Pattern.compile("(?:.*\\.)?Tags?(?:\\.member)?\\.\\d+\\.Key");

    /** A bare tag-key list, which carries no values: {@code TagKeys.member.1} (ELBv2 RemoveTags). */
    private static final Pattern TAG_KEYS_PARAM =
            Pattern.compile("(?:.*\\.)?TagKeys(?:\\.member)?\\.\\d+");

    /** A parameter that names a resource: any {@code ...Arn} / {@code ...Id} field, indexed or not. */
    private static final Pattern RESOURCE_REFERENCE_PARAM =
            Pattern.compile("(?:.*\\.)?[A-Za-z]*(?:Arns?|ARNs?|Ids?)(?:(?:\\.member)?\\.\\d+)?");

    /**
     * A request body larger than this is not read looking for tags. Tag payloads are small;
     * the bodies that are not (a Lambda deployment zip) would be copied for nothing.
     */
    private static final int MAX_TAG_BODY_BYTES = 256 * 1024;

    /**
     * Populates {@code aws:RequestTag/<key>}, {@code aws:TagKeys} and
     * {@code aws:ResourceTag/<key>} from the request itself, for every service that has no
     * branch of its own above. The tag condition keys are not per-service in AWS: any
     * service whose API carries tags reports them, which is what the reference IAM policies
     * AWS publishes for its own controllers (aws-load-balancer-controller, Karpenter) scope
     * every mutating action through.
     *
     * <p>Request tags come from the wire shape rather than a per-action table: the Query
     * protocol's {@code Tags.member.N.Key} / {@code Value} pairs, EC2's
     * {@code TagSpecification.N.Tag.M.Key} form, and a JSON body's {@code tags} / {@code Tags}
     * map or {@code {Key, Value}} list. A key whose value the request omits (a
     * {@code RemoveTags} or {@code DeleteTags} call) lands in {@code aws:TagKeys} only, as on
     * AWS, where {@code aws:RequestTag} covers the tags a request is trying to set.
     *
     * <p>Resource tags come from the {@link ResourceTagSource} registered for this credential
     * scope, looked up for every resource the request names. A request that names several
     * known resources gets their tags merged into one context, where AWS evaluates each
     * resource separately; that is the same simplification the filter already makes by
     * evaluating one condition context against every ARN {@code ResourceArnBuilder} returns.
     */
    Map<String, List<String>> tagConditionContext(String credentialScope, ContainerRequestContext ctx) {
        Map<String, String> params = requestParameters(ctx);
        JsonNode body = tagRequestBody(ctx);

        Map<String, String> requestTags = new LinkedHashMap<>();
        Set<String> tagKeys = new LinkedHashSet<>();
        collectParameterTags(params, requestTags, tagKeys);
        collectJsonTags(body, requestTags, tagKeys);

        Map<String, List<String>> conditions = new LinkedHashMap<>();
        requestTags.forEach((key, value) -> conditions.put("aws:RequestTag/" + key, List.of(value)));
        if (!tagKeys.isEmpty()) {
            conditions.put("aws:TagKeys", List.copyOf(tagKeys));
        }
        resourceTags(credentialScope, params, body)
                .forEach((key, value) -> conditions.put("aws:ResourceTag/" + key, List.of(value)));
        return conditions.isEmpty() ? null : conditions;
    }

    private static void collectParameterTags(Map<String, String> params,
                                             Map<String, String> requestTags, Set<String> tagKeys) {
        for (Map.Entry<String, String> param : params.entrySet()) {
            String name = param.getKey();
            String value = param.getValue();
            if (value == null || value.isEmpty()) {
                continue;
            }
            if (TAG_KEY_PARAM.matcher(name).matches()) {
                tagKeys.add(value);
                String tagValue = params.get(name.substring(0, name.length() - "Key".length()) + "Value");
                if (tagValue != null) {
                    requestTags.putIfAbsent(value, tagValue);
                }
            } else if (TAG_KEYS_PARAM.matcher(name).matches()) {
                tagKeys.add(value);
            }
        }
    }

    private static void collectJsonTags(JsonNode body, Map<String, String> requestTags, Set<String> tagKeys) {
        if (body == null || !body.isObject()) {
            return;
        }
        for (String field : List.of("tags", "Tags")) {
            JsonNode tags = body.get(field);
            if (tags == null) {
                continue;
            }
            if (tags.isObject()) {
                for (Map.Entry<String, JsonNode> tag : tags.properties()) {
                    tagKeys.add(tag.getKey());
                    if (tag.getValue() != null && tag.getValue().isValueNode()) {
                        requestTags.putIfAbsent(tag.getKey(), tag.getValue().asText());
                    }
                }
            } else if (tags.isArray()) {
                for (JsonNode tag : tags) {
                    String key = jsonText(tag, "Key", "key");
                    if (key == null || key.isEmpty()) {
                        continue;
                    }
                    tagKeys.add(key);
                    String value = jsonText(tag, "Value", "value");
                    if (value != null) {
                        requestTags.putIfAbsent(key, value);
                    }
                }
            }
        }
        for (String field : List.of("tagKeys", "TagKeys")) {
            JsonNode keys = body.get(field);
            if (keys != null && keys.isArray()) {
                keys.forEach(key -> {
                    if (key.isValueNode() && !key.asText().isEmpty()) {
                        tagKeys.add(key.asText());
                    }
                });
            }
        }
    }

    private static String jsonText(JsonNode node, String field, String alternateField) {
        if (node == null || !node.isObject()) {
            return null;
        }
        JsonNode value = node.hasNonNull(field) ? node.get(field) : node.get(alternateField);
        return value != null && value.isValueNode() ? value.asText() : null;
    }

    private Map<String, String> resourceTags(String credentialScope,
                                             Map<String, String> params, JsonNode body) {
        ResourceTagSource source = resourceTagSource(credentialScope);
        if (source == null) {
            return Map.of();
        }
        String region = requestContext.getRegion() == null
                ? config.defaultRegion() : requestContext.getRegion();
        Map<String, String> tags = new LinkedHashMap<>();
        for (String reference : resourceReferences(params, body)) {
            try {
                tags.putAll(source.resourceTags(reference, region));
            } catch (RuntimeException e) {
                // A lookup that fails leaves the key absent, which denies a policy scoped
                // through it. Letting the exception out would turn an authorization decision
                // into a 500 on a request that has nothing wrong with it.
                LOG.debugv(e, "Resource tag lookup failed for {0} in {1}", reference, credentialScope);
            }
        }
        return tags;
    }

    private ResourceTagSource resourceTagSource(String credentialScope) {
        if (resourceTagSources == null || credentialScope == null) {
            return null; // keeps non-CDI unit tests working
        }
        for (ResourceTagSource source : resourceTagSources) {
            if (credentialScope.equals(source.credentialScope())) {
                return source;
            }
        }
        return null;
    }

    private static Set<String> resourceReferences(Map<String, String> params, JsonNode body) {
        Set<String> references = new LinkedHashSet<>();
        params.forEach((name, value) -> {
            if (value != null && !value.isEmpty() && RESOURCE_REFERENCE_PARAM.matcher(name).matches()) {
                references.add(value);
            }
        });
        if (body != null && body.isObject()) {
            for (Map.Entry<String, JsonNode> field : body.properties()) {
                if (field.getValue().isTextual() && !field.getValue().asText().isEmpty()
                        && RESOURCE_REFERENCE_PARAM.matcher(field.getKey()).matches()) {
                    references.add(field.getValue().asText());
                }
            }
        }
        return references;
    }

    /**
     * Query-string and form-body parameters, merged, first value per name. The form body is
     * read the same buffer-and-restore way {@code IamActionRegistry} already reads
     * {@code Action} out of it, so the entity stream downstream consumers see is unchanged.
     */
    private static Map<String, String> requestParameters(ContainerRequestContext ctx) {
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
                LOG.debugv(e, "Undecodable form parameter in IAM condition context");
            }
        }
        return params;
    }

    /**
     * The request's JSON body, buffered if nothing has buffered it yet. {@code ResourceArnBuilder}
     * only buffers it for the scopes whose ARN it builds from the body, so the JSON-protocol
     * services reach here with nothing cached.
     */
    private JsonNode tagRequestBody(ContainerRequestContext ctx) {
        JsonNode cached = bufferedJsonBody(ctx);
        if (cached != null) {
            return cached;
        }
        MediaType mediaType = ctx.getMediaType();
        if (mediaType == null || !mediaType.getSubtype().toLowerCase().contains("json")) {
            return null;
        }
        int length = ctx.getLength();
        if (length < 0 || length > MAX_TAG_BODY_BYTES) {
            return null;
        }
        byte[] body = readBody(ctx);
        if (body.length == 0) {
            return null;
        }
        try {
            JsonNode node = objectMapper.readTree(body);
            ctx.setProperty(BUFFERED_JSON_BODY, node);
            return node;
        } catch (IOException e) {
            return null;
        }
    }

    /** Reads the entity stream and puts it back, so every later reader still sees the body. */
    private static byte[] readBody(ContainerRequestContext ctx) {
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
            LOG.debugv(e, "Failed to buffer request body for IAM condition context");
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
