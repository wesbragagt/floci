package io.github.hectorvent.floci.core.common;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.hectorvent.floci.config.EmulatorConfig;
import io.github.hectorvent.floci.services.dynamodb.DynamoDbService;
import io.github.hectorvent.floci.services.dynamodb.model.KeySchemaElement;
import io.github.hectorvent.floci.services.dynamodb.model.TableDefinition;
import io.github.hectorvent.floci.services.iam.IamPolicyEvaluator;
import io.github.hectorvent.floci.services.iam.IamPolicyEvaluator.Decision;
import io.github.hectorvent.floci.services.iam.model.CallerContext;
import jakarta.enterprise.inject.Instance;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.UriInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class IamConditionContextResolverTest {

    private final ObjectMapper mapper = new ObjectMapper();
    private DynamoDbService dynamoDbService;
    private Instance<DynamoDbService> dynamoDbServiceInstance;
    private Instance<ResourceTagSource> resourceTagSources;
    private List<ResourceTagSource> registeredTagSources;
    private RequestContext requestContext;
    private EmulatorConfig config;
    private IamConditionContextResolver resolver;

    @SuppressWarnings("unchecked")
    @BeforeEach
    void setUp() {
        dynamoDbService = mock(DynamoDbService.class);
        dynamoDbServiceInstance = mock(Instance.class);
        when(dynamoDbServiceInstance.isResolvable()).thenReturn(true);
        when(dynamoDbServiceInstance.get()).thenReturn(dynamoDbService);
        registeredTagSources = new java.util.ArrayList<>();
        resourceTagSources = mock(Instance.class);
        when(resourceTagSources.iterator()).thenAnswer(call -> registeredTagSources.iterator());
        requestContext = new RequestContext();
        requestContext.setRegion("us-east-1");
        config = mock(EmulatorConfig.class);
        when(config.defaultRegion()).thenReturn("us-east-1");
        resolver = new IamConditionContextResolver(
                dynamoDbServiceInstance, requestContext, config, resourceTagSources);
    }

    /** Registers a stand-in for the tags a service has stored on one resource. */
    private void registerTagSource(String credentialScope, String reference, Map<String, String> tags) {
        registeredTagSources.add(new ResourceTagSource() {
            @Override
            public String credentialScope() {
                return credentialScope;
            }

            @Override
            public Map<String, String> resourceTags(String requestedReference, String region) {
                assertEquals("us-east-1", region);
                return reference.equals(requestedReference) ? tags : Map.of();
            }
        });
    }

    /** A Query-protocol request: the parameters arrive form-encoded in the body. */
    private ContainerRequestContext formRequest(String body) {
        ContainerRequestContext containerRequest = mock(ContainerRequestContext.class);
        UriInfo uriInfo = mock(UriInfo.class);
        when(uriInfo.getQueryParameters()).thenReturn(new MultivaluedHashMap<>());
        when(containerRequest.getUriInfo()).thenReturn(uriInfo);
        when(containerRequest.getMediaType()).thenReturn(MediaType.APPLICATION_FORM_URLENCODED_TYPE);
        when(containerRequest.getEntityStream())
                .thenReturn(new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
        return containerRequest;
    }

    /** A JSON-protocol request whose body nothing has buffered yet. */
    private ContainerRequestContext jsonRequest(String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ContainerRequestContext containerRequest = mock(ContainerRequestContext.class);
        when(containerRequest.getMediaType()).thenReturn(MediaType.valueOf("application/x-amz-json-1.1"));
        when(containerRequest.getLength()).thenReturn(bytes.length);
        when(containerRequest.getEntityStream()).thenReturn(new ByteArrayInputStream(bytes));
        return containerRequest;
    }

    private TableDefinition fgacTable() {
        TableDefinition table = new TableDefinition();
        table.setTableName("FgacTable");
        table.setKeySchema(List.of(new KeySchemaElement("PK", "HASH")));
        return table;
    }

    private JsonNode json(String raw) {
        try {
            return mapper.readTree(raw);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void resolvesS3ListBucketQueryConditionContext() {
        ContainerRequestContext containerRequest = mock(ContainerRequestContext.class);
        UriInfo uriInfo = mock(UriInfo.class);
        MultivaluedMap<String, String> query = new MultivaluedHashMap<>();
        query.add("prefix", "my_namespace/table/");
        query.add("delimiter", "/");
        query.add("max-keys", "100");

        when(containerRequest.getUriInfo()).thenReturn(uriInfo);
        when(uriInfo.getQueryParameters()).thenReturn(query);

        Map<String, List<String>> conditions =
                resolver.resolve("s3", "s3:ListBucket", containerRequest);

        assertEquals(List.of("my_namespace/table/"), conditions.get("s3:prefix"));
        assertEquals(List.of("/"), conditions.get("s3:delimiter"));
        assertEquals(List.of("100"), conditions.get("s3:max-keys"));
    }

    @Test
    void s3BucketListConditionContextReturnsNullWhenNoSupportedQueryParametersArePresent() {
        assertNull(resolver.s3BucketListConditionContext(new MultivaluedHashMap<>()));
    }

    @Test
    void resolveReturnsNullForUnsupportedServiceOrAction() {
        ContainerRequestContext containerRequest = mock(ContainerRequestContext.class);

        assertNull(resolver.resolve("lambda", "lambda:InvokeFunction", containerRequest));
        assertNull(resolver.resolve("s3", "s3:GetObject", containerRequest));
    }

    @Test
    void resolvesDynamoDbLeadingKeysForGetItem() {
        ContainerRequestContext containerRequest = mock(ContainerRequestContext.class);
        when(containerRequest.getProperty("floci.bufferedJsonBody")).thenReturn(json("""
                {"TableName":"FgacTable","Key":{"PK":{"S":"USER_alice"}}}"""));
        when(dynamoDbService.findTable("FgacTable", "us-east-1")).thenReturn(Optional.of(fgacTable()));

        Map<String, List<String>> conditions =
                resolver.resolve("dynamodb", "dynamodb:GetItem", containerRequest);

        assertEquals(List.of("USER_alice"), conditions.get("dynamodb:LeadingKeys"));
        assertEquals(List.of("PK"), conditions.get("dynamodb:Attributes"));
        assertFalse(conditions.containsKey("dynamodb:Select"));
    }

    @Test
    void omitsLeadingKeysWhenTheTableIsUnknown() {
        ContainerRequestContext containerRequest = mock(ContainerRequestContext.class);
        when(containerRequest.getProperty("floci.bufferedJsonBody")).thenReturn(json("""
                {"TableName":"MissingTable","Key":{"PK":{"S":"USER_alice"}}}"""));
        when(dynamoDbService.findTable(eq("MissingTable"), anyString()))
                .thenReturn(Optional.empty());

        Map<String, List<String>> conditions =
                resolver.resolve("dynamodb", "dynamodb:GetItem", containerRequest);

        assertFalse(conditions.containsKey("dynamodb:LeadingKeys"));
        // Attribute names do not depend on the key schema, so they are still populated.
        assertEquals(List.of("PK"), conditions.get("dynamodb:Attributes"));
    }

    @Test
    void carriesSelectForQuery() {
        ContainerRequestContext containerRequest = mock(ContainerRequestContext.class);
        when(containerRequest.getProperty("floci.bufferedJsonBody")).thenReturn(json("""
                {"TableName":"FgacTable",
                 "KeyConditionExpression":"PK = :v",
                 "ExpressionAttributeValues":{":v":{"S":"USER_alice"}},
                 "Select":"COUNT"}"""));
        when(dynamoDbService.findTable("FgacTable", "us-east-1")).thenReturn(Optional.of(fgacTable()));

        Map<String, List<String>> conditions =
                resolver.resolve("dynamodb", "dynamodb:Query", containerRequest);

        assertEquals(List.of("USER_alice"), conditions.get("dynamodb:LeadingKeys"));
        assertEquals(List.of("COUNT"), conditions.get("dynamodb:Select"));
    }

    @Test
    void returnsNullWhenNoBodyWasBuffered() {
        ContainerRequestContext containerRequest = mock(ContainerRequestContext.class);
        when(containerRequest.getProperty("floci.bufferedJsonBody")).thenReturn(null);

        assertNull(resolver.resolve("dynamodb", "dynamodb:GetItem", containerRequest));
    }

    @Test
    void resolvesBatchGetItemAcrossEveryRequestedKey() {
        ContainerRequestContext containerRequest = mock(ContainerRequestContext.class);
        when(containerRequest.getProperty("floci.bufferedJsonBody")).thenReturn(json("""
                {"RequestItems":{"FgacTable":{"Keys":[
                   {"PK":{"S":"USER_alice"}},{"PK":{"S":"USER_bob"}}]}}}"""));
        when(dynamoDbService.findTable("FgacTable", "us-east-1")).thenReturn(Optional.of(fgacTable()));

        Map<String, List<String>> conditions =
                resolver.resolve("dynamodb", "dynamodb:BatchGetItem", containerRequest);

        assertEquals(List.of("USER_alice", "USER_bob"), conditions.get("dynamodb:LeadingKeys"));
    }

    @Test
    void omitsLeadingKeysForAMultiTableBatch() {
        // A batch spanning two tables has no single key schema: applying table A's partition
        // key name to table B's items would be wrong, so no leading keys are produced.
        ContainerRequestContext containerRequest = mock(ContainerRequestContext.class);
        when(containerRequest.getProperty("floci.bufferedJsonBody")).thenReturn(json("""
                {"RequestItems":{
                   "FgacTable":{"Keys":[{"PK":{"S":"USER_alice"}}]},
                   "OtherTable":{"Keys":[{"PK":{"S":"USER_bob"}}]}}}"""));

        Map<String, List<String>> conditions =
                resolver.resolve("dynamodb", "dynamodb:BatchGetItem", containerRequest);

        assertFalse(conditions.containsKey("dynamodb:LeadingKeys"));
    }

    // ── Tags, for every other service ────────────────────────────────────────────

    /** The statement aws-load-balancer-controller's reference policy grants the create calls with. */
    private static final String CREATE_WITH_CLUSTER_TAG_POLICY = """
            {"Version":"2012-10-17","Statement":[{
              "Effect":"Allow",
              "Action":["elasticloadbalancing:CreateTargetGroup",
                        "elasticloadbalancing:CreateLoadBalancer"],
              "Resource":"*",
              "Condition":{"Null":{"aws:RequestTag/elbv2.k8s.aws/cluster":"false"}}}]}""";

    /** The AddTags statement, which pins both the tag keys a request may set and the resource's tag. */
    private static final String ADD_TAGS_POLICY = """
            {"Version":"2012-10-17","Statement":[{
              "Effect":"Allow",
              "Action":"elasticloadbalancing:AddTags",
              "Resource":"*",
              "Condition":{
                "StringEquals":{"aws:ResourceTag/elbv2.k8s.aws/cluster":"kind-local"},
                "ForAllValues:StringEquals":{"aws:TagKeys":["elbv2.k8s.aws/cluster",
                                                            "service.k8s.aws/stack"]},
                "Null":{"aws:TagKeys":"false"}}}]}""";

    private static final String TARGET_GROUP_ARN =
            "arn:aws:elasticloadbalancing:us-east-1:000000000000:targetgroup/probe-tg/7b2c";

    private Decision decide(String policy, String action, String resource,
                            Map<String, List<String>> conditions) {
        return new IamPolicyEvaluator(mapper).evaluate(
                CallerContext.of(List.of(policy)), null, action, resource, conditions);
    }

    @Test
    void resolvesRequestTagsAndTagKeysFromAQueryProtocolTagList() {
        Map<String, List<String>> conditions = resolver.resolve("elasticloadbalancing",
                "elasticloadbalancing:CreateTargetGroup",
                formRequest("Action=CreateTargetGroup&Version=2015-12-01&Name=probe-tg"
                        + "&Protocol=TCP&Port=8080&VpcId=vpc-9a6abed5&TargetType=ip"
                        + "&Tags.member.1.Key=elbv2.k8s.aws%2Fcluster&Tags.member.1.Value=kind-local"
                        + "&Tags.member.2.Key=service.k8s.aws%2Fstack&Tags.member.2.Value=lb-test%2Fecho"));

        assertEquals(List.of("kind-local"), conditions.get("aws:RequestTag/elbv2.k8s.aws/cluster"));
        assertEquals(List.of("lb-test/echo"), conditions.get("aws:RequestTag/service.k8s.aws/stack"));
        assertEquals(List.of("elbv2.k8s.aws/cluster", "service.k8s.aws/stack"),
                conditions.get("aws:TagKeys"));
    }

    @Test
    void resolvesRequestTagsFromAnEc2TagSpecification() {
        Map<String, List<String>> conditions = resolver.resolve("ec2", "ec2:CreateSecurityGroup",
                formRequest("Action=CreateSecurityGroup&Version=2016-11-15&GroupName=k8s-lbtest-echo"
                        + "&TagSpecification.1.ResourceType=security-group"
                        + "&TagSpecification.1.Tag.1.Key=elbv2.k8s.aws%2Fcluster"
                        + "&TagSpecification.1.Tag.1.Value=kind-local"));

        assertEquals(List.of("kind-local"), conditions.get("aws:RequestTag/elbv2.k8s.aws/cluster"));
        assertEquals(List.of("elbv2.k8s.aws/cluster"), conditions.get("aws:TagKeys"));
    }

    @Test
    void resolvesRequestTagsFromAJsonBody() {
        Map<String, List<String>> mapShape = resolver.resolve("eks", "eks:CreateCluster",
                jsonRequest("""
                        {"name":"kind-local","tags":{"elbv2.k8s.aws/cluster":"kind-local"}}"""));
        assertEquals(List.of("kind-local"), mapShape.get("aws:RequestTag/elbv2.k8s.aws/cluster"));
        assertEquals(List.of("elbv2.k8s.aws/cluster"), mapShape.get("aws:TagKeys"));

        Map<String, List<String>> listShape = resolver.resolve("scheduler", "scheduler:CreateSchedule",
                jsonRequest("""
                        {"Name":"probe","Tags":[{"Key":"team","Value":"platform"}]}"""));
        assertEquals(List.of("platform"), listShape.get("aws:RequestTag/team"));
        assertEquals(List.of("team"), listShape.get("aws:TagKeys"));
    }

    @Test
    void carriesTagKeysWithoutRequestTagsForAnUntagCall() {
        // AWS populates aws:RequestTag only for the tags a request sets, so RemoveTags —
        // which names keys and no values — gets aws:TagKeys alone.
        Map<String, List<String>> conditions = resolver.resolve("elasticloadbalancing",
                "elasticloadbalancing:RemoveTags",
                formRequest("Action=RemoveTags&Version=2015-12-01"
                        + "&ResourceArns.member.1=" + TARGET_GROUP_ARN.replace(":", "%3A").replace("/", "%2F")
                        + "&TagKeys.member.1=service.k8s.aws%2Fstack"));

        assertEquals(List.of("service.k8s.aws/stack"), conditions.get("aws:TagKeys"));
        assertFalse(conditions.containsKey("aws:RequestTag/service.k8s.aws/stack"));
    }

    @Test
    void resolvesResourceTagsForTheResourceTheRequestNames() {
        registerTagSource("elasticloadbalancing", TARGET_GROUP_ARN,
                Map.of("elbv2.k8s.aws/cluster", "kind-local"));

        Map<String, List<String>> conditions = resolver.resolve("elasticloadbalancing",
                "elasticloadbalancing:DeleteTargetGroup",
                formRequest("Action=DeleteTargetGroup&Version=2015-12-01&TargetGroupArn="
                        + TARGET_GROUP_ARN.replace(":", "%3A").replace("/", "%2F")));

        assertEquals(List.of("kind-local"), conditions.get("aws:ResourceTag/elbv2.k8s.aws/cluster"));
    }

    @Test
    void ignoresATagSourceRegisteredForAnotherService() {
        registerTagSource("ec2", TARGET_GROUP_ARN, Map.of("elbv2.k8s.aws/cluster", "kind-local"));

        assertNull(resolver.resolve("elasticloadbalancing", "elasticloadbalancing:DeleteTargetGroup",
                formRequest("Action=DeleteTargetGroup&Version=2015-12-01&TargetGroupArn="
                        + TARGET_GROUP_ARN.replace(":", "%3A").replace("/", "%2F"))));
    }

    @Test
    void returnsNullWhenTheRequestCarriesNoTagsAndNamesNoTaggedResource() {
        assertNull(resolver.resolve("elasticloadbalancing", "elasticloadbalancing:DescribeTargetGroups",
                formRequest("Action=DescribeTargetGroups&Version=2015-12-01")));
    }

    @Test
    void elbv2CreateTargetGroupPassesItsTagGatedStatement() {
        Map<String, List<String>> conditions = resolver.resolve("elasticloadbalancing",
                "elasticloadbalancing:CreateTargetGroup",
                formRequest("Action=CreateTargetGroup&Version=2015-12-01&Name=probe-tg"
                        + "&Protocol=TCP&Port=8080&VpcId=vpc-9a6abed5&TargetType=ip"
                        + "&Tags.member.1.Key=elbv2.k8s.aws%2Fcluster&Tags.member.1.Value=kind-local"));

        assertEquals(Decision.ALLOW, decide(CREATE_WITH_CLUSTER_TAG_POLICY,
                "elasticloadbalancing:CreateTargetGroup", "*", conditions));
    }

    @Test
    void elbv2CreateTargetGroupWithoutTheClusterTagStaysDenied() {
        // Null:{key:"false"} on an absent key does not match, which is the implicit deny the
        // same call got for every request before the tag keys were populated at all.
        Map<String, List<String>> conditions = resolver.resolve("elasticloadbalancing",
                "elasticloadbalancing:CreateTargetGroup",
                formRequest("Action=CreateTargetGroup&Version=2015-12-01&Name=probe-tg"
                        + "&Protocol=TCP&Port=8080&VpcId=vpc-9a6abed5&TargetType=ip"));

        assertNull(conditions);
        assertEquals(Decision.DENY, decide(CREATE_WITH_CLUSTER_TAG_POLICY,
                "elasticloadbalancing:CreateTargetGroup", "*", conditions));
    }

    @Test
    void addTagsMatchesForAllValuesOverTagKeysAndDeniesAnUnlistedKey() {
        registerTagSource("elasticloadbalancing", TARGET_GROUP_ARN,
                Map.of("elbv2.k8s.aws/cluster", "kind-local"));
        String request = "Action=AddTags&Version=2015-12-01&ResourceArns.member.1="
                + TARGET_GROUP_ARN.replace(":", "%3A").replace("/", "%2F")
                + "&Tags.member.1.Key=elbv2.k8s.aws%2Fcluster&Tags.member.1.Value=kind-local"
                + "&Tags.member.2.Key=service.k8s.aws%2Fstack&Tags.member.2.Value=lb-test%2Fecho";

        Map<String, List<String>> allowed = resolver.resolve("elasticloadbalancing",
                "elasticloadbalancing:AddTags", formRequest(request));
        assertTrue(allowed.get("aws:TagKeys").containsAll(
                List.of("elbv2.k8s.aws/cluster", "service.k8s.aws/stack")));
        assertEquals(Decision.ALLOW, decide(ADD_TAGS_POLICY,
                "elasticloadbalancing:AddTags", TARGET_GROUP_ARN, allowed));

        Map<String, List<String>> withExtraKey = resolver.resolve("elasticloadbalancing",
                "elasticloadbalancing:AddTags", formRequest(request
                        + "&Tags.member.3.Key=owner&Tags.member.3.Value=someone-else"));
        assertEquals(Decision.DENY, decide(ADD_TAGS_POLICY,
                "elasticloadbalancing:AddTags", TARGET_GROUP_ARN, withExtraKey));
    }
}
