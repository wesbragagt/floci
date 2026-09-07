package io.github.hectorvent.floci.services.elbv2;

import io.github.hectorvent.floci.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;

/**
 * ELBv2 resources are visible to the Resource Groups Tagging API, which is how a caller that
 * discovers its own resources by tag finds them: the AWS load balancer controller lists load
 * balancers and target groups with {@code GetResources} plus a cluster tag filter, and without
 * this it re-creates what it already made and never deletes it.
 */
@QuarkusTest
class ElbV2TaggingApiIntegrationTest {

    private static final String TAGGING_TARGET = "ResourceGroupsTaggingAPI_20170126.GetResources";
    private static final String JSON_1_1 = "application/x-amz-json-1.1";
    private static final String MAIN_REGION = "us-east-1";

    /**
     * The load balancer lifecycle runs in its own Region. Deleting a load balancer in a Region
     * that holds no listener yet leaves {@code ElbV2Service.listeners} holding an immutable
     * {@code Map.of()} for it, and the next {@code CreateListener} there answers 500; that is
     * older than this test and nothing to do with tagging, so the two cases stay apart.
     */
    private static final String LB_LIFECYCLE_REGION = "us-west-2";

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void aLoadBalancerCreatedWithTagsIsFoundByTagFilterAndDisappearsOnDelete() {
        String cluster = "tagging-" + suffix();
        String lbArn = createLoadBalancer("lb-" + suffix(), cluster, LB_LIFECYCLE_REGION);

        getResources(LB_LIFECYCLE_REGION, """
                {"TagFilters":[{"Key":"elbv2.k8s.aws/cluster","Values":["%s"]}]}""".formatted(cluster))
                .body("ResourceTagMappingList.ResourceARN", contains(lbArn));

        deleteLoadBalancer(lbArn, LB_LIFECYCLE_REGION);

        getResources(LB_LIFECYCLE_REGION, """
                {"TagFilters":[{"Key":"elbv2.k8s.aws/cluster","Values":["%s"]}]}""".formatted(cluster))
                .body("ResourceTagMappingList", empty());
    }

    @Test
    void targetGroupsAndListenersAreVisibleByResourceTypeFilter() {
        String cluster = "tagging-" + suffix();
        String lbArn = createLoadBalancer("lb-" + suffix(), cluster, MAIN_REGION);
        String tgArn = createTargetGroup("tg-" + suffix(), cluster, MAIN_REGION);
        String listenerArn = createListener(lbArn, tgArn, cluster);

        getResources(MAIN_REGION, """
                {"ResourceTypeFilters":["elasticloadbalancing:targetgroup"],
                 "TagFilters":[{"Key":"elbv2.k8s.aws/cluster","Values":["%s"]}]}""".formatted(cluster))
                .body("ResourceTagMappingList.ResourceARN", contains(tgArn));

        getResources(MAIN_REGION, """
                {"ResourceTypeFilters":["elasticloadbalancing:listener"],
                 "TagFilters":[{"Key":"elbv2.k8s.aws/cluster","Values":["%s"]}]}""".formatted(cluster))
                .body("ResourceTagMappingList.ResourceARN", contains(listenerArn));

        // Deleting the load balancer cascades to its listener, in the index as in the service.
        deleteLoadBalancer(lbArn, MAIN_REGION);
        getResources(MAIN_REGION, """
                {"TagFilters":[{"Key":"elbv2.k8s.aws/cluster","Values":["%s"]}]}""".formatted(cluster))
                .body("ResourceTagMappingList.ResourceARN", contains(tgArn));

        deleteTargetGroup(tgArn, MAIN_REGION);
    }

    @Test
    void addTagsAndRemoveTagsMoveTheResourceInAndOutOfTheIndex() {
        String cluster = "tagging-" + suffix();
        String tgArn = createTargetGroup("tg-" + suffix(), null, MAIN_REGION);

        getResources(MAIN_REGION, """
                {"TagFilters":[{"Key":"elbv2.k8s.aws/cluster","Values":["%s"]}]}""".formatted(cluster))
                .body("ResourceTagMappingList", empty());

        tagCall("AddTags", tgArn, List.of("elbv2.k8s.aws/cluster"), cluster);
        getResources(MAIN_REGION, """
                {"TagFilters":[{"Key":"elbv2.k8s.aws/cluster","Values":["%s"]}]}""".formatted(cluster))
                .body("ResourceTagMappingList.ResourceARN", contains(tgArn));

        tagCall("RemoveTags", tgArn, List.of("elbv2.k8s.aws/cluster"), null);
        getResources(MAIN_REGION, """
                {"TagFilters":[{"Key":"elbv2.k8s.aws/cluster","Values":["%s"]}]}""".formatted(cluster))
                .body("ResourceTagMappingList.ResourceARN", not(hasItem(tgArn)));

        deleteTargetGroup(tgArn, MAIN_REGION);
    }

    private static io.restassured.response.ValidatableResponse getResources(String region, String body) {
        return given()
                .header("X-Amz-Target", TAGGING_TARGET)
                .header("Authorization", auth(region, "tagging"))
                .contentType(JSON_1_1)
                .body(body)
        .when()
                .post("/")
        .then()
                .statusCode(200);
    }

    private static String createLoadBalancer(String name, String cluster, String region) {
        var request = given()
                .formParam("Action", "CreateLoadBalancer")
                .formParam("Version", "2015-12-01")
                .formParam("Name", name)
                .formParam("Type", "network")
                .header("Authorization", auth(region, "elasticloadbalancing"));
        if (cluster != null) {
            request = request
                    .formParam("Tags.member.1.Key", "elbv2.k8s.aws/cluster")
                    .formParam("Tags.member.1.Value", cluster);
        }
        return request.when().post("/").then().statusCode(200).extract()
                .path("CreateLoadBalancerResponse.CreateLoadBalancerResult.LoadBalancers.member.LoadBalancerArn");
    }

    private static String createTargetGroup(String name, String cluster, String region) {
        var request = given()
                .formParam("Action", "CreateTargetGroup")
                .formParam("Version", "2015-12-01")
                .formParam("Name", name)
                .formParam("Protocol", "TCP")
                .formParam("Port", "8080")
                .formParam("TargetType", "ip")
                .header("Authorization", auth(region, "elasticloadbalancing"));
        if (cluster != null) {
            request = request
                    .formParam("Tags.member.1.Key", "elbv2.k8s.aws/cluster")
                    .formParam("Tags.member.1.Value", cluster);
        }
        return request.when().post("/").then().statusCode(200).extract()
                .path("CreateTargetGroupResponse.CreateTargetGroupResult.TargetGroups.member.TargetGroupArn");
    }

    private static String createListener(String lbArn, String tgArn, String cluster) {
        return given()
                .formParam("Action", "CreateListener")
                .formParam("Version", "2015-12-01")
                .formParam("LoadBalancerArn", lbArn)
                .formParam("Protocol", "TCP")
                .formParam("Port", "80")
                .formParam("DefaultActions.member.1.Type", "forward")
                .formParam("DefaultActions.member.1.TargetGroupArn", tgArn)
                .formParam("Tags.member.1.Key", "elbv2.k8s.aws/cluster")
                .formParam("Tags.member.1.Value", cluster)
                .header("Authorization", auth(MAIN_REGION, "elasticloadbalancing"))
        .when().post("/").then().statusCode(200).extract()
                .path("CreateListenerResponse.CreateListenerResult.Listeners.member.ListenerArn");
    }

    private static void tagCall(String action, String arn, List<String> tagKeys, String value) {
        var request = given()
                .formParam("Action", action)
                .formParam("Version", "2015-12-01")
                .formParam("ResourceArns.member.1", arn);
        for (int i = 0; i < tagKeys.size(); i++) {
            if (value == null) {
                request = request.formParam("TagKeys.member." + (i + 1), tagKeys.get(i));
            } else {
                request = request
                        .formParam("Tags.member." + (i + 1) + ".Key", tagKeys.get(i))
                        .formParam("Tags.member." + (i + 1) + ".Value", value);
            }
        }
        request.header("Authorization", auth(MAIN_REGION, "elasticloadbalancing"))
                .when().post("/").then().statusCode(200);
    }

    private static void deleteLoadBalancer(String arn, String region) {
        given().formParam("Action", "DeleteLoadBalancer").formParam("Version", "2015-12-01")
                .formParam("LoadBalancerArn", arn)
                .header("Authorization", auth(region, "elasticloadbalancing"))
        .when().post("/").then().statusCode(200);
    }

    private static void deleteTargetGroup(String arn, String region) {
        given().formParam("Action", "DeleteTargetGroup").formParam("Version", "2015-12-01")
                .formParam("TargetGroupArn", arn)
                .header("Authorization", auth(region, "elasticloadbalancing"))
        .when().post("/").then().statusCode(200);
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }

    private static String auth(String region, String service) {
        return "AWS4-HMAC-SHA256 Credential=test/20260904/" + region + "/" + service
                + "/aws4_request, SignedHeaders=host, Signature=abc";
    }
}
