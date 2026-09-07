package io.github.hectorvent.floci.services.iam;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.startsWith;

/**
 * End-to-end proof that a tag-scoped policy works over the Query protocol: an assumed-role
 * session holding aws-load-balancer-controller's reference statements creates a target group
 * because its request carries {@code elbv2.k8s.aws/cluster}, is denied the same call without
 * the tag, and can delete only the target group whose stored tag matches.
 *
 * <p>Covers the wiring the unit tests cannot: that the filter reads tags out of the form body,
 * and that {@code ElbV2ResourceTagSource} is discovered as the {@code elasticloadbalancing}
 * {@link io.github.hectorvent.floci.core.common.ResourceTagSource}.
 */
@QuarkusTest
@TestProfile(ElbV2TagConditionEnforcementIntegrationTest.IamEnforcementProfile.class)
class ElbV2TagConditionEnforcementIntegrationTest {

    private static final String CLUSTER_TAG = "elbv2.k8s.aws/cluster";
    private static final String CLUSTER = "kind-local";
    private static final String ACCOUNT_ID = "222233334444";
    private static final String REGION = "us-east-1";

    @Test
    void createTargetGroupNeedsTheClusterTagOnTheRequest() {
        String accessKeyId = controllerSession("Create");

        String taggedArn = createTargetGroup(accessKeyId, "tg-tagged-" + suffix(), CLUSTER)
                .statusCode(200)
                .extract()
                .path("CreateTargetGroupResponse.CreateTargetGroupResult.TargetGroups.member.TargetGroupArn");

        // Same identity, same action, no tag: Null:{"aws:RequestTag/...":"false"} does not match.
        createTargetGroup(accessKeyId, "tg-untagged-" + suffix(), null)
                .statusCode(403)
                .body(containsString("AccessDenied"));

        // The delete statement is scoped by the tag stored on the target group, not by the
        // request, so it resolves through the ELBv2 tag store.
        deleteTargetGroup(accessKeyId, taggedArn).statusCode(200);
    }

    @Test
    void deleteTargetGroupIsDeniedWhenTheStoredTagDoesNotMatch() {
        String accessKeyId = controllerSession("Delete");

        String otherClusterArn = createTargetGroup(accessKeyId, "tg-other-" + suffix(), "some-other-cluster")
                .statusCode(200)
                .extract()
                .path("CreateTargetGroupResponse.CreateTargetGroupResult.TargetGroups.member.TargetGroupArn");

        deleteTargetGroup(accessKeyId, otherClusterArn)
                .statusCode(403)
                .body(containsString("AccessDenied"));
    }

    private static io.restassured.response.ValidatableResponse createTargetGroup(
            String accessKeyId, String name, String clusterTagValue) {
        var request = given()
                .formParam("Action", "CreateTargetGroup")
                .formParam("Version", "2015-12-01")
                .formParam("Name", name)
                .formParam("Protocol", "TCP")
                .formParam("Port", "8080")
                .formParam("TargetType", "ip")
                .header("Authorization", auth(accessKeyId, "elasticloadbalancing"));
        if (clusterTagValue != null) {
            request = request
                    .formParam("Tags.member.1.Key", CLUSTER_TAG)
                    .formParam("Tags.member.1.Value", clusterTagValue);
        }
        return request.when().post("/").then();
    }

    private static io.restassured.response.ValidatableResponse deleteTargetGroup(
            String accessKeyId, String targetGroupArn) {
        return given()
                .formParam("Action", "DeleteTargetGroup")
                .formParam("Version", "2015-12-01")
                .formParam("TargetGroupArn", targetGroupArn)
                .header("Authorization", auth(accessKeyId, "elasticloadbalancing"))
        .when()
                .post("/")
        .then();
    }

    /**
     * A session on a role carrying the two statements from the controller's reference policy:
     * one gated on the tag the request sets, one on the tag the resource already has.
     */
    private static String controllerSession(String label) {
        String roleName = "ElbV2TagRole" + label + suffix();
        given()
                .formParam("Action", "CreateRole")
                .formParam("RoleName", roleName)
                .formParam("AssumeRolePolicyDocument", """
                    {"Version":"2012-10-17","Statement":[
                      {"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}
                    ]}""")
                .header("Authorization", auth(ACCOUNT_ID, "iam"))
        .when()
                .post("/")
        .then()
                .statusCode(200);

        given()
                .formParam("Action", "PutRolePolicy")
                .formParam("RoleName", roleName)
                .formParam("PolicyName", "AllowTaggedElbV2")
                .formParam("PolicyDocument", """
                    {"Version":"2012-10-17","Statement":[
                      {"Effect":"Allow",
                       "Action":["elasticloadbalancing:CreateTargetGroup",
                                 "elasticloadbalancing:CreateLoadBalancer"],
                       "Resource":"*",
                       "Condition":{"Null":{"aws:RequestTag/elbv2.k8s.aws/cluster":"false"}}},
                      {"Effect":"Allow",
                       "Action":["elasticloadbalancing:DeleteTargetGroup",
                                 "elasticloadbalancing:DeleteLoadBalancer"],
                       "Resource":"*",
                       "Condition":{"StringEquals":
                         {"aws:ResourceTag/elbv2.k8s.aws/cluster":"kind-local"}}}
                    ]}""")
                .header("Authorization", auth(ACCOUNT_ID, "iam"))
        .when()
                .post("/")
        .then()
                .statusCode(200);

        return given()
                .formParam("Action", "AssumeRole")
                .formParam("RoleArn", "arn:aws:iam::" + ACCOUNT_ID + ":role/" + roleName)
                .formParam("RoleSessionName", "elbv2-tag-condition-test")
                .header("Authorization", auth(ACCOUNT_ID, "sts"))
        .when()
                .post("/")
        .then()
                .statusCode(200)
                .body("AssumeRoleResponse.AssumeRoleResult.Credentials.AccessKeyId", startsWith("ASIA"))
                .extract()
                .path("AssumeRoleResponse.AssumeRoleResult.Credentials.AccessKeyId");
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }

    private static String auth(String accessKeyId, String service) {
        return "AWS4-HMAC-SHA256 Credential=" + accessKeyId + "/20260904/" + REGION + "/" + service
                + "/aws4_request, SignedHeaders=host, Signature=abc";
    }

    public static final class IamEnforcementProfile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci.services.iam.enforcement-enabled", "true");
        }
    }
}
