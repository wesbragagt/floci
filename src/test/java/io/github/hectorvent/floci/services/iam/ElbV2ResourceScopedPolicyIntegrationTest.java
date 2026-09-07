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
 * End-to-end proof that an ELBv2 policy scoped to a resource ARN matches: an assumed-role
 * session holding aws-load-balancer-controller's {@code RegisterTargets} statement, whose
 * Resource is {@code arn:aws:elasticloadbalancing:*:*:targetgroup/*}{@code /*} and which
 * carries no condition at all, registers a target; the same statement scoped to the load
 * balancer pattern instead does not match the same call.
 *
 * <p>Before {@code ResourceArnBuilder} built ELBv2 ARNs, every ELBv2 request resolved to the
 * literal {@code *}, which matches no resource pattern, so both cases were denied.
 */
@QuarkusTest
@TestProfile(ElbV2ResourceScopedPolicyIntegrationTest.IamEnforcementProfile.class)
class ElbV2ResourceScopedPolicyIntegrationTest {

    private static final String ACCOUNT_ID = "222233334444";
    private static final String REGION = "us-east-1";

    private static final String TARGET_GROUP_SCOPED = """
            {"Version":"2012-10-17","Statement":[{
              "Effect":"Allow",
              "Action":["elasticloadbalancing:RegisterTargets","elasticloadbalancing:DeregisterTargets"],
              "Resource":"arn:aws:elasticloadbalancing:*:*:targetgroup/*/*"}]}""";

    private static final String LOAD_BALANCER_SCOPED = """
            {"Version":"2012-10-17","Statement":[{
              "Effect":"Allow",
              "Action":["elasticloadbalancing:RegisterTargets","elasticloadbalancing:DeregisterTargets"],
              "Resource":"arn:aws:elasticloadbalancing:*:*:loadbalancer/net/*/*"}]}""";

    @Test
    void registerTargetsMatchesAPolicyScopedToTheTargetGroupArn() {
        String targetGroupArn = createTargetGroup("tg-arn-scope-" + suffix());
        String accessKeyId = session("Allowed", TARGET_GROUP_SCOPED);

        registerTargets(accessKeyId, targetGroupArn).statusCode(200);
        deregisterTargets(accessKeyId, targetGroupArn).statusCode(200);
    }

    @Test
    void registerTargetsDoesNotMatchAPolicyScopedToTheLoadBalancerArn() {
        String targetGroupArn = createTargetGroup("tg-arn-wrong-" + suffix());
        String accessKeyId = session("Denied", LOAD_BALANCER_SCOPED);

        registerTargets(accessKeyId, targetGroupArn)
                .statusCode(403)
                .body(containsString("AccessDenied"));
    }

    /**
     * As the account root of the same account the session belongs to, which bypasses
     * enforcement: the fixture is not what is under test, and the ELBv2 store is per account.
     */
    private static String createTargetGroup(String name) {
        return given()
                .formParam("Action", "CreateTargetGroup")
                .formParam("Version", "2015-12-01")
                .formParam("Name", name)
                .formParam("Protocol", "TCP")
                .formParam("Port", "8080")
                .formParam("TargetType", "ip")
                .header("Authorization", auth(ACCOUNT_ID, "elasticloadbalancing"))
        .when()
                .post("/")
        .then()
                .statusCode(200)
                .extract()
                .path("CreateTargetGroupResponse.CreateTargetGroupResult.TargetGroups.member.TargetGroupArn");
    }

    private static io.restassured.response.ValidatableResponse registerTargets(
            String accessKeyId, String targetGroupArn) {
        return targetCall("RegisterTargets", accessKeyId, targetGroupArn);
    }

    private static io.restassured.response.ValidatableResponse deregisterTargets(
            String accessKeyId, String targetGroupArn) {
        return targetCall("DeregisterTargets", accessKeyId, targetGroupArn);
    }

    private static io.restassured.response.ValidatableResponse targetCall(
            String action, String accessKeyId, String targetGroupArn) {
        return given()
                .formParam("Action", action)
                .formParam("Version", "2015-12-01")
                .formParam("TargetGroupArn", targetGroupArn)
                .formParam("Targets.member.1.Id", "10.244.9.99")
                .formParam("Targets.member.1.Port", "8080")
                .header("Authorization", auth(accessKeyId, "elasticloadbalancing"))
        .when()
                .post("/")
        .then();
    }

    private static String session(String label, String policyDocument) {
        String roleName = "ElbV2ArnRole" + label + suffix();
        given()
                .formParam("Action", "CreateRole")
                .formParam("RoleName", roleName)
                .formParam("AssumeRolePolicyDocument", """
                    {"Version":"2012-10-17","Statement":[
                      {"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}
                    ]}""")
                .header("Authorization", auth(ACCOUNT_ID, "iam"))
        .when().post("/").then().statusCode(200);

        given()
                .formParam("Action", "PutRolePolicy")
                .formParam("RoleName", roleName)
                .formParam("PolicyName", "TargetRegistration")
                .formParam("PolicyDocument", policyDocument)
                .header("Authorization", auth(ACCOUNT_ID, "iam"))
        .when().post("/").then().statusCode(200);

        return given()
                .formParam("Action", "AssumeRole")
                .formParam("RoleArn", "arn:aws:iam::" + ACCOUNT_ID + ":role/" + roleName)
                .formParam("RoleSessionName", "elbv2-arn-scope-test")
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
