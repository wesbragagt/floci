package io.github.hectorvent.floci.services.iam;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.notNullValue;

/**
 * With {@code services.iam.web-identity-strict-issuer} on, a JWT whose issuer resolves to no
 * verification key is rejected instead of minting credentials for an unverified token while
 * skipping trust-policy evaluation entirely.
 *
 * <p>The two carve-outs that must survive: a token Floci can verify still works, and a token that
 * is not a JWT at all stays permissive (it carries no {@code iss} to adjudicate, and the SDK
 * compatibility suites pass placeholder strings).
 */
@QuarkusTest
@TestProfile(WebIdentityStrictIssuerIntegrationTest.StrictIssuerProfile.class)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class WebIdentityStrictIssuerIntegrationTest {

    private static final String JSON = "application/json";
    private static final String FORM = "application/x-www-form-urlencoded";
    private static final String CLUSTER = "strict-issuer-cluster";
    private static final String ROLE = "strict-issuer-role";
    private static final String NAMESPACE = "my-namespace";
    private static final String SERVICE_ACCOUNT = "strict-sa";
    private static final String ACCOUNT = "000000000000";

    private static String issuer;
    private static String roleArn;

    // Setup as an ordered test rather than @BeforeAll: this class runs on its own Quarkus instance
    // (it overrides config), and its random HTTP port is not wired into RestAssured until the first
    // test method runs.
    @Test
    @Order(1)
    void createClusterAndRole() {
        issuer = given()
            .contentType(JSON)
            .body("{\"name\":\"" + CLUSTER + "\",\"roleArn\":\"arn:aws:iam::" + ACCOUNT + ":role/eks\"}")
        .when()
            .post("/clusters")
        .then()
            .statusCode(200)
            .body("cluster.identity.oidc.issuer", notNullValue())
            .extract().path("cluster.identity.oidc.issuer");

        String prefix = issuer.replaceFirst("^https://", "");
        String trustPolicy = """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{\
                "Federated":"arn:aws:iam::%s:oidc-provider/%s"},\
                "Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{\
                "%s:sub":"system:serviceaccount:%s:%s"}}}]}"""
                .formatted(ACCOUNT, prefix, prefix, NAMESPACE, SERVICE_ACCOUNT);

        roleArn = given()
            .contentType(FORM)
            .formParam("Action", "CreateRole")
            .formParam("Version", "2010-05-08")
            .formParam("RoleName", ROLE)
            .formParam("AssumeRolePolicyDocument", trustPolicy)
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .extract().path("CreateRoleResponse.CreateRoleResult.Role.Arn");
    }

    @Test
    @Order(2)
    void deniesAJwtWhoseIssuerResolvesToNoKey() {
        assumeRole(unverifiableJwt("https://oidc.not-hosted.test/id/DEADBEEF"))
        .then()
            .statusCode(400)
            .body(containsString("InvalidIdentityToken"));
    }

    @Test
    @Order(3)
    void aFlociMintedTokenStillAssumesTheRole() {
        assumeRole(mintToken())
        .then()
            .statusCode(200)
            .body(containsString("<SubjectFromWebIdentityToken>system:serviceaccount:"
                    + NAMESPACE + ":" + SERVICE_ACCOUNT + "</SubjectFromWebIdentityToken>"));
    }

    @Test
    @Order(4)
    void anOpaqueNonJwtTokenRemainsAccepted() {
        // No iss to adjudicate, so strictness cannot apply. The SDK compatibility suites send
        // exactly this.
        assumeRole("dummy-token")
        .then()
            .statusCode(200)
            .body(containsString("<AccessKeyId>ASIA"));
    }

    private static String mintToken() {
        return given()
            .contentType(JSON)
            .body("{\"namespace\":\"" + NAMESPACE + "\",\"serviceAccount\":\"" + SERVICE_ACCOUNT + "\"}")
        .when()
            .post("/_floci/eks/clusters/" + CLUSTER + "/oidc-token")
        .then()
            .statusCode(200)
            .extract().path("token");
    }

    private static Response assumeRole(String token) {
        return given()
            .contentType(FORM)
            .formParam("Action", "AssumeRoleWithWebIdentity")
            .formParam("Version", "2011-06-15")
            .formParam("RoleArn", roleArn)
            .formParam("RoleSessionName", "strict-issuer-session")
            .formParam("WebIdentityToken", token)
        .when()
            .post("/");
    }

    /** A well-formed JWT naming an issuer nothing hosts. Its signature is never reached. */
    static String unverifiableJwt(String issuerUrl) {
        String header = base64Url("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"some-kid\"}");
        String payload = base64Url("{\"iss\":\"" + issuerUrl + "\",\"aud\":[\"sts.amazonaws.com\"],"
                + "\"sub\":\"system:serviceaccount:my-namespace:strict-sa\","
                + "\"exp\":" + (System.currentTimeMillis() / 1000 + 3600) + "}");
        return header + "." + payload + ".AAAA";
    }

    private static String base64Url(String value) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    public static final class StrictIssuerProfile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci.services.iam.web-identity-strict-issuer", "true");
        }
    }
}
