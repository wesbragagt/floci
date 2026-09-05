package io.github.hectorvent.floci.services.iam;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;

/**
 * The default half of {@link WebIdentityStrictIssuerIntegrationTest}: with
 * {@code services.iam.web-identity-strict-issuer} off (the default), a JWT whose issuer resolves
 * to no verification key is still accepted, and the response carries the {@code web-identity-subject}
 * placeholder rather than any claim from the token. Pinning that placeholder is what makes the
 * strict-mode denial a visible behaviour change rather than a silent one.
 */
@QuarkusTest
class WebIdentityPermissiveIssuerIntegrationTest {

    private static final String FORM = "application/x-www-form-urlencoded";
    private static final String ROLE_ARN = "arn:aws:iam::000000000000:role/no-such-role";

    @Test
    void acceptsAJwtFromAnUnknownIssuerWithThePlaceholderSubject() {
        given()
            .contentType(FORM)
            .formParam("Action", "AssumeRoleWithWebIdentity")
            .formParam("Version", "2011-06-15")
            .formParam("RoleArn", ROLE_ARN)
            .formParam("RoleSessionName", "permissive-issuer-session")
            .formParam("WebIdentityToken",
                    WebIdentityStrictIssuerIntegrationTest.unverifiableJwt("https://oidc.not-hosted.test/id/DEADBEEF"))
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .body(containsString("<AccessKeyId>ASIA"))
            .body(containsString("<SubjectFromWebIdentityToken>web-identity-subject"
                    + "</SubjectFromWebIdentityToken>"));
    }
}
